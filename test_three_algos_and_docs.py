"""Isolated verification for Salary/Earnings PDF upload in loan application & Three-Algorithm outputs."""
from __future__ import annotations

import base64
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from datetime import date, timedelta
from http.cookiejar import CookieJar
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
_PY_DEPS = ROOT / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import adaptive_repayment_engine
import otp_service
import security_utils
import server
import smartrepay_migrations


class Client:
    def __init__(self, port: int):
        self.base = f"http://127.0.0.1:{port}"
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(CookieJar()),
        )
        self.csrf: str | None = None

    def req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        data = None
        if self.csrf and method == "POST":
            headers["X-CSRF-Token"] = self.csrf
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8", "replace"))

    def get_bytes(self, path: str) -> tuple[int, bytes]:
        req = urllib.request.Request(self.base + path, method="GET")
        with self.opener.open(req, timeout=15) as resp:
            return resp.status, resp.read()


def run_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_three_algos_"))
    tmp_db = tmp_dir / "smartrepay_test.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)

    security_utils.verify_pan_keys_configured()
    smartrepay_migrations.run_migrations(tmp_db)

    orig_env = dict(os.environ)
    orig_db = server.DB_PATH
    orig_upload = server.UPLOAD_DIR
    orig_srext_db = server.srext.DB_PATH
    orig_srext_upload = server.srext.UPLOAD_DIR

    server.DB_PATH = str(tmp_db)
    server.UPLOAD_DIR = tmp_uploads
    server.srext.DB_PATH = tmp_db
    server.srext.UPLOAD_DIR = tmp_uploads
    server.ACTIVE_SESSIONS.clear()
    server.RATE_LIMIT_BUCKETS.clear()
    otp_service.reset_state()

    app_srv = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    app_port = app_srv.server_address[1]
    threading.Thread(target=app_srv.serve_forever, daemon=True).start()

    try:
        nbfc = Client(app_port)
        st, d = nbfc.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
        assert st == 200 and d["success"], d
        nbfc.csrf = d["csrf_token"]

        worker = Client(app_port)
        phone = "9876507788"
        st, reg = worker.req("POST", "/api/worker-register", {
            "full_name": "Priya Sharma",
            "phone": phone,
            "password": "WorkerPass#2026",
            "platform": "Swiggy",
            "partner_id": "SWG-BLR-10293",
        })
        assert st == 201, reg
        st, d = worker.req("POST", "/api/worker-login", {"phone": phone, "password": "WorkerPass#2026"})
        assert st == 200, d
        worker.csrf = d["csrf_token"]

        st, _ = worker.req("POST", "/api/worker/send-verification-otp", {"phone": phone})
        assert st == 200
        st, _ = worker.req("POST", "/api/worker/verify-otp", {
            "otp": otp_service.get_test_otp(purpose="verify", phone=phone, user_id=reg["user_id"])
        })
        assert st == 200
        st, d = worker.req("POST", "/api/verify-worker-company", {
            "platform": "Swiggy",
            "partner_id": "SWG-BLR-10293",
            "pan": "CMNPR9182S",
            "consent_given": True,
        })
        assert st == 200 and d["company_verified"] and d["pan_verified"], d

        # Algorithm 1 & 2 before application
        st, prof = worker.req("GET", "/api/worker-profile")
        assert st == 200
        cs = prof["verification"]["credit_score"]
        assert 300 <= cs["score"] <= 900 and "tenure_points" in cs["breakdown"], cs

        st, ml = worker.req("POST", "/api/ml/income-estimate", {
            "requested_amount": 5000,
            "duration_months": 4,
            "monthly_gross_income_inr": 22000,
            "monthly_fuel_cost_inr": 3000,
            "monthly_emi_burden_inr": 0,
            "daily_hours_worked": 8,
            "vehicle_type": "Motorcycle (own)",
            "orders_or_rides_per_day": 18,
        })
        assert st == 200 and ml["estimated_monthly_net_income_inr"] > 0, ml
        assert ml["repayment_recommendation"]["recommended_monthly_repayment_inr"] > 0, ml

        # 1. Upload salary/earnings PDF inside loan application flow -> NEVER auto-verified
        import fitz
        pdf_doc = fitz.open()
        page = pdf_doc.new_page()
        page.insert_text((72, 72), "Swiggy Partner Payout Statement\nWorker: Priya Sharma\nPartner ID: SWG-BLR-10293\nPeriod: Nov 2026 Salary Slip\nGross Earnings: INR 19500.00\nDeductions: INR 2300.00\nNet Payout: INR 17200.00\n")
        custom_pdf = pdf_doc.tobytes()
        pdf_doc.close()
        st, up = worker.req("POST", "/api/worker/earnings/upload", {
            "file_name": "swiggy_nov_2026_slip.pdf",
            "file_base64": base64.b64encode(custom_pdf).decode("ascii"),
            "consent_given": True,
            "platform": "Swiggy",
            "earnings_period": "Nov 2026 Salary Slip",
            "gross_amount": 19500,
            "net_amount": 17200,
        })
        assert st == 201, up
        stmt_id = int(up["statement_id"])
        assert up["verification_status"] in ("PENDING_REVIEW", "MANUAL_REVIEW_REQUIRED"), up

        # Apply for loan and link uploaded statement (add payout bank account first)
        st_bk, bk_up = worker.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Test Worker", "bank_name": "HDFC Bank",
            "ifsc_code": "HDFC0001234", "account_number": "501001234567", "account_type": "SAVINGS",
        })
        assert st_bk == 201
        _bank_id = int(bk_up["bank_account"]["id"])
        st, app_res = worker.req("POST", "/api/apply-loan", {
            "reason": "Bike clutch & servicing",
            "amount": 2000,
            "duration_months": 4,
            "monthly_gross_income_inr": 22000,
            "monthly_fuel_cost_inr": 3000,
            "monthly_emi_burden_inr": 0,
            "earnings_statement_id": stmt_id,
        })
        assert st == 201, app_res
        app_id = int(app_res["application_id"])

        # NBFC sees linked PDF + Algorithm 1 inputs/breakdown + Algorithm 2 ML details
        st, case_d = nbfc.req("GET", f"/api/nbfc/application?id={app_id}")
        assert st == 200, case_d
        assert len(case_d["earnings_statements"]) == 1
        assert case_d["earnings_statements"][0]["id"] == stmt_id
        assert case_d["earnings_statements"][0]["earnings_period_label"] == "Nov 2026 Salary Slip"
        assert case_d["earnings_statements"][0]["verification_status"] in ("PENDING_REVIEW", "MANUAL_REVIEW_REQUIRED")
        assert case_d["credit_score_info"]["inputs"]["work_months"] >= 4
        assert case_d["income_assessment"]["estimated_monthly_net_income"] > 0

        # NBFC can open actual PDF bytes
        pdf_st, pdf_raw = nbfc.get_bytes(f"/api/nbfc/statement-file?id={stmt_id}")
        assert pdf_st == 200 and pdf_raw.startswith(b"%PDF")

        # NBFC tests CLARIFICATION_REQUIRED -> VERIFIED
        st, rev1 = nbfc.req("POST", "/api/nbfc/review-document", {
            "statement_id": stmt_id,
            "decision": "CLARIFICATION_REQUIRED",
            "review_reason": "Confirm net payout breakdown",
        })
        assert st == 200 and rev1["success"] is True, rev1
        st, case_c = nbfc.req("GET", f"/api/nbfc/application?id={app_id}")
        assert st == 200 and case_c["earnings_statements"][0]["verification_status"] == "CLARIFICATION_REQUIRED"

        st, rev2 = nbfc.req("POST", "/api/nbfc/review-document", {
            "statement_id": stmt_id,
            "decision": "VERIFIED",
            "gross_amount": 19500,
            "deductions_amount": 2300,
            "net_amount": 17200,
            "review_reason": "Verified against Swiggy payout slip",
        })
        assert st == 200 and rev2["success"] is True, rev2
        st, w_earn = worker.req("GET", "/api/worker/earnings")
        assert st == 200 and any(s["id"] == stmt_id and s["verification_status"] == "VERIFIED" for s in w_earn["statements"])

        # Verify bank account, approve, accept terms, activate LOCAL_PAYMENT_SIMULATOR, disburse
        assert nbfc.req("POST", "/api/nbfc/verify-bank-account", {
            "application_id": app_id, "bank_account_id": _bank_id, "decision": "VERIFIED"
        })[0] == 200
        st, _ = nbfc.req("POST", "/api/nbfc/decision", {
            "application_id": app_id,
            "decision": "APPROVED",
            "approved_amount": 2000,
            "tenure_months": 4,
            "collection_rate_pct": 10.0,
            "max_collection_amount": 600.0,
            "note": "Approved for Three-Algorithm verification",
        })
        assert st == 200
        st, _ = worker.req("POST", "/api/worker/loan-accept", {"application_id": app_id, "terms_accepted": True})
        assert st == 200
        st, _ = worker.req("POST", "/api/simulator/autopay/initiate", {
            "loan_application_id": app_id,
            "autopay_consent_accepted": True,
            "vpa_hint": "priya@simupi",
        })
        assert st == 200
        st, _ = worker.req("POST", "/api/simulator/autopay/authorize", {"loan_application_id": app_id, "decision": "APPROVE"})
        assert st == 200
        st, b_res = worker.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Priya Worker",
            "bank_name": "HDFC Bank",
            "ifsc_code": "HDFC0001234",
            "account_number": "123456789012",
            "confirm_account_number": "123456789012",
            "account_type": "SAVINGS",
        })
        assert st in (200, 201), b_res
        st, _ = nbfc.req("POST", "/api/nbfc/verify-bank-account", {"bank_account_id": b_res["bank_account"]["id"], "decision": "VERIFIED"})
        assert st == 200
        st, _ = nbfc.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 200

        # 4. Algorithm 3 scenarios (isolated DB)
        conn = sqlite3.connect(tmp_db)
        conn.row_factory = sqlite3.Row
        w_id = conn.execute("SELECT id FROM users WHERE phone=?", (phone,)).fetchone()["id"]

        # Scenario A: Lower earnings (₹2,000 -> 10% = ₹200 < ₹600 -> DECREASE)
        conn.execute("BEGIN IMMEDIATE")
        res_low = adaptive_repayment_engine.ingest_earnings_and_recalculate(
            conn,
            user_id=w_id,
            raw_payload={
                "platform": "Swiggy",
                "period_type": "WEEKLY",
                "activity_date": date.today().isoformat(),
                "net_earnings": 2000,
                "completed_jobs": 24,
                "active_days": 5,
                "inactive_days": 2,
                "zero_activity_days": 0,
                "payout_status": "PAID",
                "consent_verified": True,
            },
            trusted_source="UPLOADED_PDF_NBFC_VERIFIED",
            trusted_verification_status="VERIFIED_PDF",
            actor_user_id=w_id,
            actor_role="NBFC_OFFICER",
            nbfc_institution_id=1,
        )
        conn.commit()
        adj_low = res_low["adjustments"][0]
        assert adj_low["adjustment_type"] == "DECREASE" and float(adj_low["revised_amount"]) == 200.0, adj_low

        # Scenario B: Higher earnings (₹7,500 -> 10% = ₹750 -> capped at ₹600 -> INCREASE)
        conn.execute("BEGIN IMMEDIATE")
        res_high = adaptive_repayment_engine.ingest_earnings_and_recalculate(
            conn,
            user_id=w_id,
            raw_payload={
                "platform": "Swiggy",
                "period_type": "WEEKLY",
                "activity_date": (date.today() + timedelta(days=7)).isoformat(),
                "net_earnings": 7500,
                "completed_jobs": 88,
                "active_days": 6,
                "inactive_days": 1,
                "zero_activity_days": 0,
                "payout_status": "PAID",
                "consent_verified": True,
            },
            trusted_source="UPLOADED_PDF_NBFC_VERIFIED",
            trusted_verification_status="VERIFIED_PDF",
            actor_user_id=w_id,
            actor_role="NBFC_OFFICER",
            nbfc_institution_id=1,
        )
        conn.commit()
        adj_high = res_high["adjustments"][0]
        assert adj_high["adjustment_type"] == "INCREASE" and float(adj_high["revised_amount"]) == 600.0, adj_high

        # Scenario C: Zero/delayed earnings -> ₹0 HARDSHIP_DEFER -> PDN deferred
        conn.execute("BEGIN IMMEDIATE")
        res_zero = adaptive_repayment_engine.ingest_earnings_and_recalculate(
            conn,
            user_id=w_id,
            raw_payload={
                "platform": "Swiggy",
                "period_type": "WEEKLY",
                "activity_date": (date.today() + timedelta(days=14)).isoformat(),
                "net_earnings": 0,
                "completed_jobs": 0,
                "active_days": 0,
                "inactive_days": 7,
                "zero_activity_days": 7,
                "payout_status": "DELAYED",
                "consent_verified": True,
            },
            trusted_source="UPLOADED_PDF_NBFC_VERIFIED",
            trusted_verification_status="VERIFIED_PDF",
            actor_user_id=w_id,
            actor_role="NBFC_OFFICER",
            nbfc_institution_id=1,
        )
        conn.commit()
        conn.close()
        adj_zero = res_zero["adjustments"][0]
        assert adj_zero["adjustment_type"] == "HARDSHIP_DEFER" and float(adj_zero["revised_amount"]) == 0.0, adj_zero

        st, pdn_def = nbfc.req("POST", "/api/simulator/repayment/send-pdn", {"loan_application_id": app_id})
        assert st == 200 and pdn_def["deferred"] is True, pdn_def

        # Verify worker & NBFC servicing APIs expose Algorithm 3 calculation fields cleanly
        st, w_srv = worker.req("GET", "/api/worker/servicing")
        assert st == 200
        w_loan = [a for a in w_srv["applications"] if int(a["id"]) == app_id][0]
        assert float(w_loan["current_repayment_amount"]) == 0.0 and w_loan["hardship_status"] != "NONE", w_loan

        st, n_srv = nbfc.req("GET", "/api/nbfc/adaptive-repayments")
        assert st == 200
        n_loan = [a for a in n_srv["active_loans_overview"] if int(a["id"]) == app_id][0]
        assert n_loan["latest_adjustment"]["adjustment_type"] == "HARDSHIP_DEFER", n_loan

        print("ALL THREE ALGORITHMS & DOCUMENT REVIEW TESTS PASSED")
    finally:
        app_srv.shutdown()
        app_srv.server_close()
        server.DB_PATH = orig_db
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        server.ACTIVE_SESSIONS.clear()
        server.RATE_LIMIT_BUCKETS.clear()
        os.environ.clear()
        os.environ.update(orig_env)
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()
