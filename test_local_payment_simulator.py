"""End-to-end tests for LOCAL_PAYMENT_SIMULATOR (credential-free SIMULATED UPI Autopay)."""
from __future__ import annotations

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
import payment_provider
import security_utils
import server
import smartrepay_migrations
import test_helpers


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


def run_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_local_sim_"))
    tmp_db = tmp_dir / "smartrepay_sim.db"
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
    orig_urlopen = urllib.request.urlopen

    def _forbid_external_network(url_or_req, *args, **kwargs):
        target = url_or_req.full_url if hasattr(url_or_req, "full_url") else str(url_or_req)
        if not target.startswith("http://127.0.0.1:"):
            raise AssertionError(f"Unexpected external HTTP request in simulator test: {target}")
        return orig_urlopen(url_or_req, *args, **kwargs)

    urllib.request.urlopen = _forbid_external_network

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
        # 1. Keep ZERO PayU credentials set and confirm fail-closed SANDBOX + SIMULATOR readiness
        for k in list(os.environ.keys()):
            if k.startswith("PAYU_") or k == "SMARTREPAY_LIVE_PAYMENTS_ENABLED":
                os.environ.pop(k, None)
        os.environ["SMARTREPAY_PAYMENT_MODE"] = "SANDBOX"

        rdy = payment_provider.get_provider_readiness()
        assert rdy["mode"] == "SANDBOX" and rdy["ready"] is False and rdy["live_enabled"] is False, rdy
        assert rdy["simulator_available"] is True and rdy["simulator_mode"] == "SIMULATED", rdy
        assert rdy["simulator_provider"] == "LOCAL_PAYMENT_SIMULATOR", rdy

        # 2. Authenticate NBFC Officer and onboard verified worker
        nbfc = Client(app_port)
        st, d = nbfc.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
        assert st == 200 and d["success"], d
        nbfc.csrf = d["csrf_token"]

        worker = Client(app_port)
        phone = "9876504455"
        st, reg = worker.req("POST", "/api/worker-register", {
            "full_name": "Kiran Deshmukh",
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

        # 3. Apply, approve loan (max cap ₹500), enforce terms acceptance + PayU 503 check
        _stmt_id, _bank_id = test_helpers.prepare_worker_for_apply(worker)
        st, d = worker.req("POST", "/api/apply-loan", {
            "reason": "EV battery repair & delivery bag",
            "amount": 2000,
            "duration_months": 3,
            "monthly_gross_income_inr": 22000,
            "monthly_fuel_cost_inr": 2500,
            "monthly_emi_burden_inr": 0,
        })
        assert st == 201, d
        app_id = int(d["application_id"])

        test_helpers.verify_worker_docs_and_bank_for_approval(nbfc, app_id=app_id, statement_id=_stmt_id, bank_account_id=_bank_id)
        st, _ = nbfc.req("POST", "/api/nbfc/decision", {
            "application_id": app_id,
            "decision": "APPROVED",
            "approved_amount": 2000,
            "tenure_months": 3,
            "collection_rate_pct": 10.0,
            "max_collection_amount": 500.0,
            "note": "Approved for Local Payment Simulator flow",
        })
        assert st == 200

        # Cannot initiate simulator before loan terms acceptance
        st, err = worker.req("POST", "/api/simulator/autopay/initiate", {
            "loan_application_id": app_id,
            "autopay_consent_accepted": True,
        })
        assert st == 400 and "accept sanctioned loan terms" in err["message"].lower(), err

        st, _ = worker.req("POST", "/api/worker/loan-accept", {"application_id": app_id, "terms_accepted": True})
        assert st == 200

        # PayU Sandbox endpoint MUST still fail closed (503) without credentials
        st, payu_err = worker.req("POST", "/api/worker/autopay-initiate", {
            "loan_application_id": app_id,
            "autopay_consent_accepted": True,
        })
        assert st == 503 and payu_err.get("code") == "PROVIDER_NOT_CONFIGURED", payu_err

        # Simulator MUST enforce separate consent and NEVER allow PIN/OTP fields
        st, err = worker.req("POST", "/api/simulator/autopay/initiate", {
            "loan_application_id": app_id,
            "autopay_consent_accepted": False,
        })
        assert st == 400, err

        for bad_secret in ("upi_pin", "pin", "mpin", "otp", "password"):
            st, err = worker.req("POST", "/api/simulator/autopay/initiate", {
                "loan_application_id": app_id,
                "autopay_consent_accepted": True,
                bad_secret: "1234",
            })
            assert st == 400 and "never" in err["message"].lower(), err
            st, err = worker.req("POST", "/api/simulator/autopay/authorize", {
                "loan_application_id": app_id,
                "decision": "APPROVE",
                bad_secret: "1234",
            })
            assert st == 400 and "never" in err["message"].lower(), err

        # 4. Simulator mandate initiation -> FAIL -> re-initiate -> APPROVE -> PAUSE -> RESUME
        st, sim_init = worker.req("POST", "/api/simulator/autopay/initiate", {
            "loan_application_id": app_id,
            "autopay_consent_accepted": True,
            "vpa_hint": "kiran@simupi",
        })
        assert st == 200 and sim_init["simulated"] is True and sim_init["environment_mode"] == "SIMULATED", sim_init
        assert sim_init["provider_name"] == "LOCAL_PAYMENT_SIMULATOR"

        st, sim_fail = worker.req("POST", "/api/simulator/autopay/authorize", {
            "loan_application_id": app_id,
            "decision": "FAIL",
        })
        assert st == 200 and sim_fail["mandate_status"] == "FAILED", sim_fail

        st, _ = worker.req("POST", "/api/simulator/autopay/initiate", {
            "loan_application_id": app_id,
            "autopay_consent_accepted": True,
            "vpa_hint": "kiran@simupi",
        })
        assert st == 200
        st, sim_ok = worker.req("POST", "/api/simulator/autopay/authorize", {
            "loan_application_id": app_id,
            "decision": "APPROVE",
        })
        assert st == 200 and sim_ok["simulated"] is True and sim_ok["mandate_status"] == "ACTIVE", sim_ok
        assert str(sim_ok["provider_mandate_id"]).startswith("SIM-AUTH-"), sim_ok

        # Verify payout bank account & Disburse loan
        st, b_res = worker.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Kiran Worker",
            "bank_name": "ICICI Bank",
            "ifsc_code": "ICIC0001234",
            "account_number": "123456789012",
            "confirm_account_number": "123456789012",
            "account_type": "SAVINGS",
        })
        assert st in (200, 201), b_res
        st, _ = nbfc.req("POST", "/api/nbfc/verify-bank-account", {"bank_account_id": b_res["bank_account"]["id"], "decision": "VERIFIED"})
        assert st == 200
        st, d = nbfc.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 200, d

        # 5. Hardship ₹0 verified week defers collection automatically
        conn = sqlite3.connect(tmp_db)
        conn.row_factory = sqlite3.Row
        w_id = conn.execute("SELECT id FROM users WHERE phone=?", (phone,)).fetchone()["id"]
        conn.execute("BEGIN IMMEDIATE")
        adaptive_repayment_engine.ingest_earnings_and_recalculate(
            conn,
            user_id=w_id,
            raw_payload={
                "platform": "Swiggy",
                "period_type": "WEEKLY",
                "activity_date": date.today().isoformat(),
                "net_earnings": 0,
                "completed_jobs": 0,
                "active_days": 0,
                "inactive_days": 7,
                "zero_activity_days": 7,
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
        conn.close()

        st, def_res = nbfc.req("POST", "/api/simulator/repayment/send-pdn", {"loan_application_id": app_id})
        assert st == 200 and def_res.get("deferred") is True and def_res.get("simulated") is True, def_res

        # 6. Positive high-earnings week (₹6000 -> 10% = ₹600, capped at mandate max ₹500)
        conn = sqlite3.connect(tmp_db)
        conn.execute("BEGIN IMMEDIATE")
        adaptive_repayment_engine.ingest_earnings_and_recalculate(
            conn,
            user_id=w_id,
            raw_payload={
                "platform": "Swiggy",
                "period_type": "WEEKLY",
                "activity_date": (date.today() + timedelta(days=7)).isoformat(),
                "net_earnings": 6000,
                "completed_jobs": 70,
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
        conn.close()

        # Worker pauses mandate -> PDN must fail -> Worker resumes -> PDN succeeds
        st, p_res = worker.req("POST", "/api/simulator/autopay/mandate-action", {
            "loan_application_id": app_id,
            "action": "PAUSE",
        })
        assert st == 200 and p_res["mandate_status"] == "PAUSED", p_res

        week2_cycle = (date.today() + timedelta(days=14)).isoformat()
        st, p_blk = nbfc.req("POST", "/api/simulator/repayment/send-pdn", {
            "loan_application_id": app_id,
            "debit_date": week2_cycle,
        })
        assert st == 400 and "PAUSED" in p_blk["message"], p_blk

        st, r_res = worker.req("POST", "/api/simulator/autopay/mandate-action", {
            "loan_application_id": app_id,
            "action": "RESUME",
        })
        assert st == 200 and r_res["mandate_status"] == "ACTIVE", r_res

        # Weekly 48h pre-debit notice guard: tomorrow (<48h) must be rejected
        st, err_early = nbfc.req("POST", "/api/simulator/repayment/send-pdn", {
            "loan_application_id": app_id,
            "debit_date": (date.today() + timedelta(days=1)).isoformat(),
        })
        assert st == 400 and "48 hours" in err_early["message"], err_early

        # Send PDN on valid 48h+ date -> Seq #2 & capped at ₹500
        st, pdn_ok = nbfc.req("POST", "/api/simulator/repayment/send-pdn", {
            "loan_application_id": app_id,
            "debit_date": week2_cycle,
        })
        assert st == 200 and pdn_ok["simulated"] is True, pdn_ok
        creq = pdn_ok["collection_request"]
        assert creq["pdn_status"] == "PDN_SENT"
        assert creq["environment_mode"] == "SIMULATED"
        assert creq["provider_name"] == "LOCAL_PAYMENT_SIMULATOR"
        assert creq["mandate_seq_no"] == 2
        assert creq["invoice_display_number"].endswith("-S2")
        assert float(creq["requested_amount"]) == 500.0, creq
        col_req_id = int(creq["id"])

        # Duplicate PDN for same cycle returns idempotently
        st, dup_pdn = nbfc.req("POST", "/api/simulator/repayment/send-pdn", {
            "loan_application_id": app_id,
            "debit_date": week2_cycle,
        })
        assert st == 200 and dup_pdn.get("duplicate") is True

        # Early debit without override blocked by 48h rule
        st, blk_deb = nbfc.req("POST", "/api/simulator/repayment/execute-debit", {
            "collection_request_id": col_req_id,
            "simulated_outcome": "CAPTURED",
            "override_simulator_wait": False,
        })
        assert st == 400 and "48h" in blk_deb["message"], blk_deb

        # 7. Simulate PENDING -> FAILED -> CAPTURED and verify transaction/balance/settlement separation
        st, deb_pend = nbfc.req("POST", "/api/simulator/repayment/execute-debit", {
            "collection_request_id": col_req_id,
            "simulated_outcome": "PENDING",
            "override_simulator_wait": True,
        })
        assert st == 200 and deb_pend["transaction"]["status"] == "SIMULATED_PENDING", deb_pend
        assert deb_pend["transaction"]["settlement_status"] == "NOT_APPLICABLE"
        assert float(deb_pend["remaining_balance"]) == 2000.0

        st, deb_fail = nbfc.req("POST", "/api/simulator/repayment/execute-debit", {
            "collection_request_id": col_req_id,
            "simulated_outcome": "FAILED",
            "override_simulator_wait": True,
        })
        assert st == 200 and deb_fail["transaction"]["status"] == "SIMULATED_FAILED", deb_fail
        assert deb_fail["transaction"]["settlement_status"] == "NOT_APPLICABLE"
        assert float(deb_fail["remaining_balance"]) == 2000.0

        st, deb_cap = nbfc.req("POST", "/api/simulator/repayment/execute-debit", {
            "collection_request_id": col_req_id,
            "simulated_outcome": "CAPTURED",
            "override_simulator_wait": True,
        })
        assert st == 200 and deb_cap["transaction"]["status"] == "SIMULATED_CAPTURED", deb_cap
        assert deb_cap["transaction"]["settlement_status"] == "PENDING_SETTLEMENT"
        assert float(deb_cap["remaining_balance"]) == 1500.0
        assert deb_cap["mandate_seq_no"] == 2 and deb_cap["invoice_display_number"].endswith("-S2")

        # Duplicate debit on CAPTURED collection request must not double-deduct
        st, deb_dup = nbfc.req("POST", "/api/simulator/repayment/execute-debit", {
            "collection_request_id": col_req_id,
            "simulated_outcome": "CAPTURED",
            "override_simulator_wait": True,
        })
        assert st == 200 and deb_dup.get("duplicate") is True
        conn = sqlite3.connect(tmp_db)
        bal_row = conn.execute("SELECT remaining_balance, amount_repaid FROM loan_applications WHERE id=?", (app_id,)).fetchone()
        conn.close()
        assert float(bal_row[0]) == 1500.0 and float(bal_row[1]) == 500.0, bal_row

        # 8. Cycle 2 increments mandateSeqNo=3 & Settle transitions PENDING_SETTLEMENT -> SIMULATED_SETTLED with SIM-UTR
        conn = sqlite3.connect(tmp_db)
        conn.execute("BEGIN IMMEDIATE")
        adaptive_repayment_engine.ingest_earnings_and_recalculate(
            conn,
            user_id=w_id,
            raw_payload={
                "platform": "Swiggy",
                "period_type": "WEEKLY",
                "activity_date": (date.today() + timedelta(days=15)).isoformat(),
                "net_earnings": 4000,
                "completed_jobs": 44,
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
        conn.close()

        week3_cycle = (date.today() + timedelta(days=21)).isoformat()
        st, pdn3 = nbfc.req("POST", "/api/simulator/repayment/send-pdn", {
            "loan_application_id": app_id,
            "debit_date": week3_cycle,
        })
        assert st == 200 and pdn3["collection_request"]["mandate_seq_no"] == 3, pdn3
        assert float(pdn3["collection_request"]["requested_amount"]) == 400.0

        st, cap3 = nbfc.req("POST", "/api/simulator/repayment/execute-debit", {
            "collection_request_id": pdn3["collection_request"]["id"],
            "simulated_outcome": "CAPTURED",
            "override_simulator_wait": True,
        })
        assert st == 200 and cap3["transaction"]["status"] == "SIMULATED_CAPTURED", cap3
        assert float(cap3["remaining_balance"]) == 1100.0

        st, settle_res = nbfc.req("POST", "/api/simulator/repayment/settle", {"loan_application_id": app_id})
        assert st == 200 and settle_res["simulated"] is True and settle_res["updated_count"] == 2, settle_res

        # 9. Dashboards expose SIMULATED labels cleanly to both worker and NBFC
        st, w_srv = worker.req("GET", "/api/worker/servicing")
        assert st == 200 and w_srv["provider_readiness"]["simulator_available"] is True, w_srv
        w_sim_txs = [t for t in w_srv["transactions"] if t["loan_application_id"] == app_id and t.get("environment_mode") == "SIMULATED"]
        assert len(w_sim_txs) >= 4
        settled_txs = [t for t in w_sim_txs if t["settlement_status"] == "SIMULATED_SETTLED"]
        assert len(settled_txs) == 2 and all(str(t["settlement_reference"]).startswith("SIM-UTR-") for t in settled_txs), settled_txs

        st, n_srv = nbfc.req("GET", "/api/nbfc/adaptive-repayments")
        assert st == 200 and n_srv["provider_readiness"]["simulator_available"] is True, n_srv
        n_sim_m = [m for m in n_srv["mandates"] if m["loan_application_id"] == app_id][0]
        assert n_sim_m["environment_mode"] == "SIMULATED" and n_sim_m["provider_name"] == "LOCAL_PAYMENT_SIMULATOR"

        # 10. Permanent Revoke blocks future PDN & Resume
        st, rev_res = worker.req("POST", "/api/simulator/autopay/mandate-action", {
            "loan_application_id": app_id,
            "action": "REVOKE",
            "confirm_permanent_revoke": True,
        })
        assert st == 200 and rev_res["mandate_status"] == "REVOKED", rev_res

        st, res_err = worker.req("POST", "/api/simulator/autopay/mandate-action", {
            "loan_application_id": app_id,
            "action": "RESUME",
        })
        assert st == 400 and "revoked" in res_err["message"].lower(), res_err

        week4_cycle = (date.today() + timedelta(days=28)).isoformat()
        st, rev_pdn = nbfc.req("POST", "/api/simulator/repayment/send-pdn", {
            "loan_application_id": app_id,
            "debit_date": week4_cycle,
        })
        assert st == 400 and "REVOKED" in rev_pdn["message"], rev_pdn

        print("ALL LOCAL_PAYMENT_SIMULATOR TESTS PASSED")
    finally:
        urllib.request.urlopen = orig_urlopen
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
