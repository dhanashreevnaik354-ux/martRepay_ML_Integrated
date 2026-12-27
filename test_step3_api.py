"""Comprehensive Step 3 API & security integration tests against a safe temporary copy of smartrepay.db."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import shutil
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
_PY_DEPS = ROOT / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import fitz
import server


def make_pdf(lines: list[str]) -> str:
    doc = fitz.open()
    page = doc.new_page()
    y = 72
    for line in lines:
        page.insert_text((72, y), line, fontsize=11)
        y += 20
    raw = doc.tobytes()
    doc.close()
    return base64.b64encode(raw).decode("ascii")


class Client:
    def __init__(self, port: int):
        self.port = port
        self.cookie: str | None = None
        self.bearer: str | None = None
        self.csrf: str | None = None

    def req(self, method: str, path: str, body: dict | None = None, headers: dict | None = None, use_cookie_only: bool = False):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = dict(headers or {})
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        else:
            data = None
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if not use_cookie_only and self.bearer:
            hdrs["Authorization"] = f"Bearer {self.bearer}"
        if self.csrf and "X-CSRF-Token" not in hdrs:
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookie = resp.getheader("Set-Cookie")
        if set_cookie and "smartrepay_session=" in set_cookie:
            val = set_cookie.split("smartrepay_session=", 1)[1].split(";", 1)[0]
            self.cookie = f"smartrepay_session={val}" if val else None
        conn.close()
        ctype = resp.getheader("Content-Type") or ""
        parsed = json.loads(raw.decode("utf-8")) if "application/json" in ctype else raw
        return resp.status, resp.getheaders(), parsed


def run_tests() -> None:
    import os
    import secrets
    import smartrepay_migrations

    orig_enc = os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY")
    orig_hmac = os.environ.get("SMARTREPAY_PAN_HMAC_KEY")
    has_configured_keys = bool(
        (orig_enc or os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY_FILE"))
        and (orig_hmac or os.environ.get("SMARTREPAY_PAN_HMAC_KEY_FILE"))
    )
    if not has_configured_keys:
        os.environ["SMARTREPAY_PAN_ENCRYPTION_KEY"] = secrets.token_hex(32)
        os.environ["SMARTREPAY_PAN_HMAC_KEY"] = secrets.token_hex(32)

    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_step3_"))
    tmp_db = tmp_dir / "smartrepay_test.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)
    smartrepay_migrations.migrate_pan_encryption(tmp_db)

    # Point server globals at temporary DB and temporary uploads directory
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
    server.otp_service.reset_state()
    server.otp_service.set_clock(None)

    # Lookup Ola test PANs from the migrated temporary registry
    c = sqlite3.connect(tmp_db)
    r1 = c.execute("SELECT pan_number, pan_encrypted FROM platform_worker_registry WHERE partner_id='OLA-DEMO-4001'").fetchone()
    r2 = c.execute("SELECT pan_number, pan_encrypted FROM platform_worker_registry WHERE partner_id='OLA-DEMO-4002'").fetchone()
    ola1_pan = server.security_utils.decrypt_pan(r1[1]) if r1[1] else r1[0]
    ola2_pan = server.security_utils.decrypt_pan(r2[1]) if r2[1] else r2[0]
    c.close()

    httpd = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        anon = Client(port)

        # 1. Static file allowlist security checks
        for blocked in ("/smartrepay.db", "/server.py", "/ml/income_model.joblib", "/uploads/earnings/x.pdf"):
            st, _, _ = anon.req("GET", blocked)
            assert st == 404, f"Expected 404 for {blocked}, got {st}"
        st, _, html = anon.req("GET", "/index.html")
        assert st == 200 and b"SmartRepay" in html
        st, _, _ = anon.req("GET", "/api/worker-profile")
        assert st == 401
        st, _, _ = anon.req("GET", "/api/nbfc/applications")
        assert st == 401
        print("1. Static protection & auth guard tests OK")

        # 2. Existing seeded worker & NBFC login + PAN masking check
        ramesh = Client(port)
        st, hdrs, d = ramesh.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "Worker@123"})
        assert st == 200 and d["success"] is True
        assert "pan_number" not in d["user"] and "pan_encrypted" not in d["user"] and "pan_hash" not in d["user"] and "password_hash" not in d["user"]
        assert d["user"]["pan_masked"] == "******234F"
        ramesh.bearer = d["session_token"]
        ramesh.csrf = d["csrf_token"]
        st, _, prof = ramesh.req("GET", "/api/worker-profile")
        assert st == 200 and "pan_number" not in prof["user"]
        print("2. Existing worker login & PAN masking OK")

        # 3. New worker registration on Ola (essential fields only) + duplicate check + returning login
        ola_w = Client(port)
        st, _, reg = ola_w.req("POST", "/api/worker-register", {
            "phone": "9000011111",
            "password": "OlaUser@2026",
            "platform": "Ola",
            "partner_id": "OLA-DEMO-4001",
        })
        assert st == 201 and reg["platform"] == "Ola" and reg["partner_id"] == "OLA-DEMO-4001"
        st, _, dup = ola_w.req("POST", "/api/worker-register", {
            "phone": "9000011111",
            "password": "OlaUser@2026",
            "platform": "Ola",
            "partner_id": "OLA-DEMO-4001",
        })
        assert st == 409

        # Returning login with ONLY mobile + password -> saved platform/work ID retrieved automatically
        st, _, login_d = ola_w.req("POST", "/api/worker-login", {"phone": "9000011111", "password": "OlaUser@2026"})
        assert st == 200 and login_d["user"]["platform"] == "Ola" and login_d["user"]["partner_id"] == "OLA-DEMO-4001"
        ola_w.bearer = login_d["session_token"]
        ola_w.csrf = login_d["csrf_token"]

        # CSRF check on cookie-only request with bad CSRF token -> 403
        st, _, _ = ola_w.req("POST", "/api/worker/send-verification-otp", {}, headers={"X-CSRF-Token": "bad", "Origin": f"http://127.0.0.1:{port}", "Host": f"127.0.0.1:{port}"}, use_cookie_only=True)
        assert st == 403, f"Expected 403 CSRF failure, got {st}"
        print("3. Registration (Ola), duplicate rejection, returning login & CSRF OK")

        # 4. Verification workflow (OTP + PAN + Work ID using saved platform/partner_id)
        st, _, otp_res = ola_w.req("POST", "/api/worker/send-verification-otp", {})
        assert st == 200 and "demo_otp" not in otp_res
        verify_code = server.otp_service.get_test_otp(purpose="verify", phone="9000011111", user_id=login_d["user"]["id"])
        assert len(verify_code) == 6 and verify_code.isdigit()
        # Fixed/wrong OTP must fail; real 6-digit OTP succeeds; reuse fails
        st, _, _ = ola_w.req("POST", "/api/worker/verify-otp", {"otp": "1234"})
        assert st == 400
        st, _, v_otp = ola_w.req("POST", "/api/worker/verify-otp", {"otp": verify_code})
        assert st == 200 and v_otp["otp_verified"] is True
        st, _, _ = ola_w.req("POST", "/api/worker/verify-otp", {"otp": verify_code})
        assert st == 400

        # Mismatched PAN -> 403
        st, _, _ = ola_w.req("POST", "/api/verify-worker-company", {"pan": "ZZZZZ9999Z", "consent_given": True})
        assert st == 403
        # Valid PAN -> 200 (uses saved Ola + OLA-DEMO-4001 automatically)
        st, _, ver = ola_w.req("POST", "/api/verify-worker-company", {"pan": ola1_pan, "consent_given": True})
        assert st == 200 and ver["company_verified"] is True and ver["verification"]["loan_eligible_by_tenure"] is True
        assert ola1_pan not in json.dumps(ver)
        print("4. Verification workflow (OTP + PAN + saved platform/work ID) OK")

        # 5. PyMuPDF PDF Upload (Readable -> PENDING_REVIEW, Scanned -> MANUAL_REVIEW_REQUIRED, Invalid -> 400)
        st, _, bad_txt = ola_w.req("POST", "/api/worker/earnings/upload", {
            "file_name": "notes.txt", "file_base64": base64.b64encode(b"hello").decode(), "consent_given": True
        })
        assert st == 400
        pdf_b64 = make_pdf([
            "Ola Partner Earnings Statement",
            "Worker Name: Demo Ola Driver",
            "Platform: Ola",
            "Partner ID: OLA-DEMO-4001",
            "Earnings Period: 01-11-2026 to 30-11-2026",
            "Payout Reference: OLA-NOV-01",
            "Payout Date: 30-11-2026",
            "Gross Earnings: INR 24,000",
            "Total Deductions: INR 2,000",
            "Net Payout: INR 22,000",
        ])
        st, _, up1 = ola_w.req("POST", "/api/worker/earnings/upload", {
            "file_name": "ola_nov.pdf", "file_base64": pdf_b64, "consent_given": True
        })
        assert st == 201 and up1["verification_status"] == "PENDING_REVIEW"
        assert up1["extracted"]["gross_amount"] == 24000.0 and up1["extracted"]["net_amount"] == 22000.0
        stmt_id_1 = up1["statement_id"]

        blank_b64 = make_pdf([])
        st, _, up2 = ola_w.req("POST", "/api/worker/earnings/upload", {
            "file_name": "scanned_slip.pdf", "file_base64": blank_b64, "consent_given": True
        })
        assert st == 201 and up2["verification_status"] == "MANUAL_REVIEW_REQUIRED" and up2["is_scanned_or_unreadable"] is True
        stmt_id_2 = up2["statement_id"]

        # Cross-worker document access blocked (403); owning worker allowed (200)
        st, _, _ = ramesh.req("GET", f"/api/worker/statement-file?id={stmt_id_1}")
        assert st == 403
        st, _, pdf_bytes = ola_w.req("GET", f"/api/worker/statement-file?id={stmt_id_1}")
        assert st == 200 and pdf_bytes.startswith(b"%PDF-")
        print("5. PyMuPDF upload, unreadable routing & document access control OK")

        # 6. NBFC Officer Login, Document Review, and File Access
        nbfc = Client(port)
        st, _, n_login = nbfc.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
        assert st == 200 and n_login["officer"]["institution"] == "SmartRepay Demo Finance"
        nbfc.bearer = n_login["session_token"]
        nbfc.csrf = n_login["csrf_token"]

        st, _, n_pdf = nbfc.req("GET", f"/api/nbfc/statement-file?id={stmt_id_1}")
        assert st == 200 and n_pdf.startswith(b"%PDF-")

        st, _, rev1 = nbfc.req("POST", "/api/nbfc/review-document", {
            "statement_id": stmt_id_1, "decision": "VERIFIED", "review_reason": "Amounts confirmed against PDF."
        })
        assert st == 200
        st, _, rev2 = nbfc.req("POST", "/api/nbfc/review-document", {
            "statement_id": stmt_id_2, "decision": "REJECTED", "review_reason": "Scan is completely blank."
        })
        assert st == 200
        print("6. NBFC document viewing & verify/reject workflow OK")

        # 7. Loan Application (ML + Rule Score + Repayment Schedule + One-Active-Loan-Per-PAN)
        st_bk, _, bk_res = ola_w.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Test Worker", "bank_name": "State Bank of India",
            "ifsc_code": "SBIN0001234", "account_number": "123456788899", "account_type": "SAVINGS"
        })
        assert st_bk == 201 and bk_res.get("bank_account", {}).get("id")
        st, _, loan_res = ola_w.req("POST", "/api/apply-loan", {
            "reason": "Vehicle servicing",
            "amount": 2000,
            "duration_months": 3,
            "monthly_fuel_cost_inr": 3500,
            "monthly_emi_burden_inr": 1000,
            "daily_hours_worked": 8,
            "orders_or_rides_per_day": 15,
            "weekly_days_off": 1,
            "vehicle_type": "Car (own)",
        })
        assert st == 201, f"Loan apply failed: {loan_res}"
        app_id = loan_res["application_id"]
        assert 300 <= loan_res["score"] <= 900
        assert loan_res["ml_assessment"]["estimated_monthly_net_income_inr"] > 0
        assert len(loan_res["repayment_recommendation"]["schedule"]) == 3
        assert ola1_pan not in json.dumps(loan_res)

        # Duplicate active loan for same PAN blocked (409)
        st, _, dup_loan = ola_w.req("POST", "/api/apply-loan", {"reason": "Another loan", "amount": 1500, "duration_months": 2})
        assert st == 409
        print("7. Integrated loan application (ML + rule score + schedule + one-loan-per-PAN) OK")

        # 8. NBFC Inspection, Notifications, Analytics, Workers, Documents, Settings & Decision
        st, _, n_notifs = nbfc.req("GET", "/api/nbfc/notifications")
        assert st == 200 and n_notifs["unread_count"] >= 2
        assert any(n["loan_application_id"] == app_id for n in n_notifs["notifications"])
        st, _, _ = nbfc.req("POST", "/api/nbfc/notifications/read", {})
        assert st == 200

        st, _, workers_res = nbfc.req("GET", "/api/nbfc/workers")
        returned_ids = {w["id"] for w in workers_res["workers"]}
        assert st == 200 and {2, login_d["user"]["id"]}.issubset(returned_ids)
        assert all("pan_number" not in w for w in workers_res["workers"])

        st, _, docs_res = nbfc.req("GET", "/api/nbfc/documents")
        assert st == 200 and len(docs_res["documents"]) >= 2

        st, _, analytics_res = nbfc.req("GET", "/api/nbfc/analytics")
        assert st == 200 and len(analytics_res["by_status"]) >= 1

        st, _, set_get = nbfc.req("GET", "/api/nbfc/settings")
        assert st == 200 and set_get["settings"]["affordability_cap_pct"] == 25.0
        st, _, set_post = nbfc.req("POST", "/api/nbfc/settings", {
            "affordability_cap_pct": 28.0, "default_collection_rate_pct": 12.0,
            "default_max_cycle_cap": 700.0, "min_tenure_months": 4, "max_loan_amount": 25000.0
        })
        assert st == 200

        st, _, app_detail = nbfc.req("GET", f"/api/nbfc/application?id={app_id}")
        assert st == 200
        assert "pan_number" not in app_detail["application"] and "pan_number" not in app_detail["worker"]
        assert app_detail["income_assessment"] is not None
        assert app_detail["repayment_recommendation"] is not None
        assert len(app_detail["repayment_schedules"]) == 3
        assert len(app_detail["activity_history"]) >= 3

        # Request clarification first, then approve
        st, _, clar = nbfc.req("POST", "/api/nbfc/decision", {
            "application_id": app_id, "decision": "CLARIFICATION_REQUESTED", "note": "Confirm vehicle RC copy."
        })
        assert st == 200
        st, _, bkv_res = nbfc.req("POST", "/api/nbfc/verify-bank-account", {
            "application_id": app_id, "bank_account_id": bk_res["bank_account"]["id"], "decision": "VERIFIED"
        })
        assert st == 200
        st, _, dec = nbfc.req("POST", "/api/nbfc/decision", {
            "application_id": app_id,
            "decision": "APPROVED",
            "approved_amount": 2000,
            "tenure_months": 3,
            "note": "Verified PDF and strong ML net income.",
        })
        assert st == 200
        # Duplicate final decision blocked (409)
        st, _, dup_dec = nbfc.req("POST", "/api/nbfc/decision", {
            "application_id": app_id, "decision": "REJECTED", "note": "Duplicate test"
        })
        assert st == 409

        st, _, notifs = ola_w.req("GET", "/api/worker-notifications")
        assert st == 200
        titles = [n["title"] for n in notifs["notifications"]]
        assert "Loan approved" in titles and "Additional information requested" in titles and "Document verified" in titles and "Document rejected" in titles
        print("8. NBFC notifications, analytics, settings, review & decision workflow OK")

        # 8b. Loan Terms Review + NBFC Notification on Accept & Demo Zomato Salary Slip Upload Check
        st, _, wloans_before = ola_w.req("GET", "/api/worker-loans")
        assert st == 200
        target_loan = next(item for item in wloans_before["applications"] if item["id"] == app_id)
        assert int(target_loan.get("loan_agreement_accepted") or 0) == 0
        assert "collection_rate_pct" in target_loan and "max_collection_amount" in target_loan

        st, _, reject_accept = ola_w.req("POST", "/api/worker/loan-accept", {
            "application_id": app_id, "terms_accepted": False
        })
        assert st == 400

        st, _, ok_accept = ola_w.req("POST", "/api/worker/loan-accept", {
            "application_id": app_id, "terms_accepted": True
        })
        assert st == 200 and ok_accept["success"] is True and ok_accept.get("notified_nbfc") is True

        st, _, n_after_accept = nbfc.req("GET", "/api/nbfc/notifications")
        assert st == 200
        terms_notifs = [
            n for n in n_after_accept["notifications"]
            if n.get("notification_type") == "LOAN_TERMS_ACCEPTED" and n.get("loan_application_id") == app_id
        ]
        assert len(terms_notifs) == 1 and "Digital Loan Agreement" in terms_notifs[0]["title"]

        # Repeat accept is idempotent and does not duplicate NBFC notification
        st, _, repeat_accept = ola_w.req("POST", "/api/worker/loan-accept", {
            "application_id": app_id, "terms_accepted": True
        })
        assert st == 200 and repeat_accept.get("already_accepted") is True
        st, _, n_after_repeat = nbfc.req("GET", "/api/nbfc/notifications")
        assert sum(
            1 for n in n_after_repeat["notifications"]
            if n.get("notification_type") == "LOAN_TERMS_ACCEPTED" and n.get("loan_application_id") == app_id
        ) == 1

        st, _, wloans_after = ola_w.req("GET", "/api/worker-loans")
        assert int(next(item for item in wloans_after["applications"] if item["id"] == app_id)["loan_agreement_accepted"]) == 1

        # Mandate authorization notifies NBFC, and NBFC disbursement creates a real credit transaction + UTR + worker notification
        st, _, mand_ok = ola_w.req("POST", "/api/worker/mandate-authorize", {
            "application_id": app_id, "bank_name": "State Bank of India", "account_last4": "8899"
        })
        assert st == 200 and mand_ok["success"] is True
        st, _, n_after_mand = nbfc.req("GET", "/api/nbfc/notifications")
        assert any(
            n.get("notification_type") == "MANDATE_AUTHORIZED" and n.get("loan_application_id") == app_id
            for n in n_after_mand["notifications"]
        )

        # Bank already linked & verified prior to approval; proceed to disbursement
        st, _, disb_ok = nbfc.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 200 and disb_ok["success"] is True
        utr = disb_ok.get("utr_reference", "")
        assert utr.startswith("UTR-SR-") and disb_ok.get("credited_amount") == 2000.0

        st, _, srv_after_disb = ola_w.req("GET", "/api/worker/servicing")
        assert st == 200
        disb_tx = next(
            (tx for tx in srv_after_disb["transactions"] if tx.get("loan_application_id") == app_id and tx.get("status") == "DISBURSEMENT_CREDITED"),
            None,
        )
        assert disb_tx is not None and disb_tx["transaction_reference"] == utr and float(disb_tx["collected_amount"]) == 0.0

        st, _, wnotifs_after_disb = ola_w.req("GET", "/api/worker-notifications")
        assert any(
            n.get("title") == "Money credited: loan disbursed" and utr in n.get("message", "") and "8899" in n.get("message", "")
            for n in wnotifs_after_disb["notifications"]
        )

        zomato_demo_pdf = (ROOT / "demo_zomato_salary_slip.pdf").read_bytes()
        # Platform mismatch rejected cleanly if uploaded by Ola worker
        st, _, mismatch_z = ola_w.req("POST", "/api/worker/earnings/upload", {
            "file_name": "demo_zomato_salary_slip.pdf",
            "file_base64": base64.b64encode(zomato_demo_pdf).decode("ascii"),
            "consent_given": True,
        })
        assert st == 400

        # Same-platform Partner ID mismatch (another Zomato worker uploading Ramesh's ZOM-BLR-84920 slip) rejected cleanly (400)
        zom_other = Client(port)
        st, _, z_reg = zom_other.req("POST", "/api/worker-register", {
            "phone": "9088990011", "password": "ZomOther@2026", "platform": "Zomato", "partner_id": "ZOM-DEMO-1002"
        })
        assert st == 201
        st, _, z_lg = zom_other.req("POST", "/api/worker-login", {"phone": "9088990011", "password": "ZomOther@2026"})
        assert st == 200
        zom_other.bearer, zom_other.csrf = z_lg["session_token"], z_lg["csrf_token"]
        st, _, same_plat_mismatch = zom_other.req("POST", "/api/worker/earnings/upload", {
            "file_name": "demo_zomato_salary_slip.pdf",
            "file_base64": base64.b64encode(zomato_demo_pdf).decode("ascii"),
            "consent_given": True,
        })
        assert st == 400 and "Partner ID" in same_plat_mismatch.get("message", "")

        # Verified worker uploading PDF with mismatched Worker Name is routed to MANUAL_REVIEW_REQUIRED
        wrong_name_pdf = make_pdf([
            "Zomato Partner Payout Statement",
            "Worker Name: Someone Else",
            "Platform: Zomato",
            "Partner ID: ZOM-BLR-84920",
            "Payout Date: 2026-12-02",
            "Gross Earnings: INR 12,000",
            "Total Deductions: INR 1,000",
            "Net Payout: INR 11,000",
        ])
        st, _, wrong_name_up = ramesh.req("POST", "/api/worker/earnings/upload", {
            "file_name": "wrong_name_zomato.pdf",
            "file_base64": wrong_name_pdf,
            "consent_given": True,
        })
        assert st == 201 and wrong_name_up["verification_status"] == "MANUAL_REVIEW_REQUIRED"

        # Zomato worker Ramesh Kumar uploads demo_zomato_salary_slip.pdf -> full PyMuPDF parse + PENDING_REVIEW + NBFC verify
        # Clear any matching manual test upload in isolated tmp_db so duplicate-hash guard stays tested separately
        _c_tmp = sqlite3.connect(tmp_db)
        _c_tmp.execute("DELETE FROM earnings_statements WHERE user_id=? AND file_sha256=?", (2, hashlib.sha256(zomato_demo_pdf).hexdigest()))
        _c_tmp.commit()
        _c_tmp.close()
        st, _, z_up = ramesh.req("POST", "/api/worker/earnings/upload", {
            "file_name": "demo_zomato_salary_slip.pdf",
            "file_base64": base64.b64encode(zomato_demo_pdf).decode("ascii"),
            "consent_given": True,
        })
        assert st == 201 and z_up["verification_status"] == "PENDING_REVIEW" and z_up["is_scanned_or_unreadable"] is False
        z_ext = z_up["extracted"]
        assert z_ext["platform"] == "Zomato" and z_ext["partner_id"] == "ZOM-BLR-84920"
        assert z_ext["gross_amount"] == 19500.0 and z_ext["deductions_amount"] == 1500.0 and z_ext["net_amount"] == 18000.0

        st, _, rev_z = nbfc.req("POST", "/api/nbfc/review-document", {
            "statement_id": z_up["statement_id"],
            "decision": "VERIFIED",
            "review_reason": "Demo Zomato payout PDF verified cleanly.",
        })
        assert st == 200
        print("8b. Loan terms acceptance NBFC notification & demo Zomato PDF verification OK")

        # 9. < 4 Months Tenure Rule Enforcement on Backend
        ola_new = Client(port)
        st, _, _ = ola_new.req("POST", "/api/worker-register", {
            "phone": "9000022222", "password": "OlaNew@2026", "platform": "Ola", "partner_id": "OLA-DEMO-4002"
        })
        assert st == 201
        st, _, ln = ola_new.req("POST", "/api/worker-login", {"phone": "9000022222", "password": "OlaNew@2026"})
        ola_new.bearer, ola_new.csrf = ln["session_token"], ln["csrf_token"]
        st, _, v2 = ola_new.req("POST", "/api/verify-worker-company", {"pan": ola2_pan, "consent_given": True})
        assert st == 200 and v2["verification"]["loan_eligible_by_tenure"] is False
        st, _, blocked_loan = ola_new.req("POST", "/api/apply-loan", {"reason": "Bike fuel", "amount": 3000, "duration_months": 2})
        assert st == 403
        print("9. Minimum 4-month tenure enforcement OK")

        # 10. Password Reset, Rate Limiting & Logout
        st, _, rst_res = anon.req("POST", "/api/reset-password/send-otp", {"phone": "9000011111"})
        assert st == 200 and "demo_otp" not in rst_res
        reset_code = server.otp_service.get_test_otp(purpose="reset", phone="9000011111", user_id=login_d["user"]["id"])
        assert len(reset_code) == 6 and reset_code.isdigit()
        st, _, _ = anon.req("POST", "/api/reset-password/confirm", {"phone": "9000011111", "otp": reset_code, "new_password": "OlaReset@2026"})
        assert st == 200
        st, _, _ = ola_w.req("GET", "/api/worker-profile")
        assert st == 401  # Old session invalidated on password reset
        st, _, ln2 = anon.req("POST", "/api/worker-login", {"phone": "9000011111", "password": "OlaReset@2026"})
        assert st == 200
        ola_w.bearer, ola_w.csrf = ln2["session_token"], ln2["csrf_token"]
        st, _, _ = ola_w.req("POST", "/api/logout", {})
        assert st == 200
        st, _, _ = ola_w.req("GET", "/api/worker-profile")
        assert st == 401

        # Rate limit check
        for i in range(10):
            st, _, _ = anon.req("POST", "/api/worker-login", {"phone": "9000011111", "password": "Wrong@123"})
            assert st == 401
        st, _, _ = anon.req("POST", "/api/worker-login", {"phone": "9000011111", "password": "Wrong@123"})
        assert st == 429
        print("10. Password reset, logout & rate limiting OK")

        # 11. Audit logs populated without leaking raw PAN/passwords
        c = sqlite3.connect(tmp_db)
        audits = c.execute("SELECT action, detail FROM audit_logs").fetchall()
        c.close()
        assert len(audits) >= 6
        joined = json.dumps(audits)
        assert ola1_pan not in joined and "OlaReset@2026" not in joined and verify_code not in joined and reset_code not in joined
        print(f"11. Audit logs verified ({len(audits)} entries, no secrets/PANs leaked)")
        print("ALL STEP 3 API & SECURITY TESTS PASSED!")
    finally:
        if orig_enc is None:
            os.environ.pop("SMARTREPAY_PAN_ENCRYPTION_KEY", None)
        else:
            os.environ["SMARTREPAY_PAN_ENCRYPTION_KEY"] = orig_enc
        if orig_hmac is None:
            os.environ.pop("SMARTREPAY_PAN_HMAC_KEY", None)
        else:
            os.environ["SMARTREPAY_PAN_HMAC_KEY"] = orig_hmac
        httpd.shutdown()
        httpd.server_close()
        server.DB_PATH = orig_db
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()

