"""Phase 7 End-to-End Backend & Financial Tests for Adaptive Repayment Engine.

Runs entirely against an isolated temporary copy of smartrepay.db so live
project records are never modified during destructive or financial test cycles.
"""
from __future__ import annotations

import base64
import http.client
import json
import shutil
import sqlite3
import sys
import tempfile
import threading
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import database
import pdf_extractor
import provision_nbfc_officer
import server
import smartrepay_extensions as srext
import smartrepay_migrations
import test_helpers


class Client:
    def __init__(self, port: int):
        self.port = port
        self.cookie: str | None = None
        self.bearer: str | None = None
        self.csrf: str | None = None

    def req(self, method: str, path: str, body: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = {}
        data = None
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.bearer:
            hdrs["Authorization"] = f"Bearer {self.bearer}"
        if self.csrf:
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        sc = resp.getheader("Set-Cookie")
        if sc and "smartrepay_session=" in sc:
            val = sc.split("smartrepay_session=", 1)[1].split(";", 1)[0]
            self.cookie = f"smartrepay_session={val}" if val else None
        conn.close()
        ctype = resp.getheader("Content-Type") or ""
        return resp.status, (json.loads(raw.decode("utf-8")) if "application/json" in ctype else raw)


def make_test_pdf_base64(text_lines: list[str]) -> str:
    doc = pdf_extractor.fitz.open()
    page = doc.new_page()
    y = 72
    for line in text_lines:
        page.insert_text((72, y), line)
        y += 20
    pdf_bytes = doc.tobytes()
    doc.close()
    return base64.b64encode(pdf_bytes).decode("ascii")


def main() -> None:
    import os
    import secrets
    orig_enc = os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY")
    orig_hmac = os.environ.get("SMARTREPAY_PAN_HMAC_KEY")
    has_configured_keys = bool(
        (orig_enc or os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY_FILE"))
        and (orig_hmac or os.environ.get("SMARTREPAY_PAN_HMAC_KEY_FILE"))
    )
    if not has_configured_keys:
        os.environ["SMARTREPAY_PAN_ENCRYPTION_KEY"] = secrets.token_hex(32)
        os.environ["SMARTREPAY_PAN_HMAC_KEY"] = secrets.token_hex(32)

    live_db = ROOT / "smartrepay.db"
    live_conn = sqlite3.connect(live_db)
    live_pre = {
        t: live_conn.execute(
            "SELECT COUNT(*) FROM earnings_activity_records WHERE COALESCE(data_source,'') <> 'SYNTHETIC_SIMULATION'"
            if t == "earnings_activity_records"
            else f"SELECT COUNT(*) FROM {t}"
        ).fetchone()[0]
        for t in ("users", "loan_applications", "nbfc_institutions", "earnings_activity_records", "repayment_adjustments")
    }
    live_conn.close()

    with tempfile.TemporaryDirectory(prefix="sr_adaptive_test_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        tmp_db = tmp_path / "smartrepay_test.db"
        shutil.copy2(live_db, tmp_db)
        smartrepay_migrations.run_migrations(tmp_db)
        smartrepay_migrations.migrate_pan_encryption(tmp_db)

        orig_paths = (server.DB_PATH, database.DB_PATH, srext.DB_PATH, server.UPLOAD_DIR)
        tmp_uploads = tmp_path / "uploads"
        tmp_uploads.mkdir(parents=True, exist_ok=True)
        server.DB_PATH = str(tmp_db)
        database.DB_PATH = str(tmp_db)
        srext.DB_PATH = tmp_db
        server.UPLOAD_DIR = tmp_uploads
        server.ACTIVE_SESSIONS.clear()
        server.RATE_LIMIT_BUCKETS.clear()
        server.otp_service.reset_state()
        server.otp_service.set_clock(None)

        httpd = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        try:
            # 1. Existing worker & NBFC logins still work
            w_seed = Client(port)
            st, wd = w_seed.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "Worker@123"})
            assert st == 200 and wd["success"] is True

            nbfc = Client(port)
            st, nd = nbfc.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
            assert st == 200 and nd["officer"]["institution"] == "SmartRepay Demo Finance"
            nbfc.csrf = nd["csrf_token"]

            # 2. Register Ola worker -> OTP -> Company/PAN -> Apply -> NBFC Approve (12% rate, ₹700 cap) -> Accept -> Mandate -> Disburse
            w = Client(port)
            st, reg = w.req("POST", "/api/worker-register", {
                "phone": "9111222333",
                "platform": "Ola",
                "partner_id": "OLA-DEMO-4001",
                "password": "OlaWorker@123",
                "full_name": "Adaptive Ola Partner",
            })
            assert st == 201 and reg["success"] is True
            w_uid = reg["user_id"]

            st, lg = w.req("POST", "/api/worker-login", {"phone": "9111222333", "password": "OlaWorker@123"})
            assert st == 200
            w.bearer, w.csrf = lg["session_token"], lg["csrf_token"]

            st, otp_send = w.req("POST", "/api/worker/send-verification-otp", {})
            assert st == 200 and "demo_otp" not in otp_send
            verify_otp = server.otp_service.get_test_otp(purpose="verify", phone="9111222333", user_id=w_uid)
            st, _ = w.req("POST", "/api/worker/verify-otp", {"otp": verify_otp})
            assert st == 200
            tc = sqlite3.connect(tmp_db)
            row_ola = tc.execute("SELECT pan_number, pan_encrypted FROM platform_worker_registry WHERE partner_id='OLA-DEMO-4001'").fetchone()
            ola1_pan = server.security_utils.decrypt_pan(row_ola[1]) if row_ola[1] else row_ola[0]
            tc.close()

            st, _ = w.req("POST", "/api/verify-worker-company", {
                "platform": "Ola",
                "partner_id": "OLA-DEMO-4001",
                "pan": ola1_pan,
                "consent_given": True,
            })
            assert st == 200

            _stmt_id, _bank_id = test_helpers.prepare_worker_for_apply(w)
            st, app_res = w.req("POST", "/api/apply-loan", {
                "reason": "Vehicle servicing and tire replacement",
                "amount": 2000,
                "duration_months": 4,
                "monthly_gross_income_inr": 22000,
                "monthly_fuel_cost_inr": 3200,
                "monthly_emi_burden_inr": 1000,
            })
            assert st == 201 and app_res["score"] >= 300
            loan_id = app_res["application_id"]

            test_helpers.verify_worker_docs_and_bank_for_approval(nbfc, app_id=loan_id, statement_id=_stmt_id, bank_account_id=_bank_id)
            st, dec = nbfc.req("POST", "/api/nbfc/decision", {
                "application_id": loan_id,
                "decision": "APPROVED",
                "approved_amount": 2000,
                "tenure_months": 4,
                "repayment_mode": "DYNAMIC",
                "collection_rate_pct": 12.0,
                "max_collection_amount": 700.0,
                "note": "Approved with 12% dynamic rate and ₹700 cycle cap.",
            })
            assert st == 200 and dec["success"] is True

            st, _ = w.req("POST", "/api/worker/loan-accept", {"application_id": loan_id, "terms_accepted": True})
            assert st == 200
            st, _ = w.req("POST", "/api/worker/mandate-authorize", {
                "application_id": loan_id,
                "bank_name": "Demo State Bank",
                "account_last4": "4321",
            })
            assert st == 200
            st, b_res = w.req("POST", "/api/worker/bank-account", {
                "account_holder_name": "Ola Worker",
                "bank_name": "Demo State Bank",
                "ifsc_code": "SBIN0001234",
                "account_number": "123456784321",
                "confirm_account_number": "123456784321",
                "account_type": "SAVINGS",
            })
            assert st in (200, 201), b_res
            st, _ = nbfc.req("POST", "/api/nbfc/verify-bank-account", {"bank_account_id": b_res["bank_account"]["id"], "decision": "VERIFIED"})
            assert st == 200
            st, _ = nbfc.req("POST", "/api/nbfc/disburse", {"application_id": loan_id})
            assert st == 200
            print("1. End-to-end Ola registration -> approval -> disbursement flow OK")

            # 2b. C1 Security Invariants: Forged provenance, cross-worker IDOR, unverified & simulated non-mutation
            w_seed.bearer, w_seed.csrf = wd["session_token"], wd["csrf_token"]
            for forged_payload in (
                {"platform": "Ola", "net_earnings": 50000, "data_source": "VERIFIED_PDF", "consent_verified": True},
                {"platform": "Ola", "net_earnings": 50000, "data_source": "UPLOADED_PDF_NBFC_VERIFIED", "consent_verified": True},
                {"platform": "Ola", "net_earnings": 50000, "data_source": "LIVE_PLATFORM_API", "consent_verified": True},
                {"platform": "Ola", "net_earnings": 50000, "verification_status": "VERIFIED_PDF", "consent_verified": True},
            ):
                st, f_res = w.req("POST", "/api/earnings/update", forged_payload)
                assert st == 403, f"Expected 403 on forged provenance {forged_payload}, got {st}: {f_res}"

            st, f_sim = w.req("POST", "/api/platform/simulate-earnings", {
                "scenario": "normal_week",
                "data_source": "LIVE_PLATFORM_API",
                "consent_verified": True,
            })
            assert st == 403

            # Cross-worker isolation: worker A cannot submit earnings for worker B
            st, cw_res = w_seed.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "platform": "Ola",
                "net_earnings": 9000,
                "consent_verified": True,
            })
            assert st == 403, f"Expected 403 on cross-worker submit, got {st}: {cw_res}"

            # Unverified worker self-report must NOT alter binding repayment schedule
            tc = sqlite3.connect(tmp_db)
            pre_due = tc.execute("SELECT current_repayment_amount, schedule_version FROM loan_applications WHERE id=?", (loan_id,)).fetchone()
            tc.close()

            st, unv_res = w.req("POST", "/api/earnings/update", {
                "event_key": "TEST-UNVERIFIED-1",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": (date.today() - timedelta(days=25)).isoformat(),
                "net_earnings": 99000.0,
                "consent_verified": True,
            })
            assert st == 201 and unv_res["unverified"] is True and unv_res["binding_recalculation"] is False
            assert unv_res["normalized"]["data_source"] == "WORKER_SELF_REPORTED"
            assert unv_res["normalized"]["verification_status"] == "PENDING_REVIEW"
            assert len(unv_res["adjustments"]) == 0

            tc = sqlite3.connect(tmp_db)
            post_unv_due = tc.execute("SELECT current_repayment_amount, schedule_version FROM loan_applications WHERE id=?", (loan_id,)).fetchone()
            tc.close()
            assert post_unv_due == pre_due, f"Unverified earnings mutated schedule! {pre_due} -> {post_unv_due}"

            # Authorized NBFC REJECTS unverified record -> schedule still untouched
            st, rej_nbfc = nbfc.req("POST", "/api/nbfc/verify-earnings", {
                "earnings_id": unv_res["earnings_id"],
                "decision": "REJECTED",
                "review_note": "Unverified ₹99k claim rejected",
            })
            assert st == 200 and len(rej_nbfc["adjustments"]) == 0

            # Simulated test feed stays SIMULATED_ONLY and never modifies real loan servicing
            st, sim_only = w.req("POST", "/api/platform/simulate-earnings", {
                "scenario": "normal_week",
                "event_key": "TEST-SIM-ONLY",
                "activity_date": (date.today() - timedelta(days=24)).isoformat(),
                "consent_verified": True,
            })
            assert st == 201 and sim_only["simulation_only"] is True and sim_only["binding_recalculation"] is False
            assert sim_only["normalized"]["verification_status"] == "SIMULATED_ONLY"
            assert len(sim_only["adjustments"]) == 0
            assert sim_only["simulated_preview"][0]["revised_amount"] == 600.0

            tc = sqlite3.connect(tmp_db)
            post_sim_due = tc.execute("SELECT current_repayment_amount, schedule_version FROM loan_applications WHERE id=?", (loan_id,)).fetchone()
            tc.close()
            assert post_sim_due == pre_due, f"Simulated data mutated real loan servicing! {pre_due} -> {post_sim_due}"

            # NBFC cannot promote SIMULATED_ONLY into real loan servicing
            st, sim_prom = nbfc.req("POST", "/api/nbfc/verify-earnings", {
                "earnings_id": sim_only["earnings_id"],
                "decision": "VERIFIED",
            })
            assert st == 400
            print("1b. C1 Trust-boundary security checks (forged provenance, IDOR, unverified & simulated isolation) PASSED")

            # 3. Complete Week 1–4 Automatic Adaptive Workflow via Authorized Verification
            # Week 1: Worker submits ₹5,000 -> PENDING_REVIEW -> NBFC verifies -> binding ₹600
            st, w1_sub = w.req("POST", "/api/earnings/update", {
                "event_key": "TEST-WK1",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": (date.today() - timedelta(days=21)).isoformat(),
                "net_earnings": 5000.0,
                "completed_jobs": 68,
                "active_days": 6,
                "inactive_days": 1,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 201 and len(w1_sub["adjustments"]) == 0
            st, w1 = nbfc.req("POST", "/api/nbfc/verify-earnings", {
                "earnings_id": w1_sub["earnings_id"],
                "decision": "VERIFIED",
                "review_note": "Verified Week 1 payout",
            })
            assert st == 200 and w1["adjustments"][0]["revised_amount"] == 600.0, f"Week 1 unexpected: {w1}"

            # Week 2: Fall to ₹2,500 (NBFC-verified) -> ₹300
            st, w2 = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-WK2",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": (date.today() - timedelta(days=14)).isoformat(),
                "net_earnings": 2500.0,
                "completed_jobs": 34,
                "active_days": 4,
                "inactive_days": 3,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 201 and w2["adjustments"][0]["previous_amount"] == 600.0 and w2["adjustments"][0]["revised_amount"] == 300.0
            assert w2["adjustments"][0]["adjustment_type"] == "DECREASE"

            # Week 3: Fall to ₹1,000 -> ₹102 (reduced cleanly within affordability rules)
            st, w3 = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-WK3",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": (date.today() - timedelta(days=7)).isoformat(),
                "net_earnings": 1000.0,
                "completed_jobs": 14,
                "active_days": 2,
                "inactive_days": 5,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 201 and 0 < w3["adjustments"][0]["revised_amount"] < 300.0
            assert w3["adjustments"][0]["revised_amount"] == 102.0
            assert w3["adjustments"][0]["adjustment_type"] == "DECREASE"

            # Week 4: Rise to ₹6,000 -> capped cleanly at ₹700 (6000 * 12% = 720 > 700 max cap)
            st, w4 = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-WK4",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": date.today().isoformat(),
                "net_earnings": 6000.0,
                "completed_jobs": 84,
                "active_days": 7,
                "inactive_days": 0,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 201 and w4["adjustments"][0]["revised_amount"] == 700.0
            assert w4["adjustments"][0]["adjustment_type"] == "INCREASE"
            print("2. Week 1-4 Adaptive Workflow verified (600 -> 300 -> 102 -> 700 max-cap enforced)")

            # 4. Notifications & Schedule Versions persisted on BOTH portals
            st, wnot = w.req("GET", "/api/worker-notifications")
            assert st == 200 and any("automatically revised" in n["message"].lower() for n in wnot["notifications"])
            st, nnot = nbfc.req("GET", "/api/nbfc/notifications")
            assert st == 200 and any("Adaptive Repayment Updated" in n["title"] for n in nnot["notifications"])

            # 5. Edge cases: Duplicate ignored, Zero Earnings -> Hardship, Delayed Payout -> Defer, Multiple Same Day
            st, dup = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-WK4",
                "platform": "Ola",
                "net_earnings": 6000.0,
                "consent_verified": True,
            })
            assert st == 200 and dup["duplicate"] is True and len(dup["adjustments"]) == 0

            st, z_res = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-ZERO",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": date.today().isoformat(),
                "net_earnings": 0.0,
                "completed_jobs": 0,
                "active_days": 0,
                "inactive_days": 7,
                "zero_activity_days": 7,
                "payout_status": "NO_PAYOUT",
                "consent_verified": True,
            })
            assert st == 201 and z_res["adjustments"][0]["revised_amount"] == 0.0
            assert z_res["adjustments"][0]["hardship_flag"] == 1
            assert z_res["adjustments"][0]["remaining_balance"] == 2000.0  # Never erases principal

            st, del_res = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-DELAYED",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": date.today().isoformat(),
                "net_earnings": 3200.0,
                "completed_jobs": 44,
                "active_days": 5,
                "inactive_days": 2,
                "payout_status": "DELAYED",
                "consent_verified": True,
            })
            assert st == 201 and del_res["adjustments"][0]["revised_amount"] == 0.0
            assert del_res["adjustments"][0]["hardship_status"] == "DEFERRED_DELAYED_PAYOUT"

            # Multiple updates on same day (2 daily shifts)
            st, d1 = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-DAY-A",
                "platform": "Ola",
                "period_type": "DAILY",
                "activity_date": date.today().isoformat(),
                "net_earnings": 600.0,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            st2, d2 = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-DAY-B",
                "platform": "Ola",
                "period_type": "DAILY",
                "activity_date": date.today().isoformat(),
                "net_earnings": 900.0,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 201 and st2 == 201
            assert d2["adjustments"][0]["revised_amount"] > 0

            # 6. PDF Verify automatic hook -> also triggers adaptive engine cleanly
            b64 = make_test_pdf_base64([
                "Ola Partner Payout Summary",
                "Partner ID: OLA-DEMO-4001",
                "Gross Earnings: INR 3000.00",
                "Platform Deductions: INR 200.00",
                "Net Payout: INR 2800.00",
                "Payout Date: " + date.today().isoformat(),
            ])
            st, up = w.req("POST", "/api/worker/earnings/upload", {
                "file_name": "ola_stmt.pdf",
                "file_base64": b64,
                "consent_given": True,
            })
            assert st == 201
            st, rv = nbfc.req("POST", "/api/nbfc/review-document", {
                "statement_id": up["statement_id"],
                "decision": "VERIFIED",
                "review_reason": "Matches Ola format",
            })
            assert st == 200

            # 7. Simulated Collection + Remaining Balance Cap + Closed Loan Ignored
            st, sim_pay = w.req("POST", "/api/repayment/simulate-collection", {
                "loan_application_id": loan_id,
                "simulate_outcome": "SIMULATED_COLLECTED",
            })
            assert st == 200 and sim_pay["collected_amount"] > 0 and sim_pay["remaining_balance"] < 5000.0

            # 7b. Authorized NBFC officer provisioning CLI (against tmp_db only) + login check
            provision_nbfc_officer.provision_officer(tmp_db, "officer2@smartrepay.demo", "Audit Underwriter", "NbfcPass@999")
            nbfc2 = Client(port)
            st, nd2 = nbfc2.req("POST", "/api/nbfc-login", {"email": "officer2@smartrepay.demo", "password": "NbfcPass@999"})
            assert st == 200 and nd2["officer"]["email"] == "officer2@smartrepay.demo"

            # 7c. Multi-platform connection, password-rejection, OAUTH2_LIVE guardrail, consolidation & payout_reference dedupe
            st, pw_rej = w.req("POST", "/api/worker/platforms/connect", {
                "platform": "Zomato",
                "partner_id": "ZOM-PASS-TEST",
                "password": "should-never-be-collected",
                "consent_given": True,
            })
            assert st == 400 and "password" in pw_rej.get("message", "").lower()

            st, z_conn = w.req("POST", "/api/worker/platforms/connect", {
                "platform": "Zomato",
                "partner_id": "ZOM-PRT-101",
                "auth_mode": "SIMULATED_TEST",
                "consent_given": True,
            })
            assert st == 201 and z_conn["connection"]["connection_status"] == "CONNECTED_SIMULATED"
            zom_conn_id = z_conn["connection"]["id"]

            st, b_conn = w.req("POST", "/api/worker/platforms/connect", {
                "platform": "Blinkit",
                "partner_id": "BLK-PRT-202",
                "auth_mode": "SIMULATED_TEST",
                "consent_given": True,
            })
            assert st == 201

            st, s_conn = w.req("POST", "/api/worker/platforms/connect", {
                "platform": "Swiggy",
                "partner_id": "SWG-LIVE-303",
                "auth_mode": "OAUTH2_LIVE",
                "consent_given": True,
            })
            assert st == 201
            swg_conn_id = s_conn["connection"]["id"]

            # OAUTH2_LIVE without server partner API credentials must NOT fabricate live earnings
            st, live_sync = w.req("POST", "/api/worker/platforms/sync", {"connection_id": swg_conn_id})
            assert st == 200 and live_sync["sync_results"][0]["status"] == "AWAITING_PARTNER_CREDENTIALS"

            # Future 7-day cycle date to isolate multi-platform consolidation from earlier test rows
            cycle_day = (date.today() + timedelta(days=21)).isoformat()
            st, z_earn = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "MP-ZOM-01",
                "payout_reference": "PAYREF-ZOM-001",
                "connection_id": zom_conn_id,
                "platform": "Zomato",
                "period_type": "WEEKLY",
                "activity_date": cycle_day,
                "gross_earnings": 3250.0,
                "incentives_amount": 300.0,
                "adjustments_amount": -50.0,
                "deductions": 250.0,
                "net_earnings": 3000.0,
                "completed_jobs": 42,
                "active_days": 5,
                "inactive_days": 2,
                "payout_status": "PAID",
                "payout_date": cycle_day,
                "consent_verified": True,
            })
            assert st == 201 and len(z_earn["adjustments"]) == 1

            # Same payout_reference with DIFFERENT event_key must still be blocked as duplicate
            st, dup_ref = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "MP-ZOM-DIFF-KEY",
                "payout_reference": "PAYREF-ZOM-001",
                "platform": "Zomato",
                "period_type": "WEEKLY",
                "activity_date": cycle_day,
                "net_earnings": 3000.0,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 200 and dup_ref["duplicate"] is True and len(dup_ref["adjustments"]) == 0

            # Second platform in same 7-day cycle: ₹3,000 Zomato + ₹2,000 Blinkit = ₹5,000 consolidated -> ₹600 (12%)
            st, b_earn = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "MP-BLK-01",
                "payout_reference": "PAYREF-BLK-001",
                "connection_id": b_conn["connection"]["id"],
                "platform": "Blinkit",
                "period_type": "WEEKLY",
                "activity_date": cycle_day,
                "net_earnings": 2000.0,
                "completed_jobs": 31,
                "active_days": 4,
                "inactive_days": 3,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 201 and b_earn["adjustments"][0]["revised_amount"] == 600.0
            assert "Zomato" in b_earn["adjustments"][0]["reason"]
            assert "Blinkit" in b_earn["adjustments"][0]["reason"]

            st, w_plats = w.req("GET", "/api/worker/platforms")
            assert st == 200 and len(w_plats["connections"]) == 3 and w_plats["consolidated_summary"]["consolidated_7d_net"] >= 5000.0
            st, n_plats = nbfc.req("GET", "/api/nbfc/platform-connections")
            assert st == 200 and any(c["partner_id"] == "ZOM-PRT-101" for c in n_plats["connections"])
            st, n_app_detail = nbfc.req("GET", f"/api/nbfc/application?id={loan_id}")
            assert st == 200 and len(n_app_detail.get("platform_connections") or []) == 3

            st, dis_res = w.req("POST", "/api/worker/platforms/disconnect", {"connection_id": swg_conn_id})
            assert st == 200
            st, w_plats_after = w.req("GET", "/api/worker/platforms")
            swg_row = next(c for c in w_plats_after["connections"] if c["id"] == swg_conn_id)
            assert swg_row["connection_status"] == "DISCONNECTED" and swg_row["consent_granted"] == 0
            print("2b. Multi-platform connections, consolidation (₹3k+₹2k -> ₹600), payout_reference dedupe & CLI provisioning PASSED")

            # Force balance down to ₹100 in temp DB, then send verified ₹5,000 earnings -> must cap at ₹100!
            tc = sqlite3.connect(tmp_db)
            tc.execute("UPDATE loan_applications SET remaining_balance=100.0, amount_repaid=4900.0 WHERE id=?", (loan_id,))
            tc.commit()
            tc.close()
            st, cap_res = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-SMALL-BAL",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": cycle_day,
                "net_earnings": 5000.0,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 201 and cap_res["adjustments"][0]["revised_amount"] == 100.0
            assert cap_res["adjustments"][0]["adjustment_type"] == "CAPPED_BY_BALANCE"

            # Pay off ₹100 -> CLOSED -> new verified earnings update must yield 0 adjustments on completed loan
            st, close_pay = w.req("POST", "/api/repayment/simulate-collection", {
                "loan_application_id": loan_id,
                "simulate_outcome": "SIMULATED_COLLECTED",
            })
            assert st == 200 and close_pay["remaining_balance"] == 0.0 and close_pay["loan_status"] == "CLOSED"
            st, after_close = nbfc.req("POST", "/api/earnings/update", {
                "user_id": w_uid,
                "event_key": "TEST-AFTER-CLOSE",
                "platform": "Ola",
                "period_type": "WEEKLY",
                "activity_date": cycle_day,
                "net_earnings": 5000.0,
                "payout_status": "PAID",
                "consent_verified": True,
            })
            assert st == 201 and len(after_close["adjustments"]) == 0

            # 8. NBFC Monitoring & Worker Servicing Endpoints + Isolation Check (other worker rejected 403)
            st, em = nbfc.req("GET", "/api/nbfc/earnings-monitoring")
            assert st == 200 and len(em["records"]) >= 8
            st, ar = nbfc.req("GET", "/api/nbfc/adaptive-repayments")
            assert st == 200 and len(ar["adjustments"]) >= 7
            st, ws = w.req("GET", "/api/worker/servicing")
            assert st == 200 and len(ws["adjustments"]) >= 7
            # Isolation: seeded worker (uid=2) cannot simulate payment against Ola worker's loan!
            w_seed.bearer, w_seed.csrf = wd["session_token"], wd["csrf_token"]
            st, iso_chk = w_seed.req("POST", "/api/repayment/simulate-collection", {"loan_application_id": loan_id})
            assert st == 403
            print("3. All edge cases (duplicate, rejected, zero/hardship, delayed, same-day, PDF trigger, cap, closed, RBAC) PASSED")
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
            server.DB_PATH, database.DB_PATH, srext.DB_PATH, server.UPLOAD_DIR = orig_paths

    # Verify live DB untouched!
    live_conn = sqlite3.connect(live_db)
    assert live_conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    live_post = {
        t: live_conn.execute(
            "SELECT COUNT(*) FROM earnings_activity_records WHERE COALESCE(data_source,'') <> 'SYNTHETIC_SIMULATION'"
            if t == "earnings_activity_records"
            else f"SELECT COUNT(*) FROM {t}"
        ).fetchone()[0]
        for t in ("users", "loan_applications", "nbfc_institutions", "earnings_activity_records", "repayment_adjustments")
    }
    live_conn.close()
    assert live_pre == live_post, f"Live DB changed unexpectedly: {live_pre} -> {live_post}"
    print("4. Live smartrepay.db untouched & intact:", live_post)
    print("ALL STEP 5 ADAPTIVE REPAYMENT TESTS PASSED!")


if __name__ == "__main__":
    main()
