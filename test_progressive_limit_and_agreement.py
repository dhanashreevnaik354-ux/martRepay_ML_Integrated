"""Isolated end-to-end tests for SmartRepay Progressive Credit Limit, Internal Repayment Score & Digital Loan Agreement."""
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

import database
import otp_service
import progressive_limit_engine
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


def _setup_worker(conn: sqlite3.Connection, phone: str, partner_id: str, pan: str, name: str) -> int:
    """Create a fully verified gig worker linked to an active platform_worker_registry row."""
    cur = conn.cursor()
    cur.execute(
        "INSERT OR IGNORE INTO platform_companies (company_key, company_name, is_enabled) VALUES ('zomato', 'Zomato', 1)"
    )
    comp_id = cur.execute("SELECT id FROM platform_companies WHERE company_name='Zomato'").fetchone()[0]
    joined_on = (date.today() - timedelta(days=300)).isoformat()
    enc_pan = security_utils.encrypt_pan(pan)
    msk_pan = security_utils.mask_pan(pan)
    hsh_pan = security_utils.hash_pan(pan)
    pw_hash = database.hash_password("TestPass@123")

    cur.execute(
        """INSERT INTO platform_worker_registry
           (company_id, partner_id, worker_name, pan_number, pan_encrypted, pan_masked, pan_hash,
            joined_on, employment_status, total_earnings, working_days_30, active_hours_30,
            avg_monthly_earnings, completed_jobs, average_rating, data_source)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 180000, 24, 192, 22000, 1400, 4.8, 'VERIFIED_TEST')""",
        (comp_id, partner_id, name, msk_pan, enc_pan, msk_pan, hsh_pan, joined_on),
    )

    for offset in range(6, 0, -1):
        m_date = date.today().replace(day=1) - timedelta(days=offset * 28)
        m_key = f"{m_date.year:04d}-{m_date.month:02d}"
        cur.execute(
            """INSERT OR IGNORE INTO platform_monthly_activity
               (platform, partner_id, activity_month, active_days, completed_jobs, net_earnings, data_source)
               VALUES ('Zomato', ?, ?, 24, 180, 22000, 'VERIFIED_TEST')""",
            (partner_id, m_key),
        )

    cur.execute(
        """INSERT INTO users
           (role, phone, password_hash, full_name, pan_number, pan_encrypted, pan_masked, pan_hash,
            partner_id, primary_platform, verified_platform, verified_partner_id,
            is_verified, otp_verified, company_verified, pan_verified, work_verified, verification_status)
           VALUES ('GIG_WORKER', ?, ?, ?, ?, ?, ?, ?, ?, 'Zomato', 'Zomato', ?, 1, 1, 1, 1, 1, 'VERIFIED')""",
        (phone, pw_hash, name, msk_pan, enc_pan, msk_pan, hsh_pan, partner_id, partner_id),
    )
    uid = cur.lastrowid
    # Insert verified payout feed so verified affordability checks pass cleanly
    cur.execute(
        """INSERT INTO worker_payouts
           (user_id, platform, partner_id, payout_reference, payout_date, gross_amount, deductions_amount, net_amount, verification_status, data_source)
           VALUES (?, 'Zomato', ?, ?, ?, 18000, 1500, 16500, 'VERIFIED', 'TEST_FEED')""",
        (uid, partner_id, f"PAY-{partner_id}-1", (date.today() - timedelta(days=5)).isoformat()),
    )
    conn.commit()
    return uid


def run_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_prog_limit_"))
    tmp_db = tmp_dir / "smartrepay_test.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)

    security_utils.verify_pan_keys_configured()
    smartrepay_migrations.run_migrations(tmp_db)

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
    port = app_srv.server_address[1]
    t = threading.Thread(target=app_srv.serve_forever, daemon=True)
    t.start()

    try:
        conn = sqlite3.connect(tmp_db)
        conn.row_factory = sqlite3.Row
        w1_phone = "9876501111"
        w1_id = _setup_worker(conn, w1_phone, "ZOM-TEST-9001", "ABCDE9001F", "First Time Worker")
        # Ensure NBFC officer exists for login
        nbfc_row = conn.execute(
            "SELECT email, nbfc_institution_id FROM users WHERE role='NBFC_OFFICER' LIMIT 1"
        ).fetchone()
        assert nbfc_row is not None
        nbfc_email = nbfc_row["email"]
        nbfc_inst_id = int(nbfc_row["nbfc_institution_id"])
        conn.execute(
            "UPDATE users SET password_hash=? WHERE email=?",
            (database.hash_password("NbfcTest@123"), nbfc_email),
        )
        conn.commit()
        conn.close()

        wc = Client(port)
        nc = Client(port)

        # Login worker & NBFC
        st, res = wc.req("POST", "/api/worker-login", {"phone": w1_phone, "password": "TestPass@123"})
        assert st == 200 and res.get("success"), f"Worker login failed: {res}"
        wc.csrf = res["csrf_token"]

        st, res = nc.req("POST", "/api/nbfc-login", {"email": nbfc_email, "password": "NbfcTest@123"})
        assert st == 200 and res.get("success"), f"NBFC login failed: {res}"
        nc.csrf = res["csrf_token"]

        # Test 1 & 2: First-time worker limit is ₹2,000; cannot request > ₹2,000 or bypass via API
        st, lim_res = wc.req("GET", "/api/worker/credit-limit")
        assert st == 200 and lim_res["credit_limit"]["is_first_time_borrower"] is True
        assert lim_res["credit_limit"]["eligible_max_limit"] == 2000.0
        assert "NOT a CIBIL score" in lim_res["credit_limit"]["score_disclaimer"]

        _stmt_id, _bank_id = test_helpers.prepare_worker_for_apply(wc)
        st, bad_apply = wc.req("POST", "/api/apply-loan", {
            "reason": "Bike service",
            "amount": 3000,
            "duration_months": 3,
            "repayment_frequency": "WEEKLY",
            "monthly_gross_income_inr": 20000,
        })
        assert st == 400 and not bad_apply.get("success"), f"Expected 400 for >2000 first-time loan: {bad_apply}"

        # Worker can request less than ₹2,000 (e.g., ₹1,500)
        st, ok_apply = wc.req("POST", "/api/apply-loan", {
            "reason": "Helmet and fuel",
            "amount": 1500,
            "duration_months": 2,
            "repayment_frequency": "WEEKLY",
            "monthly_gross_income_inr": 20000,
        })
        assert st == 201 and ok_apply.get("success"), f"Expected 201 for ₹1,500 first-time loan: {ok_apply}"
        app1_id = int(ok_apply["application_id"])
        assert ok_apply["application_ref"] == f"APP-{app1_id}"

        # NBFC tries to approve ₹3,000 (bypass attempt) -> rejected by backend
        st, bad_dec = nc.req("POST", "/api/nbfc/decision", {
            "application_id": app1_id,
            "decision": "APPROVED",
            "approved_amount": 3000,
            "tenure_months": 2,
        })
        assert st == 400, f"Expected 400 when NBFC tries to approve > requested/limit: {bad_dec}"

        # NBFC approves ₹1,500 (after verifying document & bank)
        test_helpers.verify_worker_docs_and_bank_for_approval(nc, app_id=app1_id, statement_id=_stmt_id, bank_account_id=_bank_id)
        st, ok_dec = nc.req("POST", "/api/nbfc/decision", {
            "application_id": app1_id,
            "decision": "APPROVED",
            "approved_amount": 1500,
            "tenure_months": 2,
            "note": "Approved within first-time limit",
        })
        assert st == 200 and ok_dec.get("success"), f"NBFC approval failed: {ok_dec}"

        # Test 7: Cannot disburse before agreement accepted
        st, bad_disb = nc.req("POST", "/api/nbfc/disburse", {"application_id": app1_id})
        assert st == 400, f"Disbursement must fail before agreement acceptance: {bad_disb}"

        # Agreement cannot be accepted with terms_accepted=False
        st, bad_acc = wc.req("POST", "/api/worker/loan-accept", {"application_id": app1_id, "terms_accepted": False})
        assert st == 400

        # Test 8 & 9: Accept Digital Loan Agreement -> does NOT authorize UPI mandate
        st, ok_acc = wc.req("POST", "/api/worker/loan-accept", {"application_id": app1_id, "terms_accepted": True})
        assert st == 200 and ok_acc.get("success"), f"Agreement accept failed: {ok_acc}"
        assert ok_acc["agreement"]["accepted"] is True
        assert ok_acc["agreement"]["total_repayment_amount"] == 1500.0

        # Still cannot disburse because UPI/bank mandate is separate and not yet authorized!
        st, bad_disb2 = nc.req("POST", "/api/nbfc/disburse", {"application_id": app1_id})
        assert st == 400, f"Disbursement must still require separate mandate after agreement: {bad_disb2}"

        # NBFC reviews application & sees agreement accepted + limit assessment
        st, case_res = nc.req("GET", f"/api/nbfc/application?id={app1_id}")
        assert st == 200 and case_res["agreement_details"]["accepted"] is True
        assert case_res["limit_assessment"]["eligible_max_limit"] == 2000.0

        # Authorize separate mandate & verify payout bank account before disburse
        st, m_res = wc.req("POST", "/api/worker/mandate-authorize", {
            "application_id": app1_id,
            "bank_name": "HDFC Demo",
            "account_last4": "4321",
        })
        assert st == 200 and m_res.get("success")
        st, b_res = wc.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "First Time Worker",
            "bank_name": "HDFC Bank",
            "ifsc_code": "HDFC0001234",
            "account_number": "123456784321",
            "confirm_account_number": "123456784321",
            "account_type": "SAVINGS",
            "run_simulated_verification": True,
        })
        assert st in (200, 201) and b_res["bank_account"]["verification_status"] == "VERIFIED", b_res
        st, ok_disb = nc.req("POST", "/api/nbfc/disburse", {"application_id": app1_id})
        assert st == 200 and ok_disb.get("success")

        # Test 3 & 6: Mark loan 1 CLOSED with 4 on-time repayments + 1 hardship deferral -> Good history -> ₹4,000 limit!
        conn = sqlite3.connect(tmp_db)
        conn.row_factory = sqlite3.Row
        conn.execute(
            "UPDATE loan_applications SET status='CLOSED', amount_repaid=1500, remaining_balance=0 WHERE id=?",
            (app1_id,),
        )
        conn.execute("UPDATE repayment_schedules SET status='PAID' WHERE loan_application_id=? AND installment_no <= 4", (app1_id,))
        conn.execute(
            "UPDATE repayment_schedules SET status='DEFERRED_HARDSHIP', simulated_payment_status='SIMULATED_DEFERRED' WHERE loan_application_id=? AND installment_no = 5",
            (app1_id,),
        )
        conn.execute(
            """INSERT INTO repayment_adjustments
               (loan_application_id, user_id, previous_amount, revised_amount, earnings_amount,
                remaining_balance_before, remaining_balance_after, adjustment_type, hardship_flag,
                adjustment_reason, rule_version)
               VALUES (?, ?, 400, 0, 0, 300, 300, 'HARDSHIP_DEFER', 1, 'Zero payout day', 'v1')""",
            (app1_id, w1_id),
        )
        conn.commit()

        good_lim = progressive_limit_engine.evaluate_worker_limit_and_repayment_score(conn, w1_id)
        assert good_lim["missed_or_overdue_count"] == 0, f"Hardship must NOT count as missed: {good_lim}"
        assert good_lim["hardship_deferrals_excluded_count"] >= 1
        assert good_lim["eligible_max_limit"] == 4000.0, f"Expected ₹4,000 good history limit: {good_lim}"
        assert good_lim["tier"] == "GOOD_REPAYMENT_HISTORY"

        # Worker can now apply for ₹3,500
        st, app2_res = wc.req("POST", "/api/apply-loan", {
            "reason": "Phone upgrade",
            "amount": 3500,
            "duration_months": 4,
            "repayment_frequency": "WEEKLY",
            "monthly_gross_income_inr": 22000,
        })
        assert st == 201 and app2_res.get("success"), f"Expected ₹3,500 application to succeed under ₹4,000 limit: {app2_res}"
        app2_id = int(app2_res["application_id"])

        # Test 4: Complete loan 2 cleanly -> Strong repayment history -> ₹5,000 limit!
        conn.execute(
            "UPDATE loan_applications SET status='CLOSED', approved_amount=3500, amount_repaid=3500, remaining_balance=0 WHERE id=?",
            (app2_id,),
        )
        for i in range(1, 5):
            conn.execute(
                """INSERT INTO repayment_schedules
                   (loan_application_id, user_id, installment_no, due_date, recommended_amount,
                    flexible_min_amount, option_type, status)
                   VALUES (?, ?, ?, ?, 875, 437.5, 'ADAPTIVE_BASELINE', 'PAID')""",
                (app2_id, w1_id, i, date.today().isoformat()),
            )
        conn.commit()

        strong_lim = progressive_limit_engine.evaluate_worker_limit_and_repayment_score(conn, w1_id)
        assert strong_lim["eligible_max_limit"] == 5000.0, f"Expected ₹5,000 strong history limit: {strong_lim}"
        assert strong_lim["tier"] == "STRONG_REPAYMENT_HISTORY"

        # Test 5: Poor / unresolved overdue history blocks limit increase (holds at ₹2,000)
        conn.execute(
            "UPDATE repayment_schedules SET status='OVERDUE' WHERE loan_application_id=? AND installment_no=1",
            (app2_id,),
        )
        conn.commit()
        poor_lim = progressive_limit_engine.evaluate_worker_limit_and_repayment_score(conn, w1_id)
        assert poor_lim["missed_or_overdue_count"] >= 1
        assert poor_lim["eligible_max_limit"] == 2000.0, f"Unresolved overdue must hold limit at ₹2,000: {poor_lim}"

        conn.close()
        print("ALL PROGRESSIVE LIMIT & DIGITAL AGREEMENT TESTS PASSED!")
    finally:
        app_srv.shutdown()
        app_srv.server_close()
        server.DB_PATH = orig_db
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()
