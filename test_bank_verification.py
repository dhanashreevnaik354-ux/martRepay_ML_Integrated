"""Isolated end-to-end tests for Bank Account Details & Verification Before Disbursement."""
from __future__ import annotations

import json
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


def _setup_worker(conn: sqlite3.Connection, phone: str, partner_id: str, pan: str, name: str) -> int:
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
    uid = int(cur.lastrowid)
    cur.execute(
        """INSERT INTO worker_payouts
           (user_id, platform, partner_id, payout_reference, payout_date, gross_amount, deductions_amount, net_amount, verification_status, data_source)
           VALUES (?, 'Zomato', ?, ?, ?, 18000, 1500, 16500, 'VERIFIED', 'TEST_FEED')""",
        (uid, partner_id, f"PAY-{partner_id}-1", (date.today() - timedelta(days=5)).isoformat()),
    )
    return uid


def run_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_bank_"))
    tmp_db = tmp_dir / "smartrepay_test.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)

    security_utils.verify_pan_keys_configured()
    smartrepay_migrations.run_migrations(tmp_db)

    orig_db = server.DB_PATH
    orig_db_mod = database.DB_PATH
    orig_upload = server.UPLOAD_DIR
    orig_srext_db = server.srext.DB_PATH
    orig_srext_upload = server.srext.UPLOAD_DIR

    server.DB_PATH = str(tmp_db)
    database.DB_PATH = str(tmp_db)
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
        w_phone = "9800112233"
        _setup_worker(conn, w_phone, "ZMT-BNK-101", "BNKVT9876Q", "Ravi Kumar")

        nbfc_rows = conn.execute(
            "SELECT id, email, nbfc_institution_id FROM users WHERE role='NBFC_OFFICER' ORDER BY id ASC"
        ).fetchall()
        assert len(nbfc_rows) >= 1, "No NBFC officer found in DB"
        nbfc1_email = nbfc_rows[0]["email"]
        nbfc1_inst_id = int(nbfc_rows[0]["nbfc_institution_id"])
        conn.execute(
            "UPDATE users SET password_hash=? WHERE email=?",
            (database.hash_password("NbfcTest@123"), nbfc1_email),
        )

        # Ensure a second NBFC officer in a different institution for cross-tenant test
        nbfc1_status_row = conn.execute(
            "SELECT status FROM nbfc_institutions WHERE id = ?", (nbfc1_inst_id,)
        ).fetchone()
        active_status = (nbfc1_status_row["status"] if nbfc1_status_row else None) or "ACTIVE"
        other_inst_row = conn.execute(
            "SELECT id, authorized_domain FROM nbfc_institutions WHERE id != ? AND status = ? LIMIT 1",
            (nbfc1_inst_id, active_status),
        ).fetchone()
        if not other_inst_row:
            conn.execute(
                "INSERT INTO nbfc_institutions (company_name, rbi_license_no, authorized_domain, contact_email, status) VALUES ('Other Capital Test', 'RBI-TEST-99', 'other.test', 'ops@other.test', ?)",
                (active_status,),
            )
            other_inst_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
            other_domain = "other.test"
        else:
            other_inst_id = int(other_inst_row["id"])
            other_domain = other_inst_row["authorized_domain"] or "other.test"

        nbfc2_email = f"other_nbfc_bank_test@{other_domain}"
        conn.execute("DELETE FROM users WHERE email = ?", (nbfc2_email,))
        conn.execute(
            """INSERT INTO users (role, email, password_hash, full_name, nbfc_institution_id, is_verified, verification_status)
               VALUES ('NBFC_OFFICER', ?, ?, 'Other NBFC Officer', ?, 1, 'VERIFIED')""",
            (nbfc2_email, database.hash_password("NbfcTest@123"), other_inst_id),
        )
        conn.commit()
        conn.close()

        w = Client(port)
        st, r = w.req("POST", "/api/worker-login", {"phone": w_phone, "password": "TestPass@123"})
        assert st == 200 and r.get("success"), f"Worker login failed: {st} {r}"
        w.csrf = r.get("csrf_token")

        nbfc1 = Client(port)
        st, r = nbfc1.req("POST", "/api/nbfc-login", {"email": nbfc1_email, "password": "NbfcTest@123"})
        assert st == 200 and r.get("success"), f"NBFC1 login failed: {st} {r}"
        nbfc1.csrf = r.get("csrf_token")

        nbfc2 = Client(port)
        st, r = nbfc2.req("POST", "/api/nbfc-login", {"email": nbfc2_email, "password": "NbfcTest@123"})
        assert st == 200 and r.get("success"), f"NBFC2 login failed: {st} {r}"
        nbfc2.csrf = r.get("csrf_token")

        # 1. Add Payout Bank Account & upload Earnings Slip PDF before applying (real fintech gate)
        import base64, fitz
        _, prof_r = w.req("GET", "/api/worker-profile")
        _plat = (prof_r.get("user") or {}).get("verified_platform") or "Swiggy"
        _pid = (prof_r.get("user") or {}).get("verified_partner_id") or "SWG-BLR-10293"
        _doc = fitz.open()
        _pg = _doc.new_page()
        _pg.insert_text((72, 72), f"Partner: Test Worker\nPlatform: {_plat}\nPartner ID: {_pid}\nEarnings Period: 01-11-2026 to 30-11-2026\nPayout Reference: SWG-BV-001\nGross Earnings: 22000\nDeductions: 1000\nNet Payout: 21000")
        pdf_bytes = _doc.tobytes()
        _doc.close()
        st, r = w.req("POST", "/api/worker/earnings/upload", {
            "file_name": "bv_slip.pdf",
            "file_base64": base64.b64encode(pdf_bytes).decode("ascii"),
            "consent_given": True,
        })
        assert st == 201 and r.get("statement_id"), f"Upload failed: {st} {r}"
        stmt_id = int(r["statement_id"])

        # Applying before adding bank account must be blocked (400)
        st, r = w.req("POST", "/api/apply-loan", {
            "amount": 1500,
            "reason": "Vehicle servicing",
            "duration_months": 4,
            "repayment_frequency": "WEEKLY",
            "monthly_gross_income_inr": 22000,
        })
        assert st == 400 and "bank account" in str(r.get("message") or "").lower(), f"Expected 400 missing bank: {st} {r}"

        # Add bank account (initially PENDING_VERIFICATION) -> apply succeeds
        st, r = w.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Test Worker",
            "bank_name": "HDFC Bank",
            "ifsc_code": "HDFC0001234",
            "account_number": "501001234567",
            "account_type": "SAVINGS",
        })
        assert st == 201 and r.get("bank_account"), f"Bank link failed: {st} {r}"
        init_ba_id = int(r["bank_account"]["id"])

        st, r = w.req("POST", "/api/apply-loan", {
            "amount": 1500,
            "reason": "Vehicle servicing",
            "duration_months": 4,
            "repayment_frequency": "WEEKLY",
            "monthly_gross_income_inr": 22000,
        })
        assert st in (200, 201) and r.get("success"), f"Apply failed: {st} {r}"
        app_id = int(r["application_id"])

        # NBFC approval must be blocked until statement & bank are VERIFIED
        st, r = nbfc1.req("POST", "/api/nbfc/decision", {
            "application_id": app_id,
            "decision": "APPROVED",
            "approved_amount": 1500,
            "decision_note": "Premature approval",
        })
        assert st == 400, f"Expected 400 before bank/doc verification: {st} {r}"

        assert nbfc1.req("POST", "/api/nbfc/review-document", {
            "statement_id": stmt_id, "decision": "VERIFIED", "review_reason": "Valid slip"
        })[0] == 200
        assert nbfc1.req("POST", "/api/nbfc/verify-bank-account", {
            "application_id": app_id, "bank_account_id": init_ba_id, "decision": "VERIFIED"
        })[0] == 200

        st, r = nbfc1.req("POST", "/api/nbfc/decision", {
            "application_id": app_id,
            "decision": "APPROVED",
            "approved_amount": 1500,
            "decision_note": "Approved for bank verification test",
        })
        assert st == 200 and r.get("success"), f"Approve failed: {st} {r}"

        # 2. Accept Digital Agreement + Authorize LOCAL_PAYMENT_SIMULATOR UPI Autopay mandate
        st, r = w.req("POST", "/api/worker/loan-accept", {
            "application_id": app_id,
            "terms_accepted": True,
        })
        assert st == 200 and r.get("success"), f"Agreement accept failed: {st} {r}"

        st, r = w.req("POST", "/api/worker/mandate-authorize", {
            "application_id": app_id,
            "bank_name": "SBI",
            "account_last4": "4321",
        })
        assert st == 200 and r.get("success"), f"Mandate failed: {st} {r}"

        # 3. If NBFC rejects the bank account, disbursement MUST be blocked
        assert nbfc1.req("POST", "/api/nbfc/verify-bank-account", {
            "application_id": app_id, "bank_account_id": init_ba_id,
            "decision": "REJECTED", "reason": "Re-verify account"
        })[0] == 200
        st, r = nbfc1.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 400 and "bank" in str(r.get("message") or r.get("error") or "").lower(), f"Expected 400 unverified bank: {st} {r}"

        # 4. Input validation checks on POST /api/worker/bank-account
        st, r = w.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Ravi Kumar",
            "bank_name": "State Bank of India",
            "ifsc_code": "BADIFSC",
            "account_number": "123456789012",
            "confirm_account_number": "123456789012",
            "account_type": "SAVINGS",
        })
        assert st == 400, f"Invalid IFSC should fail: {st} {r}"

        st, r = w.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Ravi Kumar",
            "bank_name": "State Bank of India",
            "ifsc_code": "SBIN0001234",
            "account_number": "123456789012",
            "confirm_account_number": "999999999999",
            "account_type": "SAVINGS",
        })
        assert st == 400, f"Mismatched account numbers should fail: {st} {r}"

        # 5. Name mismatch keeps simulated verification in PENDING_VERIFICATION
        raw_acc = "334455667788"
        st, r = w.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Completely Different Name",
            "bank_name": "State Bank of India",
            "ifsc_code": "sbin0001234",
            "account_number": raw_acc,
            "confirm_account_number": raw_acc,
            "account_type": "SAVINGS",
            "run_simulated_verification": True,
        })
        assert st in (200, 201) and r.get("success"), f"Save mismatched bank failed: {st} {r}"
        ba = r["bank_account"]
        assert ba["verification_status"] == "PENDING_VERIFICATION", f"Mismatch should stay pending: {ba}"
        assert ba["name_match_status"] == "MISMATCH", f"Expected MISMATCH: {ba}"
        assert raw_acc not in json.dumps(r), "Raw account number leaked in API response!"
        assert ba["account_number_masked"].endswith("7788"), f"Bad mask: {ba}"

        # Disbursement MUST be blocked while PENDING_VERIFICATION
        st, r = nbfc1.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 400, f"Expected 400 for PENDING_VERIFICATION bank account: {st} {r}"

        # 6. Cross-tenant NBFC isolation on /api/nbfc/verify-bank-account
        st, r = nbfc2.req("POST", "/api/nbfc/verify-bank-account", {
            "application_id": app_id,
            "bank_account_id": ba["id"],
            "decision": "VERIFIED",
            "note": "Unauthorized tenant attempt",
        })
        assert st == 403, f"Cross-tenant verify should return 403: {st} {r}"

        # 7. NBFC Officer rejects without note -> 400; with note -> REJECTED -> disbursement blocked
        st, r = nbfc1.req("POST", "/api/nbfc/verify-bank-account", {
            "application_id": app_id,
            "bank_account_id": ba["id"],
            "decision": "REJECTED",
            "reason": "",
        })
        assert st == 400, f"Reject without reason should fail: {st} {r}"

        st, r = nbfc1.req("POST", "/api/nbfc/verify-bank-account", {
            "application_id": app_id,
            "bank_account_id": ba["id"],
            "decision": "REJECTED",
            "reason": "Account holder name does not match KYC",
        })
        assert st == 200 and r["bank_account"]["verification_status"] == "REJECTED", f"Reject failed: {st} {r}"

        st, r = nbfc1.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 400, f"Expected 400 for REJECTED bank account: {st} {r}"

        # 8. Worker updates with matching name + simulated penny drop -> VERIFIED
        raw_acc2 = "998877665544"
        st, r = w.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Ravi Kumar",
            "bank_name": "HDFC Bank",
            "ifsc_code": "HDFC0001234",
            "account_number": raw_acc2,
            "confirm_account_number": raw_acc2,
            "account_type": "SAVINGS",
            "run_simulated_verification": True,
        })
        assert st in (200, 201) and r.get("success"), f"Matching bank save failed: {st} {r}"
        ba2 = r["bank_account"]
        assert ba2["verification_status"] == "VERIFIED", f"Expected VERIFIED: {ba2}"
        assert ba2["name_match_status"] == "EXACT_MATCH", f"Expected EXACT_MATCH: {ba2}"
        assert raw_acc2 not in json.dumps(r), "Raw account number leaked!"

        # Check DB encryption at rest & zero plaintext exposure across endpoints
        conn_chk = sqlite3.connect(tmp_db)
        conn_chk.row_factory = sqlite3.Row
        row = conn_chk.execute(
            "SELECT account_number_encrypted, account_number_masked, account_number_hash FROM worker_bank_accounts WHERE id = ?",
            (ba2["id"],),
        ).fetchone()
        assert row is not None
        assert raw_acc2 not in (row["account_number_encrypted"] or ""), "Account not encrypted!"
        assert security_utils.decrypt_bank_account(row["account_number_encrypted"]) == raw_acc2
        assert row["account_number_hash"] == security_utils.hash_bank_account(raw_acc2, "HDFC0001234")
        conn_chk.close()

        for ep in ("/api/worker-profile", "/api/worker/servicing"):
            st, prof = w.req("GET", ep)
            assert st == 200 and raw_acc2 not in json.dumps(prof), f"Raw bank leaked in {ep}!"
            assert prof.get("bank_account", {}).get("verification_status") == "VERIFIED"

        st, app_detail = nbfc1.req("GET", f"/api/nbfc/application?id={app_id}")
        assert st == 200 and raw_acc2 not in json.dumps(app_detail), "Raw bank leaked in /api/nbfc/application!"
        assert app_detail.get("bank_account", {}).get("verification_status") == "VERIFIED"

        # 9. Disbursement succeeds now that all 4 gates pass
        st, r = nbfc1.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 200 and r.get("success"), f"Expected disbursement 200: {st} {r}"
        assert raw_acc2 not in json.dumps(r), "Raw account leaked in disburse response!"

        conn_chk2 = sqlite3.connect(tmp_db)
        conn_chk2.row_factory = sqlite3.Row
        la = conn_chk2.execute(
            "SELECT status, bank_account_id, bank_verified_at FROM loan_applications WHERE id = ?",
            (app_id,),
        ).fetchone()
        conn_chk2.close()
        assert la["status"] == "DISBURSED"
        assert int(la["bank_account_id"]) == int(ba2["id"])
        assert la["bank_verified_at"]

        print("ALL BANK VERIFICATION & DISBURSEMENT GATE TESTS PASSED!")
    finally:
        app_srv.shutdown()
        app_srv.server_close()
        server.DB_PATH = orig_db
        database.DB_PATH = orig_db_mod
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()
