"""Isolated tests for mandatory 4-month minimum gig-work experience enforcement."""
from __future__ import annotations

import calendar
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from datetime import date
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
import test_helpers


def _months_ago(n_months: int) -> date:
    today = date.today()
    idx = (today.year * 12 + (today.month - 1)) - n_months
    y = idx // 12
    m = (idx % 12) + 1
    d = min(today.day, calendar.monthrange(y, m)[1])
    return date(y, m, d)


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


def _seed_worker_with_months(conn: sqlite3.Connection, phone: str, partner_id: str, pan: str, months_count: int) -> str:
    cur = conn.cursor()
    cur.execute("INSERT OR IGNORE INTO platform_companies (company_key, company_name, is_enabled) VALUES ('zomato', 'Zomato', 1)")
    comp_id = cur.execute("SELECT id FROM platform_companies WHERE company_name='Zomato'").fetchone()[0]
    joined_date = _months_ago(months_count)
    joined_on = joined_date.isoformat()

    enc_pan = security_utils.encrypt_pan(pan)
    msk_pan = security_utils.mask_pan(pan)
    hsh_pan = security_utils.hash_pan(pan)
    pw_hash = database.hash_password("TestPass@123")

    cur.execute(
        """INSERT INTO platform_worker_registry
           (company_id, partner_id, worker_name, pan_number, pan_encrypted, pan_masked, pan_hash,
            joined_on, employment_status, total_earnings, working_days_30, active_hours_30,
            avg_monthly_earnings, completed_jobs, average_rating, data_source)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 80000, 22, 176, 18000, 400, 4.7, 'VERIFIED_TEST')""",
        (comp_id, partner_id, f"Worker {months_count}m", msk_pan, enc_pan, msk_pan, hsh_pan, joined_on),
    )

    for offset in range(months_count, 0, -1):
        m_d = _months_ago(offset)
        m_key = f"{m_d.year:04d}-{m_d.month:02d}"
        cur.execute(
            """INSERT OR IGNORE INTO platform_monthly_activity
               (platform, partner_id, activity_month, active_days, completed_jobs, net_earnings, data_source)
               VALUES ('Zomato', ?, ?, 22, 100, 18000, 'VERIFIED_TEST')""",
            (partner_id, m_key),
        )

    cur.execute(
        """INSERT INTO users
           (role, phone, password_hash, full_name, pan_number, pan_encrypted, pan_masked, pan_hash,
            partner_id, primary_platform, verified_platform, verified_partner_id,
            is_verified, otp_verified, company_verified, pan_verified, work_verified, verification_status)
           VALUES ('GIG_WORKER', ?, ?, ?, ?, ?, ?, ?, ?, 'Zomato', 'Zomato', ?, 1, 1, 1, 1, 1, 'VERIFIED')""",
        (phone, pw_hash, f"Worker {months_count}m", msk_pan, enc_pan, msk_pan, hsh_pan, partner_id, partner_id),
    )
    conn.commit()
    return joined_on


def run_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_tenure4m_"))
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
        j1 = _seed_worker_with_months(conn, "9811100001", "ZOM-TEN-1M", "ABCDE1001F", 1)
        j3 = _seed_worker_with_months(conn, "9811100003", "ZOM-TEN-3M", "ABCDE1003F", 3)
        j4 = _seed_worker_with_months(conn, "9811100004", "ZOM-TEN-4M", "ABCDE1004F", 4)
        j6 = _seed_worker_with_months(conn, "9811100006", "ZOM-TEN-6M", "ABCDE1006F", 6)
        conn.close()

        # 1-month worker: blocked by backend API + profile shows joining date & remaining time
        c1 = Client(port)
        st, r = c1.req("POST", "/api/worker-login", {"phone": "9811100001", "password": "TestPass@123"})
        assert st == 200
        c1.csrf = r["csrf_token"]
        st, p1 = c1.req("GET", "/api/worker-profile")
        assert st == 200 and p1["verification"]["loan_eligible_by_tenure"] is False
        assert p1["verification"]["joined_on"] == j1
        assert p1["verification"]["remaining_months"] == 3
        st, a1 = c1.req("POST", "/api/apply-loan", {
            "reason": "Direct API bypass attempt 1m",
            "amount": 1500,
            "duration_months": 2,
            "monthly_gross_income_inr": 18000,
        })
        assert st == 403 and "at least 4 months of gig-work experience" in a1["message"], a1

        # 3-month worker: blocked by backend API + profile shows 1 month remaining
        c3 = Client(port)
        st, r = c3.req("POST", "/api/worker-login", {"phone": "9811100003", "password": "TestPass@123"})
        assert st == 200
        c3.csrf = r["csrf_token"]
        st, p3 = c3.req("GET", "/api/worker-profile")
        assert st == 200 and p3["verification"]["loan_eligible_by_tenure"] is False
        assert p3["verification"]["joined_on"] == j3
        assert p3["verification"]["remaining_months"] == 1
        st, a3 = c3.req("POST", "/api/apply-loan", {
            "reason": "Direct API bypass attempt 3m",
            "amount": 1500,
            "duration_months": 2,
            "monthly_gross_income_inr": 18000,
        })
        assert st == 403 and "at least 4 months of gig-work experience" in a3["message"], a3

        # Exactly 4-month worker: allowed
        c4 = Client(port)
        st, r = c4.req("POST", "/api/worker-login", {"phone": "9811100004", "password": "TestPass@123"})
        assert st == 200
        c4.csrf = r["csrf_token"]
        st, p4 = c4.req("GET", "/api/worker-profile")
        assert st == 200 and p4["verification"]["loan_eligible_by_tenure"] is True
        assert p4["verification"]["joined_on"] == j4
        test_helpers.prepare_worker_for_apply(c4)
        st, a4 = c4.req("POST", "/api/apply-loan", {
            "reason": "Eligible 4m worker",
            "amount": 1500,
            "duration_months": 2,
            "monthly_gross_income_inr": 18000,
        })
        assert st == 201 and a4.get("success"), a4

        # > 4-month worker (6 months): allowed
        c6 = Client(port)
        st, r = c6.req("POST", "/api/worker-login", {"phone": "9811100006", "password": "TestPass@123"})
        assert st == 200
        c6.csrf = r["csrf_token"]
        st, p6 = c6.req("GET", "/api/worker-profile")
        assert st == 200 and p6["verification"]["loan_eligible_by_tenure"] is True
        assert p6["verification"]["joined_on"] == j6
        test_helpers.prepare_worker_for_apply(c6)
        st, a6 = c6.req("POST", "/api/apply-loan", {
            "reason": "Eligible 6m worker",
            "amount": 2000,
            "duration_months": 3,
            "monthly_gross_income_inr": 18000,
        })
        assert st == 201 and a6.get("success"), a6

        print("ALL 4-MONTH MINIMUM TENURE TESTS PASSED!")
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

