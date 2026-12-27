"""Dedicated C3 Password Security tests (isolated temp DBs; live smartrepay.db untouched)."""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
_PY_DEPS = ROOT / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import database
import otp_service
import provision_nbfc_officer
import server


class Client:
    def __init__(self, port: int):
        self.base = f"http://127.0.0.1:{port}"
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(CookieJar()),
        )
        self.bearer: str | None = None
        self.csrf: str | None = None

    def req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        data = None
        if self.bearer:
            headers["Authorization"] = f"Bearer {self.bearer}"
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
            raw = err.read().decode("utf-8", "replace")
            try:
                return err.code, json.loads(raw)
            except Exception:
                raise AssertionError(f"Non-JSON HTTP {err.code} from {path}: {raw[:300]}")


def _assert_strong_pbkdf2_hash(stored_hash: str) -> None:
    assert stored_hash and stored_hash.startswith("pbkdf2_sha256$"), f"Unexpected hash: {stored_hash}"
    parts = stored_hash.split("$")
    assert len(parts) == 4, f"Expected iteration-encoded PBKDF2 format, got {parts}"
    iters = int(parts[1])
    assert iters >= 310_000, f"Iterations below 310000: {iters}"
    assert len(parts[2]) >= 32 and len(parts[3]) == 64


def run_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_c3_pwd_"))
    tmp_db = tmp_dir / "smartrepay_c3_test.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)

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
    otp_service.set_clock(None)

    httpd = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        # 1. Seed legacy 64-char SHA-256 hashes inside tmp_db so legacy->PBKDF2 upgrade is always exercised
        import hashlib
        legacy_nbfc = hashlib.sha256(("Password@123" + database._LEGACY_SEED_SALT).encode("utf-8")).hexdigest()
        legacy_worker = hashlib.sha256(("Worker@123" + database._LEGACY_SEED_SALT).encode("utf-8")).hexdigest()
        c = sqlite3.connect(tmp_db)
        c.execute("UPDATE users SET password_hash=? WHERE email='officer@smartrepay.demo'", (legacy_nbfc,))
        c.execute("UPDATE users SET password_hash=? WHERE phone='9876543210'", (legacy_worker,))
        c.commit()
        pre_nbfc = c.execute("SELECT id, password_hash FROM users WHERE email='officer@smartrepay.demo'").fetchone()
        pre_worker = c.execute("SELECT id, password_hash FROM users WHERE phone='9876543210'").fetchone()
        c.close()
        assert pre_nbfc and len(pre_nbfc[1]) == 64 and not pre_nbfc[1].startswith("pbkdf2_sha256$")
        assert pre_worker and len(pre_worker[1]) == 64 and not pre_worker[1].startswith("pbkdf2_sha256$")

        # 2. Incorrect passwords are rejected and MUST NOT upgrade the hash
        w_cli = Client(port)
        st, wrong_w = w_cli.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "WrongPassword@1"})
        assert st == 401 and "password_hash" not in json.dumps(wrong_w)

        n_cli = Client(port)
        st, wrong_n = n_cli.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "WrongPassword@1"})
        assert st == 401 and "password_hash" not in json.dumps(wrong_n)

        c = sqlite3.connect(tmp_db)
        assert c.execute("SELECT password_hash FROM users WHERE id=?", (pre_worker[0],)).fetchone()[0] == pre_worker[1]
        assert c.execute("SELECT password_hash FROM users WHERE id=?", (pre_nbfc[0],)).fetchone()[0] == pre_nbfc[1]
        c.close()

        # 3. Existing worker authenticates cleanly -> hash upgrades transparently to PBKDF2-HMAC-SHA256 >= 310k
        st, ok_w = w_cli.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "Worker@123"})
        assert st == 200 and ok_w["success"] is True
        assert "password_hash" not in json.dumps(ok_w) and "Worker@123" not in json.dumps(ok_w)
        w_cli.bearer, w_cli.csrf = ok_w["session_token"], ok_w["csrf_token"]

        c = sqlite3.connect(tmp_db)
        upgraded_w = c.execute("SELECT password_hash FROM users WHERE id=?", (pre_worker[0],)).fetchone()[0]
        c.close()
        assert upgraded_w != pre_worker[1]
        _assert_strong_pbkdf2_hash(upgraded_w)

        # Upgraded worker authenticates again with the same password
        w_cli2 = Client(port)
        st, ok_w2 = w_cli2.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "Worker@123"})
        assert st == 200 and ok_w2["success"] is True

        # 4. Existing NBFC officer authenticates cleanly -> hash upgrades transparently to PBKDF2 >= 310k
        st, ok_n = n_cli.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
        assert st == 200 and ok_n["success"] is True
        assert "password_hash" not in json.dumps(ok_n) and "Password@123" not in json.dumps(ok_n)

        c = sqlite3.connect(tmp_db)
        upgraded_n = c.execute("SELECT password_hash FROM users WHERE id=?", (pre_nbfc[0],)).fetchone()[0]
        c.close()
        assert upgraded_n != pre_nbfc[1]
        _assert_strong_pbkdf2_hash(upgraded_n)

        # Upgraded officer authenticates again with new PBKDF2 hash
        n_cli2 = Client(port)
        st, ok_n2 = n_cli2.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
        assert st == 200 and ok_n2["success"] is True

        # 5. New registration & NBFC CLI provisioning use PBKDF2 >= 310k and disallow shared/weak hashes
        anon = Client(port)
        st, reg = anon.req("POST", "/api/worker-register", {
            "phone": "9033445566",
            "platform": "Ola",
            "partner_id": "OLA-DEMO-4001",
            "password": "FreshWorker@2026",
        })
        assert st == 201 and "password_hash" not in json.dumps(reg)
        new_uid = reg["user_id"]
        c = sqlite3.connect(tmp_db)
        reg_hash = c.execute("SELECT password_hash FROM users WHERE id=?", (new_uid,)).fetchone()[0]
        c.close()
        _assert_strong_pbkdf2_hash(reg_hash)

        provision_nbfc_officer.provision_officer(tmp_db, "officer3@smartrepay.demo", "C3 Officer", "OfficerC3@2026")
        c = sqlite3.connect(tmp_db)
        prov_hash = c.execute("SELECT password_hash FROM users WHERE email='officer3@smartrepay.demo'").fetchone()[0]
        c.close()
        _assert_strong_pbkdf2_hash(prov_hash)
        assert prov_hash != upgraded_n

        # Legacy hash_password() function must NOT generate weak SHA-256 anymore
        assert database.hash_password("AnyStrong@1").startswith("pbkdf2_sha256$310000$")

        # 6. Password reset uses PBKDF2 >= 310k AND invalidates existing sessions
        st, _ = anon.req("POST", "/api/reset-password/send-otp", {"phone": "9876543210"})
        assert st == 200
        rst_code = otp_service.get_test_otp(purpose="reset", phone="9876543210", user_id=pre_worker[0])
        st, rst_ok = anon.req("POST", "/api/reset-password/confirm", {
            "phone": "9876543210",
            "otp": rst_code,
            "new_password": "RameshReset@2026",
        })
        assert st == 200 and rst_ok["success"] is True

        # Previous worker sessions (w_cli, w_cli2) MUST now be invalid (401)
        st, _ = w_cli.req("GET", "/api/worker-profile")
        assert st == 401
        st, _ = w_cli2.req("GET", "/api/worker-profile")
        assert st == 401

        # Old password fails; new password succeeds
        st, _ = anon.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "Worker@123"})
        assert st == 401
        st, ln_new = anon.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "RameshReset@2026"})
        assert st == 200
        c = sqlite3.connect(tmp_db)
        post_rst_hash = c.execute("SELECT password_hash FROM users WHERE id=?", (pre_worker[0],)).fetchone()[0]
        audit_text = json.dumps(c.execute("SELECT action, detail FROM audit_logs").fetchall())
        c.close()
        _assert_strong_pbkdf2_hash(post_rst_hash)
        assert "Worker@123" not in audit_text and "Password@123" not in audit_text and "RameshReset@2026" not in audit_text

        # 7. Fresh init_database() on an empty DB must NOT seed any hardcoded/default passwords
        fresh_db = tmp_dir / "fresh_zero_defaults.db"
        orig_db_mod_path = database.DB_PATH
        try:
            database.DB_PATH = str(fresh_db)
            database.init_database()
        finally:
            database.DB_PATH = orig_db_mod_path
        fc = sqlite3.connect(fresh_db)
        pw_rows = fc.execute("SELECT role, password_hash FROM users").fetchall()
        fc.close()
        assert len(pw_rows) >= 4 and all(r[1] is None for r in pw_rows), f"Expected NULL bootstrap passwords, got {pw_rows}"
        assert database.verify_password("Password@123", pw_rows[0][1]) is False
        assert database.verify_password("Worker@123", pw_rows[1][1]) is False

        # 8. Scan active application & doc files for leftover plaintext demo credentials
        forbidden_files = [
            "database.py",
            "server.py",
            "NBFC_DEMO_LOGIN.txt",
            "DEMO_COMPANY_RECORDS.txt",
            "APPLY_PATCH.txt",
            "NBFC_DASHBOARD_BUILD_NOTES.txt",
            "README.md",
            "login.html",
            "nbfc_login.html",
            "dashboard.html",
            "nbfc_dashboard.html",
            "index.html",
        ]
        for fname in forbidden_files:
            content = (ROOT / fname).read_text(encoding="utf-8", errors="ignore")
            assert "Password@123" not in content, f"Plaintext Password@123 found in {fname}"
            assert "Worker@123" not in content, f"Plaintext Worker@123 found in {fname}"

        print("ALL C3 PASSWORD SECURITY TESTS PASSED!")
    finally:
        otp_service.set_clock(None)
        otp_service.reset_state()
        httpd.shutdown()
        httpd.server_close()
        server.DB_PATH = orig_db
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()

