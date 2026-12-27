"""Isolated Stage 2 tests: NBFC officer authentication, session binding, and context validation."""
from __future__ import annotations

import http.client
import json
import os
import secrets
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

import database
import provision_nbfc_officer
import server
import smartrepay_migrations


class Client:
    def __init__(self, port: int):
        self.port = port
        self.cookie: str | None = None
        self.bearer: str | None = None
        self.csrf: str | None = None

    def req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict | None = None,
        *,
        use_cookie_only: bool = False,
        omit_csrf: bool = False,
    ) -> tuple[int, dict, list[tuple[str, str]]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if not use_cookie_only and self.bearer:
            hdrs["Authorization"] = f"Bearer {self.bearer}"
        if not omit_csrf and self.csrf and "X-CSRF-Token" not in hdrs:
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookie = resp.getheader("Set-Cookie")
        if set_cookie and "smartrepay_session=" in set_cookie:
            val = set_cookie.split("smartrepay_session=", 1)[1].split(";", 1)[0]
            self.cookie = f"smartrepay_session={val}" if val else None
        hdr_list = resp.getheaders()
        conn.close()
        ctype = resp.getheader("Content-Type") or ""
        parsed = json.loads(raw.decode("utf-8")) if "application/json" in ctype else {"raw": raw.decode("utf-8", "replace")}
        return resp.status, parsed, hdr_list


def run_tests() -> None:
    if not (
        (os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY") or os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY_FILE"))
        and (os.environ.get("SMARTREPAY_PAN_HMAC_KEY") or os.environ.get("SMARTREPAY_PAN_HMAC_KEY_FILE"))
    ):
        os.environ["SMARTREPAY_PAN_ENCRYPTION_KEY"] = secrets.token_hex(32)
        os.environ["SMARTREPAY_PAN_HMAC_KEY"] = secrets.token_hex(32)

    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_stage2_auth_"))
    tmp_db = tmp_dir / "smartrepay_stage2.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)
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

    # Seed second test NBFC institution and two distinct officers in isolated DB only
    conn = sqlite3.connect(tmp_db)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(
        """INSERT INTO nbfc_institutions
           (id, company_name, rbi_license_no, authorized_domain, contact_email, status)
           VALUES (2, 'Beta Capital Finance', 'RBI-BETA-2026', 'betacapital.test', 'desk@betacapital.test', 'ACTIVE_VERIFIED')"""
    )
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE email = 'officer@smartrepay.demo'",
        (database.hash_password_secure("AlphaOfficer@2026"),),
    )
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE phone = '9876543210'",
        (database.hash_password_secure("WorkerPass@2026"),),
    )
    conn.commit()
    conn.close()
    provision_nbfc_officer.provision_officer(
        tmp_db,
        "officer@betacapital.test",
        "Beta Underwriter",
        "BetaOfficer@2026",
        institution_id=2,
    )

    httpd = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        # 1. Both institutions' officers authenticate and bind to their own institution
        off1 = Client(port)
        st, d1, _ = off1.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "AlphaOfficer@2026"})
        assert st == 200 and d1["success"] is True and d1["officer"]["institution_id"] == 1
        off1.bearer = d1["session_token"]
        off1.csrf = d1["csrf_token"]
        assert server.ACTIVE_SESSIONS[off1.bearer]["nbfc_institution_id"] == 1

        st, s1, _ = off1.req("GET", "/api/auth/session")
        assert st == 200 and s1["nbfc_institution_id"] == 1
        assert s1["officer"]["nbfc_institution_id"] == 1
        assert s1["institution"]["id"] == 1 and s1["institution"]["company_name"] == "SmartRepay Demo Finance"

        off2 = Client(port)
        st, d2, _ = off2.req("POST", "/api/nbfc-login", {"email": "officer@betacapital.test", "password": "BetaOfficer@2026"})
        assert st == 200 and d2["success"] is True and d2["officer"]["institution_id"] == 2
        off2.bearer = d2["session_token"]
        off2.csrf = d2["csrf_token"]
        assert server.ACTIVE_SESSIONS[off2.bearer]["nbfc_institution_id"] == 2

        st, s2, _ = off2.req("GET", "/api/auth/session")
        assert st == 200 and s2["nbfc_institution_id"] == 2
        assert s2["officer"]["nbfc_institution_id"] == 2
        assert s2["institution"]["id"] == 2
        assert s2["institution"]["company_name"] == "Beta Capital Finance"
        assert s2["institution"]["authorized_domain"] == "betacapital.test"
        assert s2["institution"]["status"] == "ACTIVE_VERIFIED"

        # 2. Wrong-domain login denied
        bad = Client(port)
        st, _, _ = bad.req("POST", "/api/nbfc-login", {"email": "intrud@evil-nbfc.test", "password": "AnyPassword@1"})
        assert st == 403

        # 3. Cross-institution officer binding mismatch denied at login (AND wrong password does not leak binding)
        conn = sqlite3.connect(tmp_db)
        conn.execute(
            "INSERT INTO users (role, email, password_hash, full_name, is_verified, nbfc_institution_id) VALUES ('NBFC_OFFICER', ?, ?, ?, 1, 1)",
            ("cross@betacapital.test", database.hash_password_secure("CrossPass@2026"), "Cross Officer"),
        )
        conn.execute(
            "INSERT INTO users (role, email, password_hash, full_name, is_verified, nbfc_institution_id) VALUES ('NBFC_OFFICER', ?, ?, ?, 1, NULL)",
            ("unbound@betacapital.test", database.hash_password_secure("UnboundPass@2026"), "Unbound Officer"),
        )
        conn.commit()
        conn.close()

        st, _, _ = bad.req("POST", "/api/nbfc-login", {"email": "cross@betacapital.test", "password": "CrossPass@2026"})
        assert st == 403
        st, _, _ = bad.req("POST", "/api/nbfc-login", {"email": "unbound@betacapital.test", "password": "UnboundPass@2026"})
        assert st == 403
        st, _, _ = bad.req("POST", "/api/nbfc-login", {"email": "cross@betacapital.test", "password": "WrongPassword@1"})
        assert st == 401

        # 4. Stale / unbound session in ACTIVE_SESSIONS rejected & evicted
        stale_token = secrets.token_urlsafe(24)
        server.ACTIVE_SESSIONS[stale_token] = {
            "nbfc_user_id": d2["officer"]["id"],
            "role": "NBFC_OFFICER",
            "csrf_token": "stale_csrf",
            "expires_at": server.time.time() + 3600,
        }
        stale_cli = Client(port)
        stale_cli.bearer = stale_token
        stale_cli.csrf = "stale_csrf"
        st, _, _ = stale_cli.req("GET", "/api/nbfc/applications")
        assert st == 401 and stale_token not in server.ACTIVE_SESSIONS

        stale_token2 = secrets.token_urlsafe(24)
        server.ACTIVE_SESSIONS[stale_token2] = {
            "nbfc_user_id": d2["officer"]["id"],
            "nbfc_institution_id": 2,
            "role": "GIG_WORKER",  # mismatched role
            "csrf_token": "stale_csrf2",
            "expires_at": server.time.time() + 3600,
        }
        stale_cli.bearer = stale_token2
        st, _, _ = stale_cli.req("GET", "/api/nbfc/applications")
        assert st == 401 and stale_token2 not in server.ACTIVE_SESSIONS

        # 5. Deactivated officer invalidates both new login and active sessions (including dual-role routes)
        conn = sqlite3.connect(tmp_db)
        conn.execute("UPDATE users SET is_verified = 0 WHERE email = 'officer@betacapital.test'")
        conn.commit()
        conn.close()
        st, _, _ = off2.req("GET", "/api/nbfc/applications")
        assert st == 403 and off2.bearer not in server.ACTIVE_SESSIONS
        st, _, _ = off2.req("GET", "/api/auth/session")
        assert st == 401
        st, _, _ = bad.req("POST", "/api/nbfc-login", {"email": "officer@betacapital.test", "password": "BetaOfficer@2026"})
        assert st == 403

        # Re-enable Officer 2 and obtain fresh token, then deactivate Institution 2
        conn = sqlite3.connect(tmp_db)
        conn.execute("UPDATE users SET is_verified = 1 WHERE email = 'officer@betacapital.test'")
        conn.commit()
        conn.close()
        st, d2_fresh, _ = off2.req("POST", "/api/nbfc-login", {"email": "officer@betacapital.test", "password": "BetaOfficer@2026"})
        assert st == 200
        off2.bearer = d2_fresh["session_token"]
        off2.csrf = d2_fresh["csrf_token"]

        conn = sqlite3.connect(tmp_db)
        conn.execute("UPDATE nbfc_institutions SET status = 'SUSPENDED' WHERE id = 2")
        conn.commit()
        conn.close()
        st, _, _ = off2.req("POST", "/api/earnings/update", {"user_id": 2, "net_earnings": 1000})
        assert st == 403 and off2.bearer not in server.ACTIVE_SESSIONS
        st, _, hdrs = off2.req("GET", "/nbfc_dashboard.html")
        assert st == 302 and dict(hdrs).get("Location") == "/nbfc_login.html"
        st, _, _ = bad.req("POST", "/api/nbfc-login", {"email": "officer@betacapital.test", "password": "BetaOfficer@2026"})
        assert st == 403

        # 6. Cross-institution DB reassignment invalidates active session cleanly
        conn = sqlite3.connect(tmp_db)
        conn.execute("UPDATE nbfc_institutions SET status = 'ACTIVE_VERIFIED' WHERE id = 2")
        conn.commit()
        conn.close()
        st, d2_ok, _ = off2.req("POST", "/api/nbfc-login", {"email": "officer@betacapital.test", "password": "BetaOfficer@2026"})
        assert st == 200
        off2.bearer = d2_ok["session_token"]
        conn = sqlite3.connect(tmp_db)
        conn.execute("UPDATE users SET nbfc_institution_id = 1 WHERE email = 'officer@betacapital.test'")
        conn.commit()
        conn.close()
        st, _, _ = off2.req("GET", "/api/nbfc/analytics")
        assert st == 403 and off2.bearer not in server.ACTIVE_SESSIONS

        # 7. CSRF enforcement for NBFC cookie session
        st, _, _ = off1.req("POST", "/api/nbfc/settings", {"affordability_cap_pct": 25.0}, use_cookie_only=True, omit_csrf=True)
        assert st == 403
        st, s_ok, _ = off1.req("POST", "/api/nbfc/settings", {"affordability_cap_pct": 25.0}, use_cookie_only=True, omit_csrf=False)
        assert st == 200 and s_ok["success"] is True

        # 8. Worker login compatibility & RBAC preserved
        w = Client(port)
        st, wl, _ = w.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "WorkerPass@2026"})
        assert st == 200 and wl["success"] is True
        w.bearer = wl["session_token"]
        w.csrf = wl["csrf_token"]
        st, ws, _ = w.req("GET", "/api/auth/session")
        assert st == 200 and ws["role"] == "GIG_WORKER"
        st, _, _ = w.req("GET", "/api/nbfc/applications")
        assert st == 401

        print("ALL STAGE 2 NBFC AUTH & SESSION BINDING TESTS PASSED!")
    finally:
        httpd.shutdown()
        httpd.server_close()
        server.ACTIVE_SESSIONS.clear()
        server.RATE_LIMIT_BUCKETS.clear()
        server.DB_PATH = orig_db
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()

