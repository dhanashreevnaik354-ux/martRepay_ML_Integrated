"""Step 4 safe live-database end-to-end verification (read-only on live data; zero test clutter left behind)."""
from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import server


class Client:
    def __init__(self, port: int):
        self.port = port
        self.cookie: str | None = None
        self.bearer: str | None = None
        self.csrf: str | None = None

    def req(self, method: str, path: str, body: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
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


def run_live_verification() -> None:
    conn = sqlite3.connect(ROOT / "smartrepay.db")
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    pre_counts = {
        t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        for t in ("users", "loan_applications", "nbfc_institutions", "platform_worker_registry")
    }
    conn.close()
    print("Live DB pre-check:", pre_counts)

    server.ACTIVE_SESSIONS.clear()
    server.RATE_LIMIT_BUCKETS.clear()

    httpd = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        anon = Client(port)
        # 1. Public pages load; protected pages redirect when logged out
        for page in ("/index.html", "/login.html", "/nbfc_login.html"):
            st, body = anon.req("GET", page)
            assert st == 200 and b"SmartRepay" in body, f"Failed loading {page}: {st}"
        for protected in ("/dashboard.html", "/nbfc_dashboard.html", "/nbfc_application.html?id=1"):
            st, _ = anon.req("GET", protected)
            assert st == 302, f"Expected 302 redirect on {protected}, got {st}"
        st, ml_stat = anon.req("GET", "/api/ml/status")
        assert st == 200 and ml_stat["available"] is True
        print("1. Public & protected frontend routing OK")

        # 2. Existing seeded worker login & read-only endpoints
        w = Client(port)
        st, d = w.req("POST", "/api/worker-login", {"phone": "9876543210", "password": "Worker@123"})
        assert st == 200 and d["success"] is True
        w.bearer, w.csrf = d["session_token"], d["csrf_token"]

        st, prof = w.req("GET", "/api/worker-profile")
        assert st == 200 and "pan_number" not in prof["user"]
        st, dash_html = w.req("GET", "/dashboard.html")
        assert st == 200 and b"Verification Center" in dash_html
        for ep in ("/api/worker-loans", "/api/worker/earnings", "/api/worker/servicing", "/api/worker-notifications"):
            st, res = w.req("GET", ep)
            assert st == 200 and res["success"] is True
        st, _ = w.req("POST", "/api/logout", {})
        assert st == 200
        print("2. Live preserved worker portal endpoints OK")

        # 3. Existing NBFC officer login & read-only endpoints
        n = Client(port)
        st, nd = n.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
        assert st == 200 and nd["officer"]["institution"] == "SmartRepay Demo Finance"
        n.csrf = nd["csrf_token"]

        for page in ("/nbfc_dashboard.html", "/nbfc_application.html?id=1"):
            st, body = n.req("GET", page)
            assert st == 200 and b"SmartRepay" in body

        st, apps_list = n.req("GET", "/api/nbfc/applications")
        assert st == 200 and apps_list.get("applications"), "Expected at least 1 NBFC application"
        sample_app_id = apps_list["applications"][0]["id"]

        for ep in (
            "/api/auth/session",
            "/api/nbfc/portfolio",
            "/api/nbfc/applications",
            "/api/nbfc/application?id=1",
            f"/api/nbfc/application?id={sample_app_id}",
            "/api/nbfc/workers",
            "/api/nbfc/documents",
            "/api/nbfc/analytics",
            "/api/nbfc/settings",
            "/api/nbfc/notifications",
        ):
            st, res = n.req("GET", ep)
            assert st == 200 and res["success"] is True, f"Failed {ep}: {st}"
            assert "ABCDE1234F" not in json.dumps(res) and "BKLPQ5678R" not in json.dumps(res), f"Full PAN leaked in {ep}!"

        st, _ = n.req("POST", "/api/logout", {})
        assert st == 200
        print("3. Live NBFC dashboard & 7-tab application endpoints OK (zero PAN leaks)")
    finally:
        httpd.shutdown()
        httpd.server_close()

    conn = sqlite3.connect(ROOT / "smartrepay.db")
    post_counts = {
        t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        for t in ("users", "loan_applications", "nbfc_institutions", "platform_worker_registry")
    }
    conn.close()
    assert post_counts == pre_counts, f"Unexpected live DB row count change: {pre_counts} -> {post_counts}"
    print("4. Live DB preserved intact:", post_counts)
    print("ALL STEP 4 LIVE E2E VERIFICATIONS PASSED!")


if __name__ == "__main__":
    run_live_verification()

