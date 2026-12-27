"""Dedicated C2 OTP security regression & verification tests (isolated temp DB)."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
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

import otp_service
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

    def req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        data = None
        if self.bearer:
            headers["Authorization"] = f"Bearer {self.bearer}"
        if self.csrf and method == "POST":
            headers["X-CSRF-Token"] = self.csrf
        if extra_headers:
            headers.update(extra_headers)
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


def run_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_c2_otp_"))
    tmp_db = tmp_dir / "smartrepay_c2_test.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)

    orig_db = server.DB_PATH
    orig_upload = server.UPLOAD_DIR
    orig_srext_db = server.srext.DB_PATH
    orig_srext_upload = server.srext.UPLOAD_DIR
    orig_env = {
        "SMARTREPAY_ENV": os.environ.get("SMARTREPAY_ENV"),
        "APP_ENV": os.environ.get("APP_ENV"),
        "OTP_MODE": os.environ.get("OTP_MODE"),
        "OTP_PROVIDER_WEBHOOK_URL": os.environ.get("OTP_PROVIDER_WEBHOOK_URL"),
        "SMARTREPAY_DEV_OTP_OUTBOX_FILE": os.environ.get("SMARTREPAY_DEV_OTP_OUTBOX_FILE"),
    }

    tmp_outbox = tmp_dir / "dev_otp_outbox.json"
    os.environ["SMARTREPAY_DEV_OTP_OUTBOX_FILE"] = str(tmp_outbox)
    fake_clock = [1_750_000_000.0]

    server.DB_PATH = str(tmp_db)
    server.UPLOAD_DIR = tmp_uploads
    server.srext.DB_PATH = tmp_db
    server.srext.UPLOAD_DIR = tmp_uploads
    server.ACTIVE_SESSIONS.clear()
    server.RATE_LIMIT_BUCKETS.clear()
    otp_service.reset_state()
    otp_service.set_clock(lambda: fake_clock[0])

    httpd = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        # 1. Signup activation OTP (purpose='signup'): random 6-digit, hashed, no API leak
        anon = Client(port)
        st, signup_send = anon.req("POST", "/api/send-otp", {"phone": "9011223344"})
        assert st == 200 and signup_send["success"] is True
        assert "demo_otp" not in signup_send and "code" not in signup_send
        meta_signup = otp_service.inspect_challenge_metadata(purpose="signup", phone="9011223344", user_id=None)
        assert meta_signup is not None
        assert meta_signup["has_plaintext_code"] is False
        assert len(meta_signup["otp_hash"]) == 64

        signup_otp = otp_service.get_test_otp(purpose="signup", phone="9011223344", user_id=None)
        assert len(signup_otp) == 6 and signup_otp.isdigit()
        assert signup_otp not in json.dumps(signup_send)

        # Register Worker A using signup OTP
        st, reg_a = anon.req("POST", "/api/worker-register", {
            "phone": "9011223344",
            "platform": "Ola",
            "partner_id": "OLA-DEMO-4001",
            "password": "WorkerA@2026",
            "otp": signup_otp,
        })
        assert st == 201 and reg_a["success"] is True
        uid_a = reg_a["user_id"]

        # Register Worker B (without OTP initially, will verify via dashboard flow)
        st, reg_b = anon.req("POST", "/api/worker-register", {
            "phone": "9022334455",
            "platform": "Zomato",
            "partner_id": "ZOM-BLR-84920",
            "password": "WorkerB@2026",
        })
        assert st == 201
        uid_b = reg_b["user_id"]

        # Login Worker A and Worker B
        wa = Client(port)
        st, lga = wa.req("POST", "/api/worker-login", {"phone": "9011223344", "password": "WorkerA@2026"})
        assert st == 200
        wa.bearer, wa.csrf = lga["session_token"], lga["csrf_token"]
        assert lga["user"]["otp_verified"] is True

        wb = Client(port)
        st, lgb = wb.req("POST", "/api/worker-login", {"phone": "9022334455", "password": "WorkerB@2026"})
        assert st == 200
        wb.bearer, wb.csrf = lgb["session_token"], lgb["csrf_token"]

        # 2. Resend cooldown & invalidate prior OTP when new OTP is issued
        st, s1 = wb.req("POST", "/api/worker/send-verification-otp", {})
        assert st == 200 and "demo_otp" not in s1
        otp1 = otp_service.get_test_otp(purpose="verify", phone="9022334455", user_id=uid_b)
        assert len(otp1) == 6 and otp1 != "1234"

        # Immediate resend must be blocked (429)
        st, cd = wb.req("POST", "/api/worker/send-verification-otp", {})
        assert st == 429 and cd["retry_after"] >= 1

        # Advance clock 31s past cooldown -> new OTP works and invalidates OTP1
        fake_clock[0] += 31
        st, s2 = wb.req("POST", "/api/worker/send-verification-otp", {})
        assert st == 200
        otp2 = otp_service.get_test_otp(purpose="verify", phone="9022334455", user_id=uid_b)
        assert len(otp2) == 6
        assert otp2 != otp1, "Newly issued OTP must differ from prior active OTP"

        # 3. Cross-user & cross-purpose isolation: Worker A cannot use Worker B's OTP, nor can OTP2 reset password
        st, _ = wa.req("POST", "/api/worker/verify-otp", {"otp": otp2})
        assert st == 400
        st, _ = anon.req("POST", "/api/reset-password/confirm", {
            "phone": "9022334455", "otp": otp2, "new_password": "NewWorkerB@2026"
        })
        assert st == 400

        # Old otp1 (if different from otp2) fails; fixed "1234" fails; otp2 succeeds; reuse fails
        if otp1 != otp2:
            st, _ = wb.req("POST", "/api/worker/verify-otp", {"otp": otp1})
            assert st == 400
        st, _ = wb.req("POST", "/api/worker/verify-otp", {"otp": "1234"})
        assert st == 400
        st, ok_v = wb.req("POST", "/api/worker/verify-otp", {"otp": otp2})
        assert st == 200 and ok_v["otp_verified"] is True
        st, reuse_v = wb.req("POST", "/api/worker/verify-otp", {"otp": otp2})
        assert st == 400

        # 4. Expiry test (5 minutes = 300s)
        fake_clock[0] += 400
        st, r1 = anon.req("POST", "/api/reset-password/send-otp", {"phone": "9011223344"})
        assert st == 200 and "demo_otp" not in r1
        reset_otp_exp = otp_service.get_test_otp(purpose="reset", phone="9011223344", user_id=uid_a)
        fake_clock[0] += 301  # > 5 minutes
        st, exp_resp = anon.req("POST", "/api/reset-password/confirm", {
            "phone": "9011223344", "otp": reset_otp_exp, "new_password": "ResetA@2026"
        })
        assert st == 400 and reset_otp_exp not in json.dumps(exp_resp)

        # 5. Max 5 incorrect attempts, then invalidated; 6th attempt blocked (429) even with real code
        fake_clock[0] += 35
        st, r2 = anon.req("POST", "/api/reset-password/send-otp", {"phone": "9011223344"})
        assert st == 200
        reset_otp_real = otp_service.get_test_otp(purpose="reset", phone="9011223344", user_id=uid_a)
        wrong_otp = "000000" if reset_otp_real != "000000" else "999999"

        for i in range(5):
            st, w_resp = anon.req("POST", "/api/reset-password/confirm", {
                "phone": "9011223344", "otp": wrong_otp, "new_password": "ResetA@2026"
            })
            assert st == 400 and reset_otp_real not in json.dumps(w_resp), f"Attempt {i+1} got {st}: {w_resp}"

        # 6th attempt with even the REAL OTP must be blocked (429)
        st, blk = anon.req("POST", "/api/reset-password/confirm", {
            "phone": "9011223344", "otp": reset_otp_real, "new_password": "ResetA@2026"
        })
        assert st == 429 and reset_otp_real not in json.dumps(blk)

        # Request fresh OTP after cooldown -> valid password reset succeeds -> cannot reuse
        fake_clock[0] += 35
        server.RATE_LIMIT_BUCKETS.clear()
        st, _ = anon.req("POST", "/api/reset-password/send-otp", {"phone": "9011223344"})
        assert st == 200
        reset_otp_fresh = otp_service.get_test_otp(purpose="reset", phone="9011223344", user_id=uid_a)
        st, ok_rst = anon.req("POST", "/api/reset-password/confirm", {
            "phone": "9011223344", "otp": reset_otp_fresh, "new_password": "ResetA@2026"
        })
        assert st == 200 and ok_rst["success"] is True
        st, _ = anon.req("POST", "/api/reset-password/confirm", {
            "phone": "9011223344", "otp": reset_otp_fresh, "new_password": "ResetA2@2026"
        })
        assert st == 400
        st, lga2 = anon.req("POST", "/api/worker-login", {"phone": "9011223344", "password": "ResetA@2026"})
        assert st == 200

        # 6. Rolling window rate limit on OTP issuance (max 5 sends per 300s per subject)
        fake_clock[0] += 400
        for i in range(5):
            st, _ = anon.req("POST", "/api/reset-password/send-otp", {"phone": "9022334455"})
            assert st == 200, f"Window send {i+1} failed with {st}"
            fake_clock[0] += 31
        # Total elapsed = 5 * 31 = 155s < 300s -> 6th request blocked (429)
        st, wl = anon.req("POST", "/api/reset-password/send-otp", {"phone": "9022334455"})
        assert st == 429

        # 7. Audit logs never contain issued OTP values
        c = sqlite3.connect(tmp_db)
        audits = json.dumps(c.execute("SELECT action, status, detail FROM audit_logs").fetchall())
        c.close()
        for issued in (signup_otp, otp1, otp2, reset_otp_exp, reset_otp_real, reset_otp_fresh):
            assert issued not in audits, "Issued OTP leaked into audit_logs!"

        # 8. Production mode fail-closed without configured delivery provider (and test sink disabled)
        os.environ["SMARTREPAY_ENV"] = "production"
        os.environ["OTP_MODE"] = "demo"
        st, prod_fail = anon.req("POST", "/api/reset-password/send-otp", {"phone": "9011223344"})
        assert st == 503 and prod_fail["success"] is False
        try:
            otp_service.get_test_otp(purpose="reset", phone="9011223344", user_id=uid_a)
            raise AssertionError("Test OTP helper must refuse in production mode")
        except PermissionError:
            pass

        # 9. Out-of-process local dev CLI outbox retrieval (real wall-clock) for signup, verify, and reset
        os.environ.pop("SMARTREPAY_ENV", None)
        os.environ.pop("APP_ENV", None)
        os.environ.pop("OTP_MODE", None)
        otp_service.set_clock(None)
        otp_service.reset_state()
        server.RATE_LIMIT_BUCKETS.clear()

        def run_cli(*cli_args: str, env_override: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
            env = os.environ.copy()
            env["SMARTREPAY_DEV_OTP_OUTBOX_FILE"] = str(tmp_outbox)
            if env_override:
                env.update(env_override)
            return subprocess.run(
                [sys.executable, str(ROOT / "get_test_otp.py"), *cli_args],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )

        # Confirm HTTP server never serves local helper or outbox paths
        for blocked_path in ("/get_test_otp.py", "/otp_service.py", "/dev_otp_outbox.json"):
            req = urllib.request.Request(f"http://127.0.0.1:{port}{blocked_path}", method="GET")
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as resp:
                    raise AssertionError(f"Expected 404 for {blocked_path}, got {resp.status}")
            except urllib.error.HTTPError as err:
                assert err.code == 404, f"Expected 404 for {blocked_path}, got {err.code}"

        # 9a. Registration ('signup') via /api/send-otp -> out-of-process CLI -> /api/worker-register
        cli_phone = "9033445566"
        st, cli_signup_send = anon.req("POST", "/api/send-otp", {"phone": cli_phone})
        assert st == 200 and cli_signup_send["success"] is True
        assert tmp_outbox.is_file()
        proc_signup = run_cli("--phone", cli_phone, "--purpose", "signup", "--code-only")
        assert proc_signup.returncode == 0, proc_signup.stderr
        cli_signup_otp = proc_signup.stdout.strip()
        assert len(cli_signup_otp) == 6 and cli_signup_otp.isdigit() and cli_signup_otp != "1234"
        assert cli_signup_otp not in json.dumps(cli_signup_send)

        st, cli_reg = anon.req("POST", "/api/worker-register", {
            "phone": cli_phone,
            "platform": "Swiggy",
            "partner_id": "SWG-DEV-9033",
            "password": "WorkerCli@2026",
            "otp": cli_signup_otp,
        })
        assert st == 201 and cli_reg["success"] is True
        assert run_cli("--phone", cli_phone, "--purpose", "signup", "--code-only").returncode != 0

        # 9b. Activation / mobile verification ('verify') on unverified worker -> CLI retrieval -> verify-otp
        cli_phone2 = "9044556677"
        st, cli_reg2 = anon.req("POST", "/api/worker-register", {
            "phone": cli_phone2,
            "platform": "Zomato",
            "partner_id": "ZOM-DEV-9044",
            "password": "WorkerCli2@2026",
        })
        assert st == 201 and cli_reg2["success"] is True
        wc = Client(port)
        st, lgc = wc.req("POST", "/api/worker-login", {"phone": cli_phone2, "password": "WorkerCli2@2026"})
        assert st == 200 and lgc["user"]["otp_verified"] is False
        wc.bearer, wc.csrf = lgc["session_token"], lgc["csrf_token"]

        st, v_send = wc.req("POST", "/api/worker/send-verification-otp", {})
        assert st == 200
        proc_verify = run_cli("--phone", cli_phone2, "--purpose", "verify", "--code-only")
        assert proc_verify.returncode == 0, proc_verify.stderr
        cli_verify_otp = proc_verify.stdout.strip()
        assert len(cli_verify_otp) == 6 and cli_verify_otp not in json.dumps(v_send)
        st, v_ok = wc.req("POST", "/api/worker/verify-otp", {"otp": cli_verify_otp})
        assert st == 200 and v_ok["otp_verified"] is True
        assert run_cli("--phone", cli_phone2, "--purpose", "verify", "--code-only").returncode != 0

        # 9c. Password reset ('reset') -> CLI retrieval -> /api/reset-password/confirm -> login with new password
        st, r_send = anon.req("POST", "/api/reset-password/send-otp", {"phone": cli_phone2})
        assert st == 200
        proc_reset = run_cli("--phone", cli_phone2, "--purpose", "reset", "--code-only")
        assert proc_reset.returncode == 0, proc_reset.stderr
        cli_reset_otp = proc_reset.stdout.strip()
        assert len(cli_reset_otp) == 6 and cli_reset_otp not in json.dumps(r_send)

        # CLI must refuse in production modes even if called externally
        proc_prod = run_cli("--phone", cli_phone2, env_override={"SMARTREPAY_ENV": "production"})
        assert proc_prod.returncode == 1

        st, r_ok = anon.req("POST", "/api/reset-password/confirm", {
            "phone": cli_phone2,
            "otp": cli_reset_otp,
            "new_password": "WorkerCli2Reset@2026",
        })
        assert st == 200 and r_ok["success"] is True
        assert run_cli("--phone", cli_phone2, "--purpose", "reset", "--code-only").returncode != 0
        st, lgc2 = anon.req("POST", "/api/worker-login", {"phone": cli_phone2, "password": "WorkerCli2Reset@2026"})
        assert st == 200

        # 10. Local dev UI OTP UX (signup, verify, reset) + anti-spoofing + production refusal
        ui_hdr = {"X-SmartRepay-Local-Dev-UI": "1"}

        # 10a. Non-loopback proxy/host header must never receive dev_test_otp
        st, proxied_send = anon.req(
            "POST",
            "/api/send-otp",
            {"phone": "9055667788"},
            extra_headers={**ui_hdr, "X-Forwarded-For": "203.0.113.5"},
        )
        assert st == 200 and "dev_test_otp" not in proxied_send
        proxied_code = otp_service.get_test_otp(purpose="signup", phone="9055667788", user_id=None)
        assert proxied_code not in json.dumps(proxied_send)

        st, remote_host_send = anon.req(
            "POST",
            "/api/reset-password/send-otp",
            {"phone": "9011223344"},
            extra_headers={**ui_hdr, "Host": "smartrepay.example.com"},
        )
        assert st == 200 and "dev_test_otp" not in remote_host_send
        remote_host_code = otp_service.get_test_otp(purpose="reset", phone="9011223344", user_id=uid_a)
        assert remote_host_code not in json.dumps(remote_host_send)

        # 10b. Account activation (signup) local dev UI flow + distinct resend check
        ui_phone1 = "9066778899"
        st, ui_s1 = anon.req("POST", "/api/send-otp", {"phone": ui_phone1}, extra_headers=ui_hdr)
        assert st == 200 and ui_s1.get("mode") == "test_sink"
        assert ui_s1.get("dev_test_otp_label") == "DEVELOPMENT TEST OTP — NOT FOR PRODUCTION"
        ui_otp_signup = ui_s1.get("dev_test_otp", "")
        assert len(ui_otp_signup) == 6 and ui_otp_signup.isdigit() and ui_otp_signup != "1234"
        assert ui_otp_signup == otp_service.get_test_otp(purpose="signup", phone=ui_phone1, user_id=None)
        st, ui_reg1 = anon.req("POST", "/api/worker-register", {
            "phone": ui_phone1,
            "platform": "Rapido",
            "partner_id": "RPD-UI-9066",
            "password": "WorkerUi@2026",
            "otp": ui_otp_signup,
        })
        assert st == 201 and ui_reg1["success"] is True

        # 10c. Mobile verification (verify) local dev UI flow + distinct resend
        ui_phone2 = "9077889900"
        st, ui_reg2 = anon.req("POST", "/api/worker-register", {
            "phone": ui_phone2,
            "platform": "Ola",
            "partner_id": "OLA-UI-9077",
            "password": "WorkerUi2@2026",
        })
        assert st == 201
        wui = Client(port)
        st, lgui = wui.req("POST", "/api/worker-login", {"phone": ui_phone2, "password": "WorkerUi2@2026"})
        assert st == 200 and lgui["user"]["otp_verified"] is False
        wui.bearer, wui.csrf = lgui["session_token"], lgui["csrf_token"]

        st, ui_v1 = wui.req("POST", "/api/worker/send-verification-otp", {}, extra_headers=ui_hdr)
        assert st == 200 and ui_v1.get("dev_test_otp_label") == "DEVELOPMENT TEST OTP — NOT FOR PRODUCTION"
        ui_v_code1 = ui_v1.get("dev_test_otp", "")
        assert len(ui_v_code1) == 6 and ui_v_code1.isdigit() and ui_v_code1 != "1234"
        st, ui_v_ok = wui.req("POST", "/api/worker/verify-otp", {"otp": ui_v_code1})
        assert st == 200 and ui_v_ok["otp_verified"] is True

        # 10d. Password reset (reset) local dev UI flow + sequential post-consume distinctness
        st, ui_r1 = anon.req("POST", "/api/reset-password/send-otp", {"phone": ui_phone2}, extra_headers=ui_hdr)
        assert st == 200 and ui_r1.get("dev_test_otp_label") == "DEVELOPMENT TEST OTP — NOT FOR PRODUCTION"
        ui_r_code1 = ui_r1.get("dev_test_otp", "")
        assert len(ui_r_code1) == 6 and ui_r_code1.isdigit()
        st, ui_r_ok1 = anon.req("POST", "/api/reset-password/confirm", {
            "phone": ui_phone2, "otp": ui_r_code1, "new_password": "WorkerUi2ResetA@2026"
        })
        assert st == 200

        # Next OTP issued (with fake clock moved forward past cooldown) must still differ from ui_r_code1
        clock_val = [2_000_000_000.0]
        otp_service.set_clock(lambda: clock_val[0])
        server.RATE_LIMIT_BUCKETS.clear()
        st, ui_r2 = anon.req("POST", "/api/reset-password/send-otp", {"phone": ui_phone2}, extra_headers=ui_hdr)
        assert st == 200
        ui_r_code2 = ui_r2.get("dev_test_otp", "")
        assert len(ui_r_code2) == 6 and ui_r_code2 != ui_r_code1
        clock_val[0] += 31
        st, ui_r3 = anon.req("POST", "/api/reset-password/send-otp", {"phone": ui_phone2}, extra_headers=ui_hdr)
        assert st == 200
        ui_r_code3 = ui_r3.get("dev_test_otp", "")
        assert len(ui_r_code3) == 6 and ui_r_code3 != ui_r_code2

        # 10e. Production mode with UI header + configured provider NEVER returns dev_test_otp
        captured_webhook_otps: list[str] = []
        orig_webhook_sender = otp_service._send_via_webhook

        def _fake_webhook_sender(phone: str, code: str, purpose: str) -> None:
            captured_webhook_otps.append(code)

        otp_service._send_via_webhook = _fake_webhook_sender
        try:
            os.environ["SMARTREPAY_ENV"] = "production"
            os.environ["OTP_MODE"] = "provider"
            os.environ["OTP_PROVIDER_WEBHOOK_URL"] = "https://otp-provider.example.invalid/send"
            clock_val[0] += 40
            st, prod_send = anon.req("POST", "/api/reset-password/send-otp", {"phone": ui_phone2}, extra_headers=ui_hdr)
            assert st == 200 and prod_send.get("mode") == "provider"
            assert "dev_test_otp" not in prod_send and "dev_test_otp_label" not in prod_send and "demo_otp" not in prod_send
            assert len(captured_webhook_otps) == 1 and len(captured_webhook_otps[0]) == 6
            assert captured_webhook_otps[0] not in json.dumps(prod_send)
            try:
                otp_service.get_test_otp(purpose="reset", phone=ui_phone2, user_id=ui_reg2["user_id"])
                raise AssertionError("get_test_otp must fail closed in production mode")
            except PermissionError:
                pass
        finally:
            otp_service._send_via_webhook = orig_webhook_sender

        # 10f. Frontend HTML checks: required dev banner & controls present, zero console/storage leaks
        login_html = (ROOT / "login.html").read_text(encoding="utf-8")
        dash_html = (ROOT / "dashboard.html").read_text(encoding="utf-8")
        for html_name, html_text in (("login.html", login_html), ("dashboard.html", dash_html)):
            assert "DEVELOPMENT TEST OTP — NOT FOR PRODUCTION" in html_text, html_name
            assert "X-SmartRepay-Local-Dev-UI" in html_text, html_name
            assert "console.log" not in html_text, f"Unexpected console.log in {html_name}"
        assert 'id="reg-otp-btn"' in login_html and 'id="reg-dev-otp-box"' in login_html and 'id="reset-dev-otp-box"' in login_html
        assert 'id="sendOtpBtn"' in dash_html and 'id="secSendResetOtpBtn"' in dash_html

        # 10g. Static HTML responses disable browser caching so UI updates load cleanly
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/login.html", timeout=10) as lr:
            assert "no-store" in (lr.headers.get("Cache-Control") or "").lower()
            assert "renderDevOtpBox" in lr.read().decode("utf-8")
        st, _ = wui.req("POST", "/api/worker-login", {"phone": ui_phone2, "password": "WorkerUi2ResetA@2026"})
        assert st == 200
        with wui.opener.open(f"http://127.0.0.1:{port}/dashboard.html", timeout=10) as dr:
            assert "no-store" in (dr.headers.get("Cache-Control") or "").lower()
            assert "renderDevOtpHint" in dr.read().decode("utf-8")

        print("ALL C2 OTP SECURITY TESTS PASSED!")
    finally:
        otp_service.set_clock(None)
        otp_service.reset_state()
        for k, v in orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        httpd.shutdown()
        httpd.server_close()
        server.DB_PATH = orig_db
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()
