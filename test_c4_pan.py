"""Dedicated C4 PAN Security, AES-256-GCM Encryption, Keyed HMAC & Migration tests."""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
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

import otp_service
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


def _set_keys(enc_key: str | None, hmac_key: str | None) -> None:
    for k in (
        security_utils.PAN_ENV_ENC_KEY,
        security_utils.PAN_ENV_ENC_KEY_FILE,
        security_utils.PAN_ENV_HMAC_KEY,
        security_utils.PAN_ENV_HMAC_KEY_FILE,
    ):
        os.environ.pop(k, None)
    if enc_key is not None:
        os.environ[security_utils.PAN_ENV_ENC_KEY] = enc_key
    if hmac_key is not None:
        os.environ[security_utils.PAN_ENV_HMAC_KEY] = hmac_key


def run_tests() -> None:
    orig_env = {
        k: os.environ.get(k)
        for k in (
            security_utils.PAN_ENV_ENC_KEY,
            security_utils.PAN_ENV_ENC_KEY_FILE,
            security_utils.PAN_ENV_HMAC_KEY,
            security_utils.PAN_ENV_HMAC_KEY_FILE,
        )
    }

    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_c4_pan_"))
    tmp_db = tmp_dir / "smartrepay_c4_test.db"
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

    httpd = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        # 1. Fail-closed checks when keys are missing, short, invalid, or non-distinct
        _set_keys(None, None)
        for fn in (
            lambda: security_utils.get_pan_encryption_key(),
            lambda: security_utils.get_pan_hmac_key(),
            lambda: security_utils.encrypt_pan("ABCDE1234F"),
            lambda: security_utils.hash_pan("ABCDE1234F"),
            lambda: smartrepay_migrations.migrate_pan_encryption(tmp_db),
        ):
            try:
                fn()
                raise AssertionError("Expected PanConfigurationError when keys missing")
            except security_utils.PanConfigurationError:
                pass

        # Weak/short key rejected
        _set_keys("too-short", secrets.token_hex(32))
        try:
            security_utils.encrypt_pan("ABCDE1234F")
            raise AssertionError("Expected PanConfigurationError for invalid AES key")
        except security_utils.PanConfigurationError:
            pass

        # Identical ENC and HMAC keys rejected
        same_key = secrets.token_hex(32)
        _set_keys(same_key, same_key)
        try:
            security_utils.verify_pan_keys_configured()
            raise AssertionError("Expected PanConfigurationError when ENC and HMAC keys match")
        except security_utils.PanConfigurationError:
            pass

        # 2. Authenticated AES-256-GCM encryption: unique random nonces, wrong-key & tamper rejection
        key_a = secrets.token_hex(32)
        key_b = secrets.token_hex(32)
        hmac_k = secrets.token_hex(32)
        _set_keys(key_a, hmac_k)

        enc1 = security_utils.encrypt_pan("ABCDE1234F")
        enc2 = security_utils.encrypt_pan("abcde1234f")
        assert enc1 and enc2 and enc1 != enc2  # Fresh random nonce every call
        assert "ABCDE1234F" not in enc1
        assert security_utils.decrypt_pan(enc1) == "ABCDE1234F"
        assert security_utils.decrypt_pan(enc2) == "ABCDE1234F"
        assert security_utils.mask_pan("ABCDE1234F") == "******234F"
        assert security_utils.mask_pan(enc1) is None

        # Tampered ciphertext rejected
        prefix, nonce_b64, ct_b64 = "enc:aes256gcm:v1:", enc1.split(":")[3], enc1.split(":")[4]
        ct_raw = bytearray(base64.urlsafe_b64decode(ct_b64.encode("ascii")))
        ct_raw[-1] ^= 0xFF
        tampered = f"{prefix}{nonce_b64}:{base64.urlsafe_b64encode(bytes(ct_raw)).decode('ascii')}"
        try:
            security_utils.decrypt_pan(tampered)
            raise AssertionError("Tampered ciphertext must fail GCM authentication")
        except security_utils.PanDecryptionError:
            pass

        # Wrong key rejected
        _set_keys(key_b, hmac_k)
        try:
            security_utils.decrypt_pan(enc1)
            raise AssertionError("Decryption with wrong key must fail")
        except security_utils.PanDecryptionError:
            pass

        # 3. Migration on isolated DB: prepare plaintext rows if source live DB is already migrated
        _set_keys(key_a, hmac_k)
        pre_conn = sqlite3.connect(tmp_db)
        u_cols = {r[1] for r in pre_conn.execute("PRAGMA table_info(users)").fetchall()}
        if "pan_encrypted" in u_cols and pre_conn.execute("SELECT COUNT(*) FROM users WHERE pan_encrypted IS NOT NULL").fetchone()[0] > 0:
            # Decrypt temporarily using real configured keys into plaintext columns to exercise fresh plaintext->encrypted migration
            _set_keys(None, None)
            for k, v in orig_env.items():
                if v is not None:
                    os.environ[k] = v
            for tbl, col in (
                ("users", "pan_number"),
                ("loan_applications", "pan_number"),
                ("gig_telemetry", "registered_pan"),
                ("platform_worker_registry", "pan_number"),
            ):
                for rid, enc_v in pre_conn.execute(f"SELECT id, pan_encrypted FROM {tbl} WHERE pan_encrypted IS NOT NULL").fetchall():
                    dec = security_utils.decrypt_pan(enc_v)
                    pre_conn.execute(f"UPDATE {tbl} SET {col}=?, pan_encrypted=NULL WHERE id=?", (dec, rid))
            pre_conn.commit()
            _set_keys(key_a, hmac_k)
        pre_counts = {
            tbl: pre_conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            for tbl in ("users", "loan_applications", "gig_telemetry", "platform_worker_registry")
        }
        expected_pan_rows = {
            tbl: pre_conn.execute(
                f"SELECT COUNT(*) FROM {tbl} WHERE pan_encrypted IS NOT NULL OR ({col} IS NOT NULL AND TRIM({col}) <> '' AND {col} NOT LIKE '%*%')"
            ).fetchone()[0]
            for tbl, col in (
                ("users", "pan_number"),
                ("loan_applications", "pan_number"),
                ("gig_telemetry", "registered_pan"),
                ("platform_worker_registry", "pan_number"),
            )
        }
        pre_conn.close()

        mig1 = smartrepay_migrations.migrate_pan_encryption(tmp_db)
        assert mig1["users_encrypted"] == expected_pan_rows["users"]
        assert mig1["loan_applications_encrypted"] == expected_pan_rows["loan_applications"]
        assert mig1["gig_telemetry_encrypted"] == expected_pan_rows["gig_telemetry"]
        assert mig1["platform_worker_registry_encrypted"] == expected_pan_rows["platform_worker_registry"]

        # Idempotent re-run: encrypts 0 new rows and does not double-encrypt
        mig2 = smartrepay_migrations.migrate_pan_encryption(tmp_db)
        assert mig2["users_encrypted"] == 0 and mig2["users_verified_existing"] == expected_pan_rows["users"]
        assert mig2["loan_applications_encrypted"] == 0 and mig2["loan_applications_verified_existing"] == expected_pan_rows["loan_applications"]
        assert mig2["gig_telemetry_encrypted"] == 0 and mig2["gig_telemetry_verified_existing"] == expected_pan_rows["gig_telemetry"]
        assert mig2["platform_worker_registry_encrypted"] == 0 and mig2["platform_worker_registry_verified_existing"] == expected_pan_rows["platform_worker_registry"]

        post_conn = sqlite3.connect(tmp_db)
        for tbl in pre_counts:
            assert post_conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0] == pre_counts[tbl]
        # Zero plaintext PAN regex anywhere in PAN columns
        pan_re = re.compile(r"[A-Z]{5}[0-9]{4}[A-Z]")
        for tbl, col in (
            ("users", "pan_number"),
            ("loan_applications", "pan_number"),
            ("gig_telemetry", "registered_pan"),
            ("platform_worker_registry", "pan_number"),
        ):
            for (val,) in post_conn.execute(f"SELECT {col} FROM {tbl}").fetchall():
                assert not (val and pan_re.search(val)), f"Plaintext PAN left in {tbl}.{col}: {val}"
        u2_row = post_conn.execute("SELECT pan_number, pan_encrypted, pan_masked, pan_hash FROM users WHERE id=2").fetchone()
        assert u2_row[0] is None and security_utils.decrypt_pan(u2_row[1]) == "ABCDE1234F"
        assert u2_row[2] == "******234F" and u2_row[3] == security_utils.hash_pan("ABCDE1234F")
        post_conn.close()

        # 4. API fail-closed behavior when keys are removed at runtime
        nbfc = Client(port)
        st, nd = nbfc.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
        assert st == 200
        nbfc.bearer, nbfc.csrf = nd["session_token"], nd["csrf_token"]

        anon = Client(port)
        st, reg1 = anon.req("POST", "/api/worker-register", {
            "phone": "9044556677", "platform": "Ola", "partner_id": "OLA-DEMO-4001", "password": "PanWorker1@2026"
        })
        assert st == 201
        w1 = Client(port)
        st, lg1 = w1.req("POST", "/api/worker-login", {"phone": "9044556677", "password": "PanWorker1@2026"})
        assert st == 200
        w1.bearer, w1.csrf = lg1["session_token"], lg1["csrf_token"]

        _set_keys(None, hmac_k)
        st, fail_503 = w1.req("POST", "/api/verify-worker-company", {"pan": "PLMNO4567K", "consent_given": True})
        assert st == 503

        # 5. Restore keys: verify worker A stores encrypted PAN only, masks last-4, blocks duplicate PAN claim
        _set_keys(key_a, hmac_k)
        st, ver_ok = w1.req("POST", "/api/verify-worker-company", {"pan": "PLMNO4567K", "consent_given": True})
        assert st == 200 and ver_ok["verification"]["pan_masked"] == "******567K"
        assert "PLMNO4567K" not in json.dumps(ver_ok)

        c = sqlite3.connect(tmp_db)
        w1_db = c.execute("SELECT pan_number, pan_encrypted, pan_masked, pan_hash FROM users WHERE id=?", (reg1["user_id"],)).fetchone()
        c.close()
        assert w1_db[0] is None and security_utils.decrypt_pan(w1_db[1]) == "PLMNO4567K"
        assert w1_db[2] == "******567K" and w1_db[3] == security_utils.hash_pan("PLMNO4567K")

        # Another worker attempting to claim same PAN is rejected (409)
        st, reg2 = anon.req("POST", "/api/worker-register", {
            "phone": "9055667788", "platform": "Ola", "partner_id": "OLA-DEMO-4001", "password": "PanWorker2@2026"
        })
        assert st == 201
        w2 = Client(port)
        st, lg2 = w2.req("POST", "/api/worker-login", {"phone": "9055667788", "password": "PanWorker2@2026"})
        w2.bearer, w2.csrf = lg2["session_token"], lg2["csrf_token"]
        st, dup_w = w2.req("POST", "/api/verify-worker-company", {"pan": "PLMNO4567K", "consent_given": True})
        assert st == 409

        # 6. Loan application requires complete verification (including OTP), encrypts PAN, and enforces one-active-loan-per-PAN
        st, unverified_otp_loan = w1.req("POST", "/api/apply-loan", {"reason": "No OTP yet", "amount": 2000, "duration_months": 3})
        assert st == 403
        st, _ = w1.req("POST", "/api/worker/send-verification-otp", {})
        assert st == 200
        w1_otp = otp_service.get_test_otp(purpose="verify", phone="9044556677", user_id=reg1["user_id"])
        st, _ = w1.req("POST", "/api/worker/verify-otp", {"otp": w1_otp})
        assert st == 200

        test_helpers.prepare_worker_for_apply(w1)
        st, loan1 = w1.req("POST", "/api/apply-loan", {"reason": "C4 car repair", "amount": 2000, "duration_months": 3})
        assert st == 201
        app_id = loan1["application_id"]
        st, loan_dup = w1.req("POST", "/api/apply-loan", {"reason": "Second active", "amount": 2000, "duration_months": 3})
        assert st == 409

        c = sqlite3.connect(tmp_db)
        la_row = c.execute("SELECT pan_number, pan_encrypted, pan_masked, pan_hash FROM loan_applications WHERE id=?", (app_id,)).fetchone()
        c.close()
        assert la_row[0] == "******567K" and security_utils.decrypt_pan(la_row[1]) == "PLMNO4567K"
        assert la_row[2] == "******567K" and la_row[3] == security_utils.hash_pan("PLMNO4567K")

        # Worker and NBFC read endpoints never leak full PAN, ciphertext, or HMAC hashes
        for cli, ep in (
            (w1, "/api/auth/session"),
            (w1, "/api/worker-profile"),
            (w1, "/api/worker-loans"),
            (nbfc, "/api/nbfc/workers"),
            (nbfc, "/api/nbfc/applications"),
            (nbfc, f"/api/nbfc/application?id={app_id}"),
        ):
            st, body = cli.req("GET", ep)
            assert st == 200
            dumped = json.dumps(body)
            for forbidden in ("PLMNO4567K", "ABCDE1234F", "BKLPQ5678R", "CMNPR9182S", "enc:aes256gcm:", key_a, hmac_k):
                assert forbidden not in dumped, f"Sensitive value leaked in {ep}!"

        # Audit logs never contain full PANs or ciphertext envelopes
        c = sqlite3.connect(tmp_db)
        audits = json.dumps(c.execute("SELECT action, detail FROM audit_logs").fetchall())
        c.close()
        for forbidden in ("PLMNO4567K", "ABCDE1234F", "enc:aes256gcm:"):
            assert forbidden not in audits

        print("ALL C4 PAN ENCRYPTION & PRIVACY TESTS PASSED!")
    finally:
        for k, v in orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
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

