"""End-to-end Sandbox tests for PayU UPI Autopay integration (offline HTTP mock PayU + real SHA-512)."""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, timedelta
from http.cookiejar import CookieJar
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
_PY_DEPS = ROOT / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import otp_service
import payment_provider
import security_utils
import server
import smartrepay_migrations
import test_helpers

TEST_PAYU_KEY = "sbx_test_key_2026"
TEST_PAYU_SALT = "sbx_test_salt_998877"
LIVE_PAYU_KEY = "live_key_prod_distinct"
LIVE_PAYU_SALT = "live_salt_prod_distinct"


def _compute_reverse_hash(params: dict, salt: str) -> str:
    seq = "|".join(
        [
            salt,
            str(params.get("status") or ""),
            "",
            "",
            "",
            "",
            "",
            str(params.get("udf5") or ""),
            str(params.get("udf4") or ""),
            str(params.get("udf3") or ""),
            str(params.get("udf2") or ""),
            str(params.get("udf1") or ""),
            str(params.get("email") or ""),
            str(params.get("firstname") or ""),
            str(params.get("productinfo") or ""),
            str(params.get("amount") or ""),
            str(params.get("txnid") or ""),
            str(params.get("key") or ""),
        ]
    )
    return hashlib.sha512(seq.encode("utf-8")).hexdigest().lower()


def _compute_mandate_wh_hash(params: dict, salt: str) -> str:
    seq = "|".join(
        [
            str(params.get("status") or ""),
            str(params.get("action") or ""),
            str(params.get("authpayuid") or ""),
            str(params.get("dateTime") or ""),
            str(params.get("amount") or ""),
            str(params.get("endDate") or ""),
            salt,
        ]
    )
    return hashlib.sha512(seq.encode("utf-8")).hexdigest().lower()


class MockPayUState:
    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.mandate_status = "ACTIVE"
        self.settlement_utr = "UTR2026PAYUTEST8841"
        self.last_debit_txnid = None
        self.last_debit_mihpayid = "4039937155990012"
        self.last_debit_amount = "0.00"
        self.fail_next_pdn = False
        self.fail_next_debit = False


MOCK_PAYU = MockPayUState()


class MockPayUHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", "replace")
        form = {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}
        cmd = form.get("command", "")
        var1 = form.get("var1", "")
        key = form.get("key", "")
        expected_hash = payment_provider.compute_postservice_hash(
            key=TEST_PAYU_KEY, command=cmd, var1=var1, salt=TEST_PAYU_SALT
        )
        if key != TEST_PAYU_KEY or not hmac.compare_digest(form.get("hash", ""), expected_hash):
            self.send_response(401)
            self.end_headers()
            self.wfile.write(json.dumps({"status": 0, "msg": "Invalid hash"}).encode("utf-8"))
            return

        MOCK_PAYU.calls.append({"command": cmd, "var1": var1})
        parsed_var1 = json.loads(var1) if var1.lstrip().startswith("{") else var1
        if cmd == "pre_debit_SI":
            if MOCK_PAYU.fail_next_pdn:
                MOCK_PAYU.fail_next_pdn = False
                resp = {"status": 0, "msg": "Simulated transient PayU PDN gateway error"}
            else:
                resp = {
                    "status": 1,
                    "msg": "Pre-debit notification accepted",
                    "requestId": parsed_var1.get("requestId"),
                    "mandateSeqNo": parsed_var1.get("mandateSeqNo"),
                }
        elif cmd == "upi_mandate_status":
            resp = {"status": 1, "mandateStatus": MOCK_PAYU.mandate_status, "authPayuId": parsed_var1.get("authPayuId")}
        elif cmd == "upi_mandate_revoke":
            MOCK_PAYU.mandate_status = "REVOKED"
            resp = {"status": 1, "msg": "Mandate revoked successfully"}
        elif cmd == "si_transaction":
            if MOCK_PAYU.fail_next_debit:
                MOCK_PAYU.fail_next_debit = False
                resp = {"status": "failure", "msg": "Simulated transient debit failure", "txnid": parsed_var1.get("txnid")}
            else:
                MOCK_PAYU.last_debit_txnid = parsed_var1.get("txnid")
                MOCK_PAYU.last_debit_amount = parsed_var1.get("amount")
                resp = {
                    "status": "success",
                    "mihpayid": MOCK_PAYU.last_debit_mihpayid,
                    "txnid": parsed_var1.get("txnid"),
                    "amount": parsed_var1.get("amount"),
                }
        elif cmd == "verify_si_payment":
            resp = {"status": 1, "transaction_details": {var1: {"status": "success", "mihpayid": MOCK_PAYU.last_debit_mihpayid}}}
        elif cmd == "get_settlement_details":
            resp = {
                "status": 1,
                "Txn_details": [
                    {
                        "mihpayid": MOCK_PAYU.last_debit_mihpayid,
                        "txnid": MOCK_PAYU.last_debit_txnid,
                        "utr": MOCK_PAYU.settlement_utr,
                        "settledAmount": MOCK_PAYU.last_debit_amount,
                        "settlementCompletedDate": date.today().isoformat(),
                        "status": "SETTLED",
                    }
                ],
            }
        else:
            resp = {"status": 0, "msg": f"Unknown command {cmd}"}

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(resp).encode("utf-8"))


class Client:
    def __init__(self, port: int):
        self.base = f"http://127.0.0.1:{port}"
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(CookieJar()),
        )
        self.csrf: str | None = None

    def req(self, method: str, path: str, body: dict | None = None, headers_extra: dict | None = None) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        data = None
        if self.csrf and method == "POST":
            headers["X-CSRF-Token"] = self.csrf
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if headers_extra:
            headers.update(headers_extra)
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", "replace")
            return err.code, json.loads(raw)

    def post_form(self, path: str, fields: dict) -> tuple[int, dict]:
        data = urllib.parse.urlencode(fields).encode("utf-8")
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            method="POST",
        )
        try:
            with self.opener.open(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8", "replace"))


def run_tests() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_payu_sbx_"))
    tmp_db = tmp_dir / "smartrepay_payu.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)

    # Ensure PAN keys are configured and DB migrated to v009
    security_utils.verify_pan_keys_configured()
    smartrepay_migrations.run_migrations(tmp_db)

    payu_mock_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockPayUHandler)
    payu_port = payu_mock_srv.server_address[1]
    threading.Thread(target=payu_mock_srv.serve_forever, daemon=True).start()

    orig_env = dict(os.environ)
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
    app_port = app_srv.server_address[1]
    threading.Thread(target=app_srv.serve_forever, daemon=True).start()

    try:
        # 1. Strict SANDBOX vs LIVE mode checks
        for k in ("PAYU_SANDBOX_MERCHANT_KEY", "PAYU_SANDBOX_MERCHANT_SALT", "PAYU_MERCHANT_KEY", "PAYU_MERCHANT_SALT", "PAYU_KEY", "PAYU_SALT", "SMARTREPAY_LIVE_PAYMENTS_ENABLED"):
            os.environ.pop(k, None)
        os.environ["SMARTREPAY_PAYMENT_MODE"] = "SANDBOX"
        rdy = payment_provider.get_provider_readiness()
        assert rdy["mode"] == "SANDBOX" and rdy["ready"] is False and rdy["live_enabled"] is False

        os.environ["SMARTREPAY_PAYMENT_MODE"] = "LIVE"
        try:
            payment_provider.load_payu_config()
            raise AssertionError("LIVE mode without SMARTREPAY_LIVE_PAYMENTS_ENABLED must fail closed")
        except payment_provider.PaymentConfigurationError:
            pass

        os.environ["SMARTREPAY_LIVE_PAYMENTS_ENABLED"] = "true"
        os.environ["PAYU_SANDBOX_MERCHANT_KEY"] = TEST_PAYU_KEY
        os.environ["PAYU_SANDBOX_MERCHANT_SALT"] = TEST_PAYU_SALT
        os.environ["PAYU_LIVE_MERCHANT_KEY"] = TEST_PAYU_KEY
        os.environ["PAYU_LIVE_MERCHANT_SALT"] = LIVE_PAYU_SALT
        try:
            payment_provider.load_payu_config()
            raise AssertionError("LIVE mode must reject reusing sandbox key")
        except payment_provider.PaymentConfigurationError:
            pass

        # Lock test run back into SANDBOX pointed at mock PayU HTTP server
        os.environ["SMARTREPAY_PAYMENT_MODE"] = "SANDBOX"
        os.environ.pop("SMARTREPAY_LIVE_PAYMENTS_ENABLED", None)
        os.environ["PAYU_SANDBOX_POSTSERVICE_URL"] = f"http://127.0.0.1:{payu_port}/merchant/postservice.php?form=2"

        # Fallback phone-number cleanup & email generation test (Issue 3 fix check)
        fb_adapter = payment_provider.PayuUpiAutopayAdapter()
        fb_checkout = fb_adapter.build_mandate_checkout_payload(
            txnid="SRPFALLBACKTEST1",
            max_amount_inr=600.0,
            productinfo="SmartRepay Fallback Email Test",
            firstname="Priya Sharma",
            email="",
            phone="+91-98765 43210",
            surl="http://127.0.0.1/cb",
            furl="http://127.0.0.1/cb",
            payment_start_date=date.today().isoformat(),
            payment_end_date=(date.today() + timedelta(days=90)).isoformat(),
        )
        assert fb_checkout["fields"]["phone"] == "9876543210", fb_checkout["fields"]
        assert fb_checkout["fields"]["email"] == "worker.9876543210@smartrepay.demo", fb_checkout["fields"]

        # 2. Authenticate Officer & Register/Verify Fresh Worker (Priya Sharma, Swiggy)
        nbfc = Client(app_port)
        st, d = nbfc.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "Password@123"})
        assert st == 200 and d["success"], d
        nbfc.csrf = d["csrf_token"]

        worker = Client(app_port)
        phone = "9876501122"
        st, reg_d = worker.req("POST", "/api/worker-register", {"full_name": "Priya Sharma", "phone": phone, "password": "WorkerPass#2026", "platform": "Swiggy", "partner_id": "SWG-BLR-10293"})
        assert st == 201, reg_d
        st, d = worker.req("POST", "/api/worker-login", {"phone": phone, "password": "WorkerPass#2026"})
        assert st == 200
        worker.csrf = d["csrf_token"]

        st, d = worker.req("POST", "/api/worker/send-verification-otp", {"phone": phone})
        assert st == 200
        st, _ = worker.req("POST", "/api/worker/verify-otp", {"otp": otp_service.get_test_otp(purpose="verify", phone=phone, user_id=reg_d["user_id"])})
        assert st == 200
        st, d = worker.req("POST", "/api/verify-worker-company", {"platform": "Swiggy", "partner_id": "SWG-BLR-10293", "pan": "CMNPR9182S", "consent_given": True})
        assert st == 200 and d["success"] and d.get("company_verified") and d.get("pan_verified"), d

        # Apply & Approve Loan
        _stmt_id, _bank_id = test_helpers.prepare_worker_for_apply(worker)
        st, d = worker.req("POST", "/api/apply-loan", {"reason": "Two-wheeler tyre & phone kit", "amount": 2000, "duration_months": 3, "monthly_gross_income_inr": 20000, "monthly_fuel_cost_inr": 3000, "monthly_emi_burden_inr": 500})
        assert st == 201, d
        app_id = d["application_id"]

        test_helpers.verify_worker_docs_and_bank_for_approval(nbfc, app_id=app_id, statement_id=_stmt_id, bank_account_id=_bank_id)
        st, _ = nbfc.req("POST", "/api/nbfc/decision", {"application_id": app_id, "decision": "APPROVED", "approved_amount": 2000, "tenure_months": 3, "collection_rate_pct": 12.0, "max_collection_amount": 600.0, "note": "Sanctioned for UPI Autopay Sandbox test"})
        assert st == 200

        # 3. Verify Autopay rejects PIN fields & requires separate loan accept + consent
        st, err_d = worker.req("POST", "/api/worker/autopay-initiate", {"loan_application_id": app_id, "autopay_consent_accepted": True, "upi_pin": "1234"})
        assert st == 400, err_d

        st, err_d = worker.req("POST", "/api/worker/autopay-initiate", {"loan_application_id": app_id, "autopay_consent_accepted": True})
        assert st == 400 and "accept loan terms" in err_d["message"].lower(), err_d

        st, _ = worker.req("POST", "/api/worker/loan-accept", {"application_id": app_id, "terms_accepted": True})
        assert st == 200

        st, err_d = worker.req("POST", "/api/worker/autopay-initiate", {"loan_application_id": app_id, "autopay_consent_accepted": False})
        assert st == 400, err_d

        # Ensure DEMO suffix link stamps DEMO_LOCAL and cannot be debited via PayU
        st, _ = worker.req("POST", "/api/worker/mandate-authorize", {"application_id": app_id, "bank_name": "HDFC Bank", "account_last4": "7788"})
        assert st == 200
        st, err_pdn = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id})
        assert st == 400 and "payu" in err_pdn["message"].lower(), err_pdn

        # 4. Initiate PayU SANDBOX mandate redirect & verify signed v7 hash (no salt in response)
        st, init_res = worker.req("POST", "/api/worker/autopay-initiate", {"loan_application_id": app_id, "autopay_consent_accepted": True, "vpa_hint": "priya999@payu"})
        assert st == 200 and init_res["mode"] == "SANDBOX", init_res
        fields = init_res["fields"]
        assert "salt" not in json.dumps(init_res).lower()
        assert json.loads(fields["si_details"])["billingRule"] == "MAX"
        assert json.loads(fields["si_details"])["billingCycle"] == "WEEKLY"
        exp_si_hash = payment_provider.compute_si_registration_hash(
            key=fields["key"], txnid=fields["txnid"], amount=fields["amount"], productinfo=fields["productinfo"],
            firstname=fields["firstname"], email=fields["email"], si_details_json=fields["si_details"],
            salt=TEST_PAYU_SALT, udf1=fields["udf1"], udf2=fields["udf2"], udf3=fields["udf3"], udf4=fields["udf4"], udf5=fields["udf5"],
        )
        assert fields["hash"] == exp_si_hash

        # 5. Tampered callback must fail closed
        bad_cb = {
            "key": fields["key"], "txnid": fields["txnid"], "amount": fields["amount"],
            "productinfo": fields["productinfo"], "firstname": fields["firstname"], "email": fields["email"],
            "udf1": fields["udf1"], "udf2": fields["udf2"], "udf3": fields["udf3"], "udf4": fields["udf4"], "udf5": fields["udf5"],
            "status": "success", "mihpayid": "AUTH_999111222", "hash": "0" * 128,
        }
        st, cb_bad = worker.post_form("/api/payments/payu/callback", bad_cb)
        assert st == 400 and cb_bad["signature_valid"] is False

        # Valid signed callback activates mandate
        good_cb = dict(bad_cb)
        good_cb["vpa"] = "9999999999@payu"
        good_cb["hash"] = _compute_reverse_hash(good_cb, TEST_PAYU_SALT)
        st, cb_ok = worker.post_form("/api/payments/payu/callback", good_cb)
        assert st == 200 and cb_ok["signature_valid"] is True and cb_ok["mandate_status"] == "ACTIVE", cb_ok

        # 6. Verify payout bank account & NBFC disburses loan -> remaining_balance = 4000
        st, b_res = worker.req("POST", "/api/worker/bank-account", {
            "account_holder_name": "Priya Worker",
            "bank_name": "HDFC Bank",
            "ifsc_code": "HDFC0001234",
            "account_number": "123456787788",
            "confirm_account_number": "123456787788",
            "account_type": "SAVINGS",
        })
        assert st in (200, 201), b_res
        st, _ = nbfc.req("POST", "/api/nbfc/verify-bank-account", {"bank_account_id": b_res["bank_account"]["id"], "decision": "VERIFIED"})
        assert st == 200
        st, _ = nbfc.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 200

        # 7. Hardship zero-earnings week triggers HARDSHIP_DEFER (₹0) -> send-pdn skips PayU completely!
        conn = sqlite3.connect(tmp_db)
        conn.row_factory = sqlite3.Row
        w_id = conn.execute("SELECT id FROM users WHERE phone=?", (phone,)).fetchone()["id"]
        import adaptive_repayment_engine
        conn.execute("BEGIN IMMEDIATE")
        adaptive_repayment_engine.ingest_earnings_and_recalculate(
            conn, user_id=w_id,
            raw_payload={"platform": "Swiggy", "period_type": "WEEKLY", "activity_date": date.today().isoformat(), "net_earnings": 0, "completed_jobs": 0, "active_days": 0, "inactive_days": 7, "zero_activity_days": 7, "payout_status": "PAID", "consent_verified": True},
            trusted_source="UPLOADED_PDF_NBFC_VERIFIED", trusted_verification_status="VERIFIED_PDF",
            actor_user_id=w_id, actor_role="NBFC_OFFICER", nbfc_institution_id=1,
        )
        conn.commit()
        conn.close()

        calls_before_defer = len(MOCK_PAYU.calls)
        st, def_res = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id})
        assert st == 200 and def_res["deferred"] is True
        assert len(MOCK_PAYU.calls) == calls_before_defer  # Zero PayU API calls during hardship!

        # 8. Positive verified earnings week (₹4000 -> 12% = ₹480 within ₹600 cap) -> PDN -> Execute Debit -> Settlement Sync
        conn = sqlite3.connect(tmp_db)
        conn.execute("BEGIN IMMEDIATE")
        next_wk = (date.today() + timedelta(days=7)).isoformat()
        adaptive_repayment_engine.ingest_earnings_and_recalculate(
            conn, user_id=w_id,
            raw_payload={"platform": "Swiggy", "period_type": "WEEKLY", "activity_date": next_wk, "net_earnings": 4000, "completed_jobs": 52, "active_days": 6, "inactive_days": 1, "zero_activity_days": 0, "payout_status": "PAID", "consent_verified": True},
            trusted_source="UPLOADED_PDF_NBFC_VERIFIED", trusted_verification_status="VERIFIED_PDF",
            actor_user_id=w_id, actor_role="NBFC_OFFICER", nbfc_institution_id=1,
        )
        conn.commit()
        conn.close()

        # Test MANDATE_PAUSE webhook pauses mandate and blocks PDN, then MANDATE_UNPAUSE restores it
        pause_wh = {
            "status": "pause", "action": "MANDATE_PAUSE", "authpayuid": "AUTH_999111222",
            "dateTime": "2026-12-03 20:45:00", "amount": "600.00", "endDate": "2027-04-01 00:00:00", "key": TEST_PAYU_KEY,
        }
        pause_wh["hash"] = _compute_mandate_wh_hash(pause_wh, TEST_PAYU_SALT)
        st, p_res = worker.post_form("/api/payments/payu/webhook", pause_wh)
        assert st == 200 and p_res["mandate_status"] == "PAUSED", p_res
        # Replay exact webhook -> deduplicated
        st, p_rep = worker.post_form("/api/payments/payu/webhook", pause_wh)
        assert st == 200 and p_rep.get("duplicate") is True

        week2_cycle = (date.today() + timedelta(days=14)).isoformat()
        st, err_paused = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id, "debit_date": week2_cycle})
        assert st == 400 and "PAUSED" in err_paused["message"], err_paused

        unpause_wh = dict(pause_wh, status="active", action="MANDATE_UNPAUSE", dateTime="2026-12-03 20:46:00")
        unpause_wh["hash"] = _compute_mandate_wh_hash(unpause_wh, TEST_PAYU_SALT)
        st, up_res = worker.post_form("/api/payments/payu/webhook", unpause_wh)
        assert st == 200 and up_res["mandate_status"] == "ACTIVE", up_res

        # Weekly PDN early date (< 48h, i.e., tomorrow = 24h) MUST be rejected server-side
        too_early_24h = (date.today() + timedelta(days=1)).isoformat()
        st, err_early_pdn = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id, "debit_date": too_early_24h})
        assert st == 400 and "48 hours" in err_early_pdn["message"], err_early_pdn

        # PDN retry scenario: transient PDN failure preserves sequence=2 & invoiceDisplayNumber, then retry reuses exact same sequence & invoice
        MOCK_PAYU.fail_next_pdn = True
        st, pdn_fail = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id, "debit_date": week2_cycle})
        assert st == 400 and pdn_fail["collection_request"]["pdn_status"] == "PDN_FAILED", pdn_fail
        seq2 = pdn_fail["collection_request"]["mandate_seq_no"]
        inv2 = pdn_fail["collection_request"]["invoice_display_number"]
        assert seq2 == 2 and inv2.endswith("-S2"), pdn_fail

        st, pdn_res = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id, "debit_date": week2_cycle})
        assert st == 200 and pdn_res["retry"] is True and pdn_res["collection_request"]["pdn_status"] == "PDN_SENT", pdn_res
        assert pdn_res["collection_request"]["mandate_seq_no"] == 2
        assert pdn_res["collection_request"]["invoice_display_number"] == inv2
        assert float(pdn_res["collection_request"]["requested_amount"]) == 480.0
        col_req_id = pdn_res["collection_request"]["id"]

        # Verify PayU pre_debit_SI payload actually received mandateSeqNo=2 and matching invoiceDisplayNumber
        pdn_calls = [json.loads(c["var1"]) for c in MOCK_PAYU.calls if c["command"] == "pre_debit_SI"]
        assert len(pdn_calls) >= 2 and pdn_calls[-1]["mandateSeqNo"] == 2 and pdn_calls[-1]["invoiceDisplayNumber"] == inv2
        assert pdn_calls[-2]["mandateSeqNo"] == 2 and pdn_calls[-2]["invoiceDisplayNumber"] == inv2

        # Duplicate send-pdn on already PDN_SENT cycle returns idempotently without new PayU call
        calls_before_dup_pdn = len(MOCK_PAYU.calls)
        st, dup_pdn = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id, "debit_date": week2_cycle})
        assert st == 200 and dup_pdn.get("duplicate") is True
        assert len(MOCK_PAYU.calls) == calls_before_dup_pdn

        # Without sandbox wait override, future debitDate is blocked by 48h rule
        st, err_48h = nbfc.req("POST", "/api/repayment/autopay/execute-debit", {"collection_request_id": col_req_id, "override_sandbox_wait": False})
        assert st == 400 and "48h" in err_48h["message"], err_48h

        # Also test 48h timestamp delta enforcement when pdn_scheduled_debit_date == today but pdn_sent_at is only 25h old
        conn = sqlite3.connect(tmp_db)
        conn.execute(
            "UPDATE repayment_collection_requests SET pdn_scheduled_debit_date=?, pdn_sent_at=datetime('now','-25 hours') WHERE id=?",
            (date.today().isoformat(), col_req_id),
        )
        conn.commit()
        conn.close()
        st, err_ts_48h = nbfc.req("POST", "/api/repayment/autopay/execute-debit", {"collection_request_id": col_req_id, "override_sandbox_wait": False})
        assert st == 400 and "48h" in err_ts_48h["message"], err_ts_48h

        # Restore scheduled date and simulate one transient debit failure -> retry reuses exact mandateSeqNo=2 & invoiceDisplayNumber with R2 attempt txnid
        conn = sqlite3.connect(tmp_db)
        conn.execute("UPDATE repayment_collection_requests SET pdn_scheduled_debit_date=? WHERE id=?", (week2_cycle, col_req_id))
        conn.commit()
        conn.close()

        MOCK_PAYU.fail_next_debit = True
        st, deb_fail = nbfc.req("POST", "/api/repayment/autopay/execute-debit", {"collection_request_id": col_req_id, "override_sandbox_wait": True})
        assert st == 200 and deb_fail["transaction"]["status"] == "FAILED", deb_fail
        assert deb_fail["mandate_seq_no"] == 2 and deb_fail["invoice_display_number"] == inv2

        st, deb_res = nbfc.req("POST", "/api/repayment/autopay/execute-debit", {"collection_request_id": col_req_id, "override_sandbox_wait": True})
        assert st == 200 and deb_res["transaction"]["status"] == "CAPTURED", deb_res
        assert deb_res["mandate_seq_no"] == 2 and deb_res["invoice_display_number"] == inv2 and deb_res["attempt_no"] == 2
        assert deb_res["transaction"]["settlement_status"] == "PENDING_SETTLEMENT"
        assert float(deb_res["amount_repaid"]) == 480.0
        assert float(deb_res["remaining_balance"]) == 1520.0

        # Verify PayU si_transaction payload received exact mandateSeqNo=2 and matching invoiceDisplayNumber on both failure and retry
        si_calls = [json.loads(c["var1"]) for c in MOCK_PAYU.calls if c["command"] == "si_transaction"]
        assert len(si_calls) >= 2
        assert si_calls[-2]["mandateSeqNo"] == 2 and si_calls[-2]["invoiceDisplayNumber"] == inv2
        assert si_calls[-1]["mandateSeqNo"] == 2 and si_calls[-1]["invoiceDisplayNumber"] == inv2
        assert si_calls[-1]["txnid"] != si_calls[-2]["txnid"]

        # Duplicate execute-debit is idempotent
        calls_before_dup_deb = len(MOCK_PAYU.calls)
        st, dup_res = nbfc.req("POST", "/api/repayment/autopay/execute-debit", {"collection_request_id": col_req_id, "override_sandbox_wait": True})
        assert st == 200 and dup_res.get("duplicate") is True
        assert len(MOCK_PAYU.calls) == calls_before_dup_deb

        # Subsequent cycle (Week 3) increments mandateSeqNo to 3 and matches PDN & debit invoiceDisplayNumber, plus late/expired debit guard
        week3_cycle = (date.today() + timedelta(days=21)).isoformat()
        st, pdn3 = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id, "debit_date": week3_cycle})
        assert st == 200 and pdn3["collection_request"]["mandate_seq_no"] == 3, pdn3
        inv3 = pdn3["collection_request"]["invoice_display_number"]
        assert inv3.endswith("-S3")
        col3_id = pdn3["collection_request"]["id"]

        st, deb3 = nbfc.req("POST", "/api/repayment/autopay/execute-debit", {"collection_request_id": col3_id, "override_sandbox_wait": True})
        assert st == 200 and deb3["mandate_seq_no"] == 3 and deb3["invoice_display_number"] == inv3
        si_last = json.loads([c["var1"] for c in MOCK_PAYU.calls if c["command"] == "si_transaction"][-1])
        pdn_last = json.loads([c["var1"] for c in MOCK_PAYU.calls if c["command"] == "pre_debit_SI"][-1])
        assert si_last["mandateSeqNo"] == 3 and pdn_last["mandateSeqNo"] == 3 and si_last["invoiceDisplayNumber"] == pdn_last["invoiceDisplayNumber"] == inv3

        # Stale / late PDN (>7 days past scheduled date) is blocked and marked EXPIRED
        week4_cycle = (date.today() + timedelta(days=28)).isoformat()
        st, pdn4 = nbfc.req("POST", "/api/repayment/autopay/send-pdn", {"loan_application_id": app_id, "debit_date": week4_cycle})
        assert st == 200 and pdn4["collection_request"]["mandate_seq_no"] == 4
        col4_id = pdn4["collection_request"]["id"]
        conn = sqlite3.connect(tmp_db)
        conn.execute("UPDATE repayment_collection_requests SET pdn_scheduled_debit_date=? WHERE id=?", ((date.today() - timedelta(days=8)).isoformat(), col4_id))
        conn.commit()
        conn.close()
        st, err_late = nbfc.req("POST", "/api/repayment/autopay/execute-debit", {"collection_request_id": col4_id, "override_sandbox_wait": True})
        assert st == 400 and "expired" in err_late["message"].lower(), err_late

        # Sync settlements reconciles UTR -> SETTLED
        st, set_res = nbfc.req("POST", "/api/nbfc/repayment/sync-settlements", {"date_from": date.today().isoformat(), "date_to": date.today().isoformat()})
        assert st == 200 and set_res["updated_count"] == 1, set_res
        assert set_res["matched"][0]["settlement_reference"] == MOCK_PAYU.settlement_utr
        assert set_res["matched"][0]["settlement_status"] == "SETTLED"

        # 9. Permanent Revoke blocks future debits
        st, rev_res = worker.req("POST", "/api/worker/mandate-revoke", {"loan_application_id": app_id, "confirm_permanent_revoke": True})
        assert st == 200 and rev_res["mandate_status"] == "REVOKED", rev_res

        # Verify zero leaked salts or plaintext PANs across audit/consent/webhook tables
        c_chk = sqlite3.connect(tmp_db)
        dump = "\n".join(str(r) for r in c_chk.execute("SELECT detail FROM audit_logs").fetchall())
        dump += "\n".join(str(r) for r in c_chk.execute("SELECT raw_payload_json FROM provider_webhook_events").fetchall())
        c_chk.close()
        assert TEST_PAYU_SALT not in dump and TEST_PAYU_KEY not in dump and "CMNPR9182S" not in dump

        print("ALL PAYU UPI AUTOPAY SANDBOX TESTS PASSED!")
    finally:
        app_srv.shutdown()
        payu_mock_srv.shutdown()
        server.DB_PATH = orig_db
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        os.environ.clear()
        os.environ.update(orig_env)
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()
