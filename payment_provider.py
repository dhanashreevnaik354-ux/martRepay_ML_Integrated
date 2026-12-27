"""PayU UPI Autopay (Subscriptions / Standing Instructions) provider adapter for SmartRepay.

Implements strict SANDBOX vs LIVE isolation:
- SANDBOX (default): uses official PayU test endpoints (`test.payu.in`, `apitest.payu.in`)
  with test merchant credentials from protected secret files (`PAYU_SANDBOX_MERCHANT_KEY_FILE`,
  `PAYU_SANDBOX_MERCHANT_SALT_FILE`, `PAYU_SANDBOX_AUTH_TOKEN_FILE`) or direct environment
  variables (`PAYU_SANDBOX_MERCHANT_KEY`, `PAYU_SANDBOX_MERCHANT_SALT`,
  `PAYU_SANDBOX_AUTH_TOKEN`). Optional test URL overrides are accepted ONLY in SANDBOX
  mode for local test harnesses.
- LIVE: explicitly disabled unless BOTH `SMARTREPAY_PAYMENT_MODE=LIVE` AND
  `SMARTREPAY_LIVE_PAYMENTS_ENABLED=true` AND distinct production PayU credentials exist.
- Never collects, prompts for, or stores UPI PINs, banking passwords, or OTPs.
- Never fabricates fake provider success responses when PayU credentials are missing.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

PROVIDER_NAME = "PAYU_UPI_AUTOPAY"
SIMULATOR_PROVIDER_NAME = "LOCAL_PAYMENT_SIMULATOR"
SIMULATOR_MODE = "SIMULATED"
MAX_STANDARD_UPI_AUTOPAY_INR = 15000.0
DEFAULT_SANDBOX_PAYMENT_URL = "https://test.payu.in/_payment"
DEFAULT_SANDBOX_POSTSERVICE_URL = "https://test.payu.in/merchant/postservice.php?form=2"
DEFAULT_SANDBOX_SETTLEMENT_URL = "https://apitest.payu.in/settlement/range"

LIVE_PAYMENT_URL = "https://secure.payu.in/_payment"
LIVE_POSTSERVICE_URL = "https://info.payu.in/merchant/postservice.php?form=2"
LIVE_SETTLEMENT_URL = "https://info.payu.in/settlement/range"


class PaymentProviderError(Exception):
    """Base error for payment provider operations."""


class PaymentConfigurationError(PaymentProviderError):
    """Raised when provider mode or credentials are missing/misconfigured."""


class PaymentSignatureError(PaymentProviderError):
    """Raised when callback or webhook cryptographic verification fails."""


class PaymentValidationError(PaymentProviderError, ValueError):
    """Raised when mandate or payment amounts violate policy or NPCI limits."""


@dataclass(frozen=True)
class PayUConfig:
    mode: str
    merchant_key: str
    merchant_salt: str
    payment_url: str
    postservice_url: str
    settlement_url: str
    auth_token: str | None = None
    live_enabled: bool = False


def get_payment_mode() -> str:
    mode = str(os.getenv("SMARTREPAY_PAYMENT_MODE", "SANDBOX")).strip().upper()
    if mode not in ("SANDBOX", "LIVE"):
        raise PaymentConfigurationError(f"Unsupported SMARTREPAY_PAYMENT_MODE '{mode}'. Expected SANDBOX or LIVE.")
    return mode


MAX_SECRET_FILE_BYTES = 4096


def _read_secret_file(file_env_var: str, *, allow_internal_spaces: bool = False) -> str:
    """Safely read and validate a single-line secret from a file configured in `file_env_var`.

    Never includes secret contents in exceptions or logs.
    """
    raw_path = os.getenv(file_env_var, "").strip()
    if not raw_path:
        return ""
    p = Path(raw_path)
    try:
        if not p.exists() or not p.is_file():
            raise PaymentConfigurationError(
                f"Secret file configured in {file_env_var} is missing or is not a regular file."
            )
        size = p.stat().st_size
        if size <= 0:
            raise PaymentConfigurationError(f"Secret file configured in {file_env_var} is empty.")
        if size > MAX_SECRET_FILE_BYTES:
            raise PaymentConfigurationError(
                f"Secret file configured in {file_env_var} exceeds maximum allowed size."
            )
        content = p.read_text(encoding="utf-8")
    except PaymentConfigurationError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise PaymentConfigurationError(
            f"Secret file configured in {file_env_var} is unreadable or invalid UTF-8."
        ) from exc

    cleaned = content.strip()
    if not cleaned:
        raise PaymentConfigurationError(f"Secret file configured in {file_env_var} is empty.")
    if "\n" in cleaned or "\r" in cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise PaymentConfigurationError(
            f"Secret file configured in {file_env_var} is malformed (must be a single line without control characters)."
        )
    if not allow_internal_spaces and any(ch.isspace() for ch in cleaned):
        raise PaymentConfigurationError(
            f"Secret file configured in {file_env_var} is malformed (contains unexpected whitespace)."
        )
    return cleaned


def _resolve_sandbox_secret(
    file_env_var: str,
    direct_env_vars: tuple[str, ...],
    *,
    allow_internal_spaces: bool = False,
) -> str:
    """Prefer protected secret-file value when configured; fall back to direct env vars."""
    if os.getenv(file_env_var, "").strip():
        return _read_secret_file(file_env_var, allow_internal_spaces=allow_internal_spaces)
    for var_name in direct_env_vars:
        val = os.getenv(var_name, "").strip()
        if val:
            return val
    return ""


def _load_sandbox_creds() -> tuple[str, str]:
    key = _resolve_sandbox_secret(
        "PAYU_SANDBOX_MERCHANT_KEY_FILE",
        ("PAYU_SANDBOX_MERCHANT_KEY", "PAYU_MERCHANT_KEY", "PAYU_KEY"),
    )
    salt = _resolve_sandbox_secret(
        "PAYU_SANDBOX_MERCHANT_SALT_FILE",
        ("PAYU_SANDBOX_MERCHANT_SALT", "PAYU_MERCHANT_SALT", "PAYU_SALT"),
    )
    return key, salt


def _load_sandbox_auth_token() -> str | None:
    token = _resolve_sandbox_secret(
        "PAYU_SANDBOX_AUTH_TOKEN_FILE",
        ("PAYU_SANDBOX_AUTH_TOKEN",),
        allow_internal_spaces=True,
    )
    return token or None


def _load_live_creds() -> tuple[str, str]:
    key = os.getenv("PAYU_LIVE_MERCHANT_KEY", "").strip()
    salt = os.getenv("PAYU_LIVE_MERCHANT_SALT", "").strip()
    return key, salt


def load_payu_config(*, require_credentials: bool = True) -> PayUConfig:
    mode = get_payment_mode()
    live_flag = os.getenv("SMARTREPAY_LIVE_PAYMENTS_ENABLED", "").strip().lower() == "true"

    if mode == "LIVE":
        if not live_flag:
            raise PaymentConfigurationError(
                "LIVE payments are strictly disabled. Complete PayU merchant KYC/onboarding and set SMARTREPAY_LIVE_PAYMENTS_ENABLED=true."
            )
        live_key, live_salt = _load_live_creds()
        try:
            sbx_key, sbx_salt = _load_sandbox_creds()
        except PaymentConfigurationError:
            sbx_key, sbx_salt = "", ""
        if require_credentials and (not live_key or not live_salt):
            raise PaymentConfigurationError(
                "LIVE PayU credentials missing: set PAYU_LIVE_MERCHANT_KEY and PAYU_LIVE_MERCHANT_SALT."
            )
        if live_key and sbx_key and live_key == sbx_key:
            raise PaymentConfigurationError("LIVE merchant key must be distinct from SANDBOX merchant key.")
        if live_salt and sbx_salt and live_salt == sbx_salt:
            raise PaymentConfigurationError("LIVE merchant salt must be distinct from SANDBOX merchant salt.")
        return PayUConfig(
            mode="LIVE",
            merchant_key=live_key,
            merchant_salt=live_salt,
            payment_url=LIVE_PAYMENT_URL,
            postservice_url=LIVE_POSTSERVICE_URL,
            settlement_url=LIVE_SETTLEMENT_URL,
            auth_token=os.getenv("PAYU_LIVE_AUTH_TOKEN", "").strip() or None,
            live_enabled=True,
        )

    sbx_key, sbx_salt = _load_sandbox_creds()
    if require_credentials and (not sbx_key or not sbx_salt):
        raise PaymentConfigurationError(
            "PayU Sandbox is currently unavailable because merchant test credentials have not been configured. Please use the Local Payment Simulator for this demonstration."
        )
    sbx_auth_token = _load_sandbox_auth_token()
    return PayUConfig(
        mode="SANDBOX",
        merchant_key=sbx_key,
        merchant_salt=sbx_salt,
        payment_url=os.getenv("PAYU_SANDBOX_PAYMENT_URL", DEFAULT_SANDBOX_PAYMENT_URL).strip() or DEFAULT_SANDBOX_PAYMENT_URL,
        postservice_url=os.getenv("PAYU_SANDBOX_POSTSERVICE_URL", DEFAULT_SANDBOX_POSTSERVICE_URL).strip() or DEFAULT_SANDBOX_POSTSERVICE_URL,
        settlement_url=os.getenv("PAYU_SANDBOX_SETTLEMENT_URL", DEFAULT_SANDBOX_SETTLEMENT_URL).strip() or DEFAULT_SANDBOX_SETTLEMENT_URL,
        auth_token=sbx_auth_token,
        live_enabled=False,
    )


def get_provider_readiness() -> dict[str, Any]:
    """Return safe, secret-free readiness diagnostics for worker and NBFC dashboards."""
    try:
        mode = get_payment_mode()
    except PaymentConfigurationError as exc:
        return {
            "provider_name": PROVIDER_NAME,
            "mode": "INVALID",
            "live_enabled": False,
            "sandbox_configured": False,
            "live_configured": False,
            "ready": False,
            "status_note": str(exc),
        }

    sbx_error: str | None = None
    try:
        sbx_key, sbx_salt = _load_sandbox_creds()
        _load_sandbox_auth_token()
    except PaymentConfigurationError as exc:
        sbx_key, sbx_salt = "", ""
        sbx_error = str(exc)

    live_key, live_salt = _load_live_creds()
    live_flag = os.getenv("SMARTREPAY_LIVE_PAYMENTS_ENABLED", "").strip().lower() == "true"

    sbx_ok = bool(not sbx_error and sbx_key and sbx_salt)
    live_ok = bool(live_flag and live_key and live_salt and live_key != sbx_key and live_salt != sbx_salt)

    if mode == "SANDBOX":
        ready = sbx_ok
        if sbx_ok:
            note = "PayU SANDBOX configured (test mode — no real money movement)."
        else:
            note = "PayU Sandbox is currently unavailable because merchant test credentials have not been configured. Please use the Local Payment Simulator for this demonstration."
    else:
        ready = live_ok
        note = (
            "PayU LIVE production mode enabled."
            if live_ok
            else "PayU Live mode is currently disabled. Please use the Local Payment Simulator for this demonstration."
        )

    return {
        "provider_name": PROVIDER_NAME,
        "mode": mode,
        "is_sandbox": mode == "SANDBOX",
        "live_enabled": live_ok,
        "sandbox_configured": sbx_ok,
        "live_configured": live_ok,
        "ready": ready,
        "simulator_provider": SIMULATOR_PROVIDER_NAME,
        "simulator_mode": SIMULATOR_MODE,
        "simulator_available": True,
        "active_workflow": (PROVIDER_NAME if ready else SIMULATOR_PROVIDER_NAME),
        "max_standard_upi_limit_inr": MAX_STANDARD_UPI_AUTOPAY_INR,
        "payment_url": (
            (os.getenv("PAYU_SANDBOX_PAYMENT_URL", DEFAULT_SANDBOX_PAYMENT_URL).strip() or DEFAULT_SANDBOX_PAYMENT_URL)
            if mode == "SANDBOX"
            else LIVE_PAYMENT_URL
        ),
        "status_note": note,
    }


def _open_url(req: urllib.request.Request, *, timeout: int):
    host = urllib.parse.urlparse(req.full_url).hostname or ""
    if host in ("127.0.0.1", "localhost", "::1"):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _sha512_hex(raw: str) -> str:
    return hashlib.sha512(raw.encode("utf-8")).hexdigest().lower()


def mask_vpa(vpa: str | None) -> str | None:
    """Mask UPI VPA handles cleanly for safe UI/audit storage."""
    val = str(vpa or "").strip()
    if not val or "@" not in val:
        return None
    user_part, handle = val.split("@", 1)
    if len(user_part) <= 3:
        masked_user = "*" * len(user_part)
    else:
        masked_user = f"{user_part[:2]}{'*' * max(2, len(user_part) - 4)}{user_part[-2:]}"
    return f"{masked_user}@{handle}"


def compute_si_registration_hash(
    *,
    key: str,
    txnid: str,
    amount: str,
    productinfo: str,
    firstname: str,
    email: str,
    si_details_json: str,
    salt: str,
    udf1: str = "",
    udf2: str = "",
    udf3: str = "",
    udf4: str = "",
    udf5: str = "",
) -> str:
    """Compute PayU api_version=7 SI registration SHA-512 hash.

    Formula:
      sha512(key|txnid|amount|productinfo|firstname|email|udf1|udf2|udf3|udf4|udf5||||||si_details|SALT)
    """
    seq = "|".join(
        [
            str(key),
            str(txnid),
            str(amount),
            str(productinfo),
            str(firstname),
            str(email),
            str(udf1),
            str(udf2),
            str(udf3),
            str(udf4),
            str(udf5),
            "",
            "",
            "",
            "",
            "",
            str(si_details_json),
            str(salt),
        ]
    )
    return _sha512_hex(seq)


def compute_postservice_hash(*, key: str, command: str, var1: str, salt: str) -> str:
    """Compute PayU S2S postservice SHA-512 hash: sha512(key|command|var1|salt)."""
    return _sha512_hex(f"{key}|{command}|{var1}|{salt}")


def verify_payment_response_hash(params: dict[str, Any], *, expected_key: str, salt: str) -> bool:
    """Verify PayU callback / webhook reverse SHA-512 signature."""
    received = str(params.get("hash") or "").strip().lower()
    if not received or not expected_key or not salt:
        return False
    posted_key = str(params.get("key") or "").strip()
    if posted_key and not hmac.compare_digest(posted_key, expected_key):
        return False

    status = str(params.get("status") or "")
    udf5 = str(params.get("udf5") or "")
    udf4 = str(params.get("udf4") or "")
    udf3 = str(params.get("udf3") or "")
    udf2 = str(params.get("udf2") or "")
    udf1 = str(params.get("udf1") or "")
    email = str(params.get("email") or "")
    firstname = str(params.get("firstname") or "")
    productinfo = str(params.get("productinfo") or "")
    amount = str(params.get("amount") or "")
    txnid = str(params.get("txnid") or "")
    key = posted_key or expected_key

    base_parts = [
        salt,
        status,
        "",
        "",
        "",
        "",
        "",
        udf5,
        udf4,
        udf3,
        udf2,
        udf1,
        email,
        firstname,
        productinfo,
        amount,
        txnid,
        key,
    ]
    addl = str(params.get("additionalCharges") or params.get("additional_charges") or "").strip()
    candidates = [_sha512_hex("|".join(base_parts))]
    if addl:
        candidates.append(_sha512_hex("|".join([addl] + base_parts)))

    return any(hmac.compare_digest(received, cand) for cand in candidates)


def verify_mandate_webhook_hash(params: dict[str, Any], *, expected_key: str, salt: str) -> bool:
    """Verify PayU issuer-bank UPI mandate webhook hash (MANDATE_PAUSE / UNPAUSE / REVOKE / MODIFY)."""
    received = str(params.get("hash") or "").strip().lower()
    if not received or not salt:
        return False
    posted_key = str(params.get("key") or "").strip()
    if posted_key and expected_key and not hmac.compare_digest(posted_key, expected_key):
        return False

    status = str(params.get("status") or "")
    action = str(params.get("action") or "")
    authpayuid = str(params.get("authpayuid") or params.get("authpayuId") or params.get("authPayuId") or "")
    date_time = str(params.get("dateTime") or "")
    amount = str(params.get("amount") or "")
    end_date = str(params.get("endDate") or "")

    # Formula 1 (PayU MANDATE_PAUSE / MANDATE_UNPAUSE / MANDATE_REVOKE doc sample):
    # sha512(status|action|authpayuid|dateTime|amount|endDate|salt)
    f1 = _sha512_hex("|".join([status, action, authpayuid, date_time, amount, end_date, salt]))

    # Formula 2 (PayU extended notification webhook):
    # sha512(status|authpayuId|notificationType|billingAmount|paymentStartDate|paymentEndDate|message|eventDate|key|udf1|udf2|udf3|udf4|udf5|salt)
    f2 = _sha512_hex(
        "|".join(
            [
                status,
                authpayuid,
                str(params.get("notificationType") or action),
                str(params.get("billingAmount") or amount),
                str(params.get("paymentStartDate") or ""),
                str(params.get("paymentEndDate") or end_date),
                str(params.get("message") or ""),
                str(params.get("eventDate") or date_time),
                posted_key or expected_key,
                str(params.get("udf1") or ""),
                str(params.get("udf2") or ""),
                str(params.get("udf3") or ""),
                str(params.get("udf4") or ""),
                str(params.get("udf5") or ""),
                salt,
            ]
        )
    )
    return hmac.compare_digest(received, f1) or hmac.compare_digest(received, f2)


class PayuUpiAutopayAdapter:
    """Backend adapter for PayU UPI Subscriptions / Standing Instructions."""

    def __init__(self, config: PayUConfig | None = None):
        self.config = config or load_payu_config(require_credentials=True)

    @staticmethod
    def validate_mandate_cap(max_amount_inr: float) -> float:
        amt = round(float(max_amount_inr or 0.0), 2)
        if amt <= 0:
            raise PaymentValidationError("Maximum mandate amount must be greater than ₹0.")
        if amt > MAX_STANDARD_UPI_AUTOPAY_INR:
            raise PaymentValidationError(
                f"Maximum per-cycle amount ₹{amt:,.2f} exceeds standard UPI Autopay ceiling of ₹{MAX_STANDARD_UPI_AUTOPAY_INR:,.0f}."
            )
        return amt

    def build_mandate_checkout_payload(
        self,
        *,
        txnid: str,
        max_amount_inr: float,
        setup_amount_inr: float = 1.0,
        productinfo: str,
        firstname: str,
        email: str,
        phone: str,
        surl: str,
        furl: str,
        payment_start_date: str,
        payment_end_date: str,
        udf1: str = "",
        udf2: str = "",
        udf3: str = "",
        udf4: str = "",
        udf5: str = "",
        billing_cycle: str = "WEEKLY",
        billing_interval: int = 1,
    ) -> dict[str, Any]:
        """Prepare signed PayU _payment form fields for UPI Autopay consent registration."""
        cap = self.validate_mandate_cap(max_amount_inr)
        setup_amt = round(max(1.0, float(setup_amount_inr)), 2)
        if setup_amt > cap:
            setup_amt = cap

        si_details_obj = {
            "billingAmount": f"{cap:.2f}",
            "billingCurrency": "INR",
            "billingCycle": str(billing_cycle or "WEEKLY").upper(),
            "billingInterval": int(billing_interval or 1),
            "billingRule": "MAX",
            "paymentStartDate": str(payment_start_date),
            "paymentEndDate": str(payment_end_date),
        }
        si_details_json = json.dumps(si_details_obj, separators=(",", ":"))
        amount_str = f"{setup_amt:.2f}"
        clean_first = re.sub(r"[^A-Za-z0-9 ._-]", "", str(firstname or "Borrower"))[:48] or "Borrower"
        clean_phone = re.sub(r"\D", "", str(phone or ""))[-10:] or "9999999999"
        clean_email = str(email or f"worker.{clean_phone}@smartrepay.demo")[:60]

        req_hash = compute_si_registration_hash(
            key=self.config.merchant_key,
            txnid=txnid,
            amount=amount_str,
            productinfo=productinfo,
            firstname=clean_first,
            email=clean_email,
            si_details_json=si_details_json,
            salt=self.config.merchant_salt,
            udf1=udf1,
            udf2=udf2,
            udf3=udf3,
            udf4=udf4,
            udf5=udf5,
        )

        fields = {
            "key": self.config.merchant_key,
            "txnid": txnid,
            "amount": amount_str,
            "productinfo": productinfo,
            "firstname": clean_first,
            "email": clean_email,
            "phone": clean_phone,
            "surl": surl,
            "furl": furl,
            "pg": "UPI",
            "api_version": "7",
            "si": "1",
            "si_details": si_details_json,
            "udf1": udf1,
            "udf2": udf2,
            "udf3": udf3,
            "udf4": udf4,
            "udf5": udf5,
            "hash": req_hash,
        }
        return {
            "provider_name": PROVIDER_NAME,
            "mode": self.config.mode,
            "action_url": self.config.payment_url,
            "txnid": txnid,
            "si_details": si_details_obj,
            "fields": fields,
        }

    def _postservice(self, command: str, var1: Any, timeout: int = 20) -> dict[str, Any]:
        """Execute a signed POST request to PayU postservice.php?form=2."""
        var1_str = var1 if isinstance(var1, str) else json.dumps(var1, separators=(",", ":"))
        req_hash = compute_postservice_hash(
            key=self.config.merchant_key,
            command=command,
            var1=var1_str,
            salt=self.config.merchant_salt,
        )
        form = urllib.parse.urlencode(
            {
                "key": self.config.merchant_key,
                "command": command,
                "var1": var1_str,
                "hash": req_hash,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.config.postservice_url,
            data=form,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with _open_url(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", "replace")[:400]
            raise PaymentProviderError(f"PayU {command} HTTP {exc.code}: {err_body}") from exc
        except urllib.error.URLError as exc:
            raise PaymentProviderError(f"PayU {command} network error: {exc.reason}") from exc

        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw_response": raw[:500]}
        if isinstance(parsed, dict):
            return parsed
        return {"result": parsed}

    def send_pre_debit_notification(
        self,
        *,
        auth_payu_id: str,
        request_id: str,
        amount_inr: float,
        debit_date: str,
        invoice_display_number: str,
        mandate_seq_no: int = 2,
    ) -> dict[str, Any]:
        amt = self.validate_mandate_cap(amount_inr)
        seq_no = int(mandate_seq_no)
        if seq_no < 2:
            raise PaymentValidationError("PayU UPI Autopay pre_debit_SI mandateSeqNo must be >= 2.")
        payload = {
            "authpayuid": str(auth_payu_id),
            "requestId": str(request_id),
            "amount": f"{amt:.2f}",
            "debitDate": str(debit_date),
            "invoiceDisplayNumber": str(invoice_display_number),
            "mandateSeqNo": seq_no,
        }
        return self._postservice("pre_debit_SI", payload)

    def check_mandate_status(self, *, auth_payu_id: str, request_id: str) -> dict[str, Any]:
        payload = {
            "authPayuId": str(auth_payu_id),
            "requestId": str(request_id),
        }
        return self._postservice("upi_mandate_status", payload)

    def execute_si_transaction(
        self,
        *,
        auth_payu_id: str,
        txnid: str,
        amount_inr: float,
        email: str,
        phone: str,
        productinfo: str,
        invoice_display_number: str | None = None,
        mandate_seq_no: int | None = None,
        udf1: str = "",
    ) -> dict[str, Any]:
        amt = self.validate_mandate_cap(amount_inr)
        clean_phone = re.sub(r"\D", "", str(phone or ""))[-10:] or "9999999999"
        payload: dict[str, Any] = {
            "authpayuid": str(auth_payu_id),
            "txnid": str(txnid),
            "amount": f"{amt:.2f}",
            "email": str(email or f"worker.{clean_phone}@smartrepay.demo"),
            "phone": clean_phone,
            "productinfo": str(productinfo),
            "udf1": str(udf1 or ""),
        }
        if invoice_display_number:
            payload["invoiceDisplayNumber"] = str(invoice_display_number)
        if mandate_seq_no is not None:
            seq_no = int(mandate_seq_no)
            if seq_no < 2:
                raise PaymentValidationError("PayU UPI Autopay si_transaction mandateSeqNo must be >= 2.")
            payload["mandateSeqNo"] = seq_no
        return self._postservice("si_transaction", payload)

    def verify_si_payment(self, *, txnid: str) -> dict[str, Any]:
        return self._postservice("verify_si_payment", str(txnid))

    def revoke_mandate(self, *, auth_payu_id: str, request_id: str) -> dict[str, Any]:
        payload = {
            "authPayuId": str(auth_payu_id),
            "requestId": str(request_id),
        }
        return self._postservice("upi_mandate_revoke", payload)

    def modify_mandate(
        self,
        *,
        auth_payu_id: str,
        request_id: str,
        max_amount_inr: float | None = None,
        end_date: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "authPayuId": str(auth_payu_id),
            "requestId": str(request_id),
        }
        if max_amount_inr is not None:
            payload["amount"] = self.validate_mandate_cap(max_amount_inr)
        if end_date:
            payload["endDate"] = str(end_date)
        return self._postservice("upi_mandate_modify", payload)

    def fetch_settlements(self, *, date_from: str, date_to: str | None = None, timeout: int = 20) -> dict[str, Any]:
        """Fetch settlement & UTR records via PayU REST /settlement/range (when token set) or postservice get_settlement_details."""
        target_from = str(date_from or date.today().isoformat())
        target_to = str(date_to or target_from)

        if self.config.auth_token:
            qs = urllib.parse.urlencode({"dateFrom": target_from, "dateTo": target_to, "pageSize": 100, "page": 1})
            url = f"{self.config.settlement_url}?{qs}"
            req = urllib.request.Request(
                url,
                headers={
                    "Authorization": self.config.auth_token,
                    "Date": datetime.utcnow().strftime("%a, %d %b %Y %H:%M:%S GMT"),
                    "Accept": "application/json",
                },
                method="GET",
            )
            try:
                with _open_url(req, timeout=timeout) as resp:
                    return json.loads(resp.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", "replace")[:400]
                raise PaymentProviderError(f"PayU settlement range HTTP {exc.code}: {err_body}") from exc
            except urllib.error.URLError as exc:
                raise PaymentProviderError(f"PayU settlement range network error: {exc.reason}") from exc

        return self._postservice("get_settlement_details", target_from, timeout=timeout)

    def verify_callback(self, params: dict[str, Any]) -> bool:
        return verify_payment_response_hash(
            params,
            expected_key=self.config.merchant_key,
            salt=self.config.merchant_salt,
        )

    def verify_mandate_webhook(self, params: dict[str, Any]) -> bool:
        return verify_mandate_webhook_hash(
            params,
            expected_key=self.config.merchant_key,
            salt=self.config.merchant_salt,
        )

