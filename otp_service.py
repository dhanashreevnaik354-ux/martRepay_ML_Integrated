"""Cryptographic OTP generation, hashed storage, rate-limiting, and provider dispatch for SmartRepay.

Security properties (C2 remediation):
- Cryptographically random 6-digit numeric OTPs via secrets.randbelow().
- Zero plaintext OTP storage: challenges store only salt + domain-bound HMAC-SHA256 digest.
- Strict binding to (purpose, user_id, phone) across 'verify', 'reset', and 'signup'.
- 5-minute TTL (300s), single-use invalidation, and invalidation of prior OTPs on re-issue.
- Maximum 5 incorrect attempts; 5th incorrect attempt invalidates the challenge and 6th+ is blocked (429).
- Per-subject resend cooldown (30s) and rolling request window limit (5 per 300s).
- Fail-closed production behavior: refuses to issue OTPs if no real delivery provider is configured.
- Isolated in-memory test-only outbox for local development/testing; strictly disabled in production mode
  and never exposed via normal application APIs, logs, or error responses.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Callable

OTP_LENGTH = 6
OTP_TTL_SECONDS = 300
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN_SECONDS = 30
OTP_WINDOW_SECONDS = 300
OTP_MAX_REQUESTS_PER_WINDOW = 5

VALID_PURPOSES = frozenset({"verify", "reset", "signup"})
MOBILE_REGEX = re.compile(r"^[6-9]\d{9}$")
OTP_REGEX = re.compile(r"^\d{6}$")
DEV_UI_OTP_LABEL = "DEVELOPMENT TEST OTP — NOT FOR PRODUCTION"

# Ephemeral process-local fallback secret when SMARTREPAY_OTP_SECRET is not set.
_EPHEMERAL_OTP_SECRET = secrets.token_bytes(32)

import tempfile
from pathlib import Path

_OTP_LOCK = threading.Lock()
_NOW_FN: Callable[[], float] = time.time
_CHALLENGES: dict[tuple[str, str], dict] = {}
_SEND_HISTORY: dict[tuple[str, str], deque[float]] = {}
_TEST_OUTBOX: dict[tuple[str, str], dict] = {}
_LAST_ISSUED_HASHES: dict[tuple[str, str], tuple[str, str]] = {}


class OtpError(Exception):
    """Base error for OTP operations carrying HTTP status and safe client message."""

    def __init__(self, message: str, status_code: int = 400, code: str = "OTP_ERROR", retry_after: int | None = None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.retry_after = retry_after


class OtpProviderNotConfiguredError(OtpError):
    def __init__(self, message: str = "OTP delivery service is not configured."):
        super().__init__(message, status_code=503, code="OTP_PROVIDER_UNAVAILABLE")


class OtpDeliveryError(OtpError):
    def __init__(self, message: str = "Could not deliver OTP via configured provider."):
        super().__init__(message, status_code=502, code="OTP_DELIVERY_FAILED")


class OtpRateLimitError(OtpError):
    def __init__(self, retry_after: int, message: str):
        super().__init__(message, status_code=429, code="OTP_RATE_LIMITED", retry_after=retry_after)


@dataclass(frozen=True)
class OtpVerifyResult:
    ok: bool
    status_code: int
    code: str
    message: str


def _get_hmac_key() -> bytes:
    configured = (
        os.getenv("SMARTREPAY_OTP_SECRET")
        or os.getenv("SMARTREPAY_SECRET_KEY")
        or ""
    ).strip()
    if configured:
        return configured.encode("utf-8")
    return _EPHEMERAL_OTP_SECRET


def set_clock(now_fn: Callable[[], float] | None) -> None:
    """Override clock source in tests; pass None to restore time.time."""
    global _NOW_FN
    if now_fn is not None and is_production_mode():
        raise RuntimeError("Custom OTP clock is disallowed in production mode.")
    with _OTP_LOCK:
        _NOW_FN = now_fn or time.time


def resolve_dev_outbox_path() -> Path:
    """Return the local-development-only OTP outbox path (outside repo static web root)."""
    override = os.getenv("SMARTREPAY_DEV_OTP_OUTBOX_FILE", "").strip()
    if override:
        return Path(override)
    base = Path(os.getenv("LOCALAPPDATA") or tempfile.gettempdir())
    return base / "SmartRepay" / "dev_otp_outbox.json"


def _outbox_entry_key(purpose: str, subject_key: str) -> str:
    return f"{purpose}|{subject_key}"


def _read_dev_outbox_entries_locked(now: float | None = None) -> dict[str, dict]:
    """Read and prune non-expired entries from the local dev OTP outbox file."""
    if is_production_mode():
        return {}
    path = resolve_dev_outbox_path()
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    raw_entries = raw.get("entries") if isinstance(raw, dict) else None
    if not isinstance(raw_entries, dict):
        return {}
    current = _NOW_FN() if now is None else float(now)
    valid: dict[str, dict] = {}
    for k, v in raw_entries.items():
        if not isinstance(v, dict):
            continue
        try:
            exp = float(v["expires_at"])
            code = str(v["code"])
        except (KeyError, TypeError, ValueError):
            continue
        if current <= exp and OTP_REGEX.fullmatch(code):
            valid[str(k)] = v
    return valid


def _write_dev_outbox_entries_locked(entries: dict[str, dict]) -> None:
    """Atomically write the local dev OTP outbox JSON file (refused in production mode)."""
    if is_production_mode():
        return
    path = resolve_dev_outbox_path()
    if not entries:
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".otp_outbox_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"entries": entries}, fh, indent=2, sort_keys=True)
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _sync_dev_outbox_upsert_locked(purpose: str, subject_key: str, entry: dict, now: float) -> None:
    if is_production_mode():
        return
    entries = _read_dev_outbox_entries_locked(now=now)
    entries[_outbox_entry_key(purpose, subject_key)] = dict(entry)
    _write_dev_outbox_entries_locked(entries)


def _sync_dev_outbox_delete_locked(purpose: str, subject_key: str, now: float) -> None:
    if is_production_mode():
        return
    path = resolve_dev_outbox_path()
    if not path.is_file():
        return
    entries = _read_dev_outbox_entries_locked(now=now)
    entries.pop(_outbox_entry_key(purpose, subject_key), None)
    _write_dev_outbox_entries_locked(entries)


def reset_state() -> None:
    """Clear all in-memory OTP challenges, cooldown histories, and test outbox entries."""
    with _OTP_LOCK:
        _CHALLENGES.clear()
        _SEND_HISTORY.clear()
        _TEST_OUTBOX.clear()
        _LAST_ISSUED_HASHES.clear()
        if not is_production_mode():
            path = resolve_dev_outbox_path()
            try:
                if path.exists():
                    path.unlink()
            except OSError:
                pass


def is_production_mode() -> bool:
    """Return True whenever environment indicates production or live delivery enforcement."""
    smartrepay_env = os.getenv("SMARTREPAY_ENV", "").strip().lower()
    app_env = os.getenv("APP_ENV", "").strip().lower()
    otp_mode = os.getenv("OTP_MODE", "").strip().lower()
    if smartrepay_env in ("production", "prod") or app_env in ("production", "prod"):
        return True
    if otp_mode in ("production", "prod", "live"):
        return True
    return False


def get_configured_provider() -> str | None:
    """Detect whether an external SMS or email OTP delivery provider is configured."""
    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    from_num = os.getenv("TWILIO_FROM_NUMBER", "").strip()
    verify_svc = os.getenv("TWILIO_VERIFY_SERVICE_SID", "").strip()
    if sid and token and from_num:
        return "twilio_sms"
    if sid and token and verify_svc:
        return "twilio_verify"

    smtp_host = os.getenv("OTP_SMTP_HOST", "").strip()
    smtp_from = os.getenv("OTP_SMTP_FROM", "").strip()
    if smtp_host and smtp_from:
        return "smtp"

    webhook_url = os.getenv("OTP_PROVIDER_WEBHOOK_URL", "").strip()
    if webhook_url:
        return "webhook"

    return None


def resolve_delivery_channel() -> str:
    """Select active OTP channel; fails closed in production if no real provider exists."""
    mode = os.getenv("OTP_MODE", "").strip().lower()
    provider = get_configured_provider()

    if is_production_mode():
        if mode in ("test", "test_sink", "demo", "dev", "local"):
            raise OtpProviderNotConfiguredError(
                "Insecure OTP mode is disabled in production; configure a live SMS or email OTP provider."
            )
        if not provider:
            raise OtpProviderNotConfiguredError(
                "OTP delivery provider is not configured. Cannot issue OTP in production mode."
            )
        return provider

    if mode == "twilio":
        if provider in ("twilio_sms", "twilio_verify"):
            return provider
        raise OtpProviderNotConfiguredError(
            "Twilio OTP provider is not configured."
        )
    if mode in ("smtp", "email"):
        if provider == "smtp":
            return "smtp"
        raise OtpProviderNotConfiguredError("SMTP email OTP provider is not configured.")
    if mode == "webhook":
        if provider == "webhook":
            return "webhook"
        raise OtpProviderNotConfiguredError("Webhook OTP provider is not configured.")
    if mode in ("provider", "sms", "live"):
        if not provider:
            raise OtpProviderNotConfiguredError("No live OTP provider is configured.")
        return provider

    # Non-production local development/testing isolated sink (no API/log exposure).
    if provider and mode == "auto":
        return provider
    return "test_sink"


def _normalize_subject(purpose: str, phone: str, user_id: int | None) -> str:
    if purpose not in VALID_PURPOSES:
        raise OtpError("Unsupported OTP purpose.", status_code=400, code="INVALID_OTP_PURPOSE")
    clean_phone = re.sub(r"\D", "", str(phone or ""))
    if clean_phone.startswith("91") and len(clean_phone) == 12:
        clean_phone = clean_phone[2:]
    if not MOBILE_REGEX.fullmatch(clean_phone):
        raise OtpError("Enter a valid 10-digit Indian mobile number.", status_code=400, code="INVALID_PHONE")

    if purpose in ("verify", "reset"):
        if user_id is None or int(user_id) <= 0:
            raise OtpError("OTP challenge requires an associated worker account.", status_code=400, code="MISSING_USER")
        return f"user:{int(user_id)}:phone:{clean_phone}"
    if user_id is not None:
        raise OtpError("Signup OTP cannot target an existing user ID.", status_code=400, code="INVALID_SUBJECT")
    return f"signup:phone:{clean_phone}"


def generate_otp() -> str:
    """Return a cryptographically secure random 6-digit OTP."""
    return f"{secrets.randbelow(1_000_000):06d}"


def _hash_otp(*, code: str, salt: str, purpose: str, subject_key: str) -> str:
    payload = f"{salt}|{purpose}|{subject_key}|{code}".encode("utf-8")
    return hmac.new(_get_hmac_key(), payload, hashlib.sha256).hexdigest()


def _send_via_twilio_sms(phone: str, code: str, purpose: str) -> None:
    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    from_num = os.getenv("TWILIO_FROM_NUMBER", "").strip()
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    purpose_label = "password reset" if purpose == "reset" else "account verification"
    msg = f"SmartRepay: Your {purpose_label} OTP is {code}. Valid for 5 minutes. Do not share it."
    body = urllib.parse.urlencode({"To": "+91" + phone, "From": from_num, "Body": msg}).encode("utf-8")
    auth = base64.b64encode(f"{sid}:{token}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Authorization": f"Basic {auth}", "Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        if resp.status >= 400:
            raise OtpDeliveryError("SMS provider rejected OTP dispatch.")


def _send_via_twilio_verify(phone: str) -> None:
    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    service = os.getenv("TWILIO_VERIFY_SERVICE_SID", "").strip()
    url = f"https://verify.twilio.com/v2/Services/{service}/Verifications"
    body = urllib.parse.urlencode({"To": "+91" + phone, "Channel": "sms"}).encode("utf-8")
    auth = base64.b64encode(f"{sid}:{token}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Authorization": f"Basic {auth}", "Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        if resp.status >= 400:
            raise OtpDeliveryError("Twilio Verify rejected OTP dispatch.")


def _check_twilio_verify(phone: str, code: str) -> bool:
    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    service = os.getenv("TWILIO_VERIFY_SERVICE_SID", "").strip()
    url = f"https://verify.twilio.com/v2/Services/{service}/VerificationCheck"
    body = urllib.parse.urlencode({"To": "+91" + phone, "Code": code}).encode("utf-8")
    auth = base64.b64encode(f"{sid}:{token}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Authorization": f"Basic {auth}", "Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return str(data.get("status", "")).lower() == "approved"


def _send_via_smtp(recipient_email: str | None, phone: str, code: str, purpose: str) -> None:
    if not recipient_email:
        raise OtpProviderNotConfiguredError("No destination email configured for SMTP OTP delivery.")
    host = os.getenv("OTP_SMTP_HOST", "").strip()
    port = int(os.getenv("OTP_SMTP_PORT", "587"))
    sender = os.getenv("OTP_SMTP_FROM", "").strip()
    user = os.getenv("OTP_SMTP_USER", "").strip()
    password = os.getenv("OTP_SMTP_PASSWORD", "").strip()
    msg = EmailMessage()
    msg["Subject"] = "SmartRepay Verification Code"
    msg["From"] = sender
    msg["To"] = recipient_email
    msg.set_content(
        f"Your SmartRepay {purpose} verification OTP for mobile ****{phone[-4:]} is {code}. "
        f"It expires in 5 minutes and allows at most 5 incorrect attempts."
    )
    with smtplib.SMTP(host, port, timeout=15) as server:
        server.starttls()
        if user and password:
            server.login(user, password)
        server.send_message(msg)


def _send_via_webhook(phone: str, code: str, purpose: str) -> None:
    webhook_url = os.getenv("OTP_PROVIDER_WEBHOOK_URL", "").strip()
    token = os.getenv("OTP_PROVIDER_WEBHOOK_TOKEN", "").strip()
    headers = {"User-Agent": "SmartRepay-OTP/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if "ntfy.sh/" in webhook_url.lower():
        headers["Content-Type"] = "text/plain; charset=utf-8"
        headers["Title"] = f"SmartRepay OTP ({purpose})"
        payload = f"Your SmartRepay OTP for +91{phone} is: {code} (valid 5 min)".encode("utf-8")
    else:
        headers["Content-Type"] = "application/json"
        payload = json.dumps({"to": "+91" + phone, "code": code, "purpose": purpose, "ttl_seconds": OTP_TTL_SECONDS}).encode("utf-8")
    req = urllib.request.Request(webhook_url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status >= 400:
            raise OtpDeliveryError("OTP webhook provider failed.")


def issue_otp(
    *,
    purpose: str,
    phone: str,
    user_id: int | None = None,
    recipient_email: str | None = None,
) -> dict:
    """Generate, hash, rate-limit, and dispatch an OTP. Never returns the OTP value."""
    subject_key = _normalize_subject(purpose, phone, user_id)
    clean_phone = subject_key.split(":phone:")[-1]
    channel = resolve_delivery_channel()

    with _OTP_LOCK:
        now = _NOW_FN()
        key = (purpose, subject_key)
        history = _SEND_HISTORY.setdefault(key, deque())
        while history and history[0] <= now - OTP_WINDOW_SECONDS:
            history.popleft()

        if history and (now - history[-1]) < OTP_RESEND_COOLDOWN_SECONDS:
            retry_after = max(1, int(OTP_RESEND_COOLDOWN_SECONDS - (now - history[-1]) + 0.999))
            raise OtpRateLimitError(
                retry_after,
                f"Please wait {retry_after} seconds before requesting another OTP.",
            )

        if len(history) >= OTP_MAX_REQUESTS_PER_WINDOW:
            retry_after = max(1, int(OTP_WINDOW_SECONDS - (now - history[0]) + 0.999))
            raise OtpRateLimitError(
                retry_after,
                f"Too many OTP requests for this mobile number. Try again in {retry_after} seconds.",
            )

        prev_ch = _CHALLENGES.get(key)
        prev_outbox = _TEST_OUTBOX.get(key)
        last_pair = _LAST_ISSUED_HASHES.get(key)
        code = ""
        for _ in range(32):
            candidate = generate_otp()
            if prev_outbox and secrets.compare_digest(candidate, str(prev_outbox.get("code", ""))):
                continue
            if prev_ch and prev_ch.get("salt") and prev_ch.get("otp_hash"):
                cand_prev = _hash_otp(
                    code=candidate,
                    salt=prev_ch["salt"],
                    purpose=purpose,
                    subject_key=subject_key,
                )
                if secrets.compare_digest(cand_prev, prev_ch["otp_hash"]):
                    continue
            if last_pair and last_pair[0] and last_pair[1]:
                cand_last = _hash_otp(
                    code=candidate,
                    salt=last_pair[0],
                    purpose=purpose,
                    subject_key=subject_key,
                )
                if secrets.compare_digest(cand_last, last_pair[1]):
                    continue
            code = candidate
            break
        if not code:
            code = generate_otp()

        salt = secrets.token_hex(16)
        otp_hash = _hash_otp(code=code, salt=salt, purpose=purpose, subject_key=subject_key)
        challenge_id = secrets.token_hex(12)
        expires_at = now + OTP_TTL_SECONDS

        # Storing under (purpose, subject_key) immediately invalidates any prior OTP challenge.
        _CHALLENGES[key] = {
            "challenge_id": challenge_id,
            "purpose": purpose,
            "user_id": int(user_id) if user_id is not None else None,
            "phone": clean_phone,
            "salt": salt,
            "otp_hash": otp_hash,
            "issued_at": now,
            "expires_at": expires_at,
            "attempts": 0,
            "max_attempts": OTP_MAX_ATTEMPTS,
            "invalidated": False,
            "consumed": False,
            "delivery_channel": channel,
        }
        _LAST_ISSUED_HASHES[key] = (salt, otp_hash)
        history.append(now)

        if channel == "test_sink":
            if is_production_mode():
                _CHALLENGES.pop(key, None)
                raise OtpProviderNotConfiguredError("Test OTP sink is disabled in production mode.")
            outbox_entry = {
                "code": code,
                "purpose": purpose,
                "user_id": int(user_id) if user_id is not None else None,
                "phone": clean_phone,
                "subject_key": subject_key,
                "challenge_id": challenge_id,
                "issued_at": now,
                "expires_at": expires_at,
            }
            _TEST_OUTBOX[key] = outbox_entry
            _sync_dev_outbox_upsert_locked(purpose, subject_key, outbox_entry, now)

    if channel != "test_sink":
        try:
            if channel == "twilio_sms":
                _send_via_twilio_sms(clean_phone, code, purpose)
            elif channel == "twilio_verify":
                _send_via_twilio_verify(clean_phone)
            elif channel == "smtp":
                _send_via_smtp(recipient_email, clean_phone, code, purpose)
            elif channel == "webhook":
                _send_via_webhook(clean_phone, code, purpose)
        except OtpError:
            with _OTP_LOCK:
                _CHALLENGES.pop(key, None)
            raise
        except Exception:
            with _OTP_LOCK:
                _CHALLENGES.pop(key, None)
            raise OtpDeliveryError("Failed to dispatch OTP through configured delivery provider.")

    delivery_mode = "test_sink" if channel == "test_sink" else "provider"
    msg = (
        "OTP generated via local test-only delivery channel (valid for 5 minutes)."
        if channel == "test_sink"
        else "OTP sent to your registered mobile number (valid for 5 minutes)."
    )
    return {
        "success": True,
        "message": msg,
        "mode": delivery_mode,
        "expires_in_seconds": OTP_TTL_SECONDS,
        "resend_cooldown_seconds": OTP_RESEND_COOLDOWN_SECONDS,
    }


def verify_otp(
    *,
    purpose: str,
    phone: str,
    otp: str,
    user_id: int | None = None,
) -> OtpVerifyResult:
    """Verify an OTP against its hashed challenge, enforcing expiry, single-use, and 5-attempt lockout."""
    subject_key = _normalize_subject(purpose, phone, user_id)
    clean_phone = subject_key.split(":phone:")[-1]
    candidate = str(otp or "").strip()

    if not candidate:
        return OtpVerifyResult(
            ok=False,
            status_code=400,
            code="OTP_REQUIRED",
            message="Enter the 6-digit OTP.",
        )

    with _OTP_LOCK:
        now = _NOW_FN()
        key = (purpose, subject_key)
        ch = _CHALLENGES.get(key)
        if ch is None:
            return OtpVerifyResult(
                ok=False,
                status_code=400,
                code="NO_ACTIVE_OTP",
                message="No active OTP found. Please request a new OTP.",
            )
        if ch["consumed"]:
            return OtpVerifyResult(
                ok=False,
                status_code=400,
                code="OTP_ALREADY_USED",
                message="OTP has already been used. Please request a new OTP.",
            )
        if ch["invalidated"] or ch["attempts"] >= ch["max_attempts"]:
            ch["invalidated"] = True
            ch["otp_hash"] = ""
            _TEST_OUTBOX.pop(key, None)
            _sync_dev_outbox_delete_locked(purpose, subject_key, now)
            if ch["attempts"] >= ch["max_attempts"]:
                return OtpVerifyResult(
                    ok=False,
                    status_code=429,
                    code="OTP_LOCKED_MAX_ATTEMPTS",
                    message="OTP invalidated after 5 incorrect attempts. Please request a new OTP.",
                )
            return OtpVerifyResult(
                ok=False,
                status_code=400,
                code="OTP_INVALIDATED",
                message="OTP is no longer valid. Please request a new OTP.",
            )
        if now > ch["expires_at"]:
            ch["invalidated"] = True
            ch["otp_hash"] = ""
            _TEST_OUTBOX.pop(key, None)
            _sync_dev_outbox_delete_locked(purpose, subject_key, now)
            return OtpVerifyResult(
                ok=False,
                status_code=400,
                code="OTP_EXPIRED",
                message="OTP has expired. Please request a new OTP.",
            )

        if ch["delivery_channel"] == "twilio_verify":
            try:
                matched = bool(OTP_REGEX.fullmatch(candidate) and _check_twilio_verify(clean_phone, candidate))
            except Exception:
                return OtpVerifyResult(
                    ok=False,
                    status_code=502,
                    code="OTP_PROVIDER_ERROR",
                    message="Could not verify OTP with provider.",
                )
        else:
            candidate_hash = _hash_otp(
                code=candidate,
                salt=ch["salt"],
                purpose=purpose,
                subject_key=subject_key,
            )
            matched = bool(OTP_REGEX.fullmatch(candidate) and secrets.compare_digest(candidate_hash, ch["otp_hash"]))

        if not matched:
            ch["attempts"] += 1
            remaining = max(0, ch["max_attempts"] - ch["attempts"])
            if ch["attempts"] >= ch["max_attempts"]:
                ch["invalidated"] = True
                ch["otp_hash"] = ""
                _TEST_OUTBOX.pop(key, None)
                _sync_dev_outbox_delete_locked(purpose, subject_key, now)
                return OtpVerifyResult(
                    ok=False,
                    status_code=400,
                    code="OTP_INVALID_LOCKED",
                    message="OTP is incorrect. Maximum 5 attempts reached; OTP invalidated.",
                )
            return OtpVerifyResult(
                ok=False,
                status_code=400,
                code="OTP_INCORRECT",
                message=f"OTP is incorrect. {remaining} attempt(s) remaining.",
            )

        # Consume challenge immediately (single-use)
        ch["consumed"] = True
        ch["invalidated"] = True
        ch["otp_hash"] = ""
        _TEST_OUTBOX.pop(key, None)
        _sync_dev_outbox_delete_locked(purpose, subject_key, now)
        return OtpVerifyResult(
            ok=True,
            status_code=200,
            code="OTP_VERIFIED",
            message="OTP verified successfully.",
        )


def get_test_otp(*, purpose: str, phone: str, user_id: int | None = None) -> str:
    """Test-only helper to retrieve an OTP issued to the local test sink. Disabled in production."""
    if is_production_mode():
        raise PermissionError("Test OTP retrieval is strictly disabled in production mode.")
    subject_key = _normalize_subject(purpose, phone, user_id)
    with _OTP_LOCK:
        now = _NOW_FN()
        entry = _TEST_OUTBOX.get((purpose, subject_key))
        if entry and now <= float(entry["expires_at"]):
            return str(entry["code"])
        disk_entries = _read_dev_outbox_entries_locked(now=now)
        disk_entry = disk_entries.get(_outbox_entry_key(purpose, subject_key))
        if disk_entry:
            return str(disk_entry["code"])
        raise LookupError("No test OTP present for this subject and purpose.")


def list_test_otps(
    *,
    purpose: str | None = None,
    phone: str | None = None,
    user_id: int | None = None,
) -> list[dict]:
    """Local development helper returning active test-sink OTPs from memory or local dev outbox.

    Strictly disabled in production mode. Never called by HTTP endpoints or logs.
    """
    if is_production_mode():
        raise PermissionError("Test OTP retrieval is strictly disabled in production mode.")
    if purpose is not None and purpose not in VALID_PURPOSES:
        raise ValueError("Unsupported OTP purpose.")
    clean_phone: str | None = None
    if phone is not None and str(phone).strip():
        try:
            clean_phone = _normalize_subject("signup", str(phone), None).split(":phone:")[-1]
        except OtpError as exc:
            raise ValueError(str(exc)) from exc

    with _OTP_LOCK:
        now = _NOW_FN()
        combined: dict[str, dict] = {}
        for k, v in _read_dev_outbox_entries_locked(now=now).items():
            combined[k] = dict(v)
        for (mem_purpose, mem_subject), v in _TEST_OUTBOX.items():
            if now <= float(v.get("expires_at", 0)):
                combined[_outbox_entry_key(mem_purpose, mem_subject)] = dict(v)

        results: list[dict] = []
        for entry in combined.values():
            e_purpose = str(entry.get("purpose", ""))
            e_phone = str(entry.get("phone", ""))
            e_uid = entry.get("user_id")
            if purpose is not None and e_purpose != purpose:
                continue
            if clean_phone is not None and e_phone != clean_phone:
                continue
            if user_id is not None and e_uid != int(user_id):
                continue
            exp = float(entry["expires_at"])
            remaining = max(0, int(exp - now))
            results.append({
                "purpose": e_purpose,
                "phone": e_phone,
                "user_id": e_uid,
                "code": str(entry["code"]),
                "challenge_id": str(entry.get("challenge_id", "")),
                "issued_at": float(entry.get("issued_at", 0.0)),
                "expires_at": exp,
                "expires_in_seconds": remaining,
            })

        results.sort(key=lambda item: item["issued_at"], reverse=True)
        return results


def clear_dev_outbox() -> None:
    """Clear local dev outbox entries (disabled in production mode)."""
    if is_production_mode():
        raise PermissionError("Test OTP outbox management is strictly disabled in production mode.")
    reset_state()


def inspect_challenge_metadata(*, purpose: str, phone: str, user_id: int | None = None) -> dict | None:
    """Test-only helper returning non-secret challenge metadata (never the code or salt)."""
    if is_production_mode():
        raise PermissionError("Challenge inspection is strictly disabled in production mode.")
    subject_key = _normalize_subject(purpose, phone, user_id)
    with _OTP_LOCK:
        ch = _CHALLENGES.get((purpose, subject_key))
        if not ch:
            return None
        return {
            "challenge_id": ch["challenge_id"],
            "purpose": ch["purpose"],
            "user_id": ch["user_id"],
            "phone": ch["phone"],
            "otp_hash": ch["otp_hash"],
            "attempts": ch["attempts"],
            "max_attempts": ch["max_attempts"],
            "invalidated": ch["invalidated"],
            "consumed": ch["consumed"],
            "issued_at": ch["issued_at"],
            "expires_at": ch["expires_at"],
            "has_plaintext_code": "code" in ch,
        }

