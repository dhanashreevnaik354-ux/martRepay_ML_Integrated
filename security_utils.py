"""Security, AES-256-GCM PAN encryption, keyed HMAC lookup, and safe audit logging helpers for SmartRepay."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PAN_REGEX = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")
MOBILE_REGEX = re.compile(r"^[6-9]\d{9}$")

PAN_ENVELOPE_PREFIX = "enc:aes256gcm:v1:"
PAN_DEFAULT_AAD = b"smartrepay.pan.v1"
PAN_HMAC_DOMAIN = "pan.hmac.v1:"
PAN_AES_KEY_BYTES = 32
PAN_HMAC_MIN_KEY_BYTES = 32
PAN_GCM_NONCE_BYTES = 12

PAN_ENV_ENC_KEY = "SMARTREPAY_PAN_ENCRYPTION_KEY"
PAN_ENV_ENC_KEY_FILE = "SMARTREPAY_PAN_ENCRYPTION_KEY_FILE"
PAN_ENV_HMAC_KEY = "SMARTREPAY_PAN_HMAC_KEY"
PAN_ENV_HMAC_KEY_FILE = "SMARTREPAY_PAN_HMAC_KEY_FILE"


class PanSecurityError(Exception):
    """Base error for PAN security failures."""


class PanConfigurationError(PanSecurityError):
    """Raised when required PAN encryption or HMAC keys are missing, malformed, or weak."""


class PanValidationError(PanSecurityError, ValueError):
    """Raised when a supplied PAN does not conform to the expected format."""


class PanDecryptionError(PanSecurityError):
    """Raised when PAN ciphertext decryption or GCM authentication tag verification fails."""


def _load_secret_string(env_var: str, file_env_var: str) -> str:
    raw = os.getenv(env_var, "").strip()
    if raw:
        return raw
    file_path = os.getenv(file_env_var, "").strip()
    if file_path:
        p = Path(file_path)
        if not p.is_file():
            raise PanConfigurationError(f"Configured key file in {file_env_var} does not exist.")
        content = p.read_text(encoding="utf-8").strip()
        if content:
            return content
    raise PanConfigurationError(
        f"Missing required PAN security secret: set {env_var} (or {file_env_var})."
    )


def _decode_key_material(
    raw: str,
    *,
    label: str,
    exact_len: int | None = None,
    min_len: int = 32,
) -> bytes:
    cleaned = raw.strip()
    key_bytes: bytes | None = None

    if re.fullmatch(r"[0-9a-fA-F]+", cleaned) and len(cleaned) % 2 == 0 and len(cleaned) >= min_len * 2:
        try:
            key_bytes = bytes.fromhex(cleaned)
        except ValueError:
            key_bytes = None

    if key_bytes is None:
        padded = cleaned + ("=" * ((4 - (len(cleaned) % 4)) % 4))
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = decoder(padded.encode("ascii"))
                if len(decoded) >= min_len:
                    key_bytes = decoded
                    break
            except (binascii.Error, ValueError, UnicodeEncodeError):
                continue

    if key_bytes is None:
        raise PanConfigurationError(
            f"Invalid {label}: expected 64-char hex or base64 encoding at least {min_len} random bytes."
        )
    if exact_len is not None and len(key_bytes) != exact_len:
        raise PanConfigurationError(
            f"Invalid {label}: expected exact {exact_len} bytes ({exact_len * 8} bits), got {len(key_bytes)} bytes."
        )
    if len(key_bytes) < min_len:
        raise PanConfigurationError(
            f"Invalid {label}: key must be at least {min_len} bytes."
        )
    return key_bytes


def get_pan_encryption_key() -> bytes:
    """Return validated 256-bit AES-GCM key from environment configuration (fails closed)."""
    raw = _load_secret_string(PAN_ENV_ENC_KEY, PAN_ENV_ENC_KEY_FILE)
    return _decode_key_material(
        raw,
        label=PAN_ENV_ENC_KEY,
        exact_len=PAN_AES_KEY_BYTES,
        min_len=PAN_AES_KEY_BYTES,
    )


def get_pan_hmac_key() -> bytes:
    """Return validated HMAC-SHA256 key from environment configuration, separate from encryption key."""
    raw = _load_secret_string(PAN_ENV_HMAC_KEY, PAN_ENV_HMAC_KEY_FILE)
    hmac_key = _decode_key_material(
        raw,
        label=PAN_ENV_HMAC_KEY,
        exact_len=None,
        min_len=PAN_HMAC_MIN_KEY_BYTES,
    )
    # Enforce strict separation if the encryption key is also configured.
    enc_raw = os.getenv(PAN_ENV_ENC_KEY, "").strip() or (
        Path(os.getenv(PAN_ENV_ENC_KEY_FILE, "").strip()).read_text(encoding="utf-8").strip()
        if os.getenv(PAN_ENV_ENC_KEY_FILE, "").strip()
        and Path(os.getenv(PAN_ENV_ENC_KEY_FILE, "").strip()).is_file()
        else ""
    )
    if enc_raw:
        try:
            enc_key = _decode_key_material(
                enc_raw,
                label=PAN_ENV_ENC_KEY,
                exact_len=PAN_AES_KEY_BYTES,
                min_len=PAN_AES_KEY_BYTES,
            )
            if hmac.compare_digest(hmac_key, enc_key):
                raise PanConfigurationError(
                    f"{PAN_ENV_HMAC_KEY} must be distinct from {PAN_ENV_ENC_KEY}."
                )
        except PanConfigurationError as exc:
            if "must be distinct" in str(exc):
                raise
    return hmac_key


def verify_pan_keys_configured() -> None:
    """Validate that both separate PAN encryption and HMAC keys are configured and distinct."""
    enc_key = get_pan_encryption_key()
    hmac_key = get_pan_hmac_key()
    if hmac.compare_digest(enc_key, hmac_key):
        raise PanConfigurationError(f"{PAN_ENV_HMAC_KEY} must be distinct from {PAN_ENV_ENC_KEY}.")


def is_encrypted_pan(value: str | None) -> bool:
    return isinstance(value, str) and value.startswith(PAN_ENVELOPE_PREFIX)


def normalize_pan(pan: str | None) -> str:
    return re.sub(r"\s+", "", str(pan or "")).upper()


def is_valid_pan(pan: str | None) -> bool:
    return bool(PAN_REGEX.fullmatch(normalize_pan(pan)))


def mask_pan(pan: str | None) -> str | None:
    """Return masked PAN exposing only the last 4 characters (e.g., ******234F)."""
    if pan is None:
        return None
    if is_encrypted_pan(pan):
        return None
    clean = normalize_pan(pan)
    if not clean:
        return None
    if len(clean) > 4:
        return f"{'*' * (len(clean) - 4)}{clean[-4:]}"
    return "*" * len(clean)


def encrypt_pan(pan: str | None, *, aad: bytes = PAN_DEFAULT_AAD) -> str | None:
    """Encrypt a valid PAN with AES-256-GCM using a fresh 96-bit cryptographic nonce."""
    if pan is None or str(pan).strip() == "":
        return None
    if is_encrypted_pan(pan):
        raise PanValidationError("Refusing to double-encrypt an already-encrypted PAN.")
    clean = normalize_pan(pan)
    if not PAN_REGEX.fullmatch(clean):
        raise PanValidationError("Invalid PAN format.")
    key = get_pan_encryption_key()
    nonce = os.urandom(PAN_GCM_NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, clean.encode("utf-8"), aad)
    nonce_b64 = base64.urlsafe_b64encode(nonce).decode("ascii")
    ct_b64 = base64.urlsafe_b64encode(ciphertext).decode("ascii")
    return f"{PAN_ENVELOPE_PREFIX}{nonce_b64}:{ct_b64}"


def decrypt_pan(token: str | None, *, aad: bytes = PAN_DEFAULT_AAD) -> str | None:
    """Decrypt and authenticate an AES-256-GCM PAN token; raises PanDecryptionError on failure."""
    if token is None or str(token).strip() == "":
        return None
    if not is_encrypted_pan(token):
        raise PanDecryptionError("PAN value is not encrypted with the expected envelope format.")
    body = token[len(PAN_ENVELOPE_PREFIX):]
    if ":" not in body:
        raise PanDecryptionError("Malformed encrypted PAN envelope.")
    nonce_b64, ct_b64 = body.split(":", 1)
    try:
        nonce = base64.urlsafe_b64decode(nonce_b64.encode("ascii"))
        ciphertext = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise PanDecryptionError("Corrupted encrypted PAN encoding.") from exc
    if len(nonce) != PAN_GCM_NONCE_BYTES or len(ciphertext) < 17:
        raise PanDecryptionError("Invalid PAN nonce or ciphertext length.")

    key = get_pan_encryption_key()
    try:
        plaintext_bytes = AESGCM(key).decrypt(nonce, ciphertext, aad)
        plain = plaintext_bytes.decode("utf-8")
    except (InvalidTag, UnicodeDecodeError) as exc:
        raise PanDecryptionError("PAN authentication/decryption failed.") from exc

    if not PAN_REGEX.fullmatch(plain):
        raise PanDecryptionError("Decrypted PAN payload failed format validation.")
    return plain


def hash_pan(pan: str | None) -> str | None:
    """Deterministic keyed HMAC-SHA256 fingerprint for PAN uniqueness and matching lookups."""
    if pan is None or str(pan).strip() == "":
        return None
    if is_encrypted_pan(pan):
        raise PanValidationError("Cannot hash an encrypted PAN envelope directly.")
    clean = normalize_pan(pan)
    if not clean:
        return None
    if not PAN_REGEX.fullmatch(clean):
        raise PanValidationError("Invalid PAN format.")
    key = get_pan_hmac_key()
    return hmac.new(
        key,
        f"{PAN_HMAC_DOMAIN}{clean}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_pan_fingerprint(pan: str | None, expected_hash: str | None) -> bool:
    """Constant-time verification of a candidate PAN against a stored HMAC-SHA256 fingerprint."""
    if not pan or not expected_hash:
        return False
    actual = hash_pan(pan)
    if not actual:
        return False
    return secrets.compare_digest(actual, str(expected_hash).strip().lower())


def mask_phone(phone: str | None) -> str | None:
    digits = re.sub(r"\D", "", str(phone or ""))
    if not digits:
        return None
    if len(digits) >= 4:
        return f"{digits[:2]}{'*' * (len(digits) - 4)}{digits[-2:]}"
    return "*" * len(digits)


def sanitize_log_detail(detail: str | None) -> str:
    """Redact full PANs, encrypted PAN tokens, phone numbers, OTP digits, and payment salts before writing logs."""
    text = str(detail or "")[:500]
    text = re.sub(r"enc:aes256gcm:v1:[A-Za-z0-9_=-]+:[A-Za-z0-9_=-]+", "[ENCRYPTED_PAN]", text)
    text = re.sub(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b", lambda m: mask_pan(m.group(1)) or "**********", text)
    text = re.sub(r"\b([6-9]\d{9})\b", lambda m: mask_phone(m.group(1)) or "***", text)
    text = re.sub(r"(?i)(otp\s*(?:code|value)?\s*[:=#]?\s*)\d{4,8}\b", r"\1******", text)
    text = re.sub(r"(?i)((?:merchant_)?salt|api_secret|bearer|hash)\s*[:=]\s*[^\s,;]+", r"\1=[REDACTED]", text)
    return text


def log_audit(
    conn_or_path: sqlite3.Connection | str | Path,
    *,
    action: str,
    status: str = "SUCCESS",
    actor_user_id: int | None = None,
    actor_role: str | None = None,
    target_type: str | None = None,
    target_id: Any = None,
    detail: str | None = None,
    ip_address: str | None = None,
) -> None:
    """Write an audit log entry without storing passwords, OTPs, or full PANs."""
    owns_conn = not isinstance(conn_or_path, sqlite3.Connection)
    conn = sqlite3.connect(conn_or_path) if owns_conn else conn_or_path
    try:
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_logs'"
        ).fetchone()
        if not has_table:
            return
        conn.execute(
            """INSERT INTO audit_logs
               (actor_user_id, actor_role, action, target_type, target_id, status, detail, ip_address)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                actor_user_id,
                actor_role,
                str(action)[:80],
                str(target_type)[:60] if target_type else None,
                str(target_id)[:60] if target_id is not None else None,
                str(status)[:30],
                sanitize_log_detail(detail),
                str(ip_address)[:64] if ip_address else None,
            ),
        )
        if owns_conn:
            conn.commit()
    finally:
        if owns_conn:
            conn.close()


IFSC_REGEX = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
BANK_ACCOUNT_REGEX = re.compile(r"^\d{9,18}$")
BANK_DEFAULT_AAD = b"smartrepay.bank.v1"
BANK_HMAC_DOMAIN = "bank.hmac.v1:"


def normalize_ifsc(value: str | None) -> str:
    return re.sub(r"\s+", "", str(value or "")).upper()


def is_valid_ifsc(value: str | None) -> bool:
    return bool(IFSC_REGEX.fullmatch(normalize_ifsc(value)))


def normalize_bank_account(value: str | None) -> str:
    return re.sub(r"[\s-]+", "", str(value or ""))


def is_valid_bank_account(value: str | None) -> bool:
    return bool(BANK_ACCOUNT_REGEX.fullmatch(normalize_bank_account(value)))


def mask_bank_account(value: str | None) -> str:
    cleaned = normalize_bank_account(value)
    if len(cleaned) < 4:
        return "XXXX"
    return f"{'X' * max(4, len(cleaned) - 4)}{cleaned[-4:]}"


def encrypt_bank_account(account_number: str) -> str:
    """Encrypt a validated bank account number with AES-256-GCM (domain-separated from PAN)."""
    cleaned = normalize_bank_account(account_number)
    if not is_valid_bank_account(cleaned):
        raise ValueError("Invalid bank account number (must be 9 to 18 digits).")
    key = get_pan_encryption_key()
    nonce = secrets.token_bytes(PAN_GCM_NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, cleaned.encode("utf-8"), BANK_DEFAULT_AAD)
    return PAN_ENVELOPE_PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_bank_account(token: str | None) -> str | None:
    """Decrypt an AES-256-GCM encrypted bank account number."""
    if not token or not str(token).startswith(PAN_ENVELOPE_PREFIX):
        return None
    raw = str(token)[len(PAN_ENVELOPE_PREFIX):]
    try:
        blob = base64.urlsafe_b64decode(raw.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise PanDecryptionError("Malformed bank ciphertext encoding.") from exc
    if len(blob) <= PAN_GCM_NONCE_BYTES + 16:
        raise PanDecryptionError("Malformed bank ciphertext payload.")
    nonce, ct = blob[:PAN_GCM_NONCE_BYTES], blob[PAN_GCM_NONCE_BYTES:]
    key = get_pan_encryption_key()
    try:
        plain = AESGCM(key).decrypt(nonce, ct, BANK_DEFAULT_AAD).decode("utf-8")
    except (InvalidTag, UnicodeDecodeError) as exc:
        raise PanDecryptionError("Bank account decryption failed.") from exc
    if not is_valid_bank_account(plain):
        raise PanDecryptionError("Decrypted bank account failed format check.")
    return plain


def hash_bank_account(account_number: str, ifsc_code: str = "") -> str:
    """Compute keyed HMAC-SHA256 fingerprint for bank account + IFSC lookup."""
    cleaned = normalize_bank_account(account_number)
    ifsc = normalize_ifsc(ifsc_code)
    key = get_pan_hmac_key()
    return hmac.new(key, f"{BANK_HMAC_DOMAIN}{ifsc}:{cleaned}".encode("utf-8"), hashlib.sha256).hexdigest()


def names_match_for_bank(holder_name: str | None, registered_name: str | None) -> tuple[str, str]:
    """Compare bank account holder name against verified worker name."""
    a_tokens = [t for t in re.findall(r"[a-z]+", str(holder_name or "").lower()) if len(t) > 1]
    b_tokens = [t for t in re.findall(r"[a-z]+", str(registered_name or "").lower()) if len(t) > 1]
    if not a_tokens or not b_tokens:
        return "PARTIAL_OR_UNVERIFIED", "Insufficient name tokens for automated match; NBFC officer check advised."
    if " ".join(a_tokens) == " ".join(b_tokens):
        return "EXACT_MATCH", "Account holder name matches verified worker profile."
    overlap = set(a_tokens) & set(b_tokens)
    if overlap and (len(overlap) >= min(len(a_tokens), len(b_tokens))):
        return "MATCHED", "Account holder name matches verified worker profile."
    if overlap:
        return "PARTIAL_MATCH", "Partial name match with verified worker profile; NBFC officer review recommended."
    return "MISMATCH", "Account holder name differs from verified worker profile."
