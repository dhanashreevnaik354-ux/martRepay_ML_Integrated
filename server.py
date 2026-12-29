"""SmartRepay Backend HTTP Server & API Gateway.

Preserves existing SQLite data and legacy endpoints while integrating:
- Role-based session auth, CSRF protection, and login/OTP rate limiting
- Six supported gig platforms (Zomato, Swiggy, Uber, Ola, Rapido, Blinkit)
- Masked/hashed PAN handling and one-active-loan-per-PAN enforcement
- PyMuPDF (fitz) PDF statement extraction with Manual Review Required routing
- Random Forest monthly net-income prediction (ml/predict_income.py)
- Preserved rule-based alternative credit score (300-900)
- Flexible income-based repayment recommendation & schedule persistence
- Single NBFC officer review, document verification, loan decision, and notifications
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import queue
import re
import secrets
import socketserver
import sqlite3
import sys
import threading
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from datetime import date, datetime, timedelta
from http.cookies import SimpleCookie
from pathlib import Path
from statistics import median
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_PY_DEPS = os.path.join(BASE_DIR, ".py_deps")
if os.path.isdir(_PY_DEPS) and _PY_DEPS not in sys.path:
    sys.path.insert(0, _PY_DEPS)

import adaptive_repayment_engine
import autonomous_collector
import database
import synthetic_earnings_simulator
import pdf_generator
import progressive_limit_engine
import otp_service
import payment_provider
import pdf_extractor
import platform_adapters
import repayment_engine
import risk_copilot
import security_utils
import smartrepay_extensions as srext
import smartrepay_migrations
from ml.predict_income import (
    PLATFORM_TYPE_MAP,
    estimate_monthly_net_income,
    get_model_status,
)

PORT = int(os.getenv("SMARTREPAY_PORT") or os.getenv("PORT") or "8000")
ACTIVE_SESSIONS: dict[str, dict] = {}
RATE_LIMIT_BUCKETS: dict[str, deque] = defaultdict(deque)
NBFC_SUBSCRIBERS: dict[queue.Queue, tuple[int, int]] = {}
NBFC_SUBSCRIBERS_LOCK = threading.Lock()
DB_PATH = os.path.join(BASE_DIR, "smartrepay.db")
UPLOAD_DIR = Path(BASE_DIR) / "uploads" / "earnings"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_PLATFORMS = ("Zomato", "Swiggy", "Uber", "Ola", "Rapido", "Blinkit")
ACTIVE_LOAN_STATUSES = ("PENDING_NBFC_REVIEW", "UNDER_REVIEW", "CLARIFICATION_REQUESTED", "APPROVED", "DISBURSED")
# Verified schema/DB institution statuses eligible for NBFC authentication.
ALLOWED_NBFC_STATUSES = ("ACTIVE_VERIFIED", "DEMO_ONLY")

# Explicit allowlist of public static files; prevents serving .db, .py, uploads/, or ml/ artifacts.
PUBLIC_STATIC_FILES = {
    "/",
    "/index.html",
    "/login.html",
    "/dashboard.html",
    "/nbfc_login.html",
    "/nbfc_dashboard.html",
    "/nbfc_application.html",
    "/smartrepay_demo.html",
    "/manifest.json",
    "/sw.js",
    "/icon-192.png",
    "/icon-512.png",
}

# Initialize/migrate DB safely on startup without touching existing accounts or loans.
database.init_database()


def init_nbfc_dashboard_schema() -> None:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    existing = {row[1] for row in cursor.execute("PRAGMA table_info(loan_applications)").fetchall()}
    for column, definition in {
        "approved_amount": "REAL",
        "tenure_months": "INTEGER",
        "decision_note": "TEXT",
        "decided_at": "TIMESTAMP",
        "expected_repayment_date": "DATE",
    }.items():
        if column not in existing:
            cursor.execute(f"ALTER TABLE loan_applications ADD COLUMN {column} {definition}")
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS worker_notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            loan_application_id INTEGER,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id)
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS income_assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            platform TEXT NOT NULL,
            model_version TEXT NOT NULL,
            estimated_monthly_net_income REAL NOT NULL,
            input_json TEXT NOT NULL,
            source_note TEXT NOT NULL DEFAULT 'WORKER_ENTERED_DEMO_INPUTS',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """
    )
    conn.commit()
    conn.close()


init_nbfc_dashboard_schema()
srext.initialize()
smartrepay_migrations.run_migrations(DB_PATH)


def normalize_phone(value: str | None) -> str:
    digits = re.sub(r"\D", "", str(value or ""))
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    return digits


def password_is_strong(password: str) -> bool:
    return bool(
        len(password) >= 8
        and re.search(r"[A-Z]", password)
        and re.search(r"[a-z]", password)
        and re.search(r"\d", password)
        and re.search(r"[^A-Za-z0-9]", password)
    )


def check_rate_limit(key: str, max_attempts: int = 12, window_seconds: int = 300) -> tuple[bool, int]:
    now = time.time()
    bucket = RATE_LIMIT_BUCKETS[key]
    while bucket and bucket[0] < now - window_seconds:
        bucket.popleft()
    if len(bucket) >= max_attempts:
        retry_after = max(1, int(bucket[0] + window_seconds - now))
        return False, retry_after
    bucket.append(now)
    return True, 0


def reset_rate_limit(key: str) -> None:
    RATE_LIMIT_BUCKETS.pop(key, None)


PLATFORM_ID_PREFIX_MAP = {
    "ZOM": "Zomato",
    "SWG": "Swiggy",
    "UB": "Uber",
    "UBR": "Uber",
    "OLA": "Ola",
    "RAP": "Rapido",
    "BLK": "Blinkit",
}


def _validate_partner_id_matches_platform(
    conn: sqlite3.Connection, platform: str, partner_id: str
) -> str | None:
    """Return an error message if partner_id belongs to a different gig platform, else None."""
    pid = str(partner_id or "").strip().upper()
    plat = str(platform or "").strip()
    if not pid or not plat:
        return None
    prefix = re.split(r"[-_]", pid, maxsplit=1)[0]
    expected_plat = PLATFORM_ID_PREFIX_MAP.get(prefix)
    if expected_plat and expected_plat.lower() != plat.lower():
        return f"Partner ID '{pid}' belongs to {expected_plat}, not {plat}. Enter a valid {plat} Partner ID."
    reg = conn.execute(
        """SELECT c.company_name
           FROM platform_worker_registry r
           JOIN platform_companies c ON c.id = r.company_id
           WHERE UPPER(r.partner_id) = ?
           LIMIT 1""",
        (pid,),
    ).fetchone()
    if reg and str(reg["company_name"]).lower() != plat.lower():
        return f"Partner ID '{pid}' is registered under {reg['company_name']}, not {plat}."
    return None


def _get_or_create_institution_settings(conn: sqlite3.Connection, inst_row: dict | sqlite3.Row) -> dict:
    """Return institution-specific settings row without ever falling back to id=1 across tenants."""
    inst_id = int(inst_row["id"])
    row = conn.execute(
        "SELECT * FROM nbfc_settings WHERE nbfc_institution_id = ?",
        (inst_id,),
    ).fetchone()
    if row:
        return dict(row)
    conn.execute(
        """INSERT INTO nbfc_settings (nbfc_institution_id, institution_name)
           VALUES (?, ?)""",
        (inst_id, inst_row["company_name"]),
    )
    row = conn.execute(
        "SELECT * FROM nbfc_settings WHERE nbfc_institution_id = ?",
        (inst_id,),
    ).fetchone()
    return dict(row) if row else {"nbfc_institution_id": inst_id, "institution_name": inst_row["company_name"]}


def _worker_belongs_to_institution(conn: sqlite3.Connection, worker_user_id: int, institution_id: int) -> bool:
    """True only when the worker has a verified user_id-linked application with institution_id."""
    row = conn.execute(
        "SELECT 1 FROM loan_applications WHERE user_id = ? AND nbfc_institution_id = ? LIMIT 1",
        (int(worker_user_id), int(institution_id)),
    ).fetchone()
    return row is not None


def _statement_accessible_to_institution(
    conn: sqlite3.Connection,
    stmt: sqlite3.Row | dict,
    institution_id: int,
) -> bool:
    """Restrict uploaded statements to their owning loan institution or verified borrower relationship."""
    stmt_loan_id = stmt["loan_application_id"]
    if stmt_loan_id is not None:
        own_loan = conn.execute(
            "SELECT nbfc_institution_id FROM loan_applications WHERE id = ?",
            (int(stmt_loan_id),),
        ).fetchone()
        return bool(
            own_loan
            and own_loan["nbfc_institution_id"] is not None
            and int(own_loan["nbfc_institution_id"]) == int(institution_id)
        )

    rev_inst = stmt["reviewed_by_institution_id"]
    if rev_inst is not None and int(rev_inst) != int(institution_id):
        return False

    worker_uid = int(stmt["user_id"])
    if _worker_belongs_to_institution(conn, worker_uid, institution_id):
        return True

    # Preserve single-NBFC pre-application upload/review ONLY when exactly one active/demo institution exists
    # and the worker has no applications with any institution yet.
    any_loan = conn.execute(
        "SELECT 1 FROM loan_applications WHERE user_id = ? LIMIT 1",
        (worker_uid,),
    ).fetchone()
    if any_loan:
        return False
    active_insts = conn.execute(
        "SELECT id FROM nbfc_institutions WHERE UPPER(TRIM(status)) IN ('ACTIVE_VERIFIED', 'DEMO_ONLY')"
    ).fetchall()
    return len(active_insts) == 1 and int(active_insts[0][0]) == int(institution_id)


def _resolve_lender_for_application(conn: sqlite3.Connection, requested_id=None) -> tuple[sqlite3.Row | None, str | None]:
    """Resolve an active/demo NBFC institution for /api/apply-loan without hardcoding company names."""
    if requested_id not in (None, ""):
        try:
            inst_id = int(requested_id)
        except (TypeError, ValueError):
            return None, "Invalid NBFC institution identifier."
        inst = conn.execute(
            "SELECT id, company_name, rbi_license_no, authorized_domain, contact_email, status FROM nbfc_institutions WHERE id = ?",
            (inst_id,),
        ).fetchone()
        if not inst or str(inst["status"] or "").strip().upper() not in ALLOWED_NBFC_STATUSES:
            return None, "Selected NBFC institution is not available."
        return inst, None

    active_insts = conn.execute(
        """SELECT id, company_name, rbi_license_no, authorized_domain, contact_email, status
           FROM nbfc_institutions
           WHERE UPPER(TRIM(status)) IN ('ACTIVE_VERIFIED', 'DEMO_ONLY')
           ORDER BY id ASC"""
    ).fetchall()
    if not active_insts:
        return None, "No active NBFC institution is configured."
    return active_insts[0], None


def emit_nbfc_notification(
    conn: sqlite3.Connection,
    *,
    notification_type: str,
    title: str,
    message: str,
    nbfc_institution_id: int | None = None,
    target_nbfc_user_id: int | None = None,
    loan_application_id: int | None = None,
    worker_user_id: int | None = None,
    worker_name: str | None = None,
    worker_id_label: str | None = None,
    platform: str | None = None,
    requested_amount: float | None = None,
    application_status: str | None = None,
) -> dict | None:
    """Persist an institution-scoped NBFC notification and push it only to matching SSE subscribers."""
    cur = conn.cursor()
    target_inst_ids: list[int] = []
    preferred_officer: int | None = target_nbfc_user_id

    if nbfc_institution_id is not None:
        target_inst_ids = [int(nbfc_institution_id)]
    elif loan_application_id is not None:
        loan_row = cur.execute(
            "SELECT nbfc_institution_id, decided_by_nbfc_id FROM loan_applications WHERE id = ?",
            (int(loan_application_id),),
        ).fetchone()
        if loan_row and loan_row[0] is not None:
            target_inst_ids = [int(loan_row[0])]
            if preferred_officer is None and loan_row[1] is not None:
                preferred_officer = int(loan_row[1])
    elif worker_user_id is not None:
        inst_rows = cur.execute(
            """SELECT DISTINCT nbfc_institution_id
               FROM loan_applications
               WHERE user_id = ? AND nbfc_institution_id IS NOT NULL
               ORDER BY id DESC""",
            (int(worker_user_id),),
        ).fetchall()
        target_inst_ids = [int(r[0]) for r in inst_rows]
        if not target_inst_ids:
            active_insts = cur.execute(
                "SELECT id FROM nbfc_institutions WHERE UPPER(TRIM(status)) IN ('ACTIVE_VERIFIED', 'DEMO_ONLY') ORDER BY id"
            ).fetchall()
            if len(active_insts) == 1:
                target_inst_ids = [int(active_insts[0][0])]

    if not target_inst_ids:
        return None

    last_payload: dict | None = None
    for inst_id in target_inst_ids:
        nbfc_uid = None
        if preferred_officer:
            p_row = cur.execute(
                "SELECT id FROM users WHERE id = ? AND role = 'NBFC_OFFICER' AND nbfc_institution_id = ? AND is_verified = 1",
                (int(preferred_officer), inst_id),
            ).fetchone()
            nbfc_uid = int(p_row[0]) if p_row else None
        if nbfc_uid is None:
            o_row = cur.execute(
                "SELECT id FROM users WHERE role = 'NBFC_OFFICER' AND nbfc_institution_id = ? AND is_verified = 1 ORDER BY id LIMIT 1",
                (inst_id,),
            ).fetchone()
            nbfc_uid = int(o_row[0]) if o_row else None

        cur.execute(
            """INSERT INTO nbfc_notifications
               (nbfc_institution_id, nbfc_user_id, loan_application_id, worker_user_id, worker_name, worker_id_label,
                platform, requested_amount, notification_type, title, message, application_status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                inst_id,
                nbfc_uid,
                loan_application_id,
                worker_user_id,
                worker_name,
                worker_id_label,
                platform,
                requested_amount,
                notification_type,
                title,
                message,
                application_status,
            ),
        )
        nid = cur.lastrowid
        event_payload = {
            "id": nid,
            "nbfc_institution_id": inst_id,
            "nbfc_user_id": nbfc_uid,
            "loan_application_id": loan_application_id,
            "worker_user_id": worker_user_id,
            "worker_name": worker_name,
            "worker_id_label": worker_id_label,
            "platform": platform,
            "requested_amount": requested_amount,
            "notification_type": notification_type,
            "title": title,
            "message": message,
            "application_status": application_status,
            "is_read": 0,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        with NBFC_SUBSCRIBERS_LOCK:
            dead = []
            for q, (_sub_uid, sub_inst_id) in NBFC_SUBSCRIBERS.items():
                if int(sub_inst_id) != inst_id:
                    continue
                try:
                    q.put_nowait(event_payload)
                except Exception:
                    dead.append(q)
            for q in dead:
                NBFC_SUBSCRIBERS.pop(q, None)
        last_payload = event_payload
    return last_payload


def push_nbfc_sse_events(events: list[dict] | None) -> None:
    """Safely push persisted NBFC notification events strictly to matching institution SSE listeners."""
    if not events:
        return
    try:
        with NBFC_SUBSCRIBERS_LOCK:
            dead = []
            for ev in events:
                ev_inst = ev.get("nbfc_institution_id")
                if ev_inst is None:
                    continue
                payload = {
                    "id": ev.get("id"),
                    "nbfc_institution_id": int(ev_inst),
                    "loan_application_id": ev.get("loan_application_id"),
                    "worker_name": ev.get("worker_name"),
                    "platform": ev.get("platform"),
                    "notification_type": ev.get("notification_type", "ADAPTIVE_REPAYMENT_ADJUSTED"),
                    "title": ev.get("title", "Adaptive Repayment Update"),
                    "message": ev.get("message", ""),
                    "is_read": 0,
                    "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
                for q, (_sub_uid, sub_inst_id) in NBFC_SUBSCRIBERS.items():
                    if int(sub_inst_id) != int(ev_inst):
                        continue
                    try:
                        q.put_nowait(payload)
                    except Exception:
                        dead.append(q)
            for q in dead:
                NBFC_SUBSCRIBERS.pop(q, None)
    except Exception:
        pass


def sanitize_user_dict(row: sqlite3.Row | dict | None) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    pan_val = d.pop("pan_number", None)
    d.pop("pan_encrypted", None)
    d.pop("pan_hash", None)
    d.pop("password_hash", None)
    d.pop("registered_pan", None)
    if pan_val and security_utils.is_valid_pan(pan_val):
        d["pan_masked"] = security_utils.mask_pan(pan_val)
    elif d.get("pan_masked") and security_utils.is_valid_pan(d["pan_masked"]):
        d["pan_masked"] = security_utils.mask_pan(d["pan_masked"])
    return d


def sanitize_loan_dict(row: sqlite3.Row | dict | None) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    pan_val = d.pop("pan_number", None)
    d.pop("pan_encrypted", None)
    d.pop("pan_hash", None)
    if pan_val and security_utils.is_valid_pan(pan_val):
        d["pan_masked"] = security_utils.mask_pan(pan_val)
    elif d.get("pan_masked") and security_utils.is_valid_pan(d["pan_masked"]):
        d["pan_masked"] = security_utils.mask_pan(d["pan_masked"])
    return d


def sanitize_bank_account_dict(row: sqlite3.Row | dict | None) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    d.pop("account_number_encrypted", None)
    d.pop("account_number_hash", None)
    return d


def _get_worker_primary_bank_account(conn: sqlite3.Connection, user_id: int | None) -> dict | None:
    if not user_id:
        return None
    row = conn.execute(
        """SELECT * FROM worker_bank_accounts
           WHERE user_id = ?
           ORDER BY is_primary DESC, id DESC LIMIT 1""",
        (int(user_id),),
    ).fetchone()
    return sanitize_bank_account_dict(row)


def _ensure_pan_encrypted_column(conn: sqlite3.Connection, table: str) -> None:
    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if "pan_encrypted" not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN pan_encrypted TEXT")


def _scrub_payu_payload(params: dict) -> dict:
    """Strip cryptographic/sensitive fields before persisting provider telemetry."""
    blocked = {"key", "salt", "merchant_salt", "hash", "pin", "upi_pin", "mpin", "otp", "password"}
    cleaned = {}
    for k, v in (params or {}).items():
        if str(k).lower() in blocked:
            continue
        cleaned[str(k)] = v
    return cleaned


def _process_payu_event(
    conn: sqlite3.Connection,
    *,
    params: dict,
    raw_body_text: str,
    event_source: str,
    ip_address: str,
) -> dict:
    """Verify PayU SHA-512 signature, deduplicate replays, and update mandates or debits atomically."""
    adapter = payment_provider.PayuUpiAutopayAdapter()
    mode = adapter.config.mode
    payload_sha = hashlib.sha256((raw_body_text or json.dumps(params, sort_keys=True)).encode("utf-8")).hexdigest()

    action = str(params.get("action") or params.get("notificationType") or "").strip().upper()
    is_mandate_lifecycle = action in ("MANDATE_PAUSE", "MANDATE_UNPAUSE", "MANDATE_REVOKE", "MANDATE_MODIFY")
    txnid = str(params.get("txnid") or "").strip()
    mihpayid = str(params.get("mihpayid") or params.get("authpayuid") or params.get("authpayuId") or params.get("authPayuId") or "").strip()

    if event_source == "WEBHOOK":
        existing_wh = conn.execute(
            "SELECT id, processed_status FROM provider_webhook_events WHERE payload_sha256=?",
            (payload_sha,),
        ).fetchone()
        if existing_wh:
            return {"success": True, "duplicate": True, "signature_valid": True, "message": "Duplicate webhook ignored (replay protection)."}

    sig_valid = (
        adapter.verify_mandate_webhook(params)
        if is_mandate_lifecycle
        else adapter.verify_callback(params)
    )
    scrubbed = _scrub_payu_payload(params)
    event_label = action if is_mandate_lifecycle else (f"PAYU_{event_source}_{str(params.get('status') or 'UNKNOWN').upper()}")
    wh_payload_hash = payload_sha if event_source == "WEBHOOK" else hashlib.sha256((f"CB:{payload_sha}:{time.time()}").encode("utf-8")).hexdigest()

    conn.execute(
        """INSERT INTO provider_webhook_events
           (provider_name, environment_mode, event_type, provider_ref, merchant_txnid,
            payload_sha256, signature_valid, raw_payload_json, processed_status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            payment_provider.PROVIDER_NAME,
            mode,
            event_label,
            mihpayid or None,
            txnid or None,
            wh_payload_hash,
            1 if sig_valid else 0,
            json.dumps(scrubbed),
            "SIGNATURE_REJECTED" if not sig_valid else "VERIFIED_PENDING_APPLY",
        ),
    )
    wh_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    if not sig_valid:
        security_utils.log_audit(
            conn,
            action="PAYU_SIGNATURE_REJECTED",
            actor_role="PROVIDER_WEBHOOK",
            target_type="provider_webhook_event",
            target_id=wh_id,
            status="REJECTED",
            detail=f"{event_source} signature verification failed for txnid={txnid or 'none'} action={action or 'none'}",
            ip_address=ip_address,
        )
        return {"success": False, "signature_valid": False, "message": "PayU signature verification failed."}

    # 1. Issuer-bank UPI mandate lifecycle webhook (MANDATE_PAUSE / UNPAUSE / REVOKE / MODIFY)
    if is_mandate_lifecycle:
        mandate = conn.execute(
            "SELECT * FROM repayment_mandates WHERE provider_mandate_id=? ORDER BY id DESC LIMIT 1",
            (mihpayid,),
        ).fetchone()
        if not mandate:
            conn.execute("UPDATE provider_webhook_events SET processed_status='UNMATCHED_MANDATE' WHERE id=?", (wh_id,))
            return {"success": True, "signature_valid": True, "matched": False, "message": "Mandate reference not found."}

        next_status = mandate["status"]
        pause_reason = mandate["pause_reason"]
        if action == "MANDATE_PAUSE":
            next_status = "PAUSED"
            pause_reason = "Paused by borrower via UPI PSP app"
        elif action == "MANDATE_UNPAUSE":
            next_status = "ACTIVE"
            pause_reason = None
        elif action == "MANDATE_REVOKE":
            next_status = "REVOKED"
            pause_reason = "Revoked via UPI PSP app / issuer bank"

        conn.execute(
            """UPDATE repayment_mandates
               SET status=?, pause_reason=?, last_status_sync_at=CURRENT_TIMESTAMP,
                   revoked_at=CASE WHEN ?='REVOKED' THEN COALESCE(revoked_at, CURRENT_TIMESTAMP) ELSE revoked_at END,
                   last_provider_payload_json=?
               WHERE id=?""",
            (next_status, pause_reason, next_status, json.dumps(scrubbed), mandate["id"]),
        )
        conn.execute(
            "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
            (
                mandate["user_id"],
                mandate["loan_application_id"],
                f"UPI Autopay Mandate {next_status}",
                f"PayU reported {action} for #APP-{mandate['loan_application_id']} (mandate {mihpayid}). Current status: {next_status}.",
            ),
        )
        conn.execute("UPDATE provider_webhook_events SET processed_status='APPLIED' WHERE id=?", (wh_id,))
        security_utils.log_audit(
            conn,
            action=f"PAYU_{action}",
            actor_user_id=mandate["user_id"],
            actor_role="PROVIDER_WEBHOOK",
            target_type="loan_application",
            target_id=mandate["loan_application_id"],
            status=next_status,
            detail=f"Mandate {mihpayid} updated to {next_status}",
            ip_address=ip_address,
        )
        return {"success": True, "signature_valid": True, "matched": True, "mandate_status": next_status, "loan_application_id": mandate["loan_application_id"]}

    # 2. Mandate registration callback/webhook matched by provider_txnid
    raw_payu_status = str(params.get("status") or "").strip().lower()
    mandate_row = conn.execute(
        "SELECT * FROM repayment_mandates WHERE provider_txnid=? ORDER BY id DESC LIMIT 1",
        (txnid,),
    ).fetchone() if txnid else None

    if mandate_row:
        app = conn.execute("SELECT * FROM loan_applications WHERE id=?", (mandate_row["loan_application_id"],)).fetchone()
        vpa_raw = params.get("vpa") or params.get("field1") or params.get("cardnum") or ""
        vpa_masked = payment_provider.mask_vpa(vpa_raw) if "@" in str(vpa_raw) else mandate_row["mandate_vpa_masked"]
        if raw_payu_status == "success":
            if str(mandate_row["status"] or "").upper() == "REVOKED":
                conn.execute("UPDATE provider_webhook_events SET processed_status='IGNORED_REVOKED' WHERE id=?", (wh_id,))
                return {"success": True, "signature_valid": True, "mandate_status": "REVOKED", "loan_application_id": mandate_row["loan_application_id"]}
            conn.execute(
                """UPDATE repayment_mandates
                   SET status='ACTIVE', provider_mandate_id=COALESCE(NULLIF(?, ''), provider_mandate_id),
                       provider_reference=COALESCE(NULLIF(?, ''), provider_reference),
                       mandate_vpa_masked=?, authorized_at=COALESCE(authorized_at, CURRENT_TIMESTAMP),
                       last_status_sync_at=CURRENT_TIMESTAMP, last_provider_payload_json=?
                   WHERE id=?""",
                (mihpayid, mihpayid or txnid, vpa_masked, json.dumps(scrubbed), mandate_row["id"]),
            )
            conn.execute("UPDATE provider_webhook_events SET processed_status='APPLIED_MANDATE_ACTIVE' WHERE id=?", (wh_id,))
            if app:
                worker_row = conn.execute("SELECT full_name FROM users WHERE id=?", (mandate_row["user_id"],)).fetchone()
                worker_name = (worker_row["full_name"] if worker_row and worker_row["full_name"] else app["applicant_name"]) or f"Worker #{mandate_row['user_id']}"
                emit_nbfc_notification(
                    conn,
                    notification_type="MANDATE_AUTHORIZED",
                    title=f"PayU {mode} UPI Autopay authorized",
                    message=f"{worker_name} authorized PayU {mode} UPI Autopay mandate ({mihpayid or txnid}) for #APP-{app['id']}.",
                    nbfc_institution_id=app["nbfc_institution_id"],
                    target_nbfc_user_id=app["decided_by_nbfc_id"],
                    loan_application_id=app["id"],
                    worker_user_id=mandate_row["user_id"],
                    worker_name=worker_name,
                    worker_id_label=f"SRW{mandate_row['user_id']:06d}",
                    platform=app["platform"],
                    requested_amount=float(app["approved_amount"] or app["requested_amount"] or 0),
                    application_status=app["status"],
                )
                conn.execute(
                    "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
                    (
                        mandate_row["user_id"],
                        app["id"],
                        f"UPI Autopay Authorized ({mode})",
                        f"PayU {mode} mandate {mihpayid or txnid} is ACTIVE up to ₹{float(mandate_row['max_debit_per_cycle'] or 0):,.0f}/cycle.",
                    ),
                )
            security_utils.log_audit(
                conn,
                action="PAYU_MANDATE_ACTIVATED",
                actor_user_id=mandate_row["user_id"],
                actor_role="GIG_WORKER",
                target_type="loan_application",
                target_id=mandate_row["loan_application_id"],
                status="ACTIVE",
                detail=f"PayU {mode} mandate activated authPayuId={mihpayid or 'none'} txnid={txnid}",
                ip_address=ip_address,
            )
            return {"success": True, "signature_valid": True, "matched": True, "mandate_status": "ACTIVE", "provider_mandate_id": mihpayid, "loan_application_id": mandate_row["loan_application_id"]}

        # Failure / cancellation during consent authorization
        final_st = "FAILED" if str(mandate_row["status"] or "").upper() != "ACTIVE" else "ACTIVE"
        conn.execute(
            """UPDATE repayment_mandates
               SET status=?, last_status_sync_at=CURRENT_TIMESTAMP, last_provider_payload_json=?
               WHERE id=?""",
            (final_st, json.dumps(scrubbed), mandate_row["id"]),
        )
        conn.execute("UPDATE provider_webhook_events SET processed_status='APPLIED_MANDATE_FAILED' WHERE id=?", (wh_id,))
        security_utils.log_audit(
            conn,
            action="PAYU_MANDATE_FAILED",
            actor_user_id=mandate_row["user_id"],
            actor_role="PROVIDER_WEBHOOK",
            target_type="loan_application",
            target_id=mandate_row["loan_application_id"],
            status=final_st,
            detail=f"PayU {mode} mandate registration status={raw_payu_status} txnid={txnid}",
            ip_address=ip_address,
        )
        return {"success": True, "signature_valid": True, "matched": True, "mandate_status": final_st, "loan_application_id": mandate_row["loan_application_id"]}

    # 3. Recurring debit callback/webhook matched by repayment_collection_requests.debit_txnid
    col_req = conn.execute(
        "SELECT * FROM repayment_collection_requests WHERE debit_txnid=? ORDER BY id DESC LIMIT 1",
        (txnid,),
    ).fetchone() if txnid else None
    if col_req:
        outcome = "CAPTURED" if raw_payu_status == "success" else ("FAILED" if raw_payu_status in ("failure", "failed", "cancel") else "PENDING")
        debit_res = adaptive_repayment_engine.record_provider_debit_outcome(
            conn,
            collection_request_id=col_req["id"],
            outcome_status=outcome,
            provider_payment_id=mihpayid or None,
            merchant_txnid=txnid,
            collected_amount=float(params.get("amount") or col_req["requested_amount"] or 0.0),
            provider_response=scrubbed,
            failure_reason=str(params.get("error_Message") or params.get("field9") or "") or None,
            actor_user_id=col_req["user_id"],
            actor_role="PROVIDER_WEBHOOK",
            ip_address=ip_address,
        )
        conn.execute("UPDATE provider_webhook_events SET processed_status=? WHERE id=?", (f"APPLIED_DEBIT_{outcome}", wh_id))
        return {"success": True, "signature_valid": True, "matched": True, "debit_outcome": outcome, **debit_res}

    conn.execute("UPDATE provider_webhook_events SET processed_status='UNMATCHED_TXNID' WHERE id=?", (wh_id,))
    return {"success": True, "signature_valid": True, "matched": False, "message": "Verified PayU payload did not match an active mandate or collection request."}


def compute_rule_based_score(
    work_months: int,
    avg_monthly_earnings: float,
    completed_jobs: int,
    average_rating: float,
) -> dict:
    """Preserved rule-based alternative credit score (300-900 scale), separate from ML."""
    tenure_points = min(max(work_months, 0), 12) / 12.0 * 180.0
    income_points = min(max(float(avg_monthly_earnings or 0), 0.0), 25000.0) / 25000.0 * 180.0
    jobs_points = min(max(int(completed_jobs or 0), 0), 2000) / 2000.0 * 120.0
    rating_points = min(max(float(average_rating or 0), 0.0), 5.0) / 5.0 * 120.0
    score = int(round(300 + tenure_points + income_points + jobs_points + rating_points))
    score = max(300, min(score, 900))
    if score >= 760:
        tier = "VERY_LOW_RISK"
    elif score >= 680:
        tier = "LOW_RISK"
    elif score >= 580:
        tier = "MEDIUM_RISK"
    else:
        tier = "HIGH_RISK"
    return {
        "score": score,
        "risk_tier": tier,
        "breakdown": {
            "base": 300,
            "tenure_points": round(tenure_points, 1),
            "income_points": round(income_points, 1),
            "jobs_points": round(jobs_points, 1),
            "rating_points": round(rating_points, 1),
        },
    }


def compute_gig_tenure_eligibility(
    conn: sqlite3.Connection,
    platform: str | None,
    partner_id: str | None,
    joined_on_str: str | None,
) -> dict:
    """Compute verified gig-work tenure and mandatory 4-month eligibility without fabricating dates."""
    import calendar

    today = date.today()
    joined: date | None = None
    if joined_on_str:
        try:
            joined = date.fromisoformat(str(joined_on_str).strip())
        except ValueError:
            joined = None

    if joined is None:
        return {
            "joined_on": None,
            "employment_months": 0,
            "verified_active_months": 0,
            "effective_tenure_months": 0,
            "required_months": 4,
            "loan_eligible_by_tenure": False,
            "remaining_months": 4,
            "remaining_days": None,
            "eligible_on_date": None,
            "remaining_time_label": "4 month(s) remaining (verified joining date not recorded)",
            "eligibility_message": "You need at least 4 months of gig-work experience to apply for a SmartRepay loan.",
        }

    calendar_months = max(
        0,
        (today.year - joined.year) * 12
        + today.month
        - joined.month
        - (1 if today.day < joined.day else 0),
    )
    active_months = 0
    if platform and partner_id:
        active_months = int(
            conn.execute(
                "SELECT COUNT(*) FROM platform_monthly_activity WHERE platform=? AND partner_id=? AND active_days>0 AND activity_month>=strftime('%Y-%m',date('now','-6 months'))",
                (platform, partner_id),
            ).fetchone()[0]
            or 0
        )

    effective_months = min(calendar_months, active_months)
    eligible = effective_months >= 4

    # Exact 4-month calendar anniversary date from recorded joining date
    target_month_idx = (joined.month - 1) + 4
    target_year = joined.year + (target_month_idx // 12)
    target_month = (target_month_idx % 12) + 1
    max_day = calendar.monthrange(target_year, target_month)[1]
    eligible_on = date(target_year, target_month, min(joined.day, max_day))
    remaining_days = max(0, (eligible_on - today).days)
    remaining_months = max(0, 4 - effective_months)

    if eligible:
        remaining_label = "Eligible now (4+ completed months verified)"
        msg = "Eligible: 4+ completed months of verified gig-work experience."
    else:
        if remaining_days > 0:
            remaining_label = (
                f"{remaining_months} month(s) remaining ({remaining_days} day(s) until {eligible_on.isoformat()})"
            )
        else:
            remaining_label = (
                f"{remaining_months} more active verified work month(s) required (recorded {active_months}/4 active months)"
            )
        msg = (
            f"You need at least 4 months of gig-work experience to apply for a SmartRepay loan. "
            f"Recorded joining date: {joined.isoformat()} · Completed: {effective_months}/4 month(s) · {remaining_label}."
        )

    return {
        "joined_on": joined.isoformat(),
        "employment_months": calendar_months,
        "verified_active_months": active_months,
        "effective_tenure_months": effective_months,
        "required_months": 4,
        "loan_eligible_by_tenure": eligible,
        "remaining_months": remaining_months,
        "remaining_days": remaining_days,
        "eligible_on_date": eligible_on.isoformat(),
        "remaining_time_label": remaining_label,
        "eligibility_message": msg,
    }


class SmartRepayAPIHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    def log_message(self, format: str, *args) -> None:
        # Sanitize logs so PANs or phone numbers in paths never appear unmasked.
        msg = security_utils.sanitize_log_detail(format % args)
        sys.stderr.write(f"[{self.log_date_time_string()}] {msg}\n")

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "unknown"

    def _is_local_dev_ui_request(self) -> bool:
        """Allow local-dev UI test OTP preview on loopback dev requests, or when SMARTREPAY_DEMO_OTP_UI=1 is set."""
        if otp_service.is_production_mode():
            return False
        if otp_service.resolve_delivery_channel() != "test_sink":
            return False
        if self.headers.get("X-SmartRepay-Local-Dev-UI") != "1":
            return False
        if os.getenv("SMARTREPAY_DEMO_OTP_UI", "").strip() == "1":
            return True
        if any(self.headers.get(h) for h in ("X-Forwarded-For", "Forwarded", "X-Real-IP")):
            return False
        if self._client_ip() not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            return False
        host = (self.headers.get("Host") or "").strip().lower()
        if host:
            if host.startswith("["):
                host_name = host.split("]")[0] + "]"
            else:
                host_name = host.split(":")[0]
            if host_name not in ("127.0.0.1", "localhost", "[::1]"):
                return False
        return True

    def _serve_public_html(self, url_path: str) -> None:
        """Serve an allowlisted static file without client caching so UI updates always load."""
        rel_name = "index.html" if url_path == "/" else url_path.lstrip("/")
        ext_types = {
            ".html": "text/html; charset=utf-8",
            ".json": "application/manifest+json; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".png": "image/png",
        }
        ext = os.path.splitext(rel_name)[1].lower()
        if "/" in rel_name or "\\" in rel_name or ext not in ext_types:
            self._json({"success": False, "message": "Resource not found."}, 404)
            return
        file_path = os.path.join(BASE_DIR, rel_name)
        if not os.path.isfile(file_path):
            self._json({"success": False, "message": "Resource not found."}, 404)
            return
        with open(file_path, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ext_types[ext])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def _set_headers(self, status=200, content_type="application/json", extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Cache-Control", "no-store")
        for header_name, header_value in (extra_headers or []):
            self.send_header(header_name, header_value)
        self.end_headers()

    def _json(self, data, status=200, extra_headers=None):
        self._set_headers(status, extra_headers=extra_headers)
        self.wfile.write(json.dumps(data, ensure_ascii=False, default=str).encode("utf-8"))

    def _html(self, html_body: str, status: int = 200, extra_headers=None):
        self._set_headers(status, content_type="text/html; charset=utf-8", extra_headers=extra_headers)
        self.wfile.write(html_body.encode("utf-8"))

    def _pdf(self, pdf_bytes: bytes, filename: str, status: int = 200):
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
        self._set_headers(
            status,
            content_type="application/pdf",
            extra_headers=[
                ("Content-Disposition", f'attachment; filename="{safe_name}"'),
                ("Content-Length", str(len(pdf_bytes))),
            ],
        )
        self.wfile.write(pdf_bytes)

    def _get_session_token(self, payload=None) -> tuple[str, bool]:
        """Return (token, used_cookie_auth)."""
        payload = payload or {}
        auth_header = self.headers.get("Authorization", "")
        bearer = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
        if bearer:
            return bearer, False
        if payload.get("session_token"):
            return str(payload["session_token"]), False
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        if cookie.get("smartrepay_session"):
            return cookie["smartrepay_session"].value, True
        return "", False

    def _get_active_session(self, payload=None) -> tuple[str | None, dict | None, bool]:
        token, via_cookie = self._get_session_token(payload)
        if not token:
            return None, None, via_cookie
        session = ACTIVE_SESSIONS.get(token)
        if not session:
            return None, None, via_cookie
        if session.get("expires_at", 0) < time.time():
            ACTIVE_SESSIONS.pop(token, None)
            return None, None, via_cookie
        return token, session, via_cookie

    def _authenticated_worker_id(self, payload=None) -> int | None:
        _, session, _ = self._get_active_session(payload)
        if not session:
            return None
        return session.get("user_id")

    def _resolve_nbfc_session(self, payload=None) -> tuple[dict | None, int, str]:
        """Validate NBFC session binding, officer status, and institution status against SQLite."""
        token, session, _ = self._get_active_session(payload)
        if not session:
            return None, 401, "NBFC officer sign-in is required."
        nbfc_uid = session.get("nbfc_user_id")
        if session.get("role") != "NBFC_OFFICER" or not nbfc_uid:
            if nbfc_uid and token:
                ACTIVE_SESSIONS.pop(token, None)
            return None, 401, "NBFC officer sign-in is required."

        raw_inst_id = session.get("nbfc_institution_id")
        try:
            session_inst_id = int(raw_inst_id) if raw_inst_id is not None else 0
        except (TypeError, ValueError):
            session_inst_id = 0
        if session_inst_id <= 0:
            if token:
                ACTIVE_SESSIONS.pop(token, None)
            return None, 401, "NBFC session lacks verified institution binding. Please sign in again."

        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            officer = conn.execute(
                """SELECT id, role, full_name, email, is_verified, nbfc_institution_id
                   FROM users WHERE id = ? AND role = 'NBFC_OFFICER'""",
                (int(nbfc_uid),),
            ).fetchone()
            inst = conn.execute(
                """SELECT id, company_name, rbi_license_no, authorized_domain, contact_email, status
                   FROM nbfc_institutions WHERE id = ?""",
                (session_inst_id,),
            ).fetchone()
        finally:
            conn.close()

        if not officer or not inst:
            if token:
                ACTIVE_SESSIONS.pop(token, None)
            return None, 403, "NBFC officer or institution authorization is no longer valid."

        officer_inst_id = officer["nbfc_institution_id"]
        inst_status = str(inst["status"] or "").strip().upper()
        officer_email = str(officer["email"] or "").strip().lower()
        officer_domain = officer_email.rsplit("@", 1)[1].strip() if "@" in officer_email else ""
        expected_domain = str(inst["authorized_domain"] or "").strip().lower()

        if (
            int(officer["is_verified"] or 0) != 1
            or officer_inst_id is None
            or int(officer_inst_id) != session_inst_id
            or inst_status not in ALLOWED_NBFC_STATUSES
            or not expected_domain
            or officer_domain != expected_domain
        ):
            if token:
                ACTIVE_SESSIONS.pop(token, None)
            return None, 403, "NBFC officer or institution account is inactive or unauthorized."

        return (
            {
                "nbfc_user_id": int(officer["id"]),
                "nbfc_institution_id": int(inst["id"]),
                "officer": dict(officer),
                "institution": dict(inst),
                "session": session,
                "token": token,
            },
            200,
            "",
        )

    def _authenticated_nbfc_id(self, payload=None) -> int | None:
        ctx, _, _ = self._resolve_nbfc_session(payload)
        if not ctx:
            return None
        return ctx["nbfc_user_id"]

    def _verify_csrf(self, payload=None) -> bool:
        """Verify Origin/Referer and CSRF token on cookie-authenticated state-changing requests."""
        _, session, via_cookie = self._get_active_session(payload)
        if not session:
            return False
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if origin and host:
            parsed_origin = urlparse(origin)
            if parsed_origin.netloc and parsed_origin.netloc.lower() != host.lower():
                return False
        if via_cookie:
            expected = session.get("csrf_token")
            provided = self.headers.get("X-CSRF-Token") or (payload or {}).get("csrf_token")
            if expected and provided:
                return secrets.compare_digest(str(expected), str(provided))
            # If cookie-only browser request omits custom header, verify same-origin Referer/Origin.
            ref = self.headers.get("Referer")
            if origin or ref:
                check_host = urlparse(origin or ref).netloc.lower()
                return bool(host and check_host == host.lower())
            return False
        return True

    def _require_worker(self, payload=None, check_csrf: bool = False) -> int | None:
        uid = self._authenticated_worker_id(payload)
        if not uid:
            self._json({"success": False, "message": "Please sign in as a worker to continue."}, 401)
            return None
        if check_csrf and not self._verify_csrf(payload):
            self._json({"success": False, "message": "CSRF verification failed. Refresh and try again."}, 403)
            return None
        return uid

    def _require_nbfc_context(self, payload=None, check_csrf: bool = False) -> dict | None:
        """Require a verified NBFC officer session bound to an active/demo NBFC institution."""
        ctx, status, message = self._resolve_nbfc_session(payload)
        if not ctx:
            self._json({"success": False, "message": message}, status)
            return None
        if check_csrf and not self._verify_csrf(payload):
            self._json({"success": False, "message": "CSRF verification failed. Refresh and try again."}, 403)
            return None
        return ctx

    def _require_nbfc(self, payload=None, check_csrf: bool = False) -> int | None:
        ctx = self._require_nbfc_context(payload, check_csrf=check_csrf)
        if not ctx:
            return None
        return ctx["nbfc_user_id"]

    def _stream_statement_pdf(self, statement_id: int, owner_user_id: int | None = None) -> None:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        stmt = conn.execute(
            "SELECT id, user_id, file_name, file_path, file_type FROM earnings_statements WHERE id = ?",
            (statement_id,),
        ).fetchone()
        conn.close()
        if not stmt:
            self._json({"success": False, "message": "Document not found."}, 404)
            return
        if owner_user_id is not None and int(stmt["user_id"]) != int(owner_user_id):
            self._json({"success": False, "message": "Access denied for this document."}, 403)
            return

        rel_path = Path(stmt["file_path"])
        upload_root = UPLOAD_DIR.resolve()
        candidate_a = (Path(BASE_DIR) / rel_path).resolve()
        candidate_b = (upload_root / rel_path.name).resolve()
        resolved = candidate_a if (upload_root in candidate_a.parents and candidate_a.is_file()) else candidate_b
        if upload_root not in resolved.parents or not resolved.is_file():
            self._json({"success": False, "message": "Document file is unavailable on server."}, 404)
            return

        data = resolved.read_bytes()
        safe_disp = re.sub(r"[^A-Za-z0-9._-]", "_", stmt["file_name"] or "statement.pdf")
        content_type = "application/pdf" if str(stmt["file_type"]).lower() == "pdf" else "text/csv; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", f'inline; filename="{safe_disp}"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self._set_headers(200)

    def do_GET(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path == "/api/auth/session":
            _, session, _ = self._get_active_session()
            if not session:
                self._json({"success": False, "authenticated": False}, 401)
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            if session.get("user_id"):
                u = conn.execute(
                    """SELECT id, role, full_name, phone, pan_masked, pan_number,
                              primary_platform, partner_id, verified_platform, verified_partner_id,
                              company_verified, pan_verified, otp_verified, work_verified, verification_status
                       FROM users WHERE id=? AND role='GIG_WORKER'""",
                    (session["user_id"],),
                ).fetchone()
                conn.close()
                self._json({
                    "success": True,
                    "authenticated": True,
                    "role": "GIG_WORKER",
                    "csrf_token": session.get("csrf_token"),
                    "user": sanitize_user_dict(u),
                })
                return
            if session.get("nbfc_user_id"):
                conn.close()
                ctx, _, _ = self._resolve_nbfc_session()
                if not ctx:
                    self._json({"success": False, "authenticated": False}, 401)
                    return
                officer_info = {
                    "id": ctx["officer"]["id"],
                    "role": ctx["officer"]["role"],
                    "full_name": ctx["officer"]["full_name"],
                    "email": ctx["officer"]["email"],
                    "nbfc_institution_id": ctx["nbfc_institution_id"],
                }
                inst_info = {
                    "id": ctx["institution"]["id"],
                    "company_name": ctx["institution"]["company_name"],
                    "rbi_license_no": ctx["institution"]["rbi_license_no"],
                    "authorized_domain": ctx["institution"]["authorized_domain"],
                    "contact_email": ctx["institution"]["contact_email"],
                    "status": ctx["institution"]["status"],
                }
                self._json({
                    "success": True,
                    "authenticated": True,
                    "role": "NBFC_OFFICER",
                    "nbfc_institution_id": ctx["nbfc_institution_id"],
                    "csrf_token": ctx["session"].get("csrf_token"),
                    "officer": officer_info,
                    "institution": inst_info,
                })
                return
            conn.close()
            self._json({"success": False, "authenticated": False}, 401)
            return

        if path == "/api/ml/status":
            self._json({"success": True, **get_model_status()})
            return

        if path == "/api/payments/readiness":
            _, session_info, _ = self._get_active_session()
            if not session_info:
                self._json({"success": False, "message": "Authentication required."}, 401)
                return
            self._json({"success": True, **payment_provider.get_provider_readiness()})
            return

        if path == "/smartrepay_demo.html" and parse_qs(parsed_url.query).get("view", [""])[0] == "nbfc":
            target = "/nbfc_dashboard.html" if self._authenticated_nbfc_id() else "/nbfc_login.html"
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return

        if path in ("/nbfc_dashboard.html", "/nbfc_application.html"):
            if not self._authenticated_nbfc_id():
                self.send_response(302)
                self.send_header("Location", "/nbfc_login.html")
                self.end_headers()
                return
            self._serve_public_html(path)
            return

        if path == "/dashboard.html":
            if not self._authenticated_worker_id():
                self.send_response(302)
                self.send_header("Location", "/login.html")
                self.end_headers()
                return
            self._serve_public_html(path)
            return

        if path == "/api/nbfc/statement-file":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            params = parse_qs(parsed_url.query)
            try:
                stmt_id = int(params.get("id", ["0"])[0])
            except ValueError:
                stmt_id = 0
            if not stmt_id:
                self._json({"success": False, "message": "Missing statement id."}, 400)
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            stmt = conn.execute(
                "SELECT id, user_id, loan_application_id, reviewed_by_institution_id FROM earnings_statements WHERE id = ?",
                (stmt_id,),
            ).fetchone()
            allowed = bool(stmt and _statement_accessible_to_institution(conn, stmt, ctx["nbfc_institution_id"]))
            conn.close()
            if not allowed:
                self._json({"success": False, "message": "Statement not found."}, 404)
                return
            self._stream_statement_pdf(stmt_id, owner_user_id=None)
            return

        if path == "/api/worker/statement-file":
            uid = self._require_worker()
            if not uid:
                return
            params = parse_qs(parsed_url.query)
            try:
                stmt_id = int(params.get("id", ["0"])[0])
            except ValueError:
                stmt_id = 0
            if not stmt_id:
                self._json({"success": False, "message": "Missing statement id."}, 400)
                return
            self._stream_statement_pdf(stmt_id, owner_user_id=uid)
            return

        if path == "/api/nbfc/notifications":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            rows = [
                dict(r)
                for r in conn.execute(
                    """SELECT * FROM nbfc_notifications
                       WHERE nbfc_institution_id = ?
                       ORDER BY is_read ASC, id DESC LIMIT 50""",
                    (inst_id,),
                ).fetchall()
            ]
            unread = conn.execute(
                "SELECT COUNT(*) FROM nbfc_notifications WHERE nbfc_institution_id = ? AND is_read=0",
                (inst_id,),
            ).fetchone()[0]
            conn.close()
            self._json({"success": True, "unread_count": int(unread), "notifications": rows})
            return

        if path == "/api/nbfc/notifications/stream":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            sub_q: queue.Queue = queue.Queue(maxsize=50)
            with NBFC_SUBSCRIBERS_LOCK:
                NBFC_SUBSCRIBERS[sub_q] = (ctx["nbfc_user_id"], ctx["nbfc_institution_id"])
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                while True:
                    try:
                        evt = sub_q.get(timeout=15)
                        payload_str = json.dumps(evt, ensure_ascii=False, default=str)
                        self.wfile.write(f"event: notification\ndata: {payload_str}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                with NBFC_SUBSCRIBERS_LOCK:
                    NBFC_SUBSCRIBERS.pop(sub_q, None)
            return

        if path == "/api/nbfc/workers":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT u.id, u.full_name, u.phone, u.pan_masked, u.pan_number,
                          u.primary_platform, u.partner_id, u.verified_platform, u.verified_partner_id,
                          u.company_verified, u.pan_verified, u.otp_verified, u.work_verified,
                          u.verification_status, u.created_at,
                          r.joined_on, r.avg_monthly_earnings, r.completed_jobs, r.average_rating,
                          (SELECT COUNT(*) FROM loan_applications la WHERE la.user_id = u.id AND la.nbfc_institution_id = ?) AS loan_count
                   FROM users u
                   LEFT JOIN platform_companies c ON c.company_name = COALESCE(u.verified_platform, u.primary_platform)
                   LEFT JOIN platform_worker_registry r ON r.company_id = c.id AND r.partner_id = COALESCE(u.verified_partner_id, u.partner_id)
                   WHERE u.role = 'GIG_WORKER'
                     AND EXISTS (SELECT 1 FROM loan_applications la WHERE la.user_id = u.id AND la.nbfc_institution_id = ?)
                   ORDER BY u.id DESC""",
                (inst_id, inst_id),
            ).fetchall()
            workers = []
            for r in rows:
                w = sanitize_user_dict(r)
                w["phone"] = security_utils.mask_phone(w.get("phone"))
                w["worker_id_label"] = f"SRW{w['id']:06d}"
                w["platform"] = w.get("verified_platform") or w.get("primary_platform")
                w["platform_worker_id"] = w.get("verified_partner_id") or w.get("partner_id")
                stmt_rows = conn.execute(
                    "SELECT id, user_id, loan_application_id, reviewed_by_institution_id FROM earnings_statements WHERE user_id = ?",
                    (w["id"],),
                ).fetchall()
                w["doc_count"] = sum(1 for st in stmt_rows if _statement_accessible_to_institution(conn, st, inst_id))
                workers.append(w)
            conn.close()
            self._json({"success": True, "workers": workers})
            return

        if path == "/api/nbfc/documents":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            raw_rows = conn.execute(
                """SELECT es.id, es.user_id, es.loan_application_id, es.reviewed_by_institution_id,
                          es.platform, es.partner_id, es.file_name, es.file_type,
                          es.worker_name_extracted, es.earnings_period_label, es.payout_reference,
                          es.payout_date, es.gross_amount, es.deductions_amount, es.net_amount,
                          es.verification_status, es.verification_reason, es.is_scanned_or_unreadable,
                          es.review_note, es.reviewed_at, es.created_at,
                          u.full_name AS worker_name, u.phone AS worker_phone,
                          (SELECT la.id FROM loan_applications la WHERE la.user_id = es.user_id AND la.nbfc_institution_id = ? ORDER BY la.id DESC LIMIT 1) AS latest_application_id
                   FROM earnings_statements es
                   JOIN users u ON u.id = es.user_id
                   ORDER BY CASE WHEN es.verification_status IN ('PENDING_REVIEW','MANUAL_REVIEW','MANUAL_REVIEW_REQUIRED') THEN 0 ELSE 1 END,
                            es.id DESC""",
                (inst_id,),
            ).fetchall()
            rows = []
            for r in raw_rows:
                if not _statement_accessible_to_institution(conn, r, inst_id):
                    continue
                item = dict(r)
                item["worker_id_label"] = f"SRW{item['user_id']:06d}"
                item["worker_phone"] = security_utils.mask_phone(item.get("worker_phone"))
                rows.append(item)
            conn.close()
            self._json({"success": True, "documents": rows})
            return

        if path == "/api/nbfc/analytics":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            status_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT status, COUNT(*) AS count, COALESCE(SUM(requested_amount),0) AS total_amount FROM loan_applications WHERE nbfc_institution_id = ? GROUP BY status",
                    (inst_id,),
                ).fetchall()
            ]
            monthly_rows = [
                dict(r)
                for r in conn.execute(
                    """SELECT strftime('%Y-%m', created_at) AS month,
                              COUNT(*) AS applications,
                              COALESCE(SUM(requested_amount),0) AS requested_amount,
                              SUM(CASE WHEN status IN ('APPROVED','DISBURSED','CLOSED') THEN 1 ELSE 0 END) AS approved_count,
                              SUM(CASE WHEN status='REJECTED' THEN 1 ELSE 0 END) AS rejected_count
                       FROM loan_applications
                       WHERE nbfc_institution_id = ?
                       GROUP BY strftime('%Y-%m', created_at)
                       ORDER BY month ASC""",
                    (inst_id,),
                ).fetchall()
            ]
            platform_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT platform, COUNT(*) AS applications, COALESCE(SUM(requested_amount),0) AS requested_amount, COALESCE(AVG(ai_credit_score),0) AS avg_score FROM loan_applications WHERE nbfc_institution_id = ? GROUP BY platform",
                    (inst_id,),
                ).fetchall()
            ]
            repay_summary = dict(
                conn.execute(
                    """SELECT COALESCE(SUM(COALESCE(approved_amount, requested_amount)),0) AS total_sanctioned,
                              COALESCE(SUM(COALESCE(approved_amount, requested_amount)),0) AS approved_total,
                              COALESCE(SUM(amount_repaid),0) AS total_repaid,
                              COALESCE(SUM(amount_repaid),0) AS repaid_total,
                              COALESCE(SUM(COALESCE(remaining_balance,0)),0) AS total_remaining,
                              COALESCE(SUM(CASE WHEN status IN ('APPROVED','DISBURSED') AND COALESCE(remaining_balance,0) > 0 THEN 1 ELSE 0 END),0) AS active_count
                       FROM loan_applications
                       WHERE nbfc_institution_id = ?
                         AND status IN ('APPROVED','DISBURSED','CLOSED')""",
                    (inst_id,),
                ).fetchone()
            )
            conn.close()
            self._json(
                {
                    "success": True,
                    "by_status": status_rows,
                    "monthly": monthly_rows,
                    "by_platform": platform_rows,
                    "repayment_summary": repay_summary,
                }
            )
            return

        if path == "/api/nbfc/settings":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            settings = _get_or_create_institution_settings(conn, ctx["institution"])
            conn.commit()
            conn.close()
            self._json({
                "success": True,
                "settings": settings,
                "institution": ctx["institution"],
            })
            return

        if path == "/api/nbfc/applications":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT la.id, la.user_id, la.applicant_name, la.phone, la.platform, la.partner_id, la.loan_reason,
                          la.requested_amount, la.ai_credit_score, la.risk_tier, la.status, la.created_at,
                          la.work_months, la.amount_repaid, la.approved_amount, la.tenure_months,
                          la.repayment_frequency, la.loan_agreement_accepted, la.agreement_version, la.agreement_accepted_at,
                          la.eligible_limit_at_application, la.internal_repayment_score_at_application,
                          la.borrower_tier_at_application, la.is_first_time_borrower,
                          la.predicted_net_income, la.ml_model_version, la.pan_masked, la.pan_number,
                          u.id AS resolved_uid, u.verification_status,
                          r.avg_monthly_earnings
                   FROM loan_applications la
                   LEFT JOIN users u ON u.id = la.user_id AND u.role='GIG_WORKER'
                   LEFT JOIN platform_companies c ON c.company_name = la.platform
                   LEFT JOIN platform_worker_registry r ON r.company_id = c.id AND r.partner_id = la.partner_id
                   WHERE la.nbfc_institution_id = ?
                   ORDER BY CASE WHEN la.status IN ('PENDING_NBFC_REVIEW','UNDER_REVIEW','CLARIFICATION_REQUESTED') THEN 0 ELSE 1 END,
                            la.created_at DESC, la.id DESC""",
                (inst_id,),
            ).fetchall()
            apps_out = []
            for r in rows:
                item = sanitize_loan_dict(r)
                uid_val = item.get("user_id") or item.get("resolved_uid")
                doc_cnt = 0
                pending_cnt = 0
                if uid_val:
                    for st in conn.execute(
                        "SELECT id, user_id, loan_application_id, reviewed_by_institution_id, verification_status FROM earnings_statements WHERE user_id = ?",
                        (int(uid_val),),
                    ).fetchall():
                        if _statement_accessible_to_institution(conn, st, inst_id):
                            if st["loan_application_id"] is None or int(st["loan_application_id"]) == int(item["id"]):
                                doc_cnt += 1
                                if st["verification_status"] in ("PENDING_REVIEW", "MANUAL_REVIEW", "MANUAL_REVIEW_REQUIRED"):
                                    pending_cnt += 1
                item["document_count"] = doc_cnt
                item["pending_doc_count"] = pending_cnt
                item["worker_id_label"] = f"SRW{int(uid_val):06d}" if uid_val else "—"
                item["phone"] = security_utils.mask_phone(item.get("phone"))
                item["monthly_income_display"] = item.get("predicted_net_income") or item.get("avg_monthly_earnings")
                apps_out.append(item)
            conn.close()
            self._json({"success": True, "applications": apps_out})
            return

        if path == "/api/nbfc/application":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            params = parse_qs(parsed_url.query)
            try:
                app_id = int(params.get("id", ["0"])[0])
            except ValueError:
                app_id = 0
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            app = conn.execute(
                "SELECT * FROM loan_applications WHERE id = ? AND nbfc_institution_id = ?",
                (app_id, inst_id),
            ).fetchone()
            if not app:
                conn.close()
                self._json({"success": False, "message": "Application not found."}, 404)
                return
            worker = (
                conn.execute(
                    """SELECT id, full_name, phone, pan_masked, pan_number, company_verified,
                              pan_verified, otp_verified, work_verified, verification_status,
                              verified_platform, verified_partner_id, company_verified_at
                       FROM users WHERE id = ? AND role='GIG_WORKER' LIMIT 1""",
                    (app["user_id"],),
                ).fetchone()
                if app["user_id"] is not None
                else None
            )
            registry = conn.execute(
                """SELECT r.worker_name, r.joined_on, r.employment_status, r.total_earnings,
                          r.avg_monthly_earnings, r.working_days_30, r.active_hours_30,
                          r.completed_jobs, r.average_rating, r.data_source, r.updated_at
                   FROM platform_worker_registry r
                   JOIN platform_companies c ON c.id=r.company_id
                   WHERE c.company_name=? AND r.partner_id=? LIMIT 1""",
                (app["platform"], app["partner_id"]),
            ).fetchone()
            history = [
                sanitize_loan_dict(r)
                for r in conn.execute(
                    """SELECT id, loan_reason, requested_amount, approved_amount, amount_repaid,
                              status, created_at, tenure_months, ai_credit_score, predicted_net_income,
                              pan_masked, pan_number
                       FROM loan_applications
                       WHERE user_id = ? AND nbfc_institution_id = ?
                       ORDER BY created_at DESC""",
                    (app["user_id"], inst_id),
                ).fetchall()
            ] if app["user_id"] is not None else []
            income_assessment = None
            statements = []
            payouts = []
            activity = []
            mandate = None
            transactions = []
            schedules = []
            if worker:
                latest_assessment = conn.execute(
                    """SELECT id, loan_application_id, platform, model_version,
                              estimated_monthly_net_income, input_json, source_note,
                              prediction_timestamp, assessment_status, input_provenance_json,
                              repayment_recommendation_json, created_at
                       FROM income_assessments
                       WHERE loan_application_id = ?
                          OR (user_id = ? AND loan_application_id IS NULL)
                       ORDER BY CASE WHEN loan_application_id = ? THEN 0 ELSE 1 END, id DESC LIMIT 1""",
                    (app_id, worker["id"], app_id),
                ).fetchone()
                if latest_assessment:
                    income_assessment = dict(latest_assessment)
                for r in conn.execute(
                    """SELECT id, user_id, loan_application_id, reviewed_by_institution_id,
                              file_name, file_type, worker_name_extracted, earnings_period_label,
                              payout_reference, payout_date, period_start, period_end,
                              gross_amount, deductions_amount, net_amount,
                              verification_status, verification_reason, is_scanned_or_unreadable,
                              extraction_method, review_note, reviewed_at, created_at
                       FROM earnings_statements WHERE user_id=? ORDER BY id DESC""",
                    (worker["id"],),
                ).fetchall():
                    if not _statement_accessible_to_institution(conn, r, inst_id):
                        continue
                    if r["loan_application_id"] is not None and int(r["loan_application_id"]) != app_id:
                        continue
                    statements.append(dict(r))
                payouts = [
                    dict(r)
                    for r in conn.execute(
                        """SELECT wp.id, wp.payout_reference, wp.payout_date, wp.period_start, wp.period_end,
                                  wp.gross_amount, wp.deductions_amount, wp.net_amount, wp.verification_status, wp.data_source
                           FROM worker_payouts wp
                           LEFT JOIN earnings_statements es ON es.id = wp.statement_id
                           WHERE wp.user_id = ?
                             AND (wp.statement_id IS NULL
                                  OR ((es.loan_application_id IS NULL OR es.loan_application_id = ?)
                                      AND (es.reviewed_by_institution_id IS NULL OR es.reviewed_by_institution_id = ?)))
                           ORDER BY wp.payout_date DESC, wp.id DESC""",
                        (worker["id"], app_id, inst_id),
                    ).fetchall()
                ]
                activity = [
                    dict(r)
                    for r in conn.execute(
                        """SELECT activity_month, active_days, completed_jobs, net_earnings, data_source
                           FROM platform_monthly_activity WHERE platform=? AND partner_id=?
                           ORDER BY activity_month DESC""",
                        (app["platform"], app["partner_id"]),
                    ).fetchall()
                ]
                m = conn.execute(
                    "SELECT * FROM repayment_mandates WHERE loan_application_id=?", (app_id,)
                ).fetchone()
                mandate = dict(m) if m else None
                transactions = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM repayment_transactions WHERE loan_application_id=? ORDER BY id DESC",
                        (app_id,),
                    ).fetchall()
                ]
                schedules = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM repayment_schedules WHERE loan_application_id=? ORDER BY installment_no ASC",
                        (app_id,),
                    ).fetchall()
                ]
                doc_reviews = [
                    dict(r)
                    for r in conn.execute(
                        """SELECT drh.*, es.file_name
                           FROM document_review_history drh
                           JOIN earnings_statements es ON es.id = drh.statement_id
                           WHERE es.user_id = ? AND drh.nbfc_institution_id = ?
                           ORDER BY drh.reviewed_at DESC, drh.id DESC""",
                        (worker["id"], inst_id),
                    ).fetchall()
                ]
                accessible_stmt_ids = {str(s["id"]) for s in statements}
                raw_audits = conn.execute(
                    """SELECT action, status, detail, created_at, actor_role, target_type, target_id
                       FROM audit_logs
                       WHERE (target_type='loan_application' AND target_id=?)
                          OR (actor_user_id=? AND action IN ('WORKER_VERIFICATION','PDF_STATEMENT_UPLOAD','WORKER_OTP_VERIFIED'))
                       ORDER BY created_at DESC, id DESC LIMIT 30""",
                    (str(app_id), worker["id"]),
                ).fetchall()
                audit_events = []
                for ar in raw_audits:
                    if ar["action"] == "PDF_STATEMENT_UPLOAD" and str(ar["target_id"]) not in accessible_stmt_ids:
                        continue
                    audit_events.append({k: ar[k] for k in ("action", "status", "detail", "created_at", "actor_role")})
            else:
                doc_reviews = []
                audit_events = []

            repayment_adjustments = [
                dict(r)
                for r in conn.execute(
                    """SELECT ra.*, ear.net_earnings AS trigger_net_earnings, ear.period_type AS trigger_period_type,
                              ear.activity_date AS trigger_activity_date, ear.payout_status AS trigger_payout_status,
                              ear.data_source AS trigger_data_source
                       FROM repayment_adjustments ra
                       LEFT JOIN earnings_activity_records ear ON ear.id = ra.trigger_earnings_id
                       WHERE ra.loan_application_id=?
                       ORDER BY ra.id DESC""",
                    (app["id"],),
                ).fetchall()
            ]
            earnings_activity = [
                {k: r[k] for k in r.keys() if k != "raw_payload_json"}
                for r in conn.execute(
                    "SELECT * FROM earnings_activity_records WHERE user_id=? ORDER BY activity_date DESC, id DESC LIMIT 30",
                    (worker["id"],),
                ).fetchall()
            ] if worker else []
            schedule_versions = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM repayment_schedule_versions WHERE loan_application_id=? ORDER BY version_no DESC, id DESC",
                    (app["id"],),
                ).fetchall()
            ]
            worker_connections = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM platform_connections WHERE user_id=? ORDER BY platform ASC",
                    (worker["id"],),
                ).fetchall()
            ] if worker else []
            collection_requests = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM repayment_collection_requests WHERE loan_application_id=? ORDER BY id DESC LIMIT 40",
                    (app_id,),
                ).fetchall()
            ]
            inst_settings = conn.execute(
                "SELECT affordability_cap_pct, default_collection_rate_pct, default_max_cycle_cap FROM nbfc_settings WHERE nbfc_institution_id=?",
                (inst_id,),
            ).fetchone()

            activity_history = []
            activity_history.append({
                "timestamp": app["created_at"],
                "event": "Application submitted",
                "actor": app["applicant_name"],
                "detail": f"Requested ₹{float(app['requested_amount'] or 0):,.0f} ({app['loan_reason']})",
            })
            for st_item in statements:
                activity_history.append({
                    "timestamp": st_item["created_at"],
                    "event": "Document uploaded",
                    "actor": app["applicant_name"],
                    "detail": f"{st_item['file_name']} — Status: {st_item['verification_status']}",
                })
            for dr in doc_reviews:
                activity_history.append({
                    "timestamp": dr["reviewed_at"],
                    "event": f"Document {str(dr['new_status']).lower()}",
                    "actor": "NBFC Credit Officer",
                    "detail": f"{dr['file_name']}: {dr['review_reason'] or ''}",
                })
            if app["decided_at"]:
                activity_history.append({
                    "timestamp": app["decided_at"],
                    "event": f"Application {str(app['status']).lower()}",
                    "actor": "NBFC Credit Officer",
                    "detail": app["decision_note"] or app["clarification_note"] or f"Status updated to {app['status']}",
                })
            if mandate and mandate.get("authorized_at"):
                activity_history.append({
                    "timestamp": mandate["authorized_at"],
                    "event": "Mandate authorized",
                    "actor": app["applicant_name"],
                    "detail": f"{mandate.get('bank_name')} ****{mandate.get('account_last4')}",
                })
            if app["disbursed_at"]:
                activity_history.append({
                    "timestamp": app["disbursed_at"],
                    "event": "Demo disbursement recorded",
                    "actor": "NBFC Credit Officer",
                    "detail": f"Disbursed ₹{float(app['approved_amount'] or app['requested_amount']):,.0f}",
                })
            for tx in transactions:
                activity_history.append({
                    "timestamp": tx["created_at"],
                    "event": f"Repayment event ({tx['status']})",
                    "actor": "Servicing Engine",
                    "detail": f"Collected ₹{float(tx['collected_amount'] or 0):,.0f} — {tx.get('note') or ''}",
                })
            for adj in repayment_adjustments:
                activity_history.append({
                    "timestamp": adj["created_at"],
                    "event": f"Adaptive adjustment ({adj['adjustment_type']})",
                    "actor": "Adaptive Repayment Engine",
                    "detail": adj["adjustment_reason"],
                })
            activity_history.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)

            repayment_rec = None
            if app["repayment_recommendation_json"]:
                try:
                    repayment_rec = json.loads(app["repayment_recommendation_json"])
                except Exception:
                    repayment_rec = None

            reg_dict = dict(registry) if registry else None
            wm_val = int(app["work_months"] or 0)
            avg_earn_val = float(reg_dict["avg_monthly_earnings"]) if reg_dict else 0.0
            jobs_val = int(reg_dict["completed_jobs"]) if reg_dict else 0
            rating_val = float(reg_dict["average_rating"]) if reg_dict else 0.0
            score_info = compute_rule_based_score(
                wm_val,
                avg_earn_val,
                jobs_val,
                rating_val,
            )
            score_info["inputs"] = {
                "work_months": wm_val,
                "avg_monthly_earnings": avg_earn_val,
                "completed_jobs": jobs_val,
                "average_rating": rating_val,
            }

            app_safe = sanitize_loan_dict(app)
            app_safe["affordability_cap_pct"] = float(inst_settings["affordability_cap_pct"] or 25.0) if inst_settings else 25.0
            limit_assessment = (
                progressive_limit_engine.evaluate_worker_limit_and_repayment_score(conn, int(app["user_id"]))
                if app["user_id"] is not None
                else None
            )
            agreement_details = progressive_limit_engine.build_digital_agreement_payload(
                conn, app, ctx["institution"]
            )
            bank_account = _get_worker_primary_bank_account(conn, app["user_id"])
            syn_summary = (
                synthetic_earnings_simulator.get_worker_synthetic_summary(conn, int(app["user_id"]))
                if app["user_id"] is not None
                else None
            )
            conn.close()
            worker_safe = sanitize_user_dict(worker)
            if worker_safe:
                worker_safe["worker_id_label"] = f"SRW{worker_safe['id']:06d}"
                app_safe["worker_id_label"] = worker_safe["worker_id_label"]

            self._json(
                {
                    "success": True,
                    "application": app_safe,
                    "worker": worker_safe,
                    "work_profile": reg_dict,
                    "credit_score_info": score_info,
                    "limit_assessment": limit_assessment,
                    "agreement_details": agreement_details,
                    "bank_account": bank_account,
                    "synthetic_simulation": syn_summary,
                    "repayment_recommendation": repayment_rec,
                    "repayment_schedules": schedules,
                    "repayment_adjustments": repayment_adjustments,
                    "repayment_schedule_versions": schedule_versions,
                    "earnings_activity_records": earnings_activity,
                    "platform_connections": worker_connections,
                    "loan_history": history,
                    "income_assessment": income_assessment,
                    "earnings_statements": statements,
                    "document_review_history": doc_reviews,
                    "verified_payouts": payouts,
                    "monthly_activity": activity,
                    "repayment_mandate": mandate,
                    "repayment_transactions": transactions,
                    "collection_requests": collection_requests,
                    "provider_readiness": payment_provider.get_provider_readiness(),
                    "activity_history": activity_history,
                    "audit_events": audit_events,
                }
            )
            return

        if path == "/api/nbfc/earnings-monitoring":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            records = []
            for r in conn.execute(
                """SELECT e.*, u.full_name AS worker_name, u.phone AS worker_phone
                   FROM earnings_activity_records e
                   JOIN users u ON u.id = e.user_id
                   WHERE EXISTS (SELECT 1 FROM loan_applications la WHERE la.user_id = u.id AND la.nbfc_institution_id = ?)
                   ORDER BY e.activity_date DESC, e.id DESC
                   LIMIT 150""",
                (inst_id,),
            ).fetchall():
                item = {k: r[k] for k in r.keys() if k != "raw_payload_json"}
                item["worker_phone"] = security_utils.mask_phone(item.get("worker_phone"))
                records.append(item)
            worker_rows = [
                dict(r)
                for r in conn.execute(
                    """SELECT u.id AS user_id, u.full_name, u.phone,
                              COALESCE(u.verified_platform, u.primary_platform) AS platform,
                              COALESCE(u.verified_partner_id, u.partner_id) AS partner_id,
                              la.id AS active_loan_id, la.status AS loan_status,
                              la.current_repayment_amount, la.previous_repayment_amount,
                              la.hardship_status, la.remaining_balance, la.last_adjustment_reason
                       FROM users u
                       LEFT JOIN loan_applications la
                           ON la.id = (SELECT l2.id FROM loan_applications l2
                                       WHERE l2.user_id = u.id
                                         AND l2.nbfc_institution_id = ?
                                         AND l2.status IN ('APPROVED','DISBURSED','ACTIVE')
                                       ORDER BY l2.id DESC LIMIT 1)
                       WHERE u.role='GIG_WORKER'
                         AND EXISTS (SELECT 1 FROM loan_applications l3 WHERE l3.user_id = u.id AND l3.nbfc_institution_id = ?)
                       ORDER BY u.id""",
                    (inst_id, inst_id),
                ).fetchall()
            ]
            trends = []
            for w in worker_rows:
                w["phone"] = security_utils.mask_phone(w.get("phone"))
                w["worker_id_label"] = f"SRW{w['user_id']:06d}"
                latest_two = conn.execute(
                    """SELECT id, period_type, activity_date, net_earnings, active_days, inactive_days,
                              zero_activity_days, completed_jobs, payout_status, data_source
                       FROM earnings_activity_records
                       WHERE user_id=? AND verification_status<>'REJECTED'
                       ORDER BY activity_date DESC, id DESC LIMIT 2""",
                    (w["user_id"],),
                ).fetchall()
                latest = dict(latest_two[0]) if latest_two else None
                prev = dict(latest_two[1]) if len(latest_two) > 1 else None
                trend_flag = "NO_UPDATES"
                if latest:
                    if latest["net_earnings"] <= 0 or latest["zero_activity_days"] >= 5:
                        trend_flag = "ZERO_OR_INACTIVE"
                    elif str(latest["payout_status"]).upper() == "DELAYED":
                        trend_flag = "DELAYED_PAYOUT"
                    elif int(latest["inactive_days"] or 0) >= 3:
                        trend_flag = "HIGH_INACTIVITY"
                    elif prev and float(latest["net_earnings"]) < float(prev["net_earnings"]) * 0.9:
                        trend_flag = "DECREASED"
                    elif prev and float(latest["net_earnings"]) > float(prev["net_earnings"]) * 1.1:
                        trend_flag = "INCREASED"
                    else:
                        trend_flag = "STABLE"
                w["latest_earnings"] = latest
                w["previous_earnings"] = prev
                w["trend_flag"] = trend_flag
                trends.append(w)
            syn_summary = synthetic_earnings_simulator.get_nbfc_synthetic_summary(conn, inst_id)
            conn.close()
            self._json(
                {
                    "success": True,
                    "records": records,
                    "worker_trends": trends,
                    "synthetic_simulation": syn_summary,
                }
            )
            return

        if path == "/api/nbfc/adaptive-repayments":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            adjustments = [
                dict(r)
                for r in conn.execute(
                    """SELECT ra.*, u.full_name AS worker_name, la.platform, la.status AS loan_status,
                              ear.activity_date AS trigger_activity_date, ear.period_type AS trigger_period_type,
                              ear.payout_status AS trigger_payout_status, ear.data_source AS trigger_data_source
                       FROM repayment_adjustments ra
                       JOIN users u ON u.id = ra.user_id
                       JOIN loan_applications la ON la.id = ra.loan_application_id
                       LEFT JOIN earnings_activity_records ear ON ear.id = ra.trigger_earnings_id
                       WHERE la.nbfc_institution_id = ?
                       ORDER BY ra.id DESC LIMIT 150""",
                    (inst_id,),
                ).fetchall()
            ]
            upcoming_schedules = [
                dict(r)
                for r in conn.execute(
                    """SELECT rs.*, u.full_name AS worker_name, la.platform, la.remaining_balance,
                              la.hardship_status, la.schedule_version
                       FROM repayment_schedules rs
                       JOIN loan_applications la ON la.id = rs.loan_application_id
                       JOIN users u ON u.id = rs.user_id
                       WHERE la.nbfc_institution_id = ?
                         AND rs.is_active=1 AND rs.status IN ('UPCOMING', 'DEFERRED', 'SCHEDULED', 'FAILED')
                       ORDER BY rs.due_date ASC, rs.id DESC LIMIT 150""",
                    (inst_id,),
                ).fetchall()
            ]
            transactions = [
                dict(r)
                for r in conn.execute(
                    """SELECT rt.*, u.full_name AS worker_name, la.platform
                       FROM repayment_transactions rt
                       JOIN users u ON u.id = rt.user_id
                       JOIN loan_applications la ON la.id = rt.loan_application_id
                       WHERE la.nbfc_institution_id = ?
                       ORDER BY rt.id DESC LIMIT 100""",
                    (inst_id,),
                ).fetchall()
            ]
            hardship_cases = [
                dict(r)
                for r in conn.execute(
                    """SELECT la.id AS loan_application_id, la.applicant_name, la.platform, la.hardship_status,
                              la.current_repayment_amount, la.previous_repayment_amount, la.remaining_balance,
                              la.last_adjustment_reason, la.last_adjustment_at
                       FROM loan_applications la
                       WHERE la.nbfc_institution_id = ?
                         AND la.hardship_status IS NOT NULL AND la.hardship_status <> 'NONE'
                       ORDER BY la.id DESC""",
                    (inst_id,),
                ).fetchall()
            ]
            mandates = [
                dict(r)
                for r in conn.execute(
                    """SELECT rm.*, u.full_name AS worker_name, la.platform, la.status AS loan_status,
                              la.approved_amount, la.requested_amount, la.amount_repaid, la.remaining_balance,
                              la.current_repayment_amount, la.previous_repayment_amount, la.next_repayment_date,
                              la.last_repayment_capacity, la.last_adjustment_reason, la.hardship_status,
                              la.collection_rate_pct AS loan_collection_rate_pct, la.max_collection_amount
                       FROM repayment_mandates rm
                       JOIN loan_applications la ON la.id = rm.loan_application_id
                       JOIN users u ON u.id = rm.user_id
                       WHERE la.nbfc_institution_id = ?
                       ORDER BY rm.id DESC""",
                    (inst_id,),
                ).fetchall()
            ]
            collection_requests = [
                dict(r)
                for r in conn.execute(
                    """SELECT rcr.*, u.full_name AS worker_name, la.platform, rm.provider_mandate_id, rm.max_debit_per_cycle
                       FROM repayment_collection_requests rcr
                       JOIN loan_applications la ON la.id = rcr.loan_application_id
                       JOIN users u ON u.id = rcr.user_id
                       LEFT JOIN repayment_mandates rm ON rm.id = rcr.mandate_id
                       WHERE la.nbfc_institution_id = ?
                       ORDER BY rcr.id DESC LIMIT 120""",
                    (inst_id,),
                ).fetchall()
            ]
            inst_set_row = conn.execute(
                "SELECT affordability_cap_pct, default_collection_rate_pct, default_max_cycle_cap FROM nbfc_settings WHERE nbfc_institution_id=?",
                (inst_id,),
            ).fetchone()
            inst_aff_pct = float(inst_set_row["affordability_cap_pct"] or 25.0) if inst_set_row else 25.0
            active_loans_overview = []
            for lr in conn.execute(
                """SELECT la.id, la.user_id, la.applicant_name, la.platform, la.status,
                          la.requested_amount, la.approved_amount, la.amount_repaid, la.remaining_balance,
                          la.collection_rate_pct, la.max_collection_amount,
                          la.current_repayment_amount, la.previous_repayment_amount, la.next_repayment_date,
                          la.last_repayment_capacity, la.last_adjustment_reason, la.hardship_status
                   FROM loan_applications la
                   WHERE la.nbfc_institution_id = ?
                     AND la.status IN ('APPROVED','DISBURSED','ACTIVE')
                   ORDER BY la.id DESC""",
                (inst_id,),
            ).fetchall():
                item = dict(lr)
                item["affordability_cap_pct"] = inst_aff_pct
                latest_adj = next((a for a in adjustments if int(a["loan_application_id"]) == int(lr["id"])), None)
                latest_col = next((c for c in collection_requests if int(c["loan_application_id"]) == int(lr["id"])), None)
                latest_tx = next((t for t in transactions if int(t["loan_application_id"]) == int(lr["id"])), None)
                latest_m = next((m for m in mandates if int(m["loan_application_id"]) == int(lr["id"])), None)
                item["latest_adjustment"] = latest_adj
                item["latest_collection_request"] = latest_col
                item["latest_transaction"] = latest_tx
                item["mandate"] = latest_m
                active_loans_overview.append(item)
            conn.close()
            self._json(
                {
                    "success": True,
                    "adjustments": adjustments,
                    "upcoming_schedules": upcoming_schedules,
                    "transactions": transactions,
                    "hardship_cases": hardship_cases,
                    "mandates": mandates,
                    "collection_requests": collection_requests,
                    "active_loans_overview": active_loans_overview,
                    "affordability_cap_pct": inst_aff_pct,
                    "provider_readiness": payment_provider.get_provider_readiness(),
                }
            )
            return

        if path == "/api/nbfc/platform-connections":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            rows = [
                dict(r)
                for r in conn.execute(
                    """SELECT pc.*, u.full_name AS worker_name, u.phone AS worker_phone
                       FROM platform_connections pc
                       JOIN users u ON u.id = pc.user_id
                       WHERE EXISTS (SELECT 1 FROM loan_applications la WHERE la.user_id = pc.user_id AND la.nbfc_institution_id = ?)
                       ORDER BY pc.updated_at DESC, pc.id DESC""",
                    (inst_id,),
                ).fetchall()
            ]
            for r in rows:
                r["worker_id_label"] = f"SRW{int(r['user_id']):06d}"
                r["worker_phone"] = security_utils.mask_phone(r.get("worker_phone"))
            conn.close()
            self._json(
                {
                    "success": True,
                    "connections": rows,
                    "connector_readiness": platform_adapters.get_all_connector_statuses(),
                }
            )
            return

        if path == "/api/worker/platforms":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            conns = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM platform_connections WHERE user_id=? ORDER BY id ASC",
                    (user_id,),
                ).fetchall()
            ]
            week_start = (date.today() - timedelta(days=6)).isoformat()
            month_start = (date.today() - timedelta(days=29)).isoformat()
            by_plat = [
                dict(r)
                for r in conn.execute(
                    """SELECT platform,
                              COUNT(*) AS updates_count,
                              COALESCE(SUM(CASE WHEN activity_date>=? THEN net_earnings ELSE 0 END), 0) AS week_net,
                              COALESCE(SUM(CASE WHEN activity_date>=? THEN net_earnings ELSE 0 END), 0) AS month_net,
                              COALESCE(SUM(completed_jobs), 0) AS total_jobs,
                              MAX(activity_date) AS latest_date,
                              MAX(data_source) AS primary_source
                       FROM earnings_activity_records
                       WHERE user_id=?
                         AND verification_status IN ('VERIFIED_API','VERIFIED_PDF','VERIFIED_NBFC')
                         AND data_source IN ('LIVE_PLATFORM_API','UPLOADED_PDF_NBFC_VERIFIED','NBFC_OFFICER_VERIFIED')
                       GROUP BY platform
                       ORDER BY week_net DESC""",
                    (week_start, month_start, user_id),
                ).fetchall()
            ]
            consolidated_7d = round(sum(float(r["week_net"] or 0.0) for r in by_plat), 2)
            consolidated_30d = round(sum(float(r["month_net"] or 0.0) for r in by_plat), 2)
            conn.close()
            self._json(
                {
                    "success": True,
                    "connections": conns,
                    "connector_readiness": platform_adapters.get_all_connector_statuses(),
                    "consolidated_summary": {
                        "connected_count": sum(1 for c in conns if c["connection_status"] != "DISCONNECTED"),
                        "consolidated_7d_net": consolidated_7d,
                        "consolidated_30d_net": consolidated_30d,
                        "by_platform": by_plat,
                    },
                }
            )
            return

        if path == "/api/nbfc/portfolio":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            counts = {
                r["status"]: r["n"]
                for r in conn.execute(
                    "SELECT status, COUNT(*) n FROM loan_applications WHERE nbfc_institution_id = ? GROUP BY status",
                    (inst_id,),
                ).fetchall()
            }
            mandate_counts = {
                r["status"]: r["n"]
                for r in conn.execute(
                    "SELECT m.status, COUNT(*) n FROM repayment_mandates m JOIN loan_applications a ON a.id=m.loan_application_id WHERE a.nbfc_institution_id = ? GROUP BY m.status",
                    (inst_id,),
                ).fetchall()
            }
            doc_counts: dict[str, int] = {}
            for st in conn.execute(
                "SELECT id, user_id, loan_application_id, reviewed_by_institution_id, verification_status FROM earnings_statements"
            ).fetchall():
                if _statement_accessible_to_institution(conn, st, inst_id):
                    vs = st["verification_status"]
                    doc_counts[vs] = doc_counts.get(vs, 0) + 1
            outstanding = conn.execute(
                "SELECT COALESCE(SUM(COALESCE(remaining_balance, approved_amount, 0)), 0) FROM loan_applications WHERE nbfc_institution_id = ? AND status='DISBURSED'",
                (inst_id,),
            ).fetchone()[0]
            total_requested = conn.execute(
                "SELECT COALESCE(SUM(requested_amount), 0) FROM loan_applications WHERE nbfc_institution_id = ?",
                (inst_id,),
            ).fetchone()[0]
            unread_notifs = conn.execute(
                "SELECT COUNT(*) FROM nbfc_notifications WHERE nbfc_institution_id = ? AND is_read=0",
                (inst_id,),
            ).fetchone()[0]
            conn.close()
            self._json(
                {
                    "success": True,
                    "applications": counts,
                    "mandates": mandate_counts,
                    "statements": doc_counts,
                    "outstanding_balance": outstanding,
                    "total_requested_amount": total_requested,
                    "unread_notifications": int(unread_notifs),
                }
            )
            return

        if path == "/api/worker/earnings":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            u = conn.execute(
                "SELECT verified_platform, verified_partner_id, primary_platform, partner_id, company_verified FROM users WHERE id=?",
                (user_id,),
            ).fetchone()
            plat = u["verified_platform"] or u["primary_platform"] if u else None
            pid = u["verified_partner_id"] or u["partner_id"] if u else None
            payouts = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM worker_payouts WHERE user_id=? ORDER BY payout_date DESC, id DESC",
                    (user_id,),
                ).fetchall()
            ]
            statements = [
                dict(r)
                for r in conn.execute(
                    """SELECT id, loan_application_id, platform, partner_id, file_name, file_type,
                              worker_name_extracted, earnings_period_label, payout_reference, payout_date,
                              period_start, period_end, gross_amount, deductions_amount, net_amount,
                              verification_status, verification_reason, is_scanned_or_unreadable,
                              review_note, reviewed_at, created_at
                       FROM earnings_statements WHERE user_id=? ORDER BY id DESC""",
                    (user_id,),
                ).fetchall()
            ]
            activity = []
            sample = None
            if plat and pid:
                activity = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT activity_month, active_days, completed_jobs, net_earnings, data_source FROM platform_monthly_activity WHERE platform=? AND partner_id=? ORDER BY activity_month DESC",
                        (plat, pid),
                    ).fetchall()
                ]
                sample = conn.execute(
                    """SELECT f.* FROM platform_payout_feed f WHERE f.platform=? AND f.partner_id=?
                       AND NOT EXISTS (SELECT 1 FROM worker_payouts p WHERE p.platform=f.platform AND p.partner_id=f.partner_id AND p.payout_reference=f.payout_reference)
                       ORDER BY f.payout_date DESC LIMIT 1""",
                    (plat, pid),
                ).fetchone()
            sums = conn.execute(
                """SELECT COALESCE(SUM(net_amount),0) net, COALESCE(SUM(gross_amount),0) gross,
                          COUNT(*) cnt FROM worker_payouts WHERE user_id=? AND payout_date>=date('now','-30 day')""",
                (user_id,),
            ).fetchone()
            payout_dates = []
            for r in conn.execute(
                "SELECT DISTINCT payout_date FROM worker_payouts WHERE user_id=? AND verification_status IN ('VERIFIED_MATCH','NBFC_VERIFIED') ORDER BY payout_date",
                (user_id,),
            ).fetchall():
                try:
                    payout_dates.append(date.fromisoformat(r["payout_date"]))
                except (TypeError, ValueError):
                    pass
            expected_next = None
            frequency_label = "Insufficient payout history"
            if len(payout_dates) >= 2:
                gaps = [
                    (payout_dates[i] - payout_dates[i - 1]).days
                    for i in range(1, len(payout_dates))
                    if (payout_dates[i] - payout_dates[i - 1]).days > 0
                ]
                if gaps:
                    gap = int(round(median(gaps)))
                    expected_next = (payout_dates[-1] + timedelta(days=gap)).isoformat()
                    frequency_label = (
                        "Weekly"
                        if gap <= 10
                        else ("Fortnightly" if gap <= 20 else ("Monthly" if gap <= 40 else "Irregular"))
                    )
            conn.close()
            # Dynamic earnings activity & summary for Earnings Activity view
            conn2 = sqlite3.connect(DB_PATH)
            conn2.row_factory = sqlite3.Row
            activity_records = [
                dict(r)
                for r in conn2.execute(
                    "SELECT * FROM earnings_activity_records WHERE user_id=? ORDER BY activity_date DESC, id DESC LIMIT 60",
                    (user_id,),
                ).fetchall()
            ]
            today_str = date.today().isoformat()
            week_start = (date.today() - timedelta(days=6)).isoformat()
            month_start = (date.today() - timedelta(days=29)).isoformat()
            verified_filter = (
                "verification_status IN ('VERIFIED_API','VERIFIED_PDF','VERIFIED_NBFC') "
                "AND data_source IN ('LIVE_PLATFORM_API','UPLOADED_PDF_NBFC_VERIFIED','NBFC_OFFICER_VERIFIED')"
            )
            pending_filter = "verification_status='PENDING_REVIEW'"
            synthetic_filter = (
                "(verification_status='SIMULATED_ONLY' "
                "OR data_source IN ('SIMULATED_TEST_DATA','SYNTHETIC_SIMULATION'))"
            )
            today_sum = conn2.execute(
                f"SELECT COALESCE(SUM(net_earnings),0) FROM earnings_activity_records WHERE user_id=? AND activity_date=? AND {verified_filter}",
                (user_id, today_str),
            ).fetchone()[0]
            week_sum = conn2.execute(
                f"SELECT COALESCE(SUM(net_earnings),0) FROM earnings_activity_records WHERE user_id=? AND activity_date>=? AND {verified_filter}",
                (user_id, week_start),
            ).fetchone()[0]
            month_sum = conn2.execute(
                f"""SELECT COALESCE(SUM(net_earnings),0) AS net,
                          COALESCE(SUM(active_days),0) AS active_d,
                          COALESCE(SUM(inactive_days),0) AS inactive_d,
                          COALESCE(SUM(zero_activity_days),0) AS zero_d,
                          COALESCE(SUM(completed_jobs),0) AS jobs,
                          COUNT(*) AS cnt
                   FROM earnings_activity_records
                   WHERE user_id=? AND activity_date>=? AND {verified_filter}""",
                (user_id, month_start),
            ).fetchone()
            latest_verified_row = conn2.execute(
                f"SELECT payout_status FROM earnings_activity_records WHERE user_id=? AND {verified_filter} ORDER BY activity_date DESC, id DESC LIMIT 1",
                (user_id,),
            ).fetchone()
            pending_sum = conn2.execute(
                f"""SELECT COALESCE(SUM(CASE WHEN activity_date=? THEN net_earnings ELSE 0 END),0) AS today_net,
                          COALESCE(SUM(CASE WHEN activity_date>=? THEN net_earnings ELSE 0 END),0) AS week_net,
                          COALESCE(SUM(CASE WHEN activity_date>=? THEN net_earnings ELSE 0 END),0) AS month_net,
                          COUNT(*) AS cnt
                   FROM earnings_activity_records
                   WHERE user_id=? AND activity_date>=? AND {pending_filter}""",
                (today_str, week_start, month_start, user_id, month_start),
            ).fetchone()
            synthetic_sum = conn2.execute(
                f"""SELECT COALESCE(SUM(CASE WHEN activity_date=? THEN net_earnings ELSE 0 END),0) AS today_net,
                          COALESCE(SUM(CASE WHEN activity_date>=? THEN net_earnings ELSE 0 END),0) AS week_net,
                          COALESCE(SUM(CASE WHEN activity_date>=? THEN net_earnings ELSE 0 END),0) AS month_net,
                          COUNT(*) AS cnt
                   FROM earnings_activity_records
                   WHERE user_id=? AND activity_date>=? AND {synthetic_filter}""",
                (today_str, week_start, month_start, user_id, month_start),
            ).fetchone()
            syn_worker_summary = synthetic_earnings_simulator.get_worker_synthetic_summary(conn2, user_id)
            conn2.close()
            self._json(
                {
                    "success": True,
                    "platform": plat,
                    "partner_id": pid,
                    "company_verified": bool(u and u["company_verified"]),
                    "payouts": payouts,
                    "statements": statements,
                    "monthly_activity": activity,
                    "earnings_activity_records": activity_records,
                    "activity_summary": {
                        "today_earnings": round(float(today_sum or 0.0), 2),
                        "week_earnings": round(float(week_sum or 0.0), 2),
                        "month_earnings": round(float(month_sum["net"] or 0.0), 2),
                        "active_days_30": int(month_sum["active_d"] or 0),
                        "inactive_days_30": int(month_sum["inactive_d"] or 0),
                        "zero_activity_days_30": int(month_sum["zero_d"] or 0),
                        "completed_jobs_30": int(month_sum["jobs"] or 0),
                        "verified_count_30": int(month_sum["cnt"] or 0),
                        "latest_payout_status": latest_verified_row["payout_status"] if latest_verified_row else "NONE",
                        "pending_today_earnings": round(float(pending_sum["today_net"] or 0.0), 2),
                        "pending_week_earnings": round(float(pending_sum["week_net"] or 0.0), 2),
                        "pending_month_earnings": round(float(pending_sum["month_net"] or 0.0), 2),
                        "pending_count_30": int(pending_sum["cnt"] or 0),
                        "synthetic_today_earnings": round(float(synthetic_sum["today_net"] or 0.0), 2),
                        "synthetic_week_earnings": round(float(synthetic_sum["week_net"] or 0.0), 2),
                        "synthetic_month_earnings": round(float(synthetic_sum["month_net"] or 0.0), 2),
                        "synthetic_count_30": int(synthetic_sum["cnt"] or 0),
                    },
                    "simulation_scenarios": platform_adapters.SIMULATION_SCENARIOS,
                    "last_30_days_net": sums["net"],
                    "last_30_days_gross": sums["gross"],
                    "verified_payout_count_30d": sums["cnt"],
                    "demo_sample_payout": dict(sample) if sample else None,
                    "expected_next_payout_date": expected_next,
                    "payout_frequency_estimate": frequency_label,
                    "source_notice": "Platform feed is synthetic/simulated classroom data. PDF verification requires NBFC officer review.",
                    "synthetic_simulation": syn_worker_summary,
                }
            )
            return

        if path == "/api/worker/synthetic-earnings":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            summary = synthetic_earnings_simulator.get_worker_synthetic_summary(conn, user_id)
            conn.close()
            self._json({"success": True, **summary})
            return

        if path == "/api/nbfc/synthetic-earnings":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = int(ctx["nbfc_institution_id"])
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            summary = synthetic_earnings_simulator.get_nbfc_synthetic_summary(conn, inst_id)
            alerts = risk_copilot.list_nbfc_risk_alerts(conn, institution_id=inst_id, limit=60)
            settings = _get_or_create_institution_settings(conn, ctx["institution"])
            conn.close()
            self._json({
                "success": True,
                **summary,
                "risk_alerts": alerts,
                "auto_collection_enabled": bool(int(settings.get("auto_collection_enabled") or 0)),
            })
            return

        if path == "/api/nbfc/risk-alerts":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = int(ctx["nbfc_institution_id"])
            query = parse_qs(parsed_url.query)
            status_f = (query.get("status") or [None])[0]
            uid_raw = (query.get("user_id") or [None])[0]
            uid_f = int(uid_raw) if uid_raw and uid_raw.isdigit() else None
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            alerts = risk_copilot.list_nbfc_risk_alerts(
                conn, institution_id=inst_id, status_filter=status_f, user_id=uid_f, limit=120
            )
            conn.close()
            self._json({"success": True, "alerts": alerts})
            return

        if path == "/api/nbfc/autonomous-collections":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            inst_id = int(ctx["nbfc_institution_id"])
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            jobs = [
                dict(r)
                for r in conn.execute(
                    """SELECT acj.*, u.full_name AS worker_name, la.status AS loan_status
                       FROM autonomous_collection_jobs acj
                       JOIN users u ON u.id = acj.user_id
                       JOIN loan_applications la ON la.id = acj.loan_application_id
                       WHERE acj.nbfc_institution_id=?
                       ORDER BY acj.id DESC LIMIT 50""",
                    (inst_id,),
                ).fetchall()
            ]
            settings = _get_or_create_institution_settings(conn, ctx["institution"])
            conn.close()
            self._json({
                "success": True,
                "demo_mode": autonomous_collector.is_demo_mode_enabled(),
                "auto_collection_enabled": bool(int(settings.get("auto_collection_enabled") or 0)),
                "jobs": jobs,
            })
            return

        if path == "/api/worker/language":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT preferred_language FROM users WHERE id=?", (user_id,)).fetchone()
            lang = str((row["preferred_language"] if row else None) or "en").lower()
            if lang not in ("en", "hi", "kn", "ta", "te"):
                lang = "en"
            conn.close()
            self._json({"success": True, "preferred_language": lang})
            return

        if path in (
            "/api/pdf/agreement",
            "/api/pdf/receipt",
            "/api/pdf/repayment-history",
            "/api/pdf/cycle-statement",
            "/api/pdf/earnings-summary",
        ):
            w_uid = self._authenticated_worker_id()
            nbfc_ctx = None
            if not w_uid:
                nbfc_ctx, _, _ = self._resolve_nbfc_session()
            if not w_uid and not nbfc_ctx:
                self._json({"success": False, "message": "Authentication required to download PDF documents."}, 401)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                if path == "/api/pdf/agreement":
                    loan_id = int((query.get("loan_id") or ["0"])[0])
                    loan = conn.execute("SELECT user_id, nbfc_institution_id FROM loan_applications WHERE id=?", (loan_id,)).fetchone()
                    if not loan:
                        self._json({"success": False, "message": "Loan not found."}, 404)
                        return
                    if w_uid and int(loan["user_id"]) != int(w_uid):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    if nbfc_ctx and int(loan["nbfc_institution_id"] or 0) != int(nbfc_ctx["nbfc_institution_id"]):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    pdf_bytes, fname = pdf_generator.generate_loan_agreement_pdf(conn, loan_id)
                elif path == "/api/pdf/receipt":
                    tx_id = int((query.get("tx_id") or ["0"])[0])
                    tx = conn.execute(
                        """SELECT rt.user_id, la.nbfc_institution_id
                           FROM repayment_transactions rt
                           JOIN loan_applications la ON la.id = rt.loan_application_id
                           WHERE rt.id=?""",
                        (tx_id,),
                    ).fetchone()
                    if not tx:
                        self._json({"success": False, "message": "Transaction not found."}, 404)
                        return
                    if w_uid and int(tx["user_id"]) != int(w_uid):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    if nbfc_ctx and int(tx["nbfc_institution_id"] or 0) != int(nbfc_ctx["nbfc_institution_id"]):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    pdf_bytes, fname = pdf_generator.generate_payment_receipt_pdf(conn, tx_id)
                elif path == "/api/pdf/repayment-history":
                    loan_id = int((query.get("loan_id") or ["0"])[0])
                    loan = conn.execute("SELECT user_id, nbfc_institution_id FROM loan_applications WHERE id=?", (loan_id,)).fetchone()
                    if not loan:
                        self._json({"success": False, "message": "Loan not found."}, 404)
                        return
                    if w_uid and int(loan["user_id"]) != int(w_uid):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    if nbfc_ctx and int(loan["nbfc_institution_id"] or 0) != int(nbfc_ctx["nbfc_institution_id"]):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    pdf_bytes, fname = pdf_generator.generate_repayment_history_pdf(conn, loan_id)
                elif path == "/api/pdf/cycle-statement":
                    target_uid = int((query.get("user_id") or [str(w_uid or 0)])[0])
                    cyc_raw = (query.get("cycle_number") or [None])[0]
                    cyc_num = int(cyc_raw) if cyc_raw and cyc_raw.isdigit() else None
                    if w_uid and target_uid != int(w_uid):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    if nbfc_ctx and not _worker_belongs_to_institution(conn, target_uid, int(nbfc_ctx["nbfc_institution_id"])):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    pdf_bytes, fname = pdf_generator.generate_cycle_statement_pdf(conn, target_uid, cyc_num)
                else:
                    target_uid = int((query.get("user_id") or [str(w_uid or 0)])[0])
                    if w_uid and target_uid != int(w_uid):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    if nbfc_ctx and not _worker_belongs_to_institution(conn, target_uid, int(nbfc_ctx["nbfc_institution_id"])):
                        self._json({"success": False, "message": "Forbidden."}, 403)
                        return
                    pdf_bytes, fname = pdf_generator.generate_earnings_summary_pdf(conn, target_uid)
                self._pdf(pdf_bytes, fname)
            except ValueError as exc:
                self._json({"success": False, "message": str(exc)}, 404)
            finally:
                conn.close()
            return

        if path == "/api/worker/servicing":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            user = conn.execute("SELECT phone, preferred_language FROM users WHERE id=?", (user_id,)).fetchone()
            apps = [
                sanitize_loan_dict(r)
                for r in conn.execute(
                    """SELECT la.id, la.nbfc_institution_id, la.platform, la.requested_amount, la.approved_amount,
                              la.amount_repaid, la.remaining_balance, la.status, la.loan_agreement_accepted,
                              la.agreement_version, la.agreement_accepted_at, la.repayment_frequency,
                              la.eligible_limit_at_application, la.internal_repayment_score_at_application,
                              la.borrower_tier_at_application, la.is_first_time_borrower,
                              la.repayment_mode, la.collection_rate_pct, la.max_collection_amount, la.tenure_months,
                              la.current_repayment_amount, la.previous_repayment_amount, la.next_repayment_date,
                              la.last_repayment_capacity, la.last_adjustment_reason, la.last_adjustment_at,
                              la.hardship_status, la.schedule_version, la.disbursed_at, la.created_at,
                              la.predicted_net_income, la.ml_model_version, la.repayment_recommendation_json,
                              la.pan_masked, la.pan_number,
                              COALESCE(ns.affordability_cap_pct, 25.0) AS affordability_cap_pct
                       FROM loan_applications la
                       LEFT JOIN nbfc_settings ns ON ns.nbfc_institution_id = la.nbfc_institution_id
                       WHERE la.user_id=? ORDER BY la.id DESC""",
                    (user_id,),
                ).fetchall()
            ]
            mandates = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM repayment_mandates WHERE user_id=? ORDER BY id DESC", (user_id,)
                ).fetchall()
            ]
            tx = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM repayment_transactions WHERE user_id=? ORDER BY id DESC", (user_id,)
                ).fetchall()
            ]
            schedules = [
                dict(r)
                for r in conn.execute(
                    """SELECT * FROM repayment_schedules
                       WHERE user_id=? AND (COALESCE(is_active,1)=1 OR status IN ('PAID','SETTLED'))
                       ORDER BY loan_application_id DESC, installment_no ASC""",
                    (user_id,),
                ).fetchall()
            ]
            adjustments = [
                dict(r)
                for r in conn.execute(
                    """SELECT ra.*, ear.net_earnings AS trigger_net_earnings, ear.gross_earnings AS trigger_gross_earnings,
                              ear.platform AS trigger_platform, ear.period_type AS trigger_period_type,
                              ear.activity_date AS trigger_activity_date, ear.payout_status AS trigger_payout_status,
                              ear.data_source AS trigger_data_source
                       FROM repayment_adjustments ra
                       LEFT JOIN earnings_activity_records ear ON ear.id = ra.trigger_earnings_id
                       WHERE ra.user_id=?
                       ORDER BY ra.id DESC LIMIT 60""",
                    (user_id,),
                ).fetchall()
            ]
            schedule_versions = [
                dict(r)
                for r in conn.execute(
                    """SELECT rsv.* FROM repayment_schedule_versions rsv
                       JOIN loan_applications la ON la.id = rsv.loan_application_id
                       WHERE la.user_id=?
                       ORDER BY rsv.id DESC LIMIT 30""",
                    (user_id,),
                ).fetchall()
            ]
            collection_requests = [
                dict(r)
                for r in conn.execute(
                    """SELECT * FROM repayment_collection_requests
                       WHERE user_id=?
                       ORDER BY id DESC LIMIT 40""",
                    (user_id,),
                ).fetchall()
            ]
            credit_limit = progressive_limit_engine.evaluate_worker_limit_and_repayment_score(conn, user_id)
            bank_account = _get_worker_primary_bank_account(conn, user_id)
            syn_summary = synthetic_earnings_simulator.get_worker_synthetic_summary(conn, user_id)
            conn.close()
            self._json(
                {
                    "success": True,
                    "applications": apps,
                    "mandates": mandates,
                    "transactions": tx,
                    "schedules": schedules,
                    "adjustments": adjustments,
                    "schedule_versions": schedule_versions,
                    "collection_requests": collection_requests,
                    "credit_limit": credit_limit,
                    "bank_account": bank_account,
                    "synthetic_simulation": syn_summary,
                    "preferred_language": str((user["preferred_language"] if user else None) or "en"),
                    "provider_readiness": payment_provider.get_provider_readiness(),
                }
            )
            return

        if path == "/api/worker-notifications":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, loan_application_id, title, message, is_read, created_at FROM worker_notifications WHERE user_id=? ORDER BY created_at DESC, id DESC",
                (user_id,),
            ).fetchall()
            conn.close()
            self._json({"success": True, "notifications": [dict(r) for r in rows]})
            return

        if path == "/api/worker-profile":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            user = conn.execute(
                """SELECT id, full_name, phone, primary_platform, partner_id,
                          company_verified, verified_platform, verified_partner_id,
                          pan_masked, pan_number, pan_verified, otp_verified, work_verified,
                          verification_status
                   FROM users WHERE id = ? AND role = 'GIG_WORKER'""",
                (user_id,),
            ).fetchone()
            if not user:
                conn.close()
                self._json({"success": False, "message": "Worker account not found."}, 404)
                return

            plat = user["verified_platform"] or user["primary_platform"]
            pid = user["verified_partner_id"] or user["partner_id"]
            verification = None
            if user["company_verified"] and plat and pid:
                record = conn.execute(
                    """SELECT c.company_name, r.partner_id, r.worker_name, r.joined_on, r.employment_status,
                              r.total_earnings, r.avg_monthly_earnings, r.working_days_30, r.active_hours_30,
                              r.completed_jobs, r.average_rating, r.data_source
                       FROM platform_worker_registry r
                       JOIN platform_companies c ON c.id = r.company_id
                       WHERE c.company_name = ? AND r.partner_id = ?""",
                    (plat, pid),
                ).fetchone()
                if record:
                    tenure_info = compute_gig_tenure_eligibility(
                        conn,
                        record["company_name"],
                        record["partner_id"],
                        record["joined_on"],
                    )
                    verification = dict(record)
                    verification.update(tenure_info)
                    effective_months = tenure_info["effective_tenure_months"]
                    verification["credit_score"] = compute_rule_based_score(
                        effective_months,
                        float(record["avg_monthly_earnings"] or 0),
                        int(record["completed_jobs"] or 0),
                        float(record["average_rating"] or 0),
                    )

            active_loan = conn.execute(
                """SELECT id, status FROM loan_applications
                   WHERE user_id=? AND status IN ('PENDING_NBFC_REVIEW','APPROVED','DISBURSED')
                   ORDER BY id DESC LIMIT 1""",
                (user_id,),
            ).fetchone()
            latest_ml = conn.execute(
                """SELECT id, loan_application_id, platform, model_version,
                          estimated_monthly_net_income, input_json, source_note,
                          prediction_timestamp, assessment_status, created_at
                   FROM income_assessments WHERE user_id=? ORDER BY id DESC LIMIT 1""",
                (user_id,),
            ).fetchone()
            verified_doc_income = conn.execute(
                """SELECT COALESCE(SUM(net_amount), 0) AS total_net, COUNT(*) AS cnt
                   FROM earnings_statements WHERE user_id=? AND verification_status='VERIFIED'""",
                (user_id,),
            ).fetchone()
            bank_account = _get_worker_primary_bank_account(conn, user_id)
            conn.close()

            user_safe = sanitize_user_dict(user)
            user_safe["name"] = user_safe.get("full_name")
            user_safe["platform"] = plat
            user_safe["partner_id"] = pid
            user_safe["company_verified"] = bool(user["company_verified"])
            user_safe["pan_verified"] = bool(user["pan_verified"])
            user_safe["otp_verified"] = bool(user["otp_verified"])
            user_safe["work_verified"] = bool(user["work_verified"])

            self._json(
                {
                    "success": True,
                    "user": user_safe,
                    "verification": verification,
                    "has_active_loan": bool(active_loan),
                    "active_loan": dict(active_loan) if active_loan else None,
                    "latest_ml_assessment": dict(latest_ml) if latest_ml else None,
                    "verified_document_summary": dict(verified_doc_income) if verified_doc_income else {"total_net": 0, "cnt": 0},
                    "bank_account": bank_account,
                    "ml_model_status": get_model_status(),
                }
            )
            return

        if path == "/api/worker/bank-account":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            rows = [
                sanitize_bank_account_dict(r)
                for r in conn.execute(
                    "SELECT * FROM worker_bank_accounts WHERE user_id=? ORDER BY is_primary DESC, id DESC",
                    (user_id,),
                ).fetchall()
            ]
            conn.close()
            self._json({"success": True, "bank_account": rows[0] if rows else None, "accounts": rows})
            return

        if path == "/api/worker/credit-limit":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            limit_info = progressive_limit_engine.evaluate_worker_limit_and_repayment_score(conn, user_id)
            conn.close()
            self._json({"success": True, "credit_limit": limit_info})
            return

        if path == "/api/worker/agreement":
            user_id = self._require_worker()
            if not user_id:
                return
            params = parse_qs(parsed_url.query)
            try:
                app_id = int(params.get("application_id", ["0"])[0])
            except ValueError:
                app_id = 0
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            app = conn.execute(
                "SELECT * FROM loan_applications WHERE id=? AND user_id=?",
                (app_id, user_id),
            ).fetchone()
            if not app:
                conn.close()
                self._json({"success": False, "message": "Loan application not found."}, 404)
                return
            inst = (
                conn.execute(
                    "SELECT * FROM nbfc_institutions WHERE id=?",
                    (app["nbfc_institution_id"],),
                ).fetchone()
                if app["nbfc_institution_id"] is not None
                else None
            )
            agreement = progressive_limit_engine.build_digital_agreement_payload(conn, app, inst)
            conn.close()
            self._json({"success": True, "agreement": agreement})
            return

        if path == "/api/worker-loans":
            user_id = self._require_worker()
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            worker = conn.execute(
                "SELECT phone FROM users WHERE id = ? AND role = 'GIG_WORKER'", (user_id,)
            ).fetchone()
            if not worker:
                conn.close()
                self._json({"success": False, "message": "Worker account not found."}, 404)
                return
            apps = [
                sanitize_loan_dict(row)
                for row in conn.execute(
                    """SELECT id, loan_reason, requested_amount, approved_amount, tenure_months,
                              repayment_frequency, ai_credit_score, risk_tier, predicted_net_income, ml_model_version,
                              repayment_recommendation_json, income_source_type,
                              assigned_nbfc, nbfc_contact_email, nbfc_institution_id,
                              platform, partner_id, loan_agreement_accepted, agreement_version, agreement_accepted_at,
                              eligible_limit_at_application, internal_repayment_score_at_application,
                              borrower_tier_at_application, is_first_time_borrower,
                              repayment_mode, interest_rate_apr, collection_rate_pct, max_collection_amount,
                              expected_repayment_date, current_repayment_amount, next_repayment_date,
                              hardship_status, amount_repaid, remaining_balance, disbursed_at,
                              status, decision_note, created_at, work_months, pan_masked, pan_number
                       FROM loan_applications WHERE user_id=? ORDER BY id DESC""",
                    (user_id,),
                ).fetchall()
            ]
            conn.close()
            self._json({"success": True, "applications": apps})
            return

        if path == "/api/applications":
            ctx = self._require_nbfc_context()
            if not ctx:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            rows = [
                sanitize_loan_dict(r)
                for r in conn.execute(
                    "SELECT * FROM loan_applications WHERE nbfc_institution_id = ? ORDER BY created_at DESC",
                    (ctx["nbfc_institution_id"],),
                ).fetchall()
            ]
            conn.close()
            self._json({"success": True, "applications": rows})
            return

        if path == "/api/loan-history":
            # Protected: owning worker (by verified user_id) or authenticated NBFC institution portfolio.
            worker_id = self._authenticated_worker_id()
            nbfc_ctx = None if worker_id else self._resolve_nbfc_session()[0]
            if not (worker_id or nbfc_ctx):
                self._json({"success": False, "message": "Authentication required."}, 401)
                return
            params = parse_qs(parsed_url.query)
            phone = normalize_phone(params.get("phone", [""])[0])
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            if worker_id:
                w = conn.execute("SELECT phone FROM users WHERE id=? AND role='GIG_WORKER'", (worker_id,)).fetchone()
                if not w or (phone and phone != w["phone"]):
                    conn.close()
                    self._json({"success": False, "message": "Access denied."}, 403)
                    return
                rows = [
                    sanitize_loan_dict(r)
                    for r in conn.execute(
                        "SELECT * FROM loan_applications WHERE user_id = ? ORDER BY created_at DESC",
                        (worker_id,),
                    ).fetchall()
                ]
            else:
                if not phone:
                    conn.close()
                    self._json({"success": False, "message": "Missing phone parameter"}, 400)
                    return
                rows = [
                    sanitize_loan_dict(r)
                    for r in conn.execute(
                        """SELECT la.*
                           FROM loan_applications la
                           JOIN users u ON u.id = la.user_id
                           WHERE u.role = 'GIG_WORKER'
                             AND u.phone = ?
                             AND la.nbfc_institution_id = ?
                           ORDER BY la.created_at DESC""",
                        (phone, nbfc_ctx["nbfc_institution_id"]),
                    ).fetchall()
                ]
            conn.close()
            total_apps = len(rows)
            approved = sum(1 for r in rows if r["status"] in ("APPROVED", "DISBURSED", "CLOSED"))
            rejected = sum(1 for r in rows if r["status"] == "REJECTED")
            total_borrowed = sum(float(r["requested_amount"] or 0) for r in rows if r["status"] in ("APPROVED", "DISBURSED", "CLOSED"))
            total_repaid = sum(float(r.get("amount_repaid") or 0) for r in rows)
            self._json(
                {
                    "success": True,
                    "history": rows,
                    "summary": {
                        "total_applications": total_apps,
                        "approved": approved,
                        "rejected": rejected,
                        "pending": total_apps - approved - rejected,
                        "total_borrowed": total_borrowed,
                        "total_repaid": total_repaid,
                    },
                }
            )
            return

        # Enforce strict public static file allowlist (blocks .db, .py, uploads/, ml/, .joblib).
        if path in PUBLIC_STATIC_FILES:
            self._serve_public_html(path)
            return

        self._json({"success": False, "message": "Resource not found."}, 404)

    def do_POST(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 10 * 1024 * 1024:
            self._json({"success": False, "message": "Request payload too large."}, 413)
            return
        post_data = self.rfile.read(content_length)
        raw_body_text = post_data.decode("utf-8", "replace") if post_data else ""
        content_type = str(self.headers.get("Content-Type") or "").lower()
        is_payu_inbound = path in ("/api/payments/payu/callback", "/api/payments/payu/webhook")
        if is_payu_inbound and ("application/x-www-form-urlencoded" in content_type or (raw_body_text and not raw_body_text.lstrip().startswith("{"))):
            parsed_form = parse_qs(raw_body_text, keep_blank_values=True)
            payload = {k: (v[0] if isinstance(v, list) and v else "") for k, v in parsed_form.items()}
        else:
            try:
                payload = json.loads(raw_body_text) if raw_body_text else {}
            except Exception:
                self._json({"success": False, "message": "Invalid JSON payload."}, 400)
                return

        # -------------------------------------------------------------
        # LOGOUT
        # -------------------------------------------------------------
        if path == "/api/logout":
            token, session, _ = self._get_active_session(payload)
            if token:
                ACTIVE_SESSIONS.pop(token, None)
            if session:
                actor_id = session.get("user_id") or session.get("nbfc_user_id")
                actor_role = session.get("role") or ("NBFC_OFFICER" if session.get("nbfc_user_id") else "GIG_WORKER")
                security_utils.log_audit(
                    DB_PATH,
                    action="LOGOUT",
                    actor_user_id=actor_id,
                    actor_role=actor_role,
                    ip_address=self._client_ip(),
                )
            self._json(
                {"success": True, "message": "Signed out safely."},
                200,
                extra_headers=[("Set-Cookie", "smartrepay_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")],
            )
            return

        # -------------------------------------------------------------
        # WORKER EARNINGS / SALARY SLIP PDF UPLOAD (PyMuPDF)
        # -------------------------------------------------------------
        if path == "/api/worker/earnings/upload":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            if not payload.get("consent_given"):
                self._json({"success": False, "message": "Please consent to statement processing before uploading."}, 400)
                return

            raw = str(payload.get("file_base64") or "")
            if "," in raw and raw.startswith("data:"):
                raw = raw.split(",", 1)[1]
            try:
                file_bytes = base64.b64decode(raw, validate=True)
            except Exception:
                self._json({"success": False, "message": "The uploaded file could not be decoded."}, 400)
                return

            orig_name = str(payload.get("file_name") or "statement.pdf")
            try:
                safe_orig = pdf_extractor.validate_pdf_bytes(file_bytes, orig_name)
            except ValueError as exc:
                self._json({"success": False, "message": str(exc)}, 400)
                return

            digest = hashlib.sha256(file_bytes).hexdigest()
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            worker = conn.execute(
                "SELECT full_name, verified_platform, verified_partner_id, primary_platform, partner_id, company_verified FROM users WHERE id=? AND role='GIG_WORKER'",
                (user_id,),
            ).fetchone()
            if not worker:
                conn.close()
                self._json({"success": False, "message": "Worker account not found."}, 404)
                return

            duplicate = conn.execute(
                "SELECT id FROM earnings_statements WHERE user_id=? AND file_sha256=?",
                (user_id, digest),
            ).fetchone()
            if duplicate:
                conn.close()
                self._json(
                    {"success": False, "message": f"This exact PDF was already uploaded as statement #{duplicate['id']}."},
                    409,
                )
                return

            stmt_loan_id = None
            if payload.get("loan_application_id") not in (None, ""):
                try:
                    req_lid = int(payload.get("loan_application_id"))
                except (TypeError, ValueError):
                    req_lid = 0
                own_loan = conn.execute(
                    "SELECT id FROM loan_applications WHERE id = ? AND user_id = ?",
                    (req_lid, user_id),
                ).fetchone()
                if not own_loan:
                    conn.close()
                    self._json({"success": False, "message": "Target loan application not found for this worker."}, 404)
                    return
                stmt_loan_id = int(own_loan["id"])

            supplied = {
                k: payload.get(k)
                for k in (
                    "worker_name",
                    "platform",
                    "partner_id",
                    "earnings_period",
                    "payout_reference",
                    "payout_date",
                    "period_start",
                    "period_end",
                    "gross_amount",
                    "deductions_amount",
                    "net_amount",
                )
            }
            extraction = pdf_extractor.extract_pdf_statement(file_bytes, supplied)
            fields = extraction["fields"]
            extracted_only = extraction["extracted_only"]
            is_unreadable = bool(extraction["is_scanned_or_unreadable"])

            account_platform = worker["verified_platform"] or worker["primary_platform"]
            account_partner = worker["verified_partner_id"] or worker["partner_id"]
            if (
                account_platform
                and extracted_only.get("platform")
                and extracted_only["platform"].strip().lower() != account_platform.strip().lower()
            ):
                conn.close()
                self._json(
                    {
                        "success": False,
                        "message": f"Extracted PDF platform ({extracted_only['platform']}) does not match your account platform ({account_platform}).",
                    },
                    400,
                )
                return

            if (
                account_partner
                and extracted_only.get("partner_id")
                and extracted_only["partner_id"].strip().upper() != account_partner.strip().upper()
            ):
                conn.close()
                self._json(
                    {
                        "success": False,
                        "message": f"Extracted PDF Partner ID ({extracted_only['partner_id']}) does not match your linked Partner ID ({account_partner}). You can only upload your own salary slip / earnings statement.",
                    },
                    400,
                )
                return

            platform = account_platform or fields.get("platform") or "Unspecified"
            partner = account_partner or fields.get("partner_id") or f"SRW{user_id:06d}"

            payout_ref = str(fields.get("payout_reference") or "").strip() or None
            payout_date = srext.normalize_date(fields.get("payout_date"))
            start = srext.normalize_date(fields.get("period_start")) or payout_date
            end = srext.normalize_date(fields.get("period_end")) or payout_date
            gross = fields.get("gross_amount")
            deductions = fields.get("deductions_amount")
            net = fields.get("net_amount")

            if gross is not None and deductions is not None and net is not None:
                if abs((gross - deductions) - net) > 5:
                    # Do not reject readable PDFs; flag for officer review rather than silent acceptance
                    vstatus = "MANUAL_REVIEW_REQUIRED"
                    reason = "Extracted gross minus deductions differs from net payout; flagged for NBFC manual review."
                else:
                    vstatus = extraction["suggested_status"]
                    reason = extraction["reason"]
            else:
                vstatus = extraction["suggested_status"]
                reason = extraction["reason"]

            if (
                vstatus == "PENDING_REVIEW"
                and worker["company_verified"]
                and worker["full_name"]
                and extracted_only.get("worker_name")
            ):
                acct_name = " ".join(str(worker["full_name"]).lower().split())
                pdf_name = " ".join(str(extracted_only["worker_name"]).lower().split())
                if acct_name and pdf_name and acct_name != pdf_name:
                    vstatus = "MANUAL_REVIEW_REQUIRED"
                    reason = f"Extracted Worker Name ({extracted_only['worker_name']}) does not match verified account holder ({worker['full_name']}); flagged for NBFC manual review."

            # Never auto-verify uploaded PDFs! Always PENDING_REVIEW or MANUAL_REVIEW_REQUIRED.
            if vstatus not in ("PENDING_REVIEW", "MANUAL_REVIEW_REQUIRED"):
                vstatus = "PENDING_REVIEW"

            server_filename = f"stmt_u{user_id}_{uuid.uuid4().hex[:12]}.pdf"
            file_path = UPLOAD_DIR / server_filename
            file_path.write_bytes(file_bytes)
            try:
                stored_rel_path = str(file_path.relative_to(Path(BASE_DIR)))
            except ValueError:
                stored_rel_path = server_filename

            cur = conn.cursor()
            cur.execute(
                """INSERT INTO earnings_statements
                   (user_id, loan_application_id, platform, partner_id, file_name, file_path, file_sha256, file_type,
                    payout_reference, payout_date, period_start, period_end,
                    gross_amount, deductions_amount, net_amount,
                    verification_status, verification_reason, extracted_fields_json,
                    worker_name_extracted, earnings_period_label, extraction_method, is_scanned_or_unreadable)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    user_id,
                    stmt_loan_id,
                    platform,
                    partner,
                    safe_orig,
                    stored_rel_path,
                    digest,
                    "pdf",
                    payout_ref,
                    payout_date,
                    start,
                    end,
                    gross,
                    deductions,
                    net,
                    vstatus,
                    reason,
                    json.dumps(extraction, default=str),
                    fields.get("worker_name"),
                    fields.get("earnings_period"),
                    "pymupdf",
                    1 if is_unreadable else 0,
                ),
            )
            sid = cur.lastrowid
            cur.execute(
                "INSERT INTO consent_records (user_id, consent_type, consent_version, consent_text, source_label) VALUES (?,?,?,?,?)",
                (
                    user_id,
                    "EARNINGS_STATEMENT_PROCESSING",
                    "1.0",
                    "Worker confirmed ownership of the PDF and consented to secure extraction and NBFC officer review.",
                    "WORKER_PDF_UPLOAD",
                ),
            )
            notif_title = (
                "Document manual review required"
                if vstatus == "MANUAL_REVIEW_REQUIRED"
                else "Document verification pending"
            )
            notif_msg = (
                f"Your uploaded PDF '{safe_orig}' (Statement #{sid}) has status {vstatus.replace('_', ' ').title()}. {reason}"
            )
            cur.execute(
                "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
                (user_id, stmt_loan_id, notif_title, notif_msg),
            )
            emit_nbfc_notification(
                conn,
                notification_type="DOCUMENT_UPLOADED",
                title="New PDF document uploaded" if not is_unreadable else "PDF requires manual review",
                message=f"{worker['full_name']} (SRW{user_id:06d}) uploaded {safe_orig} ({vstatus}).",
                loan_application_id=stmt_loan_id,
                worker_user_id=user_id,
                worker_name=worker["full_name"],
                worker_id_label=f"SRW{user_id:06d}",
                platform=platform,
                application_status=vstatus,
            )
            security_utils.log_audit(
                conn,
                action="PDF_STATEMENT_UPLOAD",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="earnings_statement",
                target_id=sid,
                status=vstatus,
                detail=f"Uploaded PDF statement #{sid}; unreadable={is_unreadable}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()

            self._json(
                {
                    "success": True,
                    "statement_id": sid,
                    "verification_status": vstatus,
                    "verification_reason": reason,
                    "is_scanned_or_unreadable": is_unreadable,
                    "extracted": {
                        "worker_name": fields.get("worker_name"),
                        "platform": platform,
                        "partner_id": partner,
                        "earnings_period": fields.get("earnings_period"),
                        "payout_reference": payout_ref,
                        "payout_date": payout_date,
                        "gross_amount": gross,
                        "deductions_amount": deductions,
                        "net_amount": net,
                    },
                    "notice": "Uploaded PDFs are never auto-verified. Final verification is performed by the NBFC officer.",
                },
                201,
            )
            return

        # -------------------------------------------------------------
        # NBFC DOCUMENT REVIEW (Verify / Reject PDF statement)
        # -------------------------------------------------------------
        if path == "/api/nbfc/review-document":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = ctx["nbfc_user_id"]
            inst_id = ctx["nbfc_institution_id"]
            inst_name = ctx["institution"]["company_name"]
            try:
                stmt_id = int(payload.get("statement_id", 0))
            except (TypeError, ValueError):
                stmt_id = 0
            decision = str(payload.get("decision", "")).strip().upper()
            review_reason = str(payload.get("review_reason", "")).strip()[:500]
            if not stmt_id or decision not in {"VERIFIED", "REJECTED", "CLARIFICATION_REQUIRED"}:
                self._json({"success": False, "message": "Choose a valid statement and VERIFIED, REJECTED, or CLARIFICATION_REQUIRED decision."}, 400)
                return
            if decision in {"REJECTED", "CLARIFICATION_REQUIRED"} and not review_reason:
                self._json({"success": False, "message": "Enter a review reason when rejecting or requesting clarification."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            stmt = conn.execute("SELECT * FROM earnings_statements WHERE id=?", (stmt_id,)).fetchone()
            if not stmt or not _statement_accessible_to_institution(conn, stmt, inst_id):
                conn.close()
                self._json({"success": False, "message": "Statement not found."}, 404)
                return

            # Allow officer to confirm amounts manually for scanned PDFs during verification.
            gross = pdf_extractor.parse_money(payload.get("gross_amount")) if payload.get("gross_amount") not in (None, "") else stmt["gross_amount"]
            deductions = pdf_extractor.parse_money(payload.get("deductions_amount")) if payload.get("deductions_amount") not in (None, "") else (stmt["deductions_amount"] or 0.0)
            net = pdf_extractor.parse_money(payload.get("net_amount")) if payload.get("net_amount") not in (None, "") else stmt["net_amount"]
            if decision == "VERIFIED" and (net is None or net <= 0):
                conn.close()
                self._json({"success": False, "message": "Verified documents require a positive net payout amount."}, 400)
                return

            prev_status = stmt["verification_status"]
            reason_text = review_reason or (
                "Verified by NBFC credit officer after reviewing PDF document."
                if decision == "VERIFIED"
                else "Rejected by NBFC credit officer."
            )
            cur = conn.cursor()
            cur.execute(
                """UPDATE earnings_statements
                   SET verification_status=?, verification_reason=?, review_note=?,
                       reviewed_by_nbfc_id=?, reviewed_by_institution_id=?, reviewed_at=CURRENT_TIMESTAMP,
                       gross_amount=COALESCE(?, gross_amount),
                       deductions_amount=COALESCE(?, deductions_amount),
                       net_amount=COALESCE(?, net_amount)
                   WHERE id=?""",
                (decision, reason_text, reason_text, nbfc_id, inst_id, gross, deductions, net, stmt_id),
            )
            cur.execute(
                """INSERT INTO document_review_history
                   (statement_id, nbfc_user_id, nbfc_institution_id, loan_application_id, previous_status, new_status, review_reason)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (stmt_id, nbfc_id, inst_id, stmt["loan_application_id"], prev_status, decision, reason_text),
            )

            if decision == "VERIFIED":
                ref = stmt["payout_reference"] or f"PDF-VER-{stmt_id}"
                p_date = stmt["payout_date"] or date.today().isoformat()
                g_val = float(gross if gross is not None else net)
                d_val = float(deductions or 0.0)
                n_val = float(net)
                cur.execute(
                    """INSERT OR IGNORE INTO worker_payouts
                       (user_id, statement_id, platform, partner_id, payout_reference, payout_date,
                        period_start, period_end, gross_amount, deductions_amount, net_amount,
                        verification_status, data_source)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NBFC_VERIFIED', 'UPLOADED_PDF_NBFC_VERIFIED')""",
                    (
                        stmt["user_id"],
                        stmt_id,
                        stmt["platform"],
                        stmt["partner_id"],
                        ref,
                        p_date,
                        stmt["period_start"] or p_date,
                        stmt["period_end"] or p_date,
                        g_val,
                        d_val,
                        n_val,
                    ),
                )
                adaptive_res = adaptive_repayment_engine.ingest_earnings_and_recalculate(
                    conn,
                    user_id=int(stmt["user_id"]),
                    raw_payload={
                        "event_key": f"PDF-STMT-{stmt_id}",
                        "payout_reference": ref,
                        "payout_date": p_date,
                        "platform": stmt["platform"],
                        "partner_id": stmt["partner_id"],
                        "period_type": "WEEKLY" if n_val <= 10000 else "MONTHLY",
                        "activity_date": p_date,
                        "period_start": stmt["period_start"] or p_date,
                        "period_end": stmt["period_end"] or p_date,
                        "gross_earnings": g_val,
                        "deductions_amount": d_val,
                        "net_earnings": n_val,
                        "payout_status": "PAID",
                        "consent_verified": True,
                    },
                    trusted_source="UPLOADED_PDF_NBFC_VERIFIED",
                    trusted_verification_status="VERIFIED_PDF",
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    nbfc_institution_id=inst_id,
                    ip_address=self._client_ip(),
                )
            else:
                adaptive_res = None

            title = (
                "Document verified"
                if decision == "VERIFIED"
                else ("Document clarification requested" if decision == "CLARIFICATION_REQUIRED" else "Document rejected")
            )
            msg = (
                f"Your earnings document '{stmt['file_name']}' (#{stmt_id}) status is now {decision.replace('_', ' ').lower()} by {inst_name}. Note: {reason_text}"
            )
            cur.execute(
                "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
                (stmt["user_id"], stmt["loan_application_id"], title, msg),
            )
            security_utils.log_audit(
                conn,
                action="NBFC_DOCUMENT_REVIEW",
                actor_user_id=nbfc_id,
                actor_role="NBFC_OFFICER",
                target_type="earnings_statement",
                target_id=stmt_id,
                status=decision,
                detail=f"Reviewed statement #{stmt_id} (inst={inst_id}): {prev_status} -> {decision}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            if adaptive_res and adaptive_res.get("nbfc_sse_events"):
                push_nbfc_sse_events(adaptive_res["nbfc_sse_events"])
            self._json({"success": True, "message": f"Document #{stmt_id} marked {decision.lower()}."})
            return

        if path == "/api/nbfc/verify-earnings":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = ctx["nbfc_user_id"]
            inst_id = ctx["nbfc_institution_id"]
            try:
                earnings_id = int(payload.get("earnings_id") or 0)
            except (TypeError, ValueError):
                earnings_id = 0
            decision = str(payload.get("decision") or "").strip().upper()
            review_note = str(payload.get("review_note") or "").strip()[:500]
            if not earnings_id or decision not in ("VERIFIED", "REJECTED"):
                self._json({"success": False, "message": "Provide valid earnings_id and decision (VERIFIED or REJECTED)."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                conn.execute("BEGIN IMMEDIATE")
                res = adaptive_repayment_engine.review_earnings_record(
                    conn,
                    earnings_id=earnings_id,
                    decision=decision,
                    review_note=review_note,
                    actor_nbfc_id=nbfc_id,
                    nbfc_institution_id=inst_id,
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except PermissionError:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": "Earnings record not found."}, 404)
                return
            except ValueError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 400)
                return
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": "Unable to verify earnings record."}, 500)
                return
            conn.close()
            if res.get("nbfc_sse_events"):
                push_nbfc_sse_events(res["nbfc_sse_events"])
            self._json(res, 200)
            return

        # -------------------------------------------------------------
        # WORKER REPAYMENT / NO-PAYOUT / MANDATE / LOAN ACCEPT
        # -------------------------------------------------------------
        if path == "/api/worker/no-payout":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            cycle = srext.normalize_date(payload.get("cycle_date")) or date.today().isoformat()
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            loans = conn.execute(
                "SELECT * FROM loan_applications WHERE user_id=? AND status='DISBURSED'",
                (user_id,),
            ).fetchall()
            created = 0
            for loan in loans:
                mandate = conn.execute(
                    "SELECT id FROM repayment_mandates WHERE loan_application_id=? AND user_id=? AND status='ACTIVE'",
                    (loan["id"], user_id),
                ).fetchone()
                if mandate and not conn.execute(
                    "SELECT id FROM repayment_transactions WHERE loan_application_id=? AND cycle_date=? AND status='NO_PAYOUT'",
                    (loan["id"], cycle),
                ).fetchone():
                    conn.execute(
                        "INSERT INTO repayment_transactions (loan_application_id, user_id, cycle_date, payout_net_amount, calculated_amount, collected_amount, status, note) VALUES (?,?,?,0,0,0,'NO_PAYOUT',?)",
                        (loan["id"], user_id, cycle, "No payout recorded for this cycle; income-linked collection is ₹0."),
                    )
                    created += 1
            user_plat_row = conn.execute(
                "SELECT COALESCE(verified_platform, primary_platform) AS p, COALESCE(verified_partner_id, partner_id) AS pid FROM users WHERE id=?",
                (user_id,),
            ).fetchone()
            adaptive_np = None
            if user_plat_row and user_plat_row["p"]:
                try:
                    adaptive_np = adaptive_repayment_engine.ingest_earnings_and_recalculate(
                        conn,
                        user_id=user_id,
                        raw_payload={
                            "event_key": f"NOPAY-{user_id}-{cycle}",
                            "platform": user_plat_row["p"],
                            "partner_id": user_plat_row["pid"] or f"SRW{user_id:06d}",
                            "period_type": "WEEKLY",
                            "activity_date": cycle,
                            "gross_earnings": 0.0,
                            "deductions_amount": 0.0,
                            "net_earnings": 0.0,
                            "completed_jobs": 0,
                            "active_days": 0,
                            "inactive_days": 7,
                            "zero_activity_days": 7,
                            "payout_status": "NO_PAYOUT",
                            "consent_verified": True,
                        },
                        trusted_source="WORKER_NO_PAYOUT_REPORT",
                        trusted_verification_status="PENDING_REVIEW",
                        actor_user_id=user_id,
                        actor_role="GIG_WORKER",
                        ip_address=self._client_ip(),
                    )
                except ValueError:
                    adaptive_np = None
            conn.commit()
            conn.close()
            if adaptive_np and adaptive_np.get("nbfc_sse_events"):
                push_nbfc_sse_events(adaptive_np["nbfc_sse_events"])
            self._json({"success": True, "records_created": created, "message": "No-payout cycle recorded. ₹0 collection made."})
            return

        if path == "/api/worker/loan-accept":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            try:
                app_id = int(payload.get("application_id", 0))
            except (ValueError, TypeError):
                app_id = 0
            if payload.get("terms_accepted") is not True:
                self._json(
                    {"success": False, "message": "Please review and explicitly check the borrower acknowledgment before accepting the Digital Loan Agreement."},
                    400,
                )
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            app = conn.execute(
                "SELECT * FROM loan_applications WHERE id=? AND user_id=?",
                (app_id, user_id),
            ).fetchone()
            if not app or app["status"] != "APPROVED":
                conn.close()
                self._json({"success": False, "message": "No approved offer is available to accept."}, 400)
                return
            if int(app["loan_agreement_accepted"] or 0) == 1:
                inst_row = (
                    conn.execute("SELECT * FROM nbfc_institutions WHERE id=?", (app["nbfc_institution_id"],)).fetchone()
                    if app["nbfc_institution_id"] is not None
                    else None
                )
                ag_payload = progressive_limit_engine.build_digital_agreement_payload(conn, app, inst_row)
                conn.close()
                self._json(
                    {
                        "success": True,
                        "already_accepted": True,
                        "agreement": ag_payload,
                        "message": "Digital Loan Agreement has already been accepted.",
                    }
                )
                return

            worker_row = conn.execute(
                "SELECT full_name FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            worker_name = (
                (worker_row["full_name"] if worker_row and worker_row["full_name"] else app["applicant_name"])
                or f"Worker #{user_id}"
            )
            inst_row = (
                conn.execute("SELECT * FROM nbfc_institutions WHERE id=?", (app["nbfc_institution_id"],)).fetchone()
                if app["nbfc_institution_id"] is not None
                else None
            )
            ag_payload = progressive_limit_engine.build_digital_agreement_payload(conn, app, inst_row)
            sanctioned_amt = float(app["approved_amount"] or app["requested_amount"] or 0)
            ag_version = ag_payload["agreement_version"]
            ack_text = progressive_limit_engine.BORROWER_ACKNOWLEDGMENT_TEXT
            terms_snapshot = json.dumps(ag_payload)
            client_ip = self._client_ip()

            conn.execute(
                """UPDATE loan_applications
                   SET loan_agreement_accepted=1,
                       agreement_version=?,
                       agreement_accepted_at=CURRENT_TIMESTAMP,
                       agreement_text_snapshot=?,
                       agreement_terms_json=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (ag_version, ack_text, terms_snapshot, app_id),
            )
            conn.execute(
                """INSERT INTO loan_agreements
                   (loan_application_id, user_id, nbfc_institution_id, agreement_version,
                    approved_principal, interest_rate_apr, applicable_fees, total_repayment_amount,
                    tenure_months, repayment_frequency, collection_rate_pct, max_collection_amount,
                    acknowledgment_text, terms_snapshot_json, accepted_by_borrower, accepted_at, ip_address)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP, ?)
                   ON CONFLICT(loan_application_id) DO UPDATE SET
                     accepted_by_borrower=1,
                     accepted_at=CURRENT_TIMESTAMP,
                     acknowledgment_text=excluded.acknowledgment_text,
                     terms_snapshot_json=excluded.terms_snapshot_json,
                     ip_address=excluded.ip_address""",
                (
                    app_id,
                    user_id,
                    app["nbfc_institution_id"],
                    ag_version,
                    ag_payload["approved_principal"],
                    ag_payload["interest_rate_apr"],
                    ag_payload["applicable_fees"],
                    ag_payload["total_repayment_amount"],
                    ag_payload["tenure_months"],
                    ag_payload["repayment_frequency"],
                    ag_payload["collection_rate_pct"],
                    ag_payload["max_collection_amount"],
                    ack_text,
                    terms_snapshot,
                    client_ip,
                ),
            )
            conn.execute(
                "INSERT INTO consent_records (user_id, consent_type, consent_version, consent_text, source_label) VALUES (?,?,?,?,?)",
                (
                    user_id,
                    "DIGITAL_LOAN_AGREEMENT",
                    ag_version,
                    f"#APP-{app_id}: {ack_text}",
                    "WORKER_AGREEMENT_ACCEPTANCE",
                ),
            )
            notif_payload = emit_nbfc_notification(
                conn,
                notification_type="LOAN_TERMS_ACCEPTED",
                title="Borrower accepted Digital Loan Agreement",
                message=(
                    f"{worker_name} (SRW{user_id:06d}) accepted Digital Loan Agreement ({ag_version}) for "
                    f"#APP-{app_id} (₹{sanctioned_amt:,.0f}). UPI Autopay mandate remains a separate authorization step."
                ),
                nbfc_institution_id=app["nbfc_institution_id"],
                target_nbfc_user_id=app["decided_by_nbfc_id"],
                loan_application_id=app_id,
                worker_user_id=user_id,
                worker_name=worker_name,
                worker_id_label=f"SRW{user_id:06d}",
                platform=app["platform"],
                requested_amount=sanctioned_amt,
                application_status=app["status"],
            )
            security_utils.log_audit(
                conn,
                action="DIGITAL_AGREEMENT_ACCEPTED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="loan_application",
                target_id=app_id,
                status="SUCCESS",
                detail=f"Digital Loan Agreement {ag_version} accepted for #APP-{app_id}; separate UPI mandate required; nbfc_notified={bool(notif_payload)}",
                ip_address=client_ip,
            )
            updated_app = conn.execute("SELECT * FROM loan_applications WHERE id=?", (app_id,)).fetchone()
            ag_out = progressive_limit_engine.build_digital_agreement_payload(conn, updated_app, inst_row)
            conn.commit()
            conn.close()
            self._json(
                {
                    "success": True,
                    "notified_nbfc": bool(notif_payload),
                    "agreement": ag_out,
                    "message": "Digital Loan Agreement accepted and recorded. Note: UPI Autopay mandate authorization is a separate step before disbursement.",
                }
            )
            return

        if path == "/api/worker/mandate-authorize":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            try:
                app_id = int(payload.get("application_id", 0))
            except (ValueError, TypeError):
                app_id = 0
            bank = str(payload.get("bank_name", "")).strip()[:60]
            last4 = re.sub(r"\D", "", str(payload.get("account_last4", "")))
            if not bank or not re.fullmatch(r"\d{4}", last4):
                self._json(
                    {"success": False, "message": "Enter a bank name and the last four digits of the account."},
                    400,
                )
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            app = conn.execute(
                "SELECT * FROM loan_applications WHERE id=? AND user_id=?",
                (app_id, user_id),
            ).fetchone()
            if not app or app["status"] != "APPROVED" or not app["loan_agreement_accepted"]:
                conn.close()
                self._json(
                    {"success": False, "message": "Accept the approved loan terms before authorizing the demo mandate."},
                    400,
                )
                return
            rate = float(app["collection_rate_pct"] or 10)
            cap = float(app["max_collection_amount"] or 600)
            conn.execute(
                """INSERT INTO repayment_mandates
                   (loan_application_id, user_id, mandate_type, bank_name, account_last4, collection_rate_pct, max_debit_per_cycle, status, provider_reference, authorized_at, environment_mode, provider_name)
                   VALUES (?, ?, 'DEMO_SIMULATED_ONLY', ?, ?, ?, ?, 'ACTIVE', ?, CURRENT_TIMESTAMP, 'DEMO', 'DEMO_LOCAL')
                   ON CONFLICT(loan_application_id) DO UPDATE SET
                     mandate_type='DEMO_SIMULATED_ONLY',
                     bank_name=excluded.bank_name,
                     account_last4=excluded.account_last4,
                     status='ACTIVE',
                     provider_reference=excluded.provider_reference,
                     environment_mode='DEMO',
                     provider_name='DEMO_LOCAL',
                     authorized_at=CURRENT_TIMESTAMP""",
                (app_id, user_id, bank, last4, rate, cap, f"DEMO-MANDATE-{app_id}-{user_id}"),
            )
            conn.execute(
                "INSERT INTO consent_records (user_id, consent_type, consent_version, consent_text, source_label) VALUES (?,?,?,?,?)",
                (
                    user_id,
                    "DEMO_REPAYMENT_MANDATE",
                    "1.0",
                    "Worker linked payout bank suffix for DEMO simulation only (does not authorize real or PayU UPI Autopay debits).",
                    "WORKER_DEMO_ACTION",
                ),
            )
            worker_row = conn.execute("SELECT full_name FROM users WHERE id=?", (user_id,)).fetchone()
            worker_name = (worker_row["full_name"] if worker_row and worker_row["full_name"] else app["applicant_name"]) or f"Worker #{user_id}"
            sanctioned_amt = float(app["approved_amount"] or app["requested_amount"] or 0)
            emit_nbfc_notification(
                conn,
                notification_type="MANDATE_AUTHORIZED",
                title="Bank account & mandate authorized",
                message=f"{worker_name} (SRW{user_id:06d}) linked {bank} (••••{last4}) for #APP-{app_id} (₹{sanctioned_amt:,.0f}). Ready to disburse.",
                nbfc_institution_id=app["nbfc_institution_id"],
                target_nbfc_user_id=app["decided_by_nbfc_id"],
                loan_application_id=app_id,
                worker_user_id=user_id,
                worker_name=worker_name,
                worker_id_label=f"SRW{user_id:06d}",
                platform=app["platform"],
                requested_amount=sanctioned_amt,
                application_status=app["status"],
            )
            security_utils.log_audit(
                conn,
                action="MANDATE_AUTHORIZED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="loan_application",
                target_id=app_id,
                status="SUCCESS",
                detail=f"Bank {bank} ****{last4} authorized for #APP-{app_id}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "message": f"Payout bank suffix {bank} (••••{last4}) linked in DEMO mode (simulated only; use PayU UPI Autopay below for provider mandate authorization)."})
            return

        if path == "/api/worker/bank-account":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            holder_name = str(payload.get("account_holder_name", "")).strip()[:100]
            bank_name = str(payload.get("bank_name", "")).strip()[:80]
            ifsc = security_utils.normalize_ifsc(payload.get("ifsc_code"))
            acc_num = security_utils.normalize_bank_account(payload.get("account_number"))
            confirm_acc = payload.get("confirm_account_number")
            acc_type = str(payload.get("account_type", "SAVINGS")).strip().upper()
            run_sim = bool(payload.get("run_simulated_verification", False))

            if len(holder_name) < 2:
                self._json({"success": False, "message": "Enter the bank account holder name."}, 400)
                return
            if len(bank_name) < 2:
                self._json({"success": False, "message": "Enter a valid bank name."}, 400)
                return
            if not security_utils.is_valid_ifsc(ifsc):
                self._json({"success": False, "message": "Enter a valid 11-character IFSC code (e.g. HDFC0001234)."}, 400)
                return
            if not security_utils.is_valid_bank_account(acc_num):
                self._json({"success": False, "message": "Enter a valid bank account number (9 to 18 digits)."}, 400)
                return
            if confirm_acc is not None and security_utils.normalize_bank_account(confirm_acc) != acc_num:
                self._json({"success": False, "message": "Bank account number and confirmation do not match."}, 400)
                return
            if acc_type not in {"SAVINGS", "CURRENT"}:
                self._json({"success": False, "message": "Account type must be SAVINGS or CURRENT."}, 400)
                return

            try:
                security_utils.verify_pan_keys_configured()
                acc_enc = security_utils.encrypt_bank_account(acc_num)
                acc_hash = security_utils.hash_bank_account(acc_num, ifsc)
            except security_utils.PanConfigurationError:
                self._json({"success": False, "message": "Encryption service is not configured."}, 503)
                return

            acc_masked = security_utils.mask_bank_account(acc_num)
            last4 = acc_num[-4:]

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            worker_row = conn.execute("SELECT full_name FROM users WHERE id=?", (user_id,)).fetchone()
            reg_name = worker_row["full_name"] if worker_row else ""
            match_status, match_note = security_utils.names_match_for_bank(holder_name, reg_name)

            ver_status = "PENDING_VERIFICATION"
            ver_method = "PENDING_REVIEW"
            ver_ref = None
            reviewed_at_sql = "NULL"
            if run_sim and match_status in ("EXACT_MATCH", "MATCHED"):
                ver_status = "VERIFIED"
                ver_method = "SIMULATED_PENNY_DROP"
                ver_ref = f"SIM-BANK-{user_id}-{secrets.token_hex(4).upper()}"
                reviewed_at_sql = "CURRENT_TIMESTAMP"

            conn.execute("UPDATE worker_bank_accounts SET is_primary=0, updated_at=CURRENT_TIMESTAMP WHERE user_id=?", (user_id,))
            cur = conn.cursor()
            cur.execute(
                f"""INSERT INTO worker_bank_accounts
                    (user_id, account_holder_name, bank_name, ifsc_code, account_type,
                     account_number_encrypted, account_number_masked, account_number_hash, account_last4,
                     verification_status, verification_method, verification_reference,
                     name_match_status, name_match_note, reviewed_at, is_primary)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, {reviewed_at_sql}, 1)""",
                (
                    user_id, holder_name, bank_name, ifsc, acc_type,
                    acc_enc, acc_masked, acc_hash, last4,
                    ver_status, ver_method, ver_ref, match_status, match_note,
                ),
            )
            bank_id = cur.lastrowid
            saved = sanitize_bank_account_dict(
                conn.execute("SELECT * FROM worker_bank_accounts WHERE id=?", (bank_id,)).fetchone()
            )
            security_utils.log_audit(
                conn,
                action="WORKER_BANK_ACCOUNT_SAVED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="worker_bank_account",
                target_id=bank_id,
                status=ver_status,
                detail=f"Bank={bank_name} IFSC={ifsc} Mask={acc_masked} Match={match_status}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            msg = (
                f"Payout bank account {bank_name} ({acc_masked}) verified in SIMULATED mode ({ver_ref})."
                if ver_status == "VERIFIED"
                else f"Payout bank account {bank_name} ({acc_masked}) saved ({ver_status}). {match_note}"
            )
            self._json({"success": True, "bank_account": saved, "message": msg}, 201)
            return

        if path == "/api/worker/bank-account/verify":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            bank_id = payload.get("bank_account_id")
            if bank_id:
                row = conn.execute(
                    "SELECT * FROM worker_bank_accounts WHERE id=? AND user_id=?",
                    (int(bank_id), user_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM worker_bank_accounts WHERE user_id=? ORDER BY is_primary DESC, id DESC LIMIT 1",
                    (user_id,),
                ).fetchone()
            if not row:
                conn.close()
                self._json({"success": False, "message": "Save a payout bank account first before verifying."}, 404)
                return
            worker_row = conn.execute("SELECT full_name FROM users WHERE id=?", (user_id,)).fetchone()
            match_status, match_note = security_utils.names_match_for_bank(
                row["account_holder_name"], worker_row["full_name"] if worker_row else ""
            )
            if match_status not in ("EXACT_MATCH", "MATCHED"):
                conn.execute(
                    """UPDATE worker_bank_accounts
                       SET verification_status='PENDING_VERIFICATION', name_match_status=?, name_match_note=?, updated_at=CURRENT_TIMESTAMP
                       WHERE id=?""",
                    (match_status, match_note, row["id"]),
                )
                conn.commit()
                out = sanitize_bank_account_dict(conn.execute("SELECT * FROM worker_bank_accounts WHERE id=?", (row["id"],)).fetchone())
                conn.close()
                self._json({
                    "success": False,
                    "bank_account": out,
                    "message": f"Automated simulated check flagged name {match_status}. NBFC officer review is required before disbursement.",
                }, 400)
                return

            sim_ref = f"SIM-PENNY-{row['id']}-{secrets.token_hex(4).upper()}"
            conn.execute(
                """UPDATE worker_bank_accounts
                   SET verification_status='VERIFIED',
                       verification_method='SIMULATED_PENNY_DROP',
                       verification_reference=?,
                       name_match_status=?,
                       name_match_note=?,
                       rejection_reason=NULL,
                       reviewed_at=CURRENT_TIMESTAMP,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (sim_ref, match_status, match_note, row["id"]),
            )
            security_utils.log_audit(
                conn,
                action="WORKER_BANK_VERIFICATION_SIMULATED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="worker_bank_account",
                target_id=row["id"],
                status="VERIFIED",
                detail=f"Simulated penny-drop verification passed ({sim_ref}) for {row['bank_name']} {row['account_number_masked']}",
                ip_address=self._client_ip(),
            )
            out = sanitize_bank_account_dict(conn.execute("SELECT * FROM worker_bank_accounts WHERE id=?", (row["id"],)).fetchone())
            conn.commit()
            conn.close()
            self._json({
                "success": True,
                "bank_account": out,
                "message": f"Payout bank account verified in SIMULATED mode (Ref: {sim_ref}). Note: UPI Autopay mandate authorization remains a separate step.",
            })
            return

        if path == "/api/nbfc/verify-bank-account":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = ctx["nbfc_user_id"]
            inst_id = ctx["nbfc_institution_id"]
            try:
                bank_id = int(payload.get("bank_account_id", 0))
            except (TypeError, ValueError):
                bank_id = 0
            decision = str(payload.get("decision", "")).strip().upper()
            reason = str(payload.get("reason") or payload.get("note") or "").strip()[:300]
            if not bank_id or decision not in {"VERIFIED", "REJECTED"}:
                self._json({"success": False, "message": "Provide a valid bank_account_id and decision (VERIFIED or REJECTED)."}, 400)
                return
            if decision == "REJECTED" and not reason:
                self._json({"success": False, "message": "Enter a rejection reason when rejecting a bank account."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM worker_bank_accounts WHERE id=?", (bank_id,)).fetchone()
            if not row:
                conn.close()
                self._json({"success": False, "message": "Bank account record not found."}, 404)
                return
            # Tenant isolation: ensure this worker has an application under this NBFC institution
            has_rel = conn.execute(
                "SELECT 1 FROM loan_applications WHERE user_id=? AND nbfc_institution_id=? LIMIT 1",
                (row["user_id"], inst_id),
            ).fetchone()
            if not has_rel:
                conn.close()
                self._json({"success": False, "message": "Access denied for this borrower's bank account."}, 403)
                return

            ver_ref = row["verification_reference"] or f"NBFC-BANK-{bank_id}-{secrets.token_hex(3).upper()}"
            conn.execute(
                """UPDATE worker_bank_accounts
                   SET verification_status=?,
                       verification_method='NBFC_OFFICER_REVIEW',
                       verification_reference=?,
                       reviewed_by_nbfc_id=?,
                       reviewed_at=CURRENT_TIMESTAMP,
                       rejection_reason=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (decision, ver_ref, nbfc_id, reason if decision == "REJECTED" else None, bank_id),
            )
            conn.execute(
                "INSERT INTO worker_notifications (user_id, title, message) VALUES (?, ?, ?)",
                (
                    row["user_id"],
                    f"Bank account {decision.lower()}",
                    f"Your payout bank account {row['bank_name']} ({row['account_number_masked']}) was {decision.lower()} by {ctx['institution']['company_name']}."
                    + (f" Reason: {reason}" if decision == "REJECTED" else ""),
                ),
            )
            security_utils.log_audit(
                conn,
                action="NBFC_BANK_ACCOUNT_REVIEW",
                actor_user_id=nbfc_id,
                actor_role="NBFC_OFFICER",
                target_type="worker_bank_account",
                target_id=bank_id,
                status=decision,
                detail=f"Decision={decision} Ref={ver_ref}",
                ip_address=self._client_ip(),
            )
            out = sanitize_bank_account_dict(conn.execute("SELECT * FROM worker_bank_accounts WHERE id=?", (bank_id,)).fetchone())
            conn.commit()
            conn.close()
            self._json({"success": True, "bank_account": out, "message": f"Bank account #{bank_id} marked {decision}."})
            return

        if path == "/api/worker/notifications/read":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            notif_id = payload.get("notification_id")
            conn = sqlite3.connect(DB_PATH)
            if notif_id:
                conn.execute(
                    "UPDATE worker_notifications SET is_read=1 WHERE id=? AND user_id=?",
                    (int(notif_id), user_id),
                )
            else:
                conn.execute("UPDATE worker_notifications SET is_read=1 WHERE user_id=?", (user_id,))
            conn.commit()
            conn.close()
            self._json({"success": True, "message": "Notifications marked as read."})
            return

        if path == "/api/nbfc/notifications/read":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            inst_id = ctx["nbfc_institution_id"]
            notif_id = payload.get("notification_id")
            conn = sqlite3.connect(DB_PATH)
            if notif_id:
                try:
                    nid_int = int(notif_id)
                except (TypeError, ValueError):
                    conn.close()
                    self._json({"success": False, "message": "Invalid notification id."}, 400)
                    return
                cur = conn.execute(
                    "UPDATE nbfc_notifications SET is_read=1 WHERE id=? AND nbfc_institution_id=?",
                    (nid_int, inst_id),
                )
                if cur.rowcount == 0:
                    conn.close()
                    self._json({"success": False, "message": "Notification not found."}, 404)
                    return
            else:
                conn.execute("UPDATE nbfc_notifications SET is_read=1 WHERE nbfc_institution_id=?", (inst_id,))
            conn.commit()
            conn.close()
            self._json({"success": True, "message": "NBFC notifications marked as read."})
            return

        if path == "/api/nbfc/settings":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = ctx["nbfc_user_id"]
            inst_id = ctx["nbfc_institution_id"]
            try:
                aff_pct = float(payload.get("affordability_cap_pct", 25.0))
                rate_pct = float(payload.get("default_collection_rate_pct", 10.0))
                max_cap = float(payload.get("default_max_cycle_cap", 600.0))
                min_ten = int(payload.get("min_tenure_months", 4))
                max_loan = float(payload.get("max_loan_amount", 25000.0))
            except (TypeError, ValueError):
                self._json({"success": False, "message": "Enter valid numeric policy values."}, 400)
                return
            if not (10 <= aff_pct <= 40) or not (1 <= rate_pct <= 25) or not (100 <= max_cap <= 10000) or not (1 <= min_ten <= 24) or not (2000 <= max_loan <= 100000):
                self._json({"success": False, "message": "Settings values are outside allowed policy ranges."}, 400)
                return
            auto_col = 1 if bool(payload.get("auto_collection_enabled")) else 0
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            _get_or_create_institution_settings(conn, ctx["institution"])
            conn.execute(
                """UPDATE nbfc_settings
                   SET institution_name=?, affordability_cap_pct=?, default_collection_rate_pct=?,
                       default_max_cycle_cap=?, min_tenure_months=?, max_loan_amount=?,
                       auto_collection_enabled=?, auto_collection_updated_at=CURRENT_TIMESTAMP,
                       updated_by_nbfc_id=?, updated_at=CURRENT_TIMESTAMP
                   WHERE nbfc_institution_id=?""",
                (ctx["institution"]["company_name"], aff_pct, rate_pct, max_cap, min_ten, max_loan, auto_col, nbfc_id, inst_id),
            )
            security_utils.log_audit(
                conn,
                action="NBFC_SETTINGS_UPDATED",
                actor_user_id=nbfc_id,
                actor_role="NBFC_OFFICER",
                target_type="nbfc_institutions",
                target_id=inst_id,
                status="SUCCESS",
                detail=f"inst={inst_id}, aff={aff_pct}%, rate={rate_pct}%, cap={max_cap}, auto_col={auto_col}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "auto_collection_enabled": bool(auto_col), "message": "NBFC policy settings saved."})
            return

        if path == "/api/nbfc/autonomous-collections/run-now":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                conn.execute("BEGIN IMMEDIATE")
                res = autonomous_collector.run_autonomous_collection_cycle(conn)
                conn.commit()
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 500)
                return
            conn.close()
            if res.get("sse_events"):
                for ev in res["sse_events"]:
                    _publish_nbfc_sse_event(ev)
            self._json({"success": True, **res})
            return

        if path == "/api/nbfc/risk-alerts/update":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = int(ctx["nbfc_user_id"])
            inst_id = int(ctx["nbfc_institution_id"])
            try:
                alert_id = int(payload.get("alert_id") or 0)
            except (TypeError, ValueError):
                alert_id = 0
            if not alert_id:
                self._json({"success": False, "message": "Valid alert_id is required."}, 400)
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                updated = risk_copilot.update_risk_alert_status(
                    conn,
                    alert_id=alert_id,
                    institution_id=inst_id,
                    officer_user_id=nbfc_id,
                    new_status=str(payload.get("status") or ""),
                    officer_notes=payload.get("officer_notes"),
                    resolved_reason=payload.get("resolved_reason"),
                )
                security_utils.log_audit(
                    conn,
                    action="NBFC_RISK_ALERT_UPDATED",
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    target_type="nbfc_risk_alerts",
                    target_id=alert_id,
                    status=updated["status"],
                    detail=f"alert_id={alert_id} status={updated['status']}",
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except PermissionError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 404)
                return
            except ValueError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 400)
                return
            conn.close()
            self._json({"success": True, "alert": updated})
            return

        if path == "/api/worker/language":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            lang = str(payload.get("preferred_language") or "").strip().lower()
            if lang not in ("en", "hi", "kn", "ta", "te"):
                self._json({"success": False, "message": "Unsupported language code. Choose en, hi, kn, ta, or te."}, 400)
                return
            conn = sqlite3.connect(DB_PATH)
            conn.execute("UPDATE users SET preferred_language=? WHERE id=?", (lang, user_id))
            conn.commit()
            conn.close()
            self._json({"success": True, "preferred_language": lang, "message": "Language preference saved."})
            return

        if path == "/api/nbfc/disburse":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = ctx["nbfc_user_id"]
            inst_id = ctx["nbfc_institution_id"]
            try:
                app_id = int(payload.get("application_id", 0))
            except (ValueError, TypeError):
                app_id = 0
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            app = conn.execute(
                "SELECT * FROM loan_applications WHERE id=? AND nbfc_institution_id=?",
                (app_id, inst_id),
            ).fetchone()
            if not app:
                conn.close()
                self._json({"success": False, "message": "Application not found."}, 404)
                return
            mandate = conn.execute(
                "SELECT * FROM repayment_mandates WHERE loan_application_id=? AND status='ACTIVE'",
                (app_id,),
            ).fetchone()
            ag_row = conn.execute(
                "SELECT accepted_by_borrower FROM loan_agreements WHERE loan_application_id=?",
                (app_id,),
            ).fetchone()
            ag_ok = int(app["loan_agreement_accepted"] or 0) == 1 and (
                ag_row is None or int(ag_row["accepted_by_borrower"] or 0) == 1
            )
            bank_acc = (
                conn.execute(
                    """SELECT * FROM worker_bank_accounts
                       WHERE user_id=? AND is_primary=1
                       ORDER BY id DESC LIMIT 1""",
                    (app["user_id"],),
                ).fetchone()
                if app["user_id"] is not None
                else None
            )
            if not bank_acc or str(bank_acc["verification_status"] or "").upper() != "VERIFIED":
                conn.close()
                self._json(
                    {"success": False, "message": "Disbursement blocked: borrower payout bank account must be added and VERIFIED before funds can be credited."},
                    400,
                )
                return
            if app["status"] != "APPROVED" or not ag_ok or not mandate:
                conn.close()
                self._json(
                    {"success": False, "message": "Disbursement requires Digital Loan Agreement acceptance, verified payout bank account, and a separate active repayment mandate."},
                    400,
                )
                return
            amount = float(app["approved_amount"] or app["requested_amount"])
            inst_name = ctx["institution"]["company_name"]
            utr = f"UTR-SR-{app_id:04d}-{secrets.token_hex(4).upper()}"
            conn.execute(
                """UPDATE loan_applications
                   SET status='DISBURSED', disbursed_at=CURRENT_TIMESTAMP, remaining_balance=?,
                       bank_account_id=?, bank_verified_at=?
                   WHERE id=? AND nbfc_institution_id=?""",
                (amount, bank_acc["id"], bank_acc["reviewed_at"] or bank_acc["updated_at"], app_id, inst_id),
            )
            user = (
                conn.execute(
                    "SELECT id FROM users WHERE id=? AND role='GIG_WORKER' LIMIT 1",
                    (app["user_id"],),
                ).fetchone()
                if app["user_id"] is not None
                else None
            )
            if user:
                conn.execute(
                    """INSERT INTO repayment_transactions
                       (loan_application_id, user_id, payout_reference, cycle_date, payout_net_amount,
                        calculated_amount, collected_amount, status, transaction_reference, note)
                       VALUES (?, ?, ?, ?, ?, ?, 0, 'DISBURSEMENT_CREDITED', ?, ?)""",
                    (
                        app_id,
                        user["id"],
                        utr,
                        date.today().isoformat(),
                        amount,
                        amount,
                        utr,
                        f"Money credited via {inst_name} to verified {bank_acc['bank_name']} ({bank_acc['account_number_masked']}, IFSC {bank_acc['ifsc_code']}) | UTR: {utr}",
                    ),
                )
                conn.execute(
                    "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?,?,?,?)",
                    (
                        user["id"],
                        app_id,
                        "Money credited: loan disbursed",
                        f"₹{amount:,.0f} credited to verified {bank_acc['bank_name']} ({bank_acc['account_number_masked']}) by {inst_name} for Loan #APP-{app_id}. UTR Ref: {utr}.",
                    ),
                )
            security_utils.log_audit(
                conn,
                action="NBFC_DISBURSE_DEMO",
                actor_user_id=nbfc_id,
                actor_role="NBFC_OFFICER",
                target_type="loan_application",
                target_id=app_id,
                status="DISBURSED",
                detail=f"Disbursed ₹{amount:,.0f} to verified {bank_acc['bank_name']} {bank_acc['account_number_masked']} (IFSC {bank_acc['ifsc_code']}) | Ref: {utr}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({
                "success": True,
                "utr_reference": utr,
                "credited_amount": amount,
                "bank_name": bank_acc["bank_name"],
                "account_number_masked": bank_acc["account_number_masked"],
                "account_last4": bank_acc["account_last4"],
                "ifsc_code": bank_acc["ifsc_code"],
                "message": f"Disbursed ₹{amount:,.0f} to verified {bank_acc['bank_name']} ({bank_acc['account_number_masked']}). UTR: {utr}.",
            })
            return

        # -------------------------------------------------------------
        # ML INCOME ESTIMATION & REPAYMENT PREVIEW
        # -------------------------------------------------------------
        if path in ("/api/ml/income-estimate", "/api/repayment/preview"):
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            worker = conn.execute(
                """SELECT u.id, u.primary_platform, u.partner_id, u.verified_platform, u.verified_partner_id,
                          u.company_verified, r.joined_on, r.employment_status, r.active_hours_30,
                          r.working_days_30, r.average_rating, r.avg_monthly_earnings
                   FROM users u
                   LEFT JOIN platform_companies c ON c.company_name = COALESCE(u.verified_platform, u.primary_platform)
                   LEFT JOIN platform_worker_registry r
                       ON r.company_id = c.id AND r.partner_id = COALESCE(u.verified_partner_id, u.partner_id)
                   WHERE u.id = ? AND u.role = 'GIG_WORKER'""",
                (user_id,),
            ).fetchone()
            if not worker:
                conn.close()
                self._json({"success": False, "message": "Worker account not found."}, 404)
                return

            platform = worker["verified_platform"] or worker["primary_platform"]
            if not platform or platform not in PLATFORM_TYPE_MAP:
                conn.close()
                self._json({"success": False, "message": "Select/verify a supported gig platform first."}, 400)
                return

            work_months = 0
            if worker["joined_on"]:
                joined = date.fromisoformat(worker["joined_on"])
                today = date.today()
                work_months = max(
                    0,
                    (today.year - joined.year) * 12
                    + today.month
                    - joined.month
                    - (1 if today.day < joined.day else 0),
                )

            def opt_num(name, default=None):
                raw = payload.get(name, default)
                if raw in (None, ""):
                    return None
                try:
                    val = float(raw)
                except (TypeError, ValueError):
                    raise ValueError(f"{name} must be a valid number.")
                if val < 0:
                    raise ValueError(f"{name} cannot be negative.")
                return val

            try:
                verified_payout_gross = conn.execute(
                    "SELECT COALESCE(SUM(gross_amount), 0) FROM worker_payouts WHERE user_id=? AND payout_date>=date('now','-30 day')",
                    (user_id,),
                ).fetchone()[0]
                verified_doc_net = conn.execute(
                    "SELECT COALESCE(SUM(net_amount), 0) FROM earnings_statements WHERE user_id=? AND verification_status='VERIFIED'",
                    (user_id,),
                ).fetchone()[0]
                gross_income = opt_num("monthly_gross_income_inr")
                if gross_income is None:
                    if float(verified_payout_gross or 0) > 0:
                        gross_income = float(verified_payout_gross)
                    elif worker["avg_monthly_earnings"]:
                        gross_income = float(worker["avg_monthly_earnings"])
                    else:
                        raise ValueError("Enter your monthly gross earnings or upload a verified earnings PDF.")

                work_days = float(worker["working_days_30"] or 0)
                daily_hours_default = (float(worker["active_hours_30"] or 0) / work_days) if work_days > 0 else None
                features = {
                    "platform": platform,
                    "platform_type": PLATFORM_TYPE_MAP[platform],
                    "years_on_platform": round(work_months / 12.0, 2),
                    "daily_hours_worked": opt_num("daily_hours_worked", daily_hours_default),
                    "orders_or_rides_per_day": opt_num("orders_or_rides_per_day"),
                    "weekly_days_off": opt_num("weekly_days_off"),
                    "vehicle_type": str(payload.get("vehicle_type", "")).strip() or None,
                    "monthly_fuel_cost_inr": opt_num("monthly_fuel_cost_inr"),
                    "monthly_emi_burden_inr": opt_num("monthly_emi_burden_inr"),
                    "monthly_gross_income_inr": gross_income,
                    "festive_peak_income_spike_pct": opt_num("festive_peak_income_spike_pct"),
                    "platform_rating_out_of_5": float(worker["average_rating"] or 4.5),
                    "order_cancellation_rate_pct": opt_num("order_cancellation_rate_pct"),
                }
                result = estimate_monthly_net_income(features)
            except (ValueError, ImportError, FileNotFoundError) as exc:
                conn.close()
                status = 503 if isinstance(exc, (ImportError, FileNotFoundError)) else 400
                self._json({"success": False, "message": str(exc)}, status)
                return
            except Exception as exc:
                conn.close()
                self._json({"success": False, "message": "Income assessment could not be completed."}, 500)
                print("ML income assessment error:", repr(exc))
                return

            repayment_rec = None
            if payload.get("requested_amount") or path == "/api/repayment/preview":
                try:
                    req_amt = float(payload.get("requested_amount") or 10000)
                    dur = int(payload.get("duration_months") or 3)
                    aff_pct = float(payload.get("affordability_pct") or 25.0)
                    repayment_rec = repayment_engine.calculate_repayment_recommendation(
                        predicted_monthly_net_income=result["estimated_monthly_net_income_inr"],
                        requested_amount=req_amt,
                        duration_months=dur,
                        verified_monthly_income=float(verified_doc_net) if float(verified_doc_net or 0) > 0 else None,
                        existing_emi_burden=float(features.get("monthly_emi_burden_inr") or 0),
                        monthly_fuel_cost=float(features.get("monthly_fuel_cost_inr") or 0),
                        affordability_pct=aff_pct,
                    )
                except ValueError as exc:
                    conn.close()
                    self._json({"success": False, "message": str(exc)}, 400)
                    return

            verified_count = conn.execute(
                "SELECT COUNT(*) FROM worker_payouts WHERE user_id=?", (user_id,)
            ).fetchone()[0]
            source_note = (
                "VERIFIED_PAYOUTS_PLUS_WORKER_CONTEXT" if verified_count else "REGISTRY_AND_WORKER_INPUTS"
            )
            provenance = {
                "platform": "VERIFIED_REGISTRY" if worker["company_verified"] else "ACCOUNT_DECLARED",
                "rating": "VERIFIED_REGISTRY" if worker["average_rating"] else "DEFAULT",
                "gross_income": "VERIFIED_PAYOUTS" if float(verified_payout_gross or 0) > 0 else "SELF_REPORTED",
                "expenses_and_hours": "SELF_REPORTED",
            }

            if path == "/api/ml/income-estimate":
                cur = conn.cursor()
                cur.execute(
                    """INSERT INTO income_assessments
                       (user_id, platform, model_version, estimated_monthly_net_income, input_json,
                        source_note, prediction_timestamp, assessment_status, input_provenance_json,
                        repayment_recommendation_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?)""",
                    (
                        user_id,
                        platform,
                        result["model_version"],
                        result["estimated_monthly_net_income_inr"],
                        json.dumps(features),
                        source_note,
                        result["prediction_timestamp"],
                        json.dumps(provenance),
                        json.dumps(repayment_rec) if repayment_rec else None,
                    ),
                )
                assessment_id = cur.lastrowid
                conn.commit()
                result["assessment_id"] = assessment_id
            conn.close()
            result["input_provenance"] = provenance
            result["repayment_recommendation"] = repayment_rec
            self._json(result)
            return

        # -------------------------------------------------------------
        # OTP ENDPOINTS (Sign-up / Verification / Password Reset - Hardened)
        # -------------------------------------------------------------
        if path in ("/api/send-otp", "/api/worker/send-verification-otp", "/api/reset-password/send-otp"):
            allowed, retry_after = check_rate_limit(f"otp:{self._client_ip()}", max_attempts=15, window_seconds=300)
            if not allowed:
                self._json(
                    {"success": False, "message": f"Too many OTP requests. Please wait {retry_after} seconds."},
                    429,
                )
                return

            uid_for_otp: int | None = None
            recipient_email: str | None = None
            if path == "/api/worker/send-verification-otp":
                uid = self._require_worker(payload, check_csrf=True)
                if not uid:
                    return
                conn = sqlite3.connect(DB_PATH)
                row = conn.execute("SELECT phone, email FROM users WHERE id=? AND role='GIG_WORKER'", (uid,)).fetchone()
                conn.close()
                if not row or not row[0]:
                    self._json({"success": False, "message": "Registered mobile number not found."}, 404)
                    return
                phone = normalize_phone(row[0])
                recipient_email = row[1]
                uid_for_otp = uid
                purpose = "verify"
            elif path == "/api/reset-password/send-otp":
                phone = normalize_phone(payload.get("phone", ""))
                if not re.fullmatch(r"[6-9]\d{9}", phone):
                    self._json({"success": False, "message": "Enter a valid 10-digit Indian mobile number."}, 400)
                    return
                conn = sqlite3.connect(DB_PATH)
                row = conn.execute("SELECT id, email FROM users WHERE phone=? AND role='GIG_WORKER'", (phone,)).fetchone()
                conn.close()
                if not row:
                    self._json({"success": False, "message": "No registered worker account found with this mobile number."}, 404)
                    return
                uid_for_otp = row[0]
                recipient_email = row[1]
                purpose = "reset"
            else:
                phone = normalize_phone(payload.get("phone", ""))
                if not re.fullmatch(r"[6-9]\d{9}", phone):
                    self._json({"success": False, "message": "Enter a valid 10-digit Indian mobile number."}, 400)
                    return
                conn = sqlite3.connect(DB_PATH)
                exists = conn.execute("SELECT id FROM users WHERE phone=? AND role='GIG_WORKER'", (phone,)).fetchone()
                conn.close()
                if exists:
                    self._json({"success": False, "message": "This mobile number is already registered. Please sign in."}, 409)
                    return
                purpose = "signup"

            try:
                resp = otp_service.issue_otp(
                    purpose=purpose,
                    phone=phone,
                    user_id=uid_for_otp,
                    recipient_email=recipient_email,
                )
                conn = sqlite3.connect(DB_PATH)
                security_utils.log_audit(
                    conn,
                    action="OTP_ISSUED",
                    actor_user_id=uid_for_otp,
                    actor_role="GIG_WORKER" if uid_for_otp else "ANONYMOUS",
                    status="SUCCESS",
                    detail=f"Issued {purpose} OTP via {resp.get('mode', 'unknown')}",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                if self._is_local_dev_ui_request() and resp.get("mode") == "test_sink":
                    try:
                        dev_code = otp_service.get_test_otp(
                            purpose=purpose,
                            phone=phone,
                            user_id=uid_for_otp,
                        )
                        resp["dev_test_otp"] = dev_code
                        resp["dev_test_otp_label"] = otp_service.DEV_UI_OTP_LABEL
                    except Exception:
                        pass
                self._json(resp)
            except otp_service.OtpError as exc:
                err_body = {"success": False, "message": exc.message}
                if exc.retry_after is not None:
                    err_body["retry_after"] = exc.retry_after
                self._json(err_body, exc.status_code)
            except Exception:
                self._json({"success": False, "message": "Could not issue OTP via configured provider."}, 502)
            return

        if path == "/api/worker/verify-otp":
            uid = self._require_worker(payload, check_csrf=True)
            if not uid:
                return
            allowed, retry_after = check_rate_limit(f"votp:{self._client_ip()}:{uid}", max_attempts=12, window_seconds=300)
            if not allowed:
                self._json({"success": False, "message": f"Too many attempts. Try again in {retry_after}s."}, 429)
                return
            otp = str(payload.get("otp", "")).strip()
            if not otp:
                self._json({"success": False, "message": "Enter the 6-digit verification OTP."}, 400)
                return
            conn = sqlite3.connect(DB_PATH)
            row = conn.execute("SELECT phone FROM users WHERE id=? AND role='GIG_WORKER'", (uid,)).fetchone()
            if not row:
                conn.close()
                self._json({"success": False, "message": "Worker not found."}, 404)
                return
            phone = normalize_phone(row[0])
            res = otp_service.verify_otp(purpose="verify", phone=phone, otp=otp, user_id=uid)
            if not res.ok:
                security_utils.log_audit(
                    conn,
                    action="WORKER_OTP_VERIFICATION_FAILED",
                    actor_user_id=uid,
                    actor_role="GIG_WORKER",
                    status="FAILED",
                    detail=res.code,
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json({"success": False, "message": res.message}, res.status_code)
                return
            conn.execute("UPDATE users SET otp_verified=1, updated_at=CURRENT_TIMESTAMP WHERE id=?", (uid,))
            security_utils.log_audit(
                conn,
                action="WORKER_OTP_VERIFIED",
                actor_user_id=uid,
                actor_role="GIG_WORKER",
                status="SUCCESS",
                detail="Worker mobile OTP verified",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "otp_verified": True, "message": "Mobile OTP verified."})
            return

        if path == "/api/reset-password/confirm":
            phone = normalize_phone(payload.get("phone", ""))
            otp = str(payload.get("otp", "")).strip()
            new_password = payload.get("new_password", "")
            allowed, retry_after = check_rate_limit(f"reset:{self._client_ip()}:{phone}", max_attempts=12, window_seconds=300)
            if not allowed:
                self._json({"success": False, "message": f"Too many attempts. Try again in {retry_after}s."}, 429)
                return
            if not re.fullmatch(r"[6-9]\d{9}", phone) or not otp:
                self._json({"success": False, "message": "Valid mobile number and 6-digit OTP are required."}, 400)
                return
            if not password_is_strong(new_password):
                self._json(
                    {"success": False, "message": "Password must be at least 8 characters with uppercase, lowercase, number, and special character."},
                    400,
                )
                return
            conn = sqlite3.connect(DB_PATH)
            row = conn.execute("SELECT id FROM users WHERE phone=? AND role='GIG_WORKER'", (phone,)).fetchone()
            if not row:
                conn.close()
                self._json({"success": False, "message": "Account not found."}, 404)
                return
            uid = row[0]
            res = otp_service.verify_otp(purpose="reset", phone=phone, otp=otp, user_id=uid)
            if not res.ok:
                security_utils.log_audit(
                    conn,
                    action="PASSWORD_RESET_OTP_FAILED",
                    actor_user_id=uid,
                    actor_role="GIG_WORKER",
                    status="FAILED",
                    detail=res.code,
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json({"success": False, "message": res.message}, res.status_code)
                return
            new_hash = database.hash_password_secure(new_password)
            conn.execute("UPDATE users SET password_hash=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (new_hash, uid))
            # Invalidate active sessions for this user across roles
            for tok in [
                t for t, s in list(ACTIVE_SESSIONS.items())
                if s.get("user_id") == uid or s.get("nbfc_user_id") == uid
            ]:
                ACTIVE_SESSIONS.pop(tok, None)
            security_utils.log_audit(
                conn,
                action="PASSWORD_RESET",
                actor_user_id=uid,
                actor_role="GIG_WORKER",
                status="SUCCESS",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "message": "Password updated successfully. You can now sign in."})
            return

        # -------------------------------------------------------------
        # WORKER LOGIN (Mobile + Password ONLY)
        # -------------------------------------------------------------
        if path == "/api/worker-login":
            phone = normalize_phone(payload.get("phone", ""))
            password = payload.get("password", "")
            rl_key = f"wlogin:{self._client_ip()}:{phone}"
            allowed, retry_after = check_rate_limit(rl_key, max_attempts=10, window_seconds=300)
            if not allowed:
                self._json({"success": False, "message": f"Too many login attempts. Retry in {retry_after}s."}, 429)
                return

            if not phone or not password:
                self._json({"success": False, "message": "Registered mobile number and password are required."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            user = conn.execute("SELECT * FROM users WHERE phone = ? AND role = 'GIG_WORKER'", (phone,)).fetchone()
            if not user:
                conn.close()
                self._json(
                    {"success": False, "message": f"No worker account found for mobile {security_utils.mask_phone(phone)}. Please register first."},
                    404,
                )
                return

            if not database.verify_password(password, user["password_hash"]):
                security_utils.log_audit(
                    conn,
                    action="WORKER_LOGIN",
                    actor_user_id=user["id"],
                    actor_role="GIG_WORKER",
                    status="FAILED",
                    detail="Invalid password",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json({"success": False, "message": "Incorrect password."}, 401)
                return

            if database.needs_password_rehash(user["password_hash"]):
                upgraded_hash = database.hash_password_secure(password)
                conn.execute(
                    "UPDATE users SET password_hash=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (upgraded_hash, user["id"]),
                )
                security_utils.log_audit(
                    conn,
                    action="PASSWORD_HASH_UPGRADED",
                    actor_user_id=user["id"],
                    actor_role="GIG_WORKER",
                    status="SUCCESS",
                    detail="Upgraded legacy password hash to PBKDF2-HMAC-SHA256",
                    ip_address=self._client_ip(),
                )

            reset_rate_limit(rl_key)
            telemetry = conn.execute("SELECT * FROM gig_telemetry WHERE user_id = ?", (user["id"],)).fetchone()
            security_utils.log_audit(
                conn,
                action="WORKER_LOGIN",
                actor_user_id=user["id"],
                actor_role="GIG_WORKER",
                status="SUCCESS",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()

            session_token = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(24)
            ACTIVE_SESSIONS[session_token] = {
                "user_id": user["id"],
                "role": "GIG_WORKER",
                "csrf_token": csrf_token,
                "expires_at": time.time() + (12 * 60 * 60),
            }
            user_safe = sanitize_user_dict(user)
            user_safe["name"] = user_safe.get("full_name")
            user_safe["company_verified"] = bool(user["company_verified"])
            user_safe["pan_verified"] = bool(user["pan_verified"])
            user_safe["otp_verified"] = bool(user["otp_verified"])
            user_safe["work_verified"] = bool(user["work_verified"])
            user_safe["platform"] = user["verified_platform"] or user["primary_platform"]
            user_safe["partner_id"] = user["verified_partner_id"] or user["partner_id"]

            tel_safe = None
            if telemetry:
                tel_safe = dict(telemetry)
                if tel_safe.get("registered_pan"):
                    tel_safe["registered_pan"] = security_utils.mask_pan(tel_safe["registered_pan"])

            self._json(
                {
                    "success": True,
                    "message": f"Welcome back, {user['full_name']}!",
                    "session_token": session_token,
                    "csrf_token": csrf_token,
                    "user": user_safe,
                    "telemetry": tel_safe,
                },
                200,
                extra_headers=[
                    ("Set-Cookie", f"smartrepay_session={session_token}; HttpOnly; SameSite=Lax; Path=/")
                ],
            )
            return

        # -------------------------------------------------------------
        # WORKER REGISTRATION (Mobile, Password, Platform, Worker ID)
        # -------------------------------------------------------------
        if path == "/api/worker-register":
            phone = normalize_phone(payload.get("phone", ""))
            password = payload.get("password", "")
            platform = str(payload.get("platform", "")).strip()
            partner_id = str(payload.get("partner_id", "")).strip().upper()
            full_name = str(payload.get("full_name", "")).strip()
            otp = str(payload.get("otp", "")).strip()

            if not re.fullmatch(r"[6-9]\d{9}", phone):
                self._json({"success": False, "message": "Enter a valid 10-digit Indian mobile number."}, 400)
                return
            if not password_is_strong(password):
                self._json(
                    {"success": False, "message": "Password must be at least 8 characters and include uppercase, lowercase, a number, and a special character."},
                    400,
                )
                return
            if platform not in ALLOWED_PLATFORMS:
                self._json(
                    {"success": False, "message": "Select one of the supported platforms: Zomato, Swiggy, Uber, Ola, Rapido, or Blinkit."},
                    400,
                )
                return
            if not partner_id or len(partner_id) < 3 or len(partner_id) > 40:
                self._json({"success": False, "message": "Enter your platform worker ID."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            plat_err = _validate_partner_id_matches_platform(conn, platform, partner_id)
            if plat_err:
                conn.close()
                self._json({"success": False, "message": plat_err}, 400)
                return
            existing = conn.execute(
                "SELECT id FROM users WHERE phone = ? AND role = 'GIG_WORKER'", (phone,)
            ).fetchone()
            if existing:
                conn.close()
                self._json({"success": False, "message": "This mobile number is already registered. Please sign in."}, 409)
                return

            # If OTP was provided during signup, validate it; otherwise worker completes OTP in Verification step.
            otp_verified_flag = 0
            if otp:
                res = otp_service.verify_otp(purpose="signup", phone=phone, otp=otp, user_id=None)
                if not res.ok:
                    conn.close()
                    self._json({"success": False, "message": res.message}, res.status_code)
                    return
                otp_verified_flag = 1

            if not full_name:
                # Try matching display name from demo registry, else clean fallback without asking redundant questions.
                reg_match = conn.execute(
                    """SELECT r.worker_name FROM platform_worker_registry r
                       JOIN platform_companies c ON c.id = r.company_id
                       WHERE c.company_name = ? AND UPPER(r.partner_id) = ? LIMIT 1""",
                    (platform, partner_id),
                ).fetchone()
                full_name = reg_match["worker_name"] if reg_match else f"{platform} Partner ({partner_id})"

            pwd_hash = database.hash_password_secure(password)
            cur = conn.cursor()
            cur.execute(
                """INSERT INTO users
                   (role, phone, password_hash, full_name, primary_platform, partner_id,
                    is_verified, otp_verified, pan_verified, work_verified, company_verified, verification_status)
                   VALUES ('GIG_WORKER', ?, ?, ?, ?, ?, 1, ?, 0, 0, 0, 'PENDING')""",
                (phone, pwd_hash, full_name, platform, partner_id, otp_verified_flag),
            )
            user_id = cur.lastrowid
            security_utils.log_audit(
                conn,
                action="WORKER_REGISTER",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                status="SUCCESS",
                detail=f"Registered worker on {platform}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()

            self._json(
                {
                    "success": True,
                    "message": "Your SmartRepay account has been created. Sign in anytime using your mobile number and password.",
                    "user_id": user_id,
                    "worker_id": f"SRW{user_id:06d}",
                    "platform": platform,
                    "partner_id": partner_id,
                },
                201,
            )
            return

        # -------------------------------------------------------------
        # NBFC OFFICER LOGIN (Multi-Tenant Domain & Institution Binding)
        # -------------------------------------------------------------
        if path == "/api/nbfc-login":
            email = str(payload.get("email", "")).strip().lower()
            password = payload.get("password", "")
            rl_key = f"nlogin:{self._client_ip()}:{email}"
            allowed, retry_after = check_rate_limit(rl_key, max_attempts=10, window_seconds=300)
            if not allowed:
                self._json({"success": False, "message": f"Too many login attempts. Retry in {retry_after}s."}, 429)
                return

            if "@" not in email or not password:
                self._json({"success": False, "message": "Corporate email address and password are required."}, 400)
                return
            domain = email.rsplit("@", 1)[1].strip().lower()

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            institution = conn.execute(
                "SELECT * FROM nbfc_institutions WHERE LOWER(TRIM(authorized_domain)) = ?", (domain,)
            ).fetchone()
            if not institution:
                security_utils.log_audit(
                    conn,
                    action="NBFC_LOGIN",
                    actor_role="NBFC_OFFICER",
                    status="FAILED",
                    detail="Unauthorized corporate email domain",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json(
                    {"success": False, "message": f"Access denied: '{domain}' is not an authorized NBFC institution domain."},
                    403,
                )
                return

            officer = conn.execute(
                "SELECT * FROM users WHERE LOWER(email) = ? AND role = 'NBFC_OFFICER'", (email,)
            ).fetchone()
            if officer and database.verify_password(password, officer["password_hash"]):
                inst_status = str(institution["status"] or "").strip().upper()
                if inst_status not in ALLOWED_NBFC_STATUSES:
                    security_utils.log_audit(
                        conn,
                        action="NBFC_LOGIN",
                        actor_user_id=officer["id"],
                        actor_role="NBFC_OFFICER",
                        target_type="nbfc_institutions",
                        target_id=institution["id"],
                        status="FAILED",
                        detail="NBFC institution is inactive or suspended",
                        ip_address=self._client_ip(),
                    )
                    conn.commit()
                    conn.close()
                    self._json({"success": False, "message": "This NBFC institution is not active."}, 403)
                    return

                if int(officer["is_verified"] or 0) != 1:
                    security_utils.log_audit(
                        conn,
                        action="NBFC_LOGIN",
                        actor_user_id=officer["id"],
                        actor_role="NBFC_OFFICER",
                        status="FAILED",
                        detail="NBFC officer account is disabled or unverified",
                        ip_address=self._client_ip(),
                    )
                    conn.commit()
                    conn.close()
                    self._json({"success": False, "message": "Officer account is disabled or unverified."}, 403)
                    return

                officer_inst_id = officer["nbfc_institution_id"]
                if officer_inst_id is None or int(officer_inst_id) != int(institution["id"]):
                    security_utils.log_audit(
                        conn,
                        action="NBFC_LOGIN",
                        actor_user_id=officer["id"],
                        actor_role="NBFC_OFFICER",
                        target_type="nbfc_institutions",
                        target_id=institution["id"],
                        status="FAILED",
                        detail="Officer institution binding mismatch",
                        ip_address=self._client_ip(),
                    )
                    conn.commit()
                    conn.close()
                    self._json(
                        {"success": False, "message": "Officer account is not authorized for this NBFC institution."},
                        403,
                    )
                    return

                if database.needs_password_rehash(officer["password_hash"]):
                    upgraded_hash = database.hash_password_secure(password)
                    conn.execute(
                        "UPDATE users SET password_hash=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                        (upgraded_hash, officer["id"]),
                    )
                    security_utils.log_audit(
                        conn,
                        action="PASSWORD_HASH_UPGRADED",
                        actor_user_id=officer["id"],
                        actor_role="NBFC_OFFICER",
                        status="SUCCESS",
                        detail="Upgraded legacy password hash to PBKDF2-HMAC-SHA256",
                        ip_address=self._client_ip(),
                    )
                reset_rate_limit(rl_key)
                security_utils.log_audit(
                    conn,
                    action="NBFC_LOGIN",
                    actor_user_id=officer["id"],
                    actor_role="NBFC_OFFICER",
                    target_type="nbfc_institutions",
                    target_id=institution["id"],
                    status="SUCCESS",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()

                session_token = secrets.token_urlsafe(32)
                csrf_token = secrets.token_urlsafe(24)
                ACTIVE_SESSIONS[session_token] = {
                    "nbfc_user_id": int(officer["id"]),
                    "nbfc_institution_id": int(institution["id"]),
                    "role": "NBFC_OFFICER",
                    "csrf_token": csrf_token,
                    "expires_at": time.time() + (12 * 60 * 60),
                }
                self._json(
                    {
                        "success": True,
                        "message": f"Authenticated Officer: {officer['full_name']}",
                        "session_token": session_token,
                        "csrf_token": csrf_token,
                        "officer": {
                            "id": officer["id"],
                            "name": officer["full_name"],
                            "email": officer["email"],
                            "institution_id": institution["id"],
                            "institution": institution["company_name"],
                            "rbi_license": institution["rbi_license_no"],
                        },
                    },
                    200,
                    extra_headers=[
                        ("Set-Cookie", f"smartrepay_session={session_token}; HttpOnly; SameSite=Lax; Path=/")
                    ],
                )
            else:
                security_utils.log_audit(
                    conn,
                    action="NBFC_LOGIN",
                    actor_role="NBFC_OFFICER",
                    status="FAILED",
                    detail="Invalid officer credentials",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json({"success": False, "message": "Incorrect corporate email or password."}, 401)
            return

        # -------------------------------------------------------------
        # WORKER COMPANY & PAN VERIFICATION (Uses saved account platform/ID by default)
        # -------------------------------------------------------------
        if path == "/api/verify-worker-company":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            user_row = conn.execute(
                "SELECT id, primary_platform, partner_id, verified_platform, verified_partner_id, otp_verified FROM users WHERE id=? AND role='GIG_WORKER'",
                (user_id,),
            ).fetchone()
            if not user_row:
                conn.close()
                self._json({"success": False, "message": "Worker account not found."}, 404)
                return

            platform = str(payload.get("platform") or user_row["verified_platform"] or user_row["primary_platform"] or "").strip()
            partner_id = str(payload.get("partner_id") or user_row["verified_partner_id"] or user_row["partner_id"] or "").strip().upper()
            pan = security_utils.normalize_pan(payload.get("pan", ""))

            if not payload.get("consent_given"):
                conn.close()
                self._json({"success": False, "message": "Consent is required for the academic demonstration verification."}, 400)
                return
            if platform not in ALLOWED_PLATFORMS:
                conn.close()
                self._json({"success": False, "message": "Select one of the six supported platforms."}, 400)
                return
            if not partner_id or not security_utils.is_valid_pan(pan):
                conn.close()
                self._json({"success": False, "message": "Enter a valid Platform Worker ID and 10-character PAN (e.g., ABCDE1234F)."}, 400)
                return

            try:
                security_utils.verify_pan_keys_configured()
                pan_hash = security_utils.hash_pan(pan)
                pan_encrypted = security_utils.encrypt_pan(pan)
                pan_masked = security_utils.mask_pan(pan)
            except security_utils.PanConfigurationError:
                conn.close()
                self._json({"success": False, "message": "PAN security service is not configured."}, 503)
                return

            record = conn.execute(
                """SELECT r.*, c.company_name
                   FROM platform_worker_registry r
                   JOIN platform_companies c ON c.id = r.company_id
                   WHERE c.company_name = ? AND UPPER(r.partner_id) = ?""",
                (platform, partner_id),
            ).fetchone()
            if not record:
                conn.execute(
                    "INSERT INTO worker_verification_logs (user_id, company_name, partner_id, result, reason) VALUES (?, ?, ?, 'FAILED', 'PARTNER_ID_NOT_FOUND')",
                    (user_id, platform, partner_id),
                )
                security_utils.log_audit(
                    conn,
                    action="WORKER_VERIFICATION",
                    actor_user_id=user_id,
                    actor_role="GIG_WORKER",
                    status="FAILED",
                    detail=f"Partner ID not found on {platform}",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json(
                    {
                        "success": False,
                        "message": "This Partner ID was not found in the academic demonstration registry for the selected platform. You may still upload a salary slip PDF for NBFC manual review.",
                    },
                    404,
                )
                return

            rec_dict = dict(record)
            pan_matches = False
            if rec_dict.get("pan_hash"):
                pan_matches = security_utils.verify_pan_fingerprint(pan, rec_dict["pan_hash"])
            elif rec_dict.get("pan_encrypted"):
                try:
                    reg_plain = security_utils.decrypt_pan(rec_dict["pan_encrypted"]) or ""
                    pan_matches = secrets.compare_digest(reg_plain, pan)
                except security_utils.PanDecryptionError:
                    pan_matches = False
            elif rec_dict.get("pan_number"):
                reg_plain = security_utils.normalize_pan(rec_dict["pan_number"])
                pan_matches = bool(security_utils.is_valid_pan(reg_plain) and secrets.compare_digest(reg_plain, pan))

            if not pan_matches:
                conn.execute(
                    "INSERT INTO worker_verification_logs (user_id, company_name, partner_id, result, reason) VALUES (?, ?, ?, 'FAILED', 'PAN_MISMATCH')",
                    (user_id, platform, partner_id),
                )
                security_utils.log_audit(
                    conn,
                    action="WORKER_VERIFICATION",
                    actor_user_id=user_id,
                    actor_role="GIG_WORKER",
                    status="FAILED",
                    detail="PAN mismatch against demo registry",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json(
                    {"success": False, "message": "PAN does not match the demonstration record linked to this Partner ID."},
                    403,
                )
                return

            dup_pan_user = conn.execute(
                "SELECT id FROM users WHERE pan_hash = ? AND id <> ? AND role = 'GIG_WORKER' AND pan_verified = 1 LIMIT 1",
                (pan_hash, user_id),
            ).fetchone()
            if dup_pan_user:
                security_utils.log_audit(
                    conn,
                    action="WORKER_VERIFICATION",
                    actor_user_id=user_id,
                    actor_role="GIG_WORKER",
                    status="BLOCKED",
                    detail="Duplicate PAN verification blocked",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json(
                    {"success": False, "message": "This PAN is already verified on another worker account."},
                    409,
                )
                return

            if record["employment_status"].upper() != "ACTIVE":
                conn.execute(
                    "INSERT INTO worker_verification_logs (user_id, company_name, partner_id, result, reason) VALUES (?, ?, ?, 'FAILED', 'EMPLOYMENT_NOT_ACTIVE')",
                    (user_id, platform, partner_id),
                )
                conn.commit()
                conn.close()
                self._json(
                    {"success": False, "message": "The demonstration registry does not show this worker as active."},
                    403,
                )
                return

            tenure_info = compute_gig_tenure_eligibility(
                conn,
                platform,
                record["partner_id"],
                record["joined_on"],
            )
            _ensure_pan_encrypted_column(conn, "users")

            conn.execute(
                """UPDATE users
                   SET company_verified = 1, verified_platform = ?, verified_partner_id = ?,
                       primary_platform = ?, partner_id = ?,
                       pan_number = NULL, pan_encrypted = ?, pan_masked = ?, pan_hash = ?,
                       pan_verified = 1, work_verified = 1,
                       verification_status = 'VERIFIED',
                       company_verified_at = CURRENT_TIMESTAMP,
                       updated_at = CURRENT_TIMESTAMP
                   WHERE id = ? AND role = 'GIG_WORKER'""",
                (platform, record["partner_id"], platform, record["partner_id"], pan_encrypted, pan_masked, pan_hash, user_id),
            )
            conn.execute(
                "INSERT INTO worker_verification_logs (user_id, company_name, partner_id, result, reason) VALUES (?, ?, ?, 'SUCCESS', 'COMPANY_ID_AND_PAN_MATCH')",
                (user_id, platform, record["partner_id"]),
            )
            conn.execute(
                "INSERT INTO consent_records (user_id, consent_type, consent_version, consent_text, source_label) VALUES (?,?,?,?,?)",
                (
                    user_id,
                    "PLATFORM_DEMO_VERIFICATION",
                    "1.0",
                    "Worker consented to academic demo registry check for platform, Partner ID, and PAN.",
                    "LOCAL_DEMO_REGISTRY",
                ),
            )
            security_utils.log_audit(
                conn,
                action="WORKER_VERIFICATION",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                status="VERIFIED",
                detail=f"Demo registry verified on {platform}; PAN={pan_masked}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            effective_tenure = tenure_info["effective_tenure_months"]
            response_record = {
                "company": platform,
                "partner_id": record["partner_id"],
                "worker_name": record["worker_name"],
                "pan_masked": pan_masked,
                "joined_on": tenure_info["joined_on"],
                "employment_status": record["employment_status"],
                "employment_months": tenure_info["employment_months"],
                "verified_active_months": tenure_info["verified_active_months"],
                "effective_tenure_months": effective_tenure,
                "required_months": tenure_info["required_months"],
                "remaining_months": tenure_info["remaining_months"],
                "remaining_days": tenure_info["remaining_days"],
                "eligible_on_date": tenure_info["eligible_on_date"],
                "remaining_time_label": tenure_info["remaining_time_label"],
                "eligibility_message": tenure_info["eligibility_message"],
                "loan_eligible_by_tenure": tenure_info["loan_eligible_by_tenure"],
                "total_earnings": record["total_earnings"],
                "avg_monthly_earnings": record["avg_monthly_earnings"],
                "working_days_30": record["working_days_30"],
                "active_hours_30": record["active_hours_30"],
                "completed_jobs": record["completed_jobs"],
                "average_rating": record["average_rating"],
                "data_source": record["data_source"],
            }
            conn.close()
            self._json(
                {
                    "success": True,
                    "message": "Platform Worker ID and PAN matched the academic demonstration registry. Note: This is a demonstration workflow, not a live government/company API.",
                    "company_verified": True,
                    "pan_verified": True,
                    "work_verified": True,
                    "verification": response_record,
                }
            )
            return

        # -------------------------------------------------------------
        # LEGACY PARTNER VERIFICATION (masked PAN only)
        # -------------------------------------------------------------
        if path == "/api/verify-partner":
            worker_id = self._authenticated_worker_id(payload)
            nbfc_ctx = None if worker_id else self._resolve_nbfc_session(payload)[0]
            if not (worker_id or nbfc_ctx):
                self._json({"success": False, "message": "Authentication required."}, 401)
                return
            if not self._verify_csrf(payload):
                self._json({"success": False, "message": "CSRF verification failed. Refresh and try again."}, 403)
                return
            partner_id = str(payload.get("partner_id", "")).strip()
            pan = security_utils.normalize_pan(payload.get("pan", ""))
            if not partner_id or not security_utils.is_valid_pan(pan):
                self._json({"success": False, "message": "Enter a valid Partner ID and 10-character PAN."}, 400)
                return
            try:
                security_utils.verify_pan_keys_configured()
            except security_utils.PanConfigurationError:
                self._json({"success": False, "message": "PAN security service is not configured."}, 503)
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            if worker_id:
                own_user = conn.execute(
                    "SELECT COALESCE(verified_partner_id, partner_id) AS own_pid FROM users WHERE id = ? AND role = 'GIG_WORKER'",
                    (worker_id,),
                ).fetchone()
                own_pid = str(own_user["own_pid"] or "").strip() if own_user else ""
                if not own_pid or own_pid.upper() != partner_id.upper():
                    conn.close()
                    self._json({"success": False, "message": "Access denied for this Partner ID and PAN."}, 403)
                    return
            else:
                in_portfolio = conn.execute(
                    """SELECT 1 FROM loan_applications
                       WHERE UPPER(TRIM(partner_id)) = ? AND nbfc_institution_id = ? LIMIT 1""",
                    (partner_id.upper(), nbfc_ctx["nbfc_institution_id"]),
                ).fetchone()
                if not in_portfolio:
                    conn.close()
                    self._json({"success": False, "message": "Access denied for this Partner ID and PAN."}, 403)
                    return

            record = conn.execute("SELECT * FROM gig_telemetry WHERE UPPER(TRIM(partner_id)) = ?", (partner_id.upper(),)).fetchone()
            conn.close()
            if not record:
                self._json({"success": False, "message": "Access denied for this Partner ID and PAN."}, 403)
                return
            rec = dict(record)
            pan_ok = False
            if rec.get("pan_hash"):
                pan_ok = security_utils.verify_pan_fingerprint(pan, rec["pan_hash"])
            elif rec.get("pan_encrypted"):
                try:
                    pan_ok = secrets.compare_digest(security_utils.decrypt_pan(rec["pan_encrypted"]) or "", pan)
                except security_utils.PanDecryptionError:
                    pan_ok = False
            elif rec.get("registered_pan"):
                reg_p = security_utils.normalize_pan(rec["registered_pan"])
                pan_ok = bool(security_utils.is_valid_pan(reg_p) and secrets.compare_digest(reg_p, pan))
            if not pan_ok:
                self._json({"success": False, "message": "Access denied for this Partner ID and PAN."}, 403)
                return
            safe = dict(record)
            safe.pop("pan_encrypted", None)
            safe.pop("pan_hash", None)
            if safe.get("pan_masked"):
                safe["registered_pan"] = safe["pan_masked"]
            elif safe.get("registered_pan") and security_utils.is_valid_pan(safe["registered_pan"]):
                safe["registered_pan"] = security_utils.mask_pan(safe["registered_pan"])
            self._json({"success": True, "message": f"Identity Verified for {record['rider_name']}.", "telemetry": safe})
            return

        # -------------------------------------------------------------
        # SUBMIT LOAN APPLICATION (Integrated ML + Rule Score + Repayment)
        # -------------------------------------------------------------
        if path == "/api/apply-loan":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return

            reason = str(payload.get("reason", "")).strip()
            try:
                amount = float(payload.get("amount", 0))
            except (TypeError, ValueError):
                amount = 0.0
            try:
                duration_months = int(payload.get("duration_months", 3))
            except (TypeError, ValueError):
                duration_months = 3
            repayment_frequency = str(payload.get("repayment_frequency", "WEEKLY")).strip().upper()
            if repayment_frequency not in {"WEEKLY", "BIWEEKLY", "MONTHLY"}:
                self._json({"success": False, "message": "Repayment frequency must be WEEKLY, BIWEEKLY, or MONTHLY."}, 400)
                return

            if not reason or len(reason) > 160:
                self._json({"success": False, "message": "Provide a valid loan purpose (max 160 characters)."}, 400)
                return
            if amount < 500 or amount > 25000 or amount % 500 != 0:
                self._json(
                    {"success": False, "message": "Requested loan amount must be at least ₹500 in ₹500 steps."},
                    400,
                )
                return
            if duration_months < 1 or duration_months > 12:
                self._json({"success": False, "message": "Repayment duration must be between 1 and 12 months."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            _ensure_pan_encrypted_column(conn, "users")
            _ensure_pan_encrypted_column(conn, "loan_applications")
            worker = conn.execute(
                """SELECT u.id, u.full_name, u.phone, u.pan_number, u.pan_encrypted, u.pan_masked, u.pan_hash,
                          u.otp_verified, u.company_verified, u.pan_verified, u.work_verified,
                          u.verified_platform, u.verified_partner_id,
                          r.joined_on, r.employment_status, r.total_earnings, r.working_days_30,
                          r.active_hours_30, r.avg_monthly_earnings, r.completed_jobs, r.average_rating
                   FROM users u
                   LEFT JOIN platform_companies c ON c.company_name = u.verified_platform
                   LEFT JOIN platform_worker_registry r ON r.company_id = c.id
                       AND r.partner_id = u.verified_partner_id
                   WHERE u.id = ? AND u.role = 'GIG_WORKER'""",
                (user_id,),
            ).fetchone()
            if not worker:
                conn.close()
                self._json({"success": False, "message": "Worker account not found."}, 404)
                return
            missing_steps = []
            if not worker["otp_verified"]:
                missing_steps.append("Mobile OTP verification")
            if not worker["company_verified"] or not worker["pan_verified"] or not worker["work_verified"]:
                missing_steps.append("Platform Partner & Masked PAN verification")
            elif worker["employment_status"] != "ACTIVE":
                missing_steps.append("Active platform employment record")
            if missing_steps:
                conn.close()
                self._json(
                    {"success": False, "message": f"Complete all verification steps before applying: {', '.join(missing_steps)}."},
                    403,
                )
                return

            tenure_info = compute_gig_tenure_eligibility(
                conn,
                worker["verified_platform"],
                worker["verified_partner_id"],
                worker["joined_on"],
            )
            work_months = tenure_info["effective_tenure_months"]
            if not tenure_info["loan_eligible_by_tenure"]:
                conn.close()
                self._json(
                    {
                        "success": False,
                        "message": tenure_info["eligibility_message"],
                        "tenure_info": tenure_info,
                    },
                    403,
                )
                return

            has_bank = conn.execute(
                "SELECT 1 FROM worker_bank_accounts WHERE user_id=? AND COALESCE(verification_status, 'PENDING_VERIFICATION') != 'REJECTED' LIMIT 1",
                (user_id,),
            ).fetchone()
            if not has_bank:
                conn.close()
                self._json(
                    {"success": False, "message": "Add your Payout Bank Account in Repayments & Autopay before applying for a loan."},
                    400,
                )
                return

            has_stmt = conn.execute(
                "SELECT 1 FROM earnings_statements WHERE user_id=? AND COALESCE(verification_status, 'PENDING_REVIEW') != 'REJECTED' LIMIT 1",
                (user_id,),
            ).fetchone()
            if not has_stmt:
                conn.close()
                self._json(
                    {"success": False, "message": "Upload at least one Salary / Platform Earnings Slip PDF before applying for a loan."},
                    400,
                )
                return

            try:
                security_utils.verify_pan_keys_configured()
                plain_pan = None
                if worker["pan_encrypted"]:
                    plain_pan = security_utils.decrypt_pan(worker["pan_encrypted"])
                elif security_utils.is_valid_pan(worker["pan_number"]):
                    plain_pan = security_utils.normalize_pan(worker["pan_number"])
                pan_hash = security_utils.hash_pan(plain_pan) if plain_pan else worker["pan_hash"]
                pan_masked = security_utils.mask_pan(plain_pan) if plain_pan else (worker["pan_masked"] or "**********")
                loan_pan_encrypted = security_utils.encrypt_pan(plain_pan) if plain_pan else None
            except security_utils.PanConfigurationError:
                conn.close()
                self._json({"success": False, "message": "PAN security service is not configured."}, 503)
                return
            except security_utils.PanDecryptionError:
                conn.close()
                self._json({"success": False, "message": "Stored PAN integrity check failed. Re-verify PAN."}, 500)
                return

            # Progressive credit limit enforcement on backend (never rely on frontend max attribute)
            limit_info = progressive_limit_engine.evaluate_worker_limit_and_repayment_score(conn, user_id)
            eligible_max = float(limit_info["eligible_max_limit"])
            if amount > eligible_max:
                conn.close()
                if limit_info["is_first_time_borrower"]:
                    msg = (
                        f"First-time SmartRepay borrowers are limited to a maximum loan of ₹{eligible_max:,.0f}. "
                        f"Requested amount ₹{amount:,.0f} exceeds your eligible limit."
                    )
                else:
                    msg = (
                        f"Requested amount ₹{amount:,.0f} exceeds your current SmartRepay eligible limit of ₹{eligible_max:,.0f}. "
                        f"({limit_info['limit_reason']})"
                    )
                self._json({"success": False, "message": msg, "limit_info": limit_info}, 400)
                return

            # Enforce one active loan per PAN on backend.
            existing_active = conn.execute(
                """SELECT id, status FROM loan_applications
                   WHERE (pan_hash = ? OR phone = ?)
                     AND status IN ('PENDING_NBFC_REVIEW', 'UNDER_REVIEW', 'CLARIFICATION_REQUESTED', 'APPROVED', 'DISBURSED')
                   LIMIT 1""",
                (pan_hash, worker["phone"]),
            ).fetchone()
            if existing_active:
                conn.close()
                self._json(
                    {
                        "success": False,
                        "message": f"Only one active loan application per PAN is permitted. Existing application #{existing_active['id']} has status {existing_active['status']}.",
                    },
                    409,
                )
                return

            # Gather verified income evidence if available.
            verified_pdf_row = conn.execute(
                """SELECT COALESCE(SUM(net_amount), 0) AS net_sum,
                          COALESCE(SUM(gross_amount), 0) AS gross_sum,
                          COUNT(*) AS doc_cnt
                   FROM earnings_statements
                   WHERE user_id=? AND verification_status='VERIFIED'""",
                (user_id,),
            ).fetchone()
            verified_payout_row = conn.execute(
                """SELECT COALESCE(SUM(net_amount), 0) AS net_sum,
                          COALESCE(SUM(gross_amount), 0) AS gross_sum,
                          COUNT(*) AS pay_cnt
                   FROM worker_payouts
                   WHERE user_id=? AND payout_date>=date('now','-30 day')""",
                (user_id,),
            ).fetchone()

            def opt_float(key: str, default: float | None = None) -> float | None:
                raw = payload.get(key, default)
                if raw in (None, ""):
                    return None
                try:
                    v = float(raw)
                except (TypeError, ValueError):
                    raise ValueError(f"{key} must be a valid number.")
                if v < 0:
                    raise ValueError(f"{key} cannot be negative.")
                return v

            try:
                user_gross = opt_float("monthly_gross_income_inr")
                if verified_pdf_row and float(verified_pdf_row["gross_sum"] or 0) > 0:
                    gross_for_ml = float(verified_pdf_row["gross_sum"])
                    income_source_type = "VERIFIED_PDF_STATEMENT"
                elif verified_payout_row and float(verified_payout_row["gross_sum"] or 0) > 0:
                    gross_for_ml = float(verified_payout_row["gross_sum"])
                    income_source_type = "VERIFIED_PAYOUT_FEED"
                elif user_gross and user_gross > 0:
                    gross_for_ml = user_gross
                    income_source_type = "SELF_REPORTED_WITH_REGISTRY_CONTEXT"
                elif worker["avg_monthly_earnings"] and float(worker["avg_monthly_earnings"]) > 0:
                    gross_for_ml = round(float(worker["avg_monthly_earnings"]) * 1.12, 2)
                    income_source_type = "SYNTHETIC_REGISTRY_ESTIMATE"
                else:
                    raise ValueError("Provide monthly gross earnings or upload an earnings PDF before applying.")

                work_days = float(worker["working_days_30"] or 0)
                daily_hours_default = (float(worker["active_hours_30"] or 0) / work_days) if work_days > 0 else 8.0
                ml_features = {
                    "platform": worker["verified_platform"],
                    "platform_type": PLATFORM_TYPE_MAP[worker["verified_platform"]],
                    "years_on_platform": round(work_months / 12.0, 2),
                    "daily_hours_worked": opt_float("daily_hours_worked", daily_hours_default),
                    "orders_or_rides_per_day": opt_float("orders_or_rides_per_day", max(1.0, float(worker["completed_jobs"] or 100) / max(1, work_months * 24))),
                    "weekly_days_off": opt_float("weekly_days_off", 1.0),
                    "vehicle_type": str(payload.get("vehicle_type", "")).strip() or None,
                    "monthly_fuel_cost_inr": opt_float("monthly_fuel_cost_inr", 2500.0),
                    "monthly_emi_burden_inr": opt_float("monthly_emi_burden_inr", 0.0),
                    "monthly_gross_income_inr": gross_for_ml,
                    "festive_peak_income_spike_pct": opt_float("festive_peak_income_spike_pct"),
                    "platform_rating_out_of_5": float(worker["average_rating"] or 4.5),
                    "order_cancellation_rate_pct": opt_float("order_cancellation_rate_pct"),
                }
                ml_result = estimate_monthly_net_income(ml_features)
            except (ValueError, ImportError, FileNotFoundError) as exc:
                conn.close()
                status = 503 if isinstance(exc, (ImportError, FileNotFoundError)) else 400
                self._json({"success": False, "message": str(exc)}, status)
                return

            # Preserved rule-based credit score (300-900), kept separate from ML.
            score_info = compute_rule_based_score(
                work_months,
                float(worker["avg_monthly_earnings"] or 0),
                int(worker["completed_jobs"] or 0),
                float(worker["average_rating"] or 0),
            )

            verified_net = None
            if verified_pdf_row and float(verified_pdf_row["net_sum"] or 0) > 0:
                verified_net = float(verified_pdf_row["net_sum"])
            elif verified_payout_row and float(verified_payout_row["net_sum"] or 0) > 0:
                verified_net = float(verified_payout_row["net_sum"])

            lender, lender_err = _resolve_lender_for_application(conn, payload.get("nbfc_institution_id"))
            if not lender:
                conn.close()
                self._json({"success": False, "message": lender_err or "Selected NBFC institution is unavailable."}, 400)
                return
            lender_inst_id = int(lender["id"])
            lender_name = lender["company_name"]
            lender_license = lender["rbi_license_no"]
            lender_email = lender["contact_email"] or ""

            settings_row = _get_or_create_institution_settings(conn, lender)
            aff_pct = float(settings_row.get("affordability_cap_pct") or 25.0)

            repayment_rec = repayment_engine.calculate_repayment_recommendation(
                predicted_monthly_net_income=ml_result["estimated_monthly_net_income_inr"],
                requested_amount=amount,
                duration_months=duration_months,
                verified_monthly_income=verified_net,
                existing_emi_burden=float(ml_features.get("monthly_emi_burden_inr") or 0),
                monthly_fuel_cost=float(ml_features.get("monthly_fuel_cost_inr") or 0),
                affordability_pct=aff_pct,
            )

            provenance = {
                "platform_and_tenure": "VERIFIED_DEMO_REGISTRY",
                "rating_and_jobs": "VERIFIED_DEMO_REGISTRY",
                "gross_income": income_source_type,
                "fuel_and_existing_emi": "SELF_REPORTED" if payload.get("monthly_fuel_cost_inr") is not None else "DEFAULT_ESTIMATE",
            }

            cur = conn.cursor()
            try:
                cur.execute(
                    """INSERT INTO loan_applications
                       (user_id, applicant_name, phone, platform, partner_id, pan_number, pan_encrypted, pan_masked, pan_hash,
                        loan_reason, requested_amount, tenure_months, repayment_frequency, ai_credit_score, risk_tier,
                        eligible_limit_at_application, internal_repayment_score_at_application, borrower_tier_at_application, is_first_time_borrower,
                        nbfc_institution_id, assigned_nbfc, nbfc_rbi_license, nbfc_contact_email, salary_months, work_months,
                        predicted_net_income, ml_model_version, repayment_recommendation_json,
                        income_source_type, collection_rate_pct, max_collection_amount, status)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, 'PENDING_NBFC_REVIEW')""",
                    (
                        user_id,
                        worker["full_name"],
                        worker["phone"],
                        worker["verified_platform"],
                        worker["verified_partner_id"],
                        pan_masked,  # Store masked PAN in NOT NULL legacy column
                        loan_pan_encrypted,
                        pan_masked,
                        pan_hash,
                        reason,
                        amount,
                        duration_months,
                        repayment_frequency,
                        score_info["score"],
                        score_info["risk_tier"],
                        eligible_max,
                        limit_info["internal_repayment_score"],
                        limit_info["tier"],
                        1 if limit_info["is_first_time_borrower"] else 0,
                        lender_inst_id,
                        lender_name,
                        lender_license,
                        lender_email,
                        work_months,
                        ml_result["estimated_monthly_net_income_inr"],
                        ml_result["model_version"],
                        json.dumps(repayment_rec),
                        income_source_type,
                        repayment_rec["suggested_collection_rate_pct"],
                        round(repayment_rec["recommended_weekly_repayment_inr"], 2),
                    ),
                )
                app_id = cur.lastrowid

                cur.execute(
                    """INSERT INTO income_assessments
                       (user_id, loan_application_id, platform, model_version, estimated_monthly_net_income,
                        input_json, source_note, prediction_timestamp, assessment_status,
                        input_provenance_json, repayment_recommendation_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?)""",
                    (
                        user_id,
                        app_id,
                        worker["verified_platform"],
                        ml_result["model_version"],
                        ml_result["estimated_monthly_net_income_inr"],
                        json.dumps(ml_features),
                        income_source_type,
                        ml_result["prediction_timestamp"],
                        json.dumps(provenance),
                        json.dumps(repayment_rec),
                    ),
                )
                assessment_id = cur.lastrowid
                cur.execute(
                    "UPDATE loan_applications SET ml_assessment_id=? WHERE id=?", (assessment_id, app_id)
                )

                raw_stmt_id = payload.get("earnings_statement_id")
                if raw_stmt_id not in (None, ""):
                    try:
                        link_stmt_id = int(raw_stmt_id)
                    except (TypeError, ValueError):
                        link_stmt_id = 0
                    if link_stmt_id > 0:
                        cur.execute(
                            """UPDATE earnings_statements
                               SET loan_application_id = COALESCE(loan_application_id, ?)
                               WHERE id = ? AND user_id = ?""",
                            (app_id, link_stmt_id, user_id),
                        )

                for item in repayment_rec["schedule"]:
                    cur.execute(
                        """INSERT INTO repayment_schedules
                           (loan_application_id, user_id, installment_no, due_date, recommended_amount,
                            flexible_min_amount, option_type, status)
                           VALUES (?, ?, ?, ?, ?, ?, ?, 'PROPOSED')""",
                        (
                            app_id,
                            user_id,
                            item["installment_no"],
                            item["due_date"],
                            item["recommended_amount"],
                            item["flexible_min_amount"],
                            item["option_type"],
                        ),
                    )

                cur.execute(
                    "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
                    (
                        user_id,
                        app_id,
                        "Application submitted",
                        f"Your loan application #{app_id} for ₹{amount:,.0f} has been submitted to {lender_name}. Estimated ML net income: ₹{ml_result['estimated_monthly_net_income_inr']:,.0f}/month.",
                    ),
                )
                emit_nbfc_notification(
                    conn,
                    notification_type="NEW_APPLICATION",
                    title=f"New Loan Application #{app_id}",
                    message=f"{worker['full_name']} (SRW{user_id:06d}, {worker['verified_platform']}) requested ₹{amount:,.0f}.",
                    nbfc_institution_id=lender_inst_id,
                    loan_application_id=app_id,
                    worker_user_id=user_id,
                    worker_name=worker["full_name"],
                    worker_id_label=f"SRW{user_id:06d}",
                    platform=worker["verified_platform"],
                    requested_amount=amount,
                    application_status="PENDING_NBFC_REVIEW",
                )
                security_utils.log_audit(
                    conn,
                    action="LOAN_APPLICATION_SUBMITTED",
                    actor_user_id=user_id,
                    actor_role="GIG_WORKER",
                    target_type="loan_application",
                    target_id=app_id,
                    status="PENDING_NBFC_REVIEW",
                    detail=f"Amount={amount}, score={score_info['score']}, ml_net={ml_result['estimated_monthly_net_income_inr']}",
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
                conn.close()
                self._json(
                    {"success": False, "message": "Only one active loan application per PAN is permitted."},
                    409,
                )
                return
            conn.close()

            self._json(
                {
                    "success": True,
                    "message": "Your application has been submitted for NBFC review.",
                    "application_id": app_id,
                    "application_ref": f"APP-{app_id}",
                    "assigned_nbfc": lender_name,
                    "score": score_info["score"],
                    "score_info": score_info,
                    "limit_info": limit_info,
                    "ml_assessment": ml_result,
                    "repayment_recommendation": repayment_rec,
                    "pan_masked": pan_masked,
                    "status": "PENDING_NBFC_REVIEW",
                },
                201,
            )
            return

        # -------------------------------------------------------------
        # NBFC LOAN DECISIONS (Approve / Reject + Worker Notification)
        # -------------------------------------------------------------
        if path in ("/api/approve-loan", "/api/reject-loan", "/api/nbfc/decision"):
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = ctx["nbfc_user_id"]
            inst_id = ctx["nbfc_institution_id"]
            inst_name = ctx["institution"]["company_name"]
            try:
                app_id = int(payload.get("application_id", 0))
            except (TypeError, ValueError):
                app_id = 0
            if path == "/api/approve-loan":
                decision = "APPROVED"
            elif path == "/api/reject-loan":
                decision = "REJECTED"
            else:
                decision = str(payload.get("decision", "")).upper()

            note = str(payload.get("note", "")).strip()[:500]
            if not app_id or decision not in {"APPROVED", "REJECTED", "CLARIFICATION_REQUESTED", "UNDER_REVIEW"}:
                self._json({"success": False, "message": "Choose a valid application and decision."}, 400)
                return
            if decision in {"REJECTED", "CLARIFICATION_REQUESTED"} and not note:
                self._json({"success": False, "message": "Enter officer remarks when rejecting or requesting additional information."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            app = conn.execute(
                "SELECT * FROM loan_applications WHERE id=? AND nbfc_institution_id=?",
                (app_id, inst_id),
            ).fetchone()
            if not app:
                conn.close()
                self._json({"success": False, "message": "Application not found."}, 404)
                return
            if app["status"] not in ("PENDING_NBFC_REVIEW", "UNDER_REVIEW", "CLARIFICATION_REQUESTED"):
                conn.close()
                self._json({"success": False, "message": "This application already has a final decision."}, 409)
                return

            approved_amount = None
            tenure_months = app["tenure_months"]
            repayment_mode = str(payload.get("repayment_mode") or app["repayment_mode"] or "INCOME_LINKED")
            collection_rate = float(payload.get("collection_rate_pct") or app["collection_rate_pct"] or 10.0)
            collection_cap = float(payload.get("max_collection_amount") or app["max_collection_amount"] or 600.0)

            if decision == "APPROVED":
                if app["user_id"] is not None:
                    w_chk = conn.execute(
                        "SELECT otp_verified, pan_verified, company_verified FROM users WHERE id=? AND role='GIG_WORKER'",
                        (app["user_id"],),
                    ).fetchone()
                    if w_chk and not (w_chk["otp_verified"] and w_chk["pan_verified"] and w_chk["company_verified"]):
                        conn.close()
                        self._json(
                            {"success": False, "message": "Cannot approve loan until the borrower completes Mobile OTP, Platform Partner, and PAN verification."},
                            400,
                        )
                        return
                    has_ver_bank = conn.execute(
                        "SELECT 1 FROM worker_bank_accounts WHERE user_id=? AND verification_status='VERIFIED' LIMIT 1",
                        (app["user_id"],),
                    ).fetchone()
                    if not has_ver_bank:
                        conn.close()
                        self._json(
                            {"success": False, "message": "Cannot approve loan until the borrower's Payout Bank Account is VERIFIED by an NBFC officer."},
                            400,
                        )
                        return
                    has_ver_stmt = conn.execute(
                        "SELECT 1 FROM earnings_statements WHERE user_id=? AND verification_status='VERIFIED' LIMIT 1",
                        (app["user_id"],),
                    ).fetchone()
                    if not has_ver_stmt:
                        conn.close()
                        self._json(
                            {"success": False, "message": "Cannot approve loan until at least one Salary / Earnings Statement PDF is VERIFIED."},
                            400,
                        )
                        return
                try:
                    approved_amount = float(payload.get("approved_amount") or app["requested_amount"])
                    tenure_months = int(payload.get("tenure_months") or app["tenure_months"] or 3)
                except (TypeError, ValueError):
                    approved_amount, tenure_months = 0.0, 0
                if approved_amount <= 0 or tenure_months < 1 or tenure_months > 12:
                    conn.close()
                    self._json(
                        {"success": False, "message": "Enter an approved amount > 0 and tenure between 1 and 12 months."},
                        400,
                    )
                    return
                if approved_amount > float(app["requested_amount"]):
                    conn.close()
                    self._json({"success": False, "message": "Approved amount cannot exceed requested amount."}, 400)
                    return
                if app["user_id"] is not None:
                    limit_info = progressive_limit_engine.evaluate_worker_limit_and_repayment_score(
                        conn, int(app["user_id"])
                    )
                    max_allowed = float(limit_info["eligible_max_limit"])
                    if approved_amount > max_allowed:
                        conn.close()
                        self._json(
                            {
                                "success": False,
                                "message": (
                                    f"Approved amount ₹{approved_amount:,.0f} exceeds the borrower's eligible progressive limit of ₹{max_allowed:,.0f} "
                                    f"({limit_info['borrower_status_label']})."
                                ),
                            },
                            400,
                        )
                        return

            clarification_text = note if decision == "CLARIFICATION_REQUESTED" else app["clarification_note"]
            init_rem_bal = round(max(0.0, float(approved_amount) - float(app["amount_repaid"] or 0.0)), 2) if decision == "APPROVED" and approved_amount is not None else app["remaining_balance"]
            init_cur_rep = round(min(init_rem_bal or 0.0, float(collection_cap or 600.0)), 2) if decision == "APPROVED" and approved_amount is not None else app["current_repayment_amount"]
            init_next_due = (date.today() + timedelta(days=7)).isoformat() if decision == "APPROVED" else app["next_repayment_date"]
            conn.execute(
                """UPDATE loan_applications
                   SET status=?, approved_amount=?, tenure_months=?, repayment_mode=?,
                       collection_rate_pct=?, max_collection_amount=?,
                       remaining_balance=COALESCE(?, remaining_balance),
                       current_repayment_amount=COALESCE(?, current_repayment_amount),
                       next_repayment_date=COALESCE(?, next_repayment_date),
                       decision_note=?, clarification_note=?, decided_by_nbfc_id=?,
                       decided_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (
                    decision,
                    approved_amount,
                    tenure_months,
                    repayment_mode,
                    collection_rate,
                    collection_cap,
                    init_rem_bal,
                    init_cur_rep,
                    init_next_due,
                    note,
                    clarification_text,
                    nbfc_id,
                    app_id,
                ),
            )
            if decision == "APPROVED" and approved_amount is not None:
                # Activate baseline adaptive schedule rows for this newly approved loan
                has_active_sched = conn.execute(
                    "SELECT COUNT(*) FROM repayment_schedules WHERE loan_application_id=? AND is_active=1 AND status IN ('UPCOMING','SCHEDULED')",
                    (app_id,),
                ).fetchone()[0]
                if not has_active_sched:
                    conn.execute(
                        "UPDATE repayment_schedules SET is_active=0 WHERE loan_application_id=? AND status='PROPOSED'",
                        (app_id,),
                    )
                    uid_for_sched = int(app["user_id"] or 0)
                    weekly_target = max(100.0, float(collection_cap or 600.0))
                    n_weeks = max(1, min(24, int((tenure_months or 3) * 4)))
                    rem_s = float(init_rem_bal or approved_amount)
                    base_rows = []
                    for i in range(1, n_weeks + 1):
                        amt = round(rem_s if i == n_weeks else min(rem_s, weekly_target), 2)
                        if amt <= 0:
                            break
                        due_d = (date.today() + timedelta(days=7 * i)).isoformat()
                        st_lbl = "UPCOMING" if i == 1 else "SCHEDULED"
                        conn.execute(
                            """INSERT INTO repayment_schedules
                               (loan_application_id, user_id, installment_no, due_date, recommended_amount,
                                flexible_min_amount, option_type, status, version_no, is_active, simulated_payment_status)
                               VALUES (?, ?, ?, ?, ?, ?, 'ADAPTIVE_BASELINE', ?, 1, 1, 'SIMULATED_SCHEDULED')""",
                            (app_id, uid_for_sched, i, due_d, amt, round(amt * 0.5, 2), st_lbl),
                        )
                        base_rows.append({"installment_no": i, "due_date": due_d, "recommended_amount": amt, "status": st_lbl})
                        rem_s = round(max(0.0, rem_s - amt), 2)
                    conn.execute(
                        """INSERT INTO repayment_schedule_versions
                           (loan_application_id, version_no, schedule_json, next_due_date, next_repayment_amount, policy_version)
                           VALUES (?, 1, ?, ?, ?, ?)""",
                        (app_id, json.dumps(base_rows), init_next_due, init_cur_rep or 0.0, adaptive_repayment_engine.ENGINE_RULE_VERSION),
                    )
            worker = (
                conn.execute(
                    "SELECT id FROM users WHERE id=? AND role='GIG_WORKER' LIMIT 1",
                    (app["user_id"],),
                ).fetchone()
                if app["user_id"] is not None
                else None
            )
            if worker:
                if decision == "APPROVED":
                    title = "Loan approved"
                    message = (
                        f"Your loan application #APP-{app_id} was approved by {inst_name} for ₹{approved_amount:,.0f} "
                        f"({tenure_months} month(s)). Next: Open My Loans → Review & Accept Terms, then authorize your bank account to receive funds."
                    )
                elif decision == "CLARIFICATION_REQUESTED":
                    title = "Additional information requested"
                    message = f"{inst_name} requested clarification on Application #{app_id}: {note}"
                elif decision == "UNDER_REVIEW":
                    title = "Application under review"
                    message = f"Application #{app_id} is now under active credit officer review." + (f" Note: {note}" if note else "")
                else:
                    title = "Loan rejected"
                    message = (
                        f"Your loan application #{app_id} was rejected by {inst_name}."
                        + (f" Remarks: {note}" if note else "")
                    )
                conn.execute(
                    "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
                    (worker["id"], app_id, title, message),
                )
            security_utils.log_audit(
                conn,
                action="NBFC_LOAN_DECISION",
                actor_user_id=nbfc_id,
                actor_role="NBFC_OFFICER",
                target_type="loan_application",
                target_id=app_id,
                status=decision,
                detail=f"Decision={decision}, approved={approved_amount}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "message": f"Application #{app_id} marked {decision.lower()}."})
            return

        # -------------------------------------------------------------
        # DYNAMIC EARNINGS INGESTION & AUTOMATIC ADAPTIVE REPAYMENT
        # -------------------------------------------------------------
        if path in ("/api/earnings/update", "/api/platform/simulate-earnings"):
            _, session_info, _ = self._get_active_session(payload)
            if not session_info:
                self._json({"success": False, "message": "Authentication required."}, 401)
                return
            if not self._verify_csrf(payload):
                self._json({"success": False, "message": "CSRF verification failed. Refresh and try again."}, 403)
                return

            if session_info.get("user_id"):
                role = "GIG_WORKER"
                actor_id = int(session_info["user_id"])
                if payload.get("user_id") not in (None, ""):
                    try:
                        req_uid = int(payload.get("user_id"))
                    except (TypeError, ValueError):
                        req_uid = -1
                    if req_uid != actor_id:
                        security_utils.log_audit(
                            DB_PATH,
                            action="CROSS_WORKER_EARNINGS_BLOCKED",
                            actor_user_id=actor_id,
                            actor_role=role,
                            target_type="users",
                            target_id=req_uid,
                            status="FORBIDDEN",
                            detail=f"Worker #{actor_id} attempted to submit earnings for worker #{req_uid}.",
                            ip_address=self._client_ip(),
                        )
                        self._json({"success": False, "message": "Workers cannot submit or modify another worker's earnings."}, 403)
                        return
                target_user_id = actor_id
            elif session_info.get("nbfc_user_id"):
                nbfc_ctx = self._require_nbfc_context(payload, check_csrf=False)
                if not nbfc_ctx:
                    return
                role = "NBFC_OFFICER"
                actor_id = int(nbfc_ctx["nbfc_user_id"])
                try:
                    target_user_id = int(payload.get("user_id") or 0)
                except (TypeError, ValueError):
                    target_user_id = 0
                if not target_user_id:
                    self._json({"success": False, "message": "NBFC must specify target worker user_id."}, 400)
                    return
            else:
                self._json({"success": False, "message": "Forbidden role."}, 403)
                return

            # Never trust client-supplied data_source or verification_status
            try:
                platform_adapters.reject_forged_client_provenance(payload)
            except PermissionError as exc:
                security_utils.log_audit(
                    DB_PATH,
                    action="FORGED_EARNINGS_PROVENANCE_REJECTED",
                    actor_user_id=actor_id,
                    actor_role=role,
                    target_type="earnings_activity_records",
                    target_id=target_user_id,
                    status="FORBIDDEN",
                    detail=str(exc),
                    ip_address=self._client_ip(),
                )
                self._json({"success": False, "message": str(exc)}, 403)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            worker_row = conn.execute(
                "SELECT id, primary_platform, verified_platform, partner_id, verified_partner_id FROM users WHERE id=? AND role='GIG_WORKER'",
                (target_user_id,),
            ).fetchone()
            if not worker_row:
                conn.close()
                self._json({"success": False, "message": "Target worker account not found."}, 404)
                return
            if role == "NBFC_OFFICER" and not _worker_belongs_to_institution(conn, target_user_id, nbfc_ctx["nbfc_institution_id"]):
                conn.close()
                self._json({"success": False, "message": "Target worker account not found."}, 404)
                return

            effective_payload = dict(payload)
            platform_name = str(
                effective_payload.get("platform")
                or worker_row["verified_platform"]
                or worker_row["primary_platform"]
                or "Zomato"
            ).strip()

            if path == "/api/platform/simulate-earnings":
                scenario_key = str(effective_payload.get("scenario") or "income_drop").strip()
                try:
                    adapter = platform_adapters.get_platform_adapter(platform_name)
                    if scenario_key != "custom":
                        sim_data = adapter.build_simulated_scenario(
                            scenario_key,
                            activity_date=effective_payload.get("activity_date"),
                        )
                        for k, v in sim_data.items():
                            effective_payload.setdefault(k, v)
                        if effective_payload.get("net_earnings") is None:
                            effective_payload["net_earnings"] = sim_data["net_earnings"]
                    effective_payload["platform"] = adapter.platform_name
                    effective_payload.setdefault("consent_verified", True)
                except ValueError as exc:
                    conn.close()
                    self._json({"success": False, "message": str(exc)}, 400)
                    return
                trusted_source = "SIMULATED_TEST_DATA"
                trusted_status = "SIMULATED_ONLY"
            elif role == "NBFC_OFFICER":
                trusted_source = "NBFC_OFFICER_VERIFIED"
                trusted_status = "VERIFIED_NBFC"
            else:
                trusted_source = "WORKER_SELF_REPORTED"
                trusted_status = "PENDING_REVIEW"

            try:
                conn.execute("BEGIN IMMEDIATE")
                result = adaptive_repayment_engine.ingest_earnings_and_recalculate(
                    conn,
                    user_id=target_user_id,
                    raw_payload=effective_payload,
                    trusted_source=trusted_source,
                    trusted_verification_status=trusted_status,
                    actor_user_id=actor_id,
                    actor_role=role,
                    nbfc_institution_id=nbfc_ctx["nbfc_institution_id"] if role == "NBFC_OFFICER" else None,
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except ValueError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 400)
                return
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": f"Adaptive recalculation failed: {exc}"}, 500)
                return
            conn.close()

            # Push SSE events safely after financial commit so notification errors never duplicate ledger writes
            if result.get("nbfc_sse_events"):
                push_nbfc_sse_events(result["nbfc_sse_events"])
            self._json(result, 200 if result.get("duplicate") else 201)
            return

        if path == "/api/repayment/simulate-collection":
            _, session_info, _ = self._get_active_session(payload)
            if not session_info:
                self._json({"success": False, "message": "Authentication required."}, 401)
                return
            if not self._verify_csrf(payload):
                self._json({"success": False, "message": "CSRF verification failed. Refresh and try again."}, 403)
                return

            if session_info.get("user_id"):
                role = "GIG_WORKER"
                actor_id = int(session_info["user_id"])
            elif session_info.get("nbfc_user_id"):
                nbfc_ctx = self._require_nbfc_context(payload, check_csrf=False)
                if not nbfc_ctx:
                    return
                role = "NBFC_OFFICER"
                actor_id = int(nbfc_ctx["nbfc_user_id"])
            else:
                self._json({"success": False, "message": "Forbidden role."}, 403)
                return
            try:
                loan_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                loan_id = 0
            if not loan_id:
                self._json({"success": False, "message": "Valid loan_application_id is required."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            loan = conn.execute("SELECT id, user_id, nbfc_institution_id FROM loan_applications WHERE id=?", (loan_id,)).fetchone()
            if not loan:
                conn.close()
                self._json({"success": False, "message": "Loan application not found."}, 404)
                return
            if role == "GIG_WORKER":
                if loan["user_id"] != actor_id:
                    conn.close()
                    self._json({"success": False, "message": "Forbidden: loan belongs to another worker."}, 403)
                    return
            elif role == "NBFC_OFFICER":
                if loan["nbfc_institution_id"] is None or int(loan["nbfc_institution_id"]) != int(nbfc_ctx["nbfc_institution_id"]):
                    conn.close()
                    self._json({"success": False, "message": "Loan application not found."}, 404)
                    return

            try:
                conn.execute("BEGIN IMMEDIATE")
                res = adaptive_repayment_engine.record_simulated_payment(
                    conn,
                    loan_id=loan_id,
                    actor_user_id=actor_id,
                    actor_role=role,
                    nbfc_institution_id=nbfc_ctx["nbfc_institution_id"] if role == "NBFC_OFFICER" else None,
                    simulate_outcome=str(payload.get("simulate_outcome") or "SIMULATED_COLLECTED"),
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except PermissionError:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": "Loan application not found."}, 404)
                return
            except ValueError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 400)
                return
            conn.close()
            self._json(res, 200)
            return

        # -------------------------------------------------------------
        # PAYU UPI AUTOPAY MANDATE REGISTRATION, WEBHOOKS & SETTLEMENTS
        # -------------------------------------------------------------
        if path == "/api/worker/autopay-initiate":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            forbidden_secret_keys = {"upi_pin", "pin", "mpin", "otp", "password", "bank_password"}
            if any(k in payload for k in forbidden_secret_keys):
                self._json(
                    {"success": False, "message": "UPI PINs, OTPs, and banking passwords must never be sent to SmartRepay. Complete authorization only inside PayU / your UPI app."},
                    400,
                )
                return
            try:
                app_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                app_id = 0
            if not app_id:
                self._json({"success": False, "message": "Valid loan_application_id is required."}, 400)
                return
            if payload.get("autopay_consent_accepted") is not True:
                self._json(
                    {"success": False, "message": "Explicit separate Autopay consent confirmation is required before PayU redirect."},
                    400,
                )
                return

            try:
                adapter = payment_provider.PayuUpiAutopayAdapter()
            except payment_provider.PaymentConfigurationError:
                self._json(
                    {
                        "success": False,
                        "code": "PROVIDER_NOT_CONFIGURED",
                        "message": "PayU Sandbox is currently unavailable because merchant test credentials have not been configured. Please use the Local Payment Simulator for this demonstration.",
                    },
                    503,
                )
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            app = conn.execute(
                "SELECT * FROM loan_applications WHERE id=? AND user_id=?",
                (app_id, user_id),
            ).fetchone()
            worker = conn.execute(
                "SELECT id, full_name, phone, email FROM users WHERE id=? AND role='GIG_WORKER'",
                (user_id,),
            ).fetchone()
            if not app or not worker:
                conn.close()
                self._json({"success": False, "message": "Loan application not found."}, 404)
                return
            if str(app["status"] or "").upper() not in ("APPROVED", "DISBURSED", "ACTIVE"):
                conn.close()
                self._json({"success": False, "message": "Loan must be APPROVED or DISBURSED before registering UPI Autopay."}, 400)
                return
            if int(app["loan_agreement_accepted"] or 0) != 1:
                conn.close()
                self._json({"success": False, "message": "Explicitly review and accept Loan Terms before authorizing UPI Autopay."}, 400)
                return

            rate_pct = float(app["collection_rate_pct"] or 10.0)
            max_cap = float(app["max_collection_amount"] or 600.0)
            tenure_m = max(1, int(app["tenure_months"] or 4))
            valid_from = date.today().isoformat()
            valid_until = str(app["expected_repayment_date"] or (date.today() + timedelta(days=max(90, tenure_m * 31))).isoformat())[:10]
            if valid_until <= valid_from:
                valid_until = (date.today() + timedelta(days=max(90, tenure_m * 31))).isoformat()

            vpa_masked = payment_provider.mask_vpa(payload.get("vpa_hint"))
            consent_text = (
                f"Borrower consented separately to PayU ({adapter.config.mode}) WEEKLY adaptive UPI Autopay "
                f"for #APP-{app_id}: rate {rate_pct:.1f}% of verified earnings, capped at ₹{max_cap:,.2f}/cycle, "
                f"valid {valid_from} to {valid_until}, with mandatory 48h pre-debit notice."
            )
            conn.execute(
                "INSERT INTO consent_records (user_id, consent_type, consent_version, consent_text, source_label) VALUES (?,?,?,?,?)",
                (user_id, f"PAYU_UPI_AUTOPAY_{adapter.config.mode}", "1.0", consent_text, "WORKER_PORTAL"),
            )
            consent_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

            host_hdr = str(self.headers.get("Host") or f"127.0.0.1:{PORT}")
            proto = "https" if str(self.headers.get("X-Forwarded-Proto") or "").lower() == "https" else "http"
            base_origin = f"{proto}://{host_hdr}"
            callback_url = f"{base_origin}/api/payments/payu/callback"
            txnid = f"SRP{app_id}M{user_id}{secrets.token_hex(4).upper()}"

            try:
                checkout = adapter.build_mandate_checkout_payload(
                    txnid=txnid,
                    max_amount_inr=max_cap,
                    setup_amount_inr=1.0,
                    productinfo=f"SmartRepay Loan #APP-{app_id} Adaptive UPI Autopay",
                    firstname=worker["full_name"] or app["applicant_name"],
                    email=worker["email"] or f"worker.{user_id}@smartrepay.demo",
                    phone=worker["phone"] or app["phone"],
                    surl=callback_url,
                    furl=callback_url,
                    payment_start_date=valid_from,
                    payment_end_date=valid_until,
                    udf1=f"APP:{app_id}",
                    udf2=f"USER:{user_id}",
                    udf3=f"MODE:{adapter.config.mode}",
                    billing_cycle="WEEKLY",
                    billing_interval=1,
                )
            except payment_provider.PaymentValidationError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 400)
                return

            conn.execute(
                """INSERT INTO repayment_mandates
                   (loan_application_id, user_id, mandate_type, bank_name, account_last4,
                    collection_rate_pct, max_debit_per_cycle, status, provider_reference,
                    environment_mode, provider_name, provider_txnid, mandate_vpa_masked,
                    billing_rule, billing_cycle, valid_from, valid_until, autopay_consent_id,
                    next_seq_no, last_status_sync_at)
                   VALUES (?, ?, 'PAYU_UPI_AUTOPAY', 'PayU UPI Autopay', 'UPI', ?, ?, 'PENDING_PROVIDER_AUTHORIZATION',
                           ?, ?, ?, ?, ?, 'MAX', 'WEEKLY', ?, ?, ?, 2, CURRENT_TIMESTAMP)
                   ON CONFLICT(loan_application_id) DO UPDATE SET
                     mandate_type='PAYU_UPI_AUTOPAY',
                     bank_name='PayU UPI Autopay',
                     account_last4='UPI',
                     collection_rate_pct=excluded.collection_rate_pct,
                     max_debit_per_cycle=excluded.max_debit_per_cycle,
                     status='PENDING_PROVIDER_AUTHORIZATION',
                     provider_reference=excluded.provider_reference,
                     environment_mode=excluded.environment_mode,
                     provider_name=excluded.provider_name,
                     provider_txnid=excluded.provider_txnid,
                     mandate_vpa_masked=COALESCE(excluded.mandate_vpa_masked, repayment_mandates.mandate_vpa_masked),
                     billing_rule='MAX',
                     billing_cycle='WEEKLY',
                     valid_from=excluded.valid_from,
                     valid_until=excluded.valid_until,
                     autopay_consent_id=excluded.autopay_consent_id,
                     next_seq_no=2,
                     revoked_at=NULL,
                     pause_reason=NULL,
                     last_status_sync_at=CURRENT_TIMESTAMP""",
                (
                    app_id,
                    user_id,
                    rate_pct,
                    max_cap,
                    txnid,
                    adapter.config.mode,
                    payment_provider.PROVIDER_NAME,
                    txnid,
                    vpa_masked,
                    valid_from,
                    valid_until,
                    consent_id,
                ),
            )
            security_utils.log_audit(
                conn,
                action="PAYU_MANDATE_INITIATED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="loan_application",
                target_id=app_id,
                status="PENDING",
                detail=f"PayU {adapter.config.mode} mandate consent session txnid={txnid} cap=₹{max_cap:.2f}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json(
                {
                    "success": True,
                    "message": f"Redirecting to PayU ({adapter.config.mode}) to authorize UPI Autopay mandate.",
                    **checkout,
                    "valid_from": valid_from,
                    "valid_until": valid_until,
                    "collection_rate_pct": rate_pct,
                },
                200,
            )
            return

        if path == "/api/payments/payu/callback":
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                conn.execute("BEGIN IMMEDIATE")
                res = _process_payu_event(
                    conn,
                    params=payload,
                    raw_body_text=raw_body_text,
                    event_source="CALLBACK",
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except payment_provider.PaymentConfigurationError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 503)
                return
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": f"Callback error: {exc}"}, 400)
                return
            conn.close()
            accept_hdr = str(self.headers.get("Accept") or "").lower()
            if "application/json" in accept_hdr and "text/html" not in accept_hdr:
                self._json(res, 200 if res.get("signature_valid") else 400)
                return
            status_label = str(res.get("mandate_status") or res.get("debit_outcome") or ("FAILED" if not res.get("signature_valid") else "UPDATED"))
            banner_msg = (
                "PayU mandate callback signature verification failed — status was not updated."
                if not res.get("signature_valid")
                else f"PayU Sandbox returned status: {status_label}. Returning to SmartRepay dashboard..."
            )
            safe_msg = banner_msg.replace("<", "&lt;").replace(">", "&gt;")
            dest = f"/dashboard.html?payu_status={urllib.parse.quote(status_label)}#repayment"
            self._html(
                f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>SmartRepay PayU Return</title>
<meta http-equiv="refresh" content="1;url={dest}"></head>
<body style="font-family:system-ui,sans-serif;padding:32px;background:#f8fafc;color:#0f172a;">
<h2>{safe_msg}</h2>
<p><a href="{dest}">Click here if not redirected automatically</a></p>
<script>setTimeout(function(){{ window.location.href = {json.dumps(dest)}; }}, 600);</script>
</body></html>""",
                200 if res.get("signature_valid") else 400,
            )
            return

        if path == "/api/payments/payu/webhook":
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                conn.execute("BEGIN IMMEDIATE")
                res = _process_payu_event(
                    conn,
                    params=payload,
                    raw_body_text=raw_body_text,
                    event_source="WEBHOOK",
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except payment_provider.PaymentConfigurationError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 503)
                return
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": f"Webhook processing failed: {exc}"}, 400)
                return
            conn.close()
            self._json(res, 200 if res.get("signature_valid") else 401)
            return

        if path in ("/api/worker/mandate-sync", "/api/nbfc/mandate-sync"):
            is_nbfc = path == "/api/nbfc/mandate-sync"
            if is_nbfc:
                ctx = self._require_nbfc_context(payload, check_csrf=True)
                if not ctx:
                    return
                actor_id, actor_role = int(ctx["nbfc_user_id"]), "NBFC_OFFICER"
                inst_id = int(ctx["nbfc_institution_id"])
            else:
                actor_id = self._require_worker(payload, check_csrf=True)
                if not actor_id:
                    return
                actor_role, inst_id = "GIG_WORKER", None

            try:
                app_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                app_id = 0
            if not app_id:
                self._json({"success": False, "message": "Valid loan_application_id is required."}, 400)
                return

            try:
                adapter = payment_provider.PayuUpiAutopayAdapter()
            except payment_provider.PaymentConfigurationError:
                self._json(
                    {
                        "success": False,
                        "code": "PROVIDER_NOT_CONFIGURED",
                        "message": "PayU Sandbox is currently unavailable because merchant test credentials have not been configured. Please use the Local Payment Simulator for this demonstration.",
                    },
                    503,
                )
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            mandate = conn.execute(
                """SELECT rm.*, la.nbfc_institution_id FROM repayment_mandates rm
                   JOIN loan_applications la ON la.id = rm.loan_application_id
                   WHERE rm.loan_application_id=?""",
                (app_id,),
            ).fetchone()
            if not mandate:
                conn.close()
                self._json({"success": False, "message": "Mandate not found."}, 404)
                return
            if is_nbfc and (mandate["nbfc_institution_id"] is None or int(mandate["nbfc_institution_id"]) != inst_id):
                conn.close()
                self._json({"success": False, "message": "Mandate not found."}, 404)
                return
            if not is_nbfc and int(mandate["user_id"]) != int(actor_id):
                conn.close()
                self._json({"success": False, "message": "Forbidden."}, 403)
                return
            if str(mandate["provider_name"] or "").upper() != "PAYU_UPI_AUTOPAY" or not mandate["provider_mandate_id"]:
                conn.close()
                self._json({"success": False, "message": "No PayU authPayuId recorded for this loan yet."}, 400)
                return

            try:
                req_id = f"SYNC-{app_id}-{secrets.token_hex(4).upper()}"
                resp = adapter.check_mandate_status(auth_payu_id=mandate["provider_mandate_id"], request_id=req_id)
            except payment_provider.PaymentProviderError as exc:
                conn.close()
                self._json({"success": False, "message": str(exc)}, 502)
                return

            raw_st = str(resp.get("mandateStatus") or resp.get("status") or resp.get("action") or "").strip().upper()
            mapped_st = mandate["status"]
            if "PAUSE" in raw_st:
                mapped_st = "PAUSED"
            elif "REVOKE" in raw_st or "CANCEL" in raw_st:
                mapped_st = "REVOKED"
            elif "EXPIRE" in raw_st:
                mapped_st = "EXPIRED"
            elif "ACTIVE" in raw_st or raw_st in ("1", "SUCCESS"):
                mapped_st = "ACTIVE"

            conn.execute(
                """UPDATE repayment_mandates
                   SET status=?, last_status_sync_at=CURRENT_TIMESTAMP, last_provider_payload_json=?
                   WHERE id=?""",
                (mapped_st, json.dumps(_scrub_payu_payload(resp)), mandate["id"]),
            )
            security_utils.log_audit(
                conn,
                action="PAYU_MANDATE_SYNCED",
                actor_user_id=actor_id,
                actor_role=actor_role,
                target_type="loan_application",
                target_id=app_id,
                status=mapped_st,
                detail=f"Synced mandate status={mapped_st} from PayU ({adapter.config.mode})",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "mandate_status": mapped_st, "provider_response": _scrub_payu_payload(resp)}, 200)
            return

        if path in ("/api/worker/mandate-revoke", "/api/nbfc/mandate-revoke"):
            is_nbfc = path == "/api/nbfc/mandate-revoke"
            if is_nbfc:
                ctx = self._require_nbfc_context(payload, check_csrf=True)
                if not ctx:
                    return
                actor_id, actor_role = int(ctx["nbfc_user_id"]), "NBFC_OFFICER"
                inst_id = int(ctx["nbfc_institution_id"])
            else:
                actor_id = self._require_worker(payload, check_csrf=True)
                if not actor_id:
                    return
                actor_role, inst_id = "GIG_WORKER", None

            try:
                app_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                app_id = 0
            if not app_id or payload.get("confirm_permanent_revoke") is not True:
                self._json({"success": False, "message": "loan_application_id and confirm_permanent_revoke=true are required."}, 400)
                return

            try:
                adapter = payment_provider.PayuUpiAutopayAdapter()
            except payment_provider.PaymentConfigurationError:
                self._json(
                    {
                        "success": False,
                        "code": "PROVIDER_NOT_CONFIGURED",
                        "message": "PayU Sandbox is currently unavailable because merchant test credentials have not been configured. Please use the Local Payment Simulator for this demonstration.",
                    },
                    503,
                )
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            mandate = conn.execute(
                """SELECT rm.*, la.nbfc_institution_id, la.platform, la.applicant_name
                   FROM repayment_mandates rm
                   JOIN loan_applications la ON la.id = rm.loan_application_id
                   WHERE rm.loan_application_id=?""",
                (app_id,),
            ).fetchone()
            if not mandate:
                conn.close()
                self._json({"success": False, "message": "Mandate not found."}, 404)
                return
            if is_nbfc and (mandate["nbfc_institution_id"] is None or int(mandate["nbfc_institution_id"]) != inst_id):
                conn.close()
                self._json({"success": False, "message": "Mandate not found."}, 404)
                return
            if not is_nbfc and int(mandate["user_id"]) != int(actor_id):
                conn.close()
                self._json({"success": False, "message": "Forbidden."}, 403)
                return
            if str(mandate["provider_name"] or "").upper() != "PAYU_UPI_AUTOPAY" or not mandate["provider_mandate_id"]:
                conn.close()
                self._json({"success": False, "message": "No PayU authPayuId recorded to revoke."}, 400)
                return

            try:
                req_id = f"REVOKE-{app_id}-{secrets.token_hex(4).upper()}"
                resp = adapter.revoke_mandate(auth_payu_id=mandate["provider_mandate_id"], request_id=req_id)
            except payment_provider.PaymentProviderError as exc:
                conn.close()
                self._json({"success": False, "message": str(exc)}, 502)
                return

            resp_status = str(resp.get("status") or resp.get("msg") or "").lower()
            if resp.get("status") in (0, "0", "failure", "failed") and "success" not in resp_status:
                conn.close()
                self._json({"success": False, "message": f"PayU mandate revoke rejected: {resp.get('msg') or resp}", "provider_response": _scrub_payu_payload(resp)}, 400)
                return

            conn.execute(
                """UPDATE repayment_mandates
                   SET status='REVOKED', revoked_at=CURRENT_TIMESTAMP, last_status_sync_at=CURRENT_TIMESTAMP,
                       pause_reason='Permanently revoked via PayU upi_mandate_revoke',
                       last_provider_payload_json=?
                   WHERE id=?""",
                (json.dumps(_scrub_payu_payload(resp)), mandate["id"]),
            )
            conn.execute(
                "INSERT INTO consent_records (user_id, consent_type, consent_version, consent_text, source_label) VALUES (?,?,?,?,?)",
                (
                    mandate["user_id"],
                    "PAYU_MANDATE_REVOKED",
                    "1.0",
                    f"PayU UPI Autopay mandate {mandate['provider_mandate_id']} revoked permanently by {actor_role}.",
                    actor_role,
                ),
            )
            security_utils.log_audit(
                conn,
                action="PAYU_MANDATE_REVOKED",
                actor_user_id=actor_id,
                actor_role=actor_role,
                target_type="loan_application",
                target_id=app_id,
                status="REVOKED",
                detail=f"PayU mandate {mandate['provider_mandate_id']} revoked permanently",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "mandate_status": "REVOKED", "message": "PayU UPI Autopay mandate permanently revoked."}, 200)
            return

        if path == "/api/repayment/autopay/send-pdn":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = int(ctx["nbfc_user_id"])
            inst_id = int(ctx["nbfc_institution_id"])
            try:
                app_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                app_id = 0
            if not app_id:
                self._json({"success": False, "message": "Valid loan_application_id is required."}, 400)
                return

            try:
                adapter = payment_provider.PayuUpiAutopayAdapter()
            except payment_provider.PaymentConfigurationError:
                self._json(
                    {
                        "success": False,
                        "code": "PROVIDER_NOT_CONFIGURED",
                        "message": "PayU Sandbox is currently unavailable because merchant test credentials have not been configured. Please use the Local Payment Simulator for this demonstration.",
                    },
                    503,
                )
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                conn.execute("BEGIN IMMEDIATE")
                staged = adaptive_repayment_engine.stage_autopay_collection_request(
                    conn,
                    loan_id=app_id,
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    nbfc_institution_id=inst_id,
                    debit_date=payload.get("debit_date"),
                    environment_mode=adapter.config.mode,
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except PermissionError:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": "Loan application not found."}, 404)
                return
            except ValueError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 400)
                return

            if staged.get("deferred") or staged.get("duplicate"):
                conn.close()
                self._json(staged, 200)
                return

            col_req = staged["collection_request"]
            mandate = staged["mandate"]
            seq_no = max(2, int(col_req.get("mandate_seq_no") or 2))
            invoice_no = str(col_req.get("invoice_display_number") or f"SR-APP-{app_id}-{col_req['cycle_date'].replace('-', '')}-S{seq_no}")
            lead_hours = adaptive_repayment_engine.required_pdn_lead_hours(mandate.get("billing_cycle"))

            try:
                pdn_resp = adapter.send_pre_debit_notification(
                    auth_payu_id=mandate["provider_mandate_id"],
                    request_id=col_req["pdn_request_id"],
                    amount_inr=float(col_req["requested_amount"]),
                    debit_date=col_req["pdn_scheduled_debit_date"],
                    invoice_display_number=invoice_no,
                    mandate_seq_no=seq_no,
                )
            except payment_provider.PaymentProviderError as exc:
                conn.execute(
                    """UPDATE repayment_collection_requests
                       SET pdn_status='PDN_FAILED', failure_reason=?, updated_at=CURRENT_TIMESTAMP
                       WHERE id=?""",
                    (str(exc)[:400], col_req["id"]),
                )
                security_utils.log_audit(
                    conn,
                    action="PAYU_PDN_FAILED",
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    target_type="loan_application",
                    target_id=app_id,
                    status="PDN_FAILED",
                    detail=f"req={col_req['pdn_request_id']} seq={seq_no} inv={invoice_no} err={exc}",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json({"success": False, "message": str(exc), "mandate_seq_no": seq_no, "invoice_display_number": invoice_no}, 502)
                return

            raw_pdn_st = pdn_resp.get("status")
            pdn_st_str = ("" if raw_pdn_st is None else str(raw_pdn_st)).strip().lower()
            pdn_ok = pdn_st_str not in ("0", "failure", "failed", "")
            conn.execute(
                """UPDATE repayment_collection_requests
                   SET pdn_status=?, pdn_sent_at=CASE WHEN ? THEN COALESCE(pdn_sent_at, CURRENT_TIMESTAMP) ELSE pdn_sent_at END,
                       debit_status=?, failure_reason=?, provider_response_json=?, updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (
                    "PDN_SENT" if pdn_ok else "PDN_FAILED",
                    1 if pdn_ok else 0,
                    "READY_FOR_DEBIT" if pdn_ok else "PENDING_PDN",
                    None if pdn_ok else str(pdn_resp.get("msg") or "PayU pre_debit_SI failed")[:400],
                    json.dumps(_scrub_payu_payload(pdn_resp)),
                    col_req["id"],
                ),
            )
            if pdn_ok:
                conn.execute(
                    "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
                    (
                        col_req["user_id"],
                        app_id,
                        f"Pre-Debit Notice Sent ({adapter.config.mode})",
                        f"Notice sent via PayU {adapter.config.mode} for ₹{float(col_req['requested_amount']):,.2f} scheduled on {col_req['pdn_scheduled_debit_date']} ({lead_hours}h RBI/NPCI rule · Seq #{seq_no}).",
                    ),
                )
            security_utils.log_audit(
                conn,
                action="PAYU_PDN_SENT" if pdn_ok else "PAYU_PDN_FAILED",
                actor_user_id=nbfc_id,
                actor_role="NBFC_OFFICER",
                target_type="loan_application",
                target_id=app_id,
                status="PDN_SENT" if pdn_ok else "PDN_FAILED",
                detail=f"req={col_req['pdn_request_id']} seq={seq_no} inv={invoice_no} amount=₹{float(col_req['requested_amount']):.2f} debitDate={col_req['pdn_scheduled_debit_date']}",
                ip_address=self._client_ip(),
            )
            updated_req = conn.execute(
                "SELECT * FROM repayment_collection_requests WHERE id=?", (col_req["id"],)
            ).fetchone()
            conn.commit()
            conn.close()
            self._json(
                {
                    "success": pdn_ok,
                    "retry": bool(staged.get("retry")),
                    "collection_request": dict(updated_req),
                    "provider_response": _scrub_payu_payload(pdn_resp),
                    "message": (
                        f"Pre-debit notification sent ({adapter.config.mode}) for ₹{float(updated_req['requested_amount']):,.2f} on {updated_req['pdn_scheduled_debit_date']} (Seq #{seq_no}, Invoice {invoice_no})."
                        if pdn_ok
                        else f"Pre-debit notification failed (Seq #{seq_no} preserved for safe retry): {pdn_resp.get('msg') or pdn_resp}"
                    ),
                },
                200 if pdn_ok else 400,
            )
            return

        if path == "/api/repayment/autopay/execute-debit":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = int(ctx["nbfc_user_id"])
            inst_id = int(ctx["nbfc_institution_id"])
            try:
                req_row_id = int(payload.get("collection_request_id") or 0)
            except (TypeError, ValueError):
                req_row_id = 0
            if not req_row_id:
                self._json({"success": False, "message": "Valid collection_request_id is required."}, 400)
                return

            try:
                adapter = payment_provider.PayuUpiAutopayAdapter()
            except payment_provider.PaymentConfigurationError:
                self._json(
                    {
                        "success": False,
                        "code": "PROVIDER_NOT_CONFIGURED",
                        "message": "PayU Sandbox is currently unavailable because merchant test credentials have not been configured. Please use the Local Payment Simulator for this demonstration.",
                    },
                    503,
                )
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            col_req = conn.execute(
                """SELECT rcr.*, la.nbfc_institution_id, la.platform, la.remaining_balance, la.max_collection_amount,
                          rm.status AS mandate_status, rm.provider_mandate_id, rm.max_debit_per_cycle, rm.valid_until,
                          rm.billing_cycle, rm.autopay_consent_id, u.email AS worker_email, u.phone AS worker_phone
                   FROM repayment_collection_requests rcr
                   JOIN loan_applications la ON la.id = rcr.loan_application_id
                   JOIN repayment_mandates rm ON rm.id = rcr.mandate_id
                   JOIN users u ON u.id = rcr.user_id
                   WHERE rcr.id=?""",
                (req_row_id,),
            ).fetchone()
            if not col_req or col_req["nbfc_institution_id"] is None or int(col_req["nbfc_institution_id"]) != inst_id:
                conn.close()
                self._json({"success": False, "message": "Collection request not found."}, 404)
                return
            if str(col_req["environment_mode"]).upper() != adapter.config.mode:
                conn.close()
                self._json({"success": False, "message": "Collection request mode does not match current server payment mode."}, 409)
                return
            if str(col_req["pdn_status"]).upper() != "PDN_SENT":
                conn.close()
                self._json({"success": False, "message": f"Cannot execute debit before PDN is sent (current pdn_status={col_req['pdn_status']})."}, 400)
                return
            if str(col_req["debit_status"]).upper() in ("CAPTURED", "DEFERRED"):
                conn.close()
                self._json({"success": True, "duplicate": True, "message": f"Collection request already {col_req['debit_status']}."}, 200)
                return
            if str(col_req["debit_status"]).upper() == "EXPIRED":
                conn.close()
                self._json({"success": False, "message": "Pre-debit execution window has expired."}, 400)
                return
            if str(col_req["mandate_status"]).upper() != "ACTIVE" or not col_req["autopay_consent_id"]:
                conn.close()
                self._json({"success": False, "message": f"Mandate is {col_req['mandate_status']}; debit blocked."}, 400)
                return

            today = date.today()
            if col_req["valid_until"] and str(col_req["valid_until"])[:10] < today.isoformat():
                conn.execute("UPDATE repayment_mandates SET status='EXPIRED', last_status_sync_at=CURRENT_TIMESTAMP WHERE id=?", (col_req["mandate_id"],))
                conn.commit()
                conn.close()
                self._json({"success": False, "message": "Mandate has expired; debit blocked."}, 400)
                return

            sched_str = str(col_req["pdn_scheduled_debit_date"] or "")[:10]
            if sched_str:
                try:
                    sched_dt = date.fromisoformat(sched_str)
                    if today > sched_dt + timedelta(days=7):
                        conn.execute(
                            "UPDATE repayment_collection_requests SET debit_status='EXPIRED', failure_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                            (f"Execution window expired (>7 days past scheduled date {sched_str}).", req_row_id),
                        )
                        conn.commit()
                        conn.close()
                        self._json({"success": False, "message": f"Pre-debit execution window expired (>7 days past {sched_str}). Stage a new PDN."}, 400)
                        return
                except ValueError:
                    pass

            req_amt = float(col_req["requested_amount"] or 0.0)
            if req_amt <= 0 or req_amt > float(col_req["max_debit_per_cycle"] or 0.0) or req_amt > float(col_req["remaining_balance"] or 0.0):
                conn.close()
                self._json({"success": False, "message": "Requested debit exceeds authorized mandate ceiling or remaining loan balance."}, 400)
                return

            # Enforce 48h weekly (24h daily/adhoc) NPCI lead-time window unless explicit SANDBOX test override is passed (never allowed in LIVE).
            required_hours = adaptive_repayment_engine.required_pdn_lead_hours(col_req["billing_cycle"])
            override_sbx = bool(payload.get("override_sandbox_wait")) and adapter.config.mode == "SANDBOX"
            if not override_sbx:
                if sched_str and sched_str > today.isoformat():
                    conn.close()
                    self._json(
                        {
                            "success": False,
                            "message": f"Scheduled debit date is {sched_str} ({required_hours}h pre-debit notice window). Wait until due date or pass override_sandbox_wait in SANDBOX.",
                        },
                        400,
                    )
                    return
                if col_req["pdn_sent_at"]:
                    try:
                        sent_dt = datetime.strptime(str(col_req["pdn_sent_at"])[:19], "%Y-%m-%d %H:%M:%S")
                        if datetime.utcnow() - sent_dt < timedelta(hours=required_hours):
                            conn.close()
                            self._json(
                                {
                                    "success": False,
                                    "message": f"{required_hours}h pre-debit notice period has not yet elapsed since PDN dispatch.",
                                },
                                400,
                            )
                            return
                    except ValueError:
                        pass

            seq_no = max(2, int(col_req["mandate_seq_no"] or 2))
            invoice_no = str(col_req["invoice_display_number"] or f"SR-APP-{col_req['loan_application_id']}-{str(col_req['cycle_date']).replace('-', '')}-S{seq_no}")
            attempt_no = int(col_req["debit_attempt_count"] or 0) + 1
            base_txnid = re.sub(r"R\d+$", "", str(col_req["debit_txnid"] or ""))
            active_txnid = base_txnid if attempt_no == 1 else f"{base_txnid}R{attempt_no}"

            conn.execute(
                "UPDATE repayment_collection_requests SET debit_txnid=?, debit_attempt_count=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (active_txnid, attempt_no, req_row_id),
            )
            conn.commit()

            try:
                debit_resp = adapter.execute_si_transaction(
                    auth_payu_id=col_req["provider_mandate_id"],
                    txnid=active_txnid,
                    amount_inr=req_amt,
                    email=col_req["worker_email"] or f"worker.{col_req['user_id']}@smartrepay.demo",
                    phone=col_req["worker_phone"] or "9999999999",
                    productinfo=f"SmartRepay Loan #APP-{col_req['loan_application_id']} Weekly Adaptive Debit",
                    invoice_display_number=invoice_no,
                    mandate_seq_no=seq_no,
                    udf1=f"CYCLE:{col_req['cycle_date']}|SEQ:{seq_no}",
                )
            except payment_provider.PaymentProviderError as exc:
                conn.execute("BEGIN IMMEDIATE")
                adaptive_repayment_engine.record_provider_debit_outcome(
                    conn,
                    collection_request_id=req_row_id,
                    outcome_status="FAILED",
                    merchant_txnid=active_txnid,
                    collected_amount=0.0,
                    failure_reason=str(exc)[:300],
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json({"success": False, "message": str(exc), "mandate_seq_no": seq_no, "invoice_display_number": invoice_no}, 502)
                return

            raw_res_val = debit_resp.get("status") if debit_resp.get("status") is not None else debit_resp.get("transaction_status")
            raw_res_status = ("" if raw_res_val is None else str(raw_res_val)).strip().lower()
            mihpayid = str(debit_resp.get("mihpayid") or debit_resp.get("id") or "").strip() or None
            if raw_res_status in ("success", "captured", "1"):
                outcome = "CAPTURED"
            elif raw_res_status in ("failure", "failed", "0"):
                outcome = "FAILED"
            else:
                outcome = "PENDING"

            try:
                conn.execute("BEGIN IMMEDIATE")
                out = adaptive_repayment_engine.record_provider_debit_outcome(
                    conn,
                    collection_request_id=req_row_id,
                    outcome_status=outcome,
                    provider_payment_id=mihpayid,
                    merchant_txnid=active_txnid,
                    collected_amount=req_amt,
                    provider_response=_scrub_payu_payload(debit_resp),
                    failure_reason=str(debit_resp.get("msg") or debit_resp.get("error_Message") or "") or None if outcome == "FAILED" else None,
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": f"Failed recording debit result: {exc}"}, 500)
                return
            conn.close()
            self._json({**out, "mandate_seq_no": seq_no, "invoice_display_number": invoice_no, "attempt_no": attempt_no, "provider_response": _scrub_payu_payload(debit_resp)}, 200)
            return

        if path == "/api/nbfc/repayment/sync-settlements":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = int(ctx["nbfc_user_id"])
            inst_id = int(ctx["nbfc_institution_id"])
            try:
                adapter = payment_provider.PayuUpiAutopayAdapter()
            except payment_provider.PaymentConfigurationError:
                self._json(
                    {
                        "success": False,
                        "code": "PROVIDER_NOT_CONFIGURED",
                        "message": "PayU Sandbox is currently unavailable because merchant test credentials have not been configured. Please use the Local Payment Simulator for this demonstration.",
                    },
                    503,
                )
                return

            date_from = str(payload.get("date_from") or date.today().isoformat())[:10]
            date_to = str(payload.get("date_to") or date_from)[:10]
            try:
                raw_settlements = adapter.fetch_settlements(date_from=date_from, date_to=date_to)
            except payment_provider.PaymentProviderError as exc:
                self._json({"success": False, "message": str(exc)}, 502)
                return

            # Normalize PayU get_settlement_details / /settlement/range list shape safely.
            items = []
            for key_name in ("Txn_details", "settlements", "data", "result", "records"):
                candidate = raw_settlements.get(key_name)
                if isinstance(candidate, list):
                    items = candidate
                    break
                if isinstance(candidate, dict):
                    nested = candidate.get("settlements") or candidate.get("transactions") or list(candidate.values())
                    if isinstance(nested, list):
                        items = nested
                        break

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            # Scope matched updates strictly to this NBFC's loans.
            allowed_txns = {
                r["merchant_txnid"]
                for r in conn.execute(
                    """SELECT rt.merchant_txnid FROM repayment_transactions rt
                       JOIN loan_applications la ON la.id = rt.loan_application_id
                       WHERE la.nbfc_institution_id=? AND rt.merchant_txnid IS NOT NULL""",
                    (inst_id,),
                ).fetchall()
            }
            scoped_items = [it for it in items if not it.get("txnid") or it.get("txnid") in allowed_txns]
            try:
                conn.execute("BEGIN IMMEDIATE")
                sync_res = adaptive_repayment_engine.apply_settlement_records(
                    conn,
                    settlement_items=scoped_items,
                    environment_mode=adapter.config.mode,
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 500)
                return
            conn.close()
            self._json({**sync_res, "mode": adapter.config.mode, "date_from": date_from, "date_to": date_to}, 200)
            return

        # -------------------------------------------------------------
        # LOCAL_PAYMENT_SIMULATOR (NO EXTERNAL CREDENTIALS REQUIRED)
        # -------------------------------------------------------------
        if path == "/api/simulator/autopay/initiate":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            forbidden_secret_keys = {"upi_pin", "pin", "mpin", "otp", "password", "bank_password"}
            if any(k in payload for k in forbidden_secret_keys):
                self._json(
                    {"success": False, "message": "UPI PINs, OTPs, and banking passwords must never be sent or stored — even in simulator mode."},
                    400,
                )
                return
            try:
                app_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                app_id = 0
            if not app_id:
                self._json({"success": False, "message": "Valid loan_application_id is required."}, 400)
                return
            if payload.get("autopay_consent_accepted") is not True:
                self._json({"success": False, "message": "Separate Autopay consent confirmation is required."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            app = conn.execute("SELECT * FROM loan_applications WHERE id=? AND user_id=?", (app_id, user_id)).fetchone()
            worker = conn.execute("SELECT id, full_name FROM users WHERE id=? AND role='GIG_WORKER'", (user_id,)).fetchone()
            if not app or not worker:
                conn.close()
                self._json({"success": False, "message": "Loan application not found."}, 404)
                return
            if str(app["status"] or "").upper() not in ("APPROVED", "DISBURSED", "ACTIVE"):
                conn.close()
                self._json({"success": False, "message": "Loan must be APPROVED or DISBURSED before simulated Autopay setup."}, 400)
                return
            if int(app["loan_agreement_accepted"] or 0) != 1:
                conn.close()
                self._json({"success": False, "message": "Accept sanctioned Loan Terms before starting Autopay consent."}, 400)
                return

            rate_pct = float(app["collection_rate_pct"] or 10.0)
            max_cap = float(app["max_collection_amount"] or 600.0)
            try:
                max_cap = payment_provider.PayuUpiAutopayAdapter.validate_mandate_cap(max_cap)
            except payment_provider.PaymentValidationError as exc:
                conn.close()
                self._json({"success": False, "message": str(exc)}, 400)
                return

            tenure_m = max(1, int(app["tenure_months"] or 4))
            valid_from = date.today().isoformat()
            valid_until = str(app["expected_repayment_date"] or (date.today() + timedelta(days=max(90, tenure_m * 31))).isoformat())[:10]
            if valid_until <= valid_from:
                valid_until = (date.today() + timedelta(days=max(90, tenure_m * 31))).isoformat()

            vpa_masked = payment_provider.mask_vpa(payload.get("vpa_hint") or "worker@simupi")
            consent_text = (
                f"LOCAL_PAYMENT_SIMULATOR (SIMULATED): Borrower consented separately to simulated WEEKLY adaptive "
                f"UPI Autopay for #APP-{app_id} at {rate_pct:.1f}% of verified earnings capped at ₹{max_cap:,.2f}/cycle "
                f"({valid_from} to {valid_until}, 48h weekly pre-debit notice; no real money moved)."
            )
            conn.execute(
                "INSERT INTO consent_records (user_id, consent_type, consent_version, consent_text, source_label) VALUES (?,?,?,?,?)",
                (user_id, "LOCAL_PAYMENT_SIMULATOR_UPI_AUTOPAY", "1.0", consent_text, "WORKER_PORTAL_SIMULATOR"),
            )
            consent_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
            sim_txnid = f"SIMINIT{app_id}U{user_id}{secrets.token_hex(3).upper()}"

            conn.execute(
                """INSERT INTO repayment_mandates
                   (loan_application_id, user_id, mandate_type, bank_name, account_last4,
                    collection_rate_pct, max_debit_per_cycle, status, provider_reference,
                    environment_mode, provider_name, provider_txnid, mandate_vpa_masked,
                    billing_rule, billing_cycle, valid_from, valid_until, autopay_consent_id,
                    next_seq_no, last_status_sync_at)
                   VALUES (?, ?, 'SIMULATED_UPI_AUTOPAY', 'Local Payment Simulator (UPI)', 'SIMU', ?, ?,
                           'PENDING_SIMULATED_AUTHORIZATION', ?, 'SIMULATED', 'LOCAL_PAYMENT_SIMULATOR', ?, ?,
                           'MAX', 'WEEKLY', ?, ?, ?, 2, CURRENT_TIMESTAMP)
                   ON CONFLICT(loan_application_id) DO UPDATE SET
                     mandate_type='SIMULATED_UPI_AUTOPAY',
                     bank_name='Local Payment Simulator (UPI)',
                     account_last4='SIMU',
                     collection_rate_pct=excluded.collection_rate_pct,
                     max_debit_per_cycle=excluded.max_debit_per_cycle,
                     status='PENDING_SIMULATED_AUTHORIZATION',
                     provider_reference=excluded.provider_reference,
                     environment_mode='SIMULATED',
                     provider_name='LOCAL_PAYMENT_SIMULATOR',
                     provider_txnid=excluded.provider_txnid,
                     mandate_vpa_masked=COALESCE(excluded.mandate_vpa_masked, repayment_mandates.mandate_vpa_masked),
                     billing_rule='MAX',
                     billing_cycle='WEEKLY',
                     valid_from=excluded.valid_from,
                     valid_until=excluded.valid_until,
                     autopay_consent_id=excluded.autopay_consent_id,
                     next_seq_no=2,
                     revoked_at=NULL,
                     pause_reason=NULL,
                     last_status_sync_at=CURRENT_TIMESTAMP""",
                (app_id, user_id, rate_pct, max_cap, sim_txnid, sim_txnid, vpa_masked, valid_from, valid_until, consent_id),
            )
            security_utils.log_audit(
                conn,
                action="SIMULATOR_MANDATE_INITIATED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="loan_application",
                target_id=app_id,
                status="PENDING",
                detail=f"LOCAL_PAYMENT_SIMULATOR initiated txnid={sim_txnid} cap=₹{max_cap:.2f} (SIMULATED only).",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json(
                {
                    "success": True,
                    "simulated": True,
                    "environment_mode": "SIMULATED",
                    "provider_name": "LOCAL_PAYMENT_SIMULATOR",
                    "loan_application_id": app_id,
                    "txnid": sim_txnid,
                    "vpa_masked": vpa_masked,
                    "collection_rate_pct": rate_pct,
                    "max_debit_per_cycle": max_cap,
                    "billing_cycle": "WEEKLY",
                    "billing_rule": "MAX",
                    "valid_from": valid_from,
                    "valid_until": valid_until,
                    "message": "Simulated UPI Autopay authorization screen ready (SIMULATED — no live bank or PayU call).",
                },
                200,
            )
            return

        if path == "/api/simulator/autopay/authorize":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            forbidden_secret_keys = {"upi_pin", "pin", "mpin", "otp", "password", "bank_password"}
            if any(k in payload for k in forbidden_secret_keys):
                self._json(
                    {"success": False, "message": "Never enter or submit real UPI PINs, OTPs, or banking passwords."},
                    400,
                )
                return
            try:
                app_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                app_id = 0
            decision = str(payload.get("decision") or "APPROVE").strip().upper()
            if not app_id or decision not in ("APPROVE", "FAIL"):
                self._json({"success": False, "message": "Valid loan_application_id and decision (APPROVE or FAIL) required."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            mandate = conn.execute(
                """SELECT rm.*, la.nbfc_institution_id, la.decided_by_nbfc_id, la.platform, la.applicant_name,
                          la.approved_amount, la.requested_amount, la.status AS loan_status
                   FROM repayment_mandates rm
                   JOIN loan_applications la ON la.id = rm.loan_application_id
                   WHERE rm.loan_application_id=? AND rm.user_id=?""",
                (app_id, user_id),
            ).fetchone()
            if not mandate or str(mandate["provider_name"] or "").upper() != "LOCAL_PAYMENT_SIMULATOR":
                conn.close()
                self._json({"success": False, "message": "Initiate Local Payment Simulator Autopay before authorizing."}, 400)
                return
            if not mandate["autopay_consent_id"]:
                conn.close()
                self._json({"success": False, "message": "Explicit Autopay consent is required before authorizing."}, 400)
                return

            if decision == "APPROVE":
                sim_auth_id = f"SIM-AUTH-{app_id}-{secrets.token_hex(4).upper()}"
                conn.execute(
                    """UPDATE repayment_mandates
                       SET status='ACTIVE', provider_mandate_id=?, provider_reference=?,
                           authorized_at=COALESCE(authorized_at, CURRENT_TIMESTAMP),
                           pause_reason=NULL, last_status_sync_at=CURRENT_TIMESTAMP
                       WHERE id=?""",
                    (sim_auth_id, sim_auth_id, mandate["id"]),
                )
                worker_row = conn.execute("SELECT full_name FROM users WHERE id=?", (user_id,)).fetchone()
                worker_name = (worker_row["full_name"] if worker_row and worker_row["full_name"] else mandate["applicant_name"]) or f"Worker #{user_id}"
                sanctioned = float(mandate["approved_amount"] or mandate["requested_amount"] or 0)
                emit_nbfc_notification(
                    conn,
                    notification_type="MANDATE_AUTHORIZED",
                    title="SIMULATED UPI Autopay mandate authorized",
                    message=f"{worker_name} authorized SIMULATED UPI Autopay mandate ({sim_auth_id}) for #APP-{app_id} (no real bank debit).",
                    nbfc_institution_id=mandate["nbfc_institution_id"],
                    target_nbfc_user_id=mandate["decided_by_nbfc_id"],
                    loan_application_id=app_id,
                    worker_user_id=user_id,
                    worker_name=worker_name,
                    worker_id_label=f"SRW{user_id:06d}",
                    platform=mandate["platform"],
                    requested_amount=sanctioned,
                    application_status=mandate["loan_status"],
                )
                conn.execute(
                    "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
                    (user_id, app_id, "UPI Autopay Authorized (SIMULATED)", f"Simulated mandate {sim_auth_id} is ACTIVE up to ₹{float(mandate['max_debit_per_cycle'] or 0):,.0f}/week (SIMULATED only)."),
                )
                security_utils.log_audit(
                    conn,
                    action="SIMULATOR_MANDATE_ACTIVATED",
                    actor_user_id=user_id,
                    actor_role="GIG_WORKER",
                    target_type="loan_application",
                    target_id=app_id,
                    status="ACTIVE",
                    detail=f"LOCAL_PAYMENT_SIMULATOR mandate {sim_auth_id} ACTIVE (SIMULATED only).",
                    ip_address=self._client_ip(),
                )
                conn.commit()
                conn.close()
                self._json({"success": True, "simulated": True, "mandate_status": "ACTIVE", "provider_mandate_id": sim_auth_id, "message": f"SIMULATED UPI Autopay mandate {sim_auth_id} approved (no real bank connection)."}, 200)
                return

            conn.execute(
                """UPDATE repayment_mandates
                   SET status='FAILED', pause_reason='Worker declined simulated UPI Autopay authorization',
                       last_status_sync_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (mandate["id"],),
            )
            security_utils.log_audit(
                conn,
                action="SIMULATOR_MANDATE_FAILED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="loan_application",
                target_id=app_id,
                status="FAILED",
                detail="Worker declined simulated UPI Autopay mandate authorization.",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "simulated": True, "mandate_status": "FAILED", "message": "SIMULATED UPI Autopay authorization marked FAILED."}, 200)
            return

        if path == "/api/simulator/autopay/mandate-action":
            _, session_info, _ = self._get_active_session(payload)
            if not session_info:
                self._json({"success": False, "message": "Authentication required."}, 401)
                return
            if not self._verify_csrf(payload):
                self._json({"success": False, "message": "CSRF verification failed. Refresh and try again."}, 403)
                return

            if session_info.get("user_id"):
                role, actor_id, inst_id = "GIG_WORKER", int(session_info["user_id"]), None
            elif session_info.get("nbfc_user_id"):
                nbfc_ctx = self._require_nbfc_context(payload, check_csrf=False)
                if not nbfc_ctx:
                    return
                role, actor_id, inst_id = "NBFC_OFFICER", int(nbfc_ctx["nbfc_user_id"]), int(nbfc_ctx["nbfc_institution_id"])
            else:
                self._json({"success": False, "message": "Forbidden role."}, 403)
                return

            try:
                app_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                app_id = 0
            action = str(payload.get("action") or "").strip().upper()
            if not app_id or action not in ("PAUSE", "RESUME", "REVOKE", "SYNC"):
                self._json({"success": False, "message": "Valid loan_application_id and action (PAUSE/RESUME/REVOKE/SYNC) required."}, 400)
                return
            if action == "REVOKE" and payload.get("confirm_permanent_revoke") is not True:
                self._json({"success": False, "message": "confirm_permanent_revoke=true is required to revoke a mandate."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            mandate = conn.execute(
                """SELECT rm.*, la.nbfc_institution_id
                   FROM repayment_mandates rm
                   JOIN loan_applications la ON la.id = rm.loan_application_id
                   WHERE rm.loan_application_id=?""",
                (app_id,),
            ).fetchone()
            if not mandate:
                conn.close()
                self._json({"success": False, "message": "Mandate not found."}, 404)
                return
            if role == "NBFC_OFFICER" and (mandate["nbfc_institution_id"] is None or int(mandate["nbfc_institution_id"]) != inst_id):
                conn.close()
                self._json({"success": False, "message": "Mandate not found."}, 404)
                return
            if role == "GIG_WORKER" and int(mandate["user_id"]) != actor_id:
                conn.close()
                self._json({"success": False, "message": "Forbidden."}, 403)
                return
            if str(mandate["provider_name"] or "").upper() != "LOCAL_PAYMENT_SIMULATOR":
                conn.close()
                self._json({"success": False, "message": "Mandate is not managed by LOCAL_PAYMENT_SIMULATOR."}, 400)
                return

            cur_st = str(mandate["status"] or "").upper()
            if cur_st == "REVOKED" and action in ("PAUSE", "RESUME"):
                conn.close()
                self._json({"success": False, "message": "Revoked mandate cannot be paused or resumed; worker must authorize a new mandate."}, 400)
                return

            new_st = cur_st
            pause_reason = mandate["pause_reason"]
            if action == "PAUSE":
                if cur_st != "ACTIVE":
                    conn.close()
                    self._json({"success": False, "message": f"Cannot pause mandate in {cur_st} state."}, 400)
                    return
                new_st = "PAUSED"
                pause_reason = f"SIMULATED pause via {role.lower()} action"
            elif action == "RESUME":
                if cur_st != "PAUSED":
                    conn.close()
                    self._json({"success": False, "message": f"Only PAUSED mandates can be resumed (current status: {cur_st})."}, 400)
                    return
                if mandate["valid_until"] and str(mandate["valid_until"])[:10] < date.today().isoformat():
                    new_st = "EXPIRED"
                    pause_reason = "Simulated mandate validity expired"
                else:
                    new_st = "ACTIVE"
                    pause_reason = None
            elif action == "REVOKE":
                new_st = "REVOKED"
                pause_reason = f"SIMULATED permanent revoke by {role.lower()}"
            elif action == "SYNC":
                if mandate["valid_until"] and str(mandate["valid_until"])[:10] < date.today().isoformat() and cur_st not in ("REVOKED", "FAILED"):
                    new_st = "EXPIRED"

            conn.execute(
                """UPDATE repayment_mandates
                   SET status=?, pause_reason=?, last_status_sync_at=CURRENT_TIMESTAMP,
                       revoked_at=CASE WHEN ?='REVOKED' THEN COALESCE(revoked_at, CURRENT_TIMESTAMP) ELSE revoked_at END
                   WHERE id=?""",
                (new_st, pause_reason, new_st, mandate["id"]),
            )
            if action == "REVOKE":
                conn.execute(
                    "INSERT INTO consent_records (user_id, consent_type, consent_version, consent_text, source_label) VALUES (?,?,?,?,?)",
                    (mandate["user_id"], "LOCAL_SIMULATOR_MANDATE_REVOKED", "1.0", f"SIMULATED UPI Autopay mandate {mandate['provider_mandate_id'] or mandate['provider_txnid']} permanently revoked.", role),
                )
            security_utils.log_audit(
                conn,
                action=f"SIMULATOR_MANDATE_{action}",
                actor_user_id=actor_id,
                actor_role=role,
                target_type="loan_application",
                target_id=app_id,
                status=new_st,
                detail=f"LOCAL_PAYMENT_SIMULATOR mandate status -> {new_st}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "simulated": True, "mandate_status": new_st, "message": f"SIMULATED mandate status updated: {new_st}."}, 200)
            return

        if path == "/api/simulator/repayment/send-pdn":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = int(ctx["nbfc_user_id"])
            inst_id = int(ctx["nbfc_institution_id"])
            try:
                app_id = int(payload.get("loan_application_id") or 0)
            except (TypeError, ValueError):
                app_id = 0
            if not app_id:
                self._json({"success": False, "message": "Valid loan_application_id is required."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                conn.execute("BEGIN IMMEDIATE")
                staged = adaptive_repayment_engine.stage_autopay_collection_request(
                    conn,
                    loan_id=app_id,
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    nbfc_institution_id=inst_id,
                    debit_date=payload.get("debit_date"),
                    environment_mode="SIMULATED",
                    ip_address=self._client_ip(),
                )
                if staged.get("deferred") or staged.get("duplicate"):
                    conn.commit()
                    conn.close()
                    self._json({**staged, "simulated": True}, 200)
                    return

                col_req = staged["collection_request"]
                mandate = staged["mandate"]
                seq_no = max(2, int(col_req.get("mandate_seq_no") or 2))
                invoice_no = str(col_req.get("invoice_display_number") or f"SR-APP-{app_id}-{col_req['cycle_date'].replace('-', '')}-S{seq_no}")
                lead_hours = adaptive_repayment_engine.required_pdn_lead_hours(mandate.get("billing_cycle"))
                sim_pdn_payload = {
                    "simulated": True,
                    "provider": "LOCAL_PAYMENT_SIMULATOR",
                    "status": "PDN_SENT",
                    "mandateSeqNo": seq_no,
                    "invoiceDisplayNumber": invoice_no,
                    "debitDate": col_req["pdn_scheduled_debit_date"],
                    "amount": f"{float(col_req['requested_amount']):.2f}",
                }
                conn.execute(
                    """UPDATE repayment_collection_requests
                       SET pdn_status='PDN_SENT', pdn_sent_at=COALESCE(pdn_sent_at, CURRENT_TIMESTAMP),
                           debit_status='READY_FOR_DEBIT', provider_response_json=?, updated_at=CURRENT_TIMESTAMP
                       WHERE id=?""",
                    (json.dumps(sim_pdn_payload), col_req["id"]),
                )
                conn.execute(
                    "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
                    (
                        col_req["user_id"],
                        app_id,
                        "Pre-Debit Notice Sent (SIMULATED)",
                        f"LOCAL_PAYMENT_SIMULATOR notice for ₹{float(col_req['requested_amount']):,.2f} scheduled on {col_req['pdn_scheduled_debit_date']} ({lead_hours}h weekly rule · Seq #{seq_no}, no real debit).",
                    ),
                )
                security_utils.log_audit(
                    conn,
                    action="SIMULATOR_PDN_SENT",
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    target_type="loan_application",
                    target_id=app_id,
                    status="PDN_SENT",
                    detail=f"SIMULATED req={col_req['pdn_request_id']} seq={seq_no} inv={invoice_no} amount=₹{float(col_req['requested_amount']):.2f}",
                    ip_address=self._client_ip(),
                )
                updated_req = conn.execute("SELECT * FROM repayment_collection_requests WHERE id=?", (col_req["id"],)).fetchone()
                conn.commit()
            except PermissionError:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": "Loan application not found."}, 404)
                return
            except ValueError as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 400)
                return
            conn.close()
            self._json(
                {
                    "success": True,
                    "simulated": True,
                    "collection_request": dict(updated_req),
                    "message": f"SIMULATED Pre-Debit Notice issued for ₹{float(updated_req['requested_amount']):,.2f} on {updated_req['pdn_scheduled_debit_date']} (Seq #{seq_no}).",
                },
                200,
            )
            return

        if path == "/api/simulator/repayment/execute-debit":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = int(ctx["nbfc_user_id"])
            inst_id = int(ctx["nbfc_institution_id"])
            try:
                req_row_id = int(payload.get("collection_request_id") or 0)
            except (TypeError, ValueError):
                req_row_id = 0
            raw_out = str(payload.get("simulated_outcome") or "CAPTURED").strip().upper()
            if raw_out in ("SIMULATED_CAPTURED", "CAPTURED", "SUCCESS"):
                norm_outcome = "CAPTURED"
            elif raw_out in ("SIMULATED_FAILED", "FAILED", "FAILURE"):
                norm_outcome = "FAILED"
            elif raw_out in ("SIMULATED_PENDING", "PENDING"):
                norm_outcome = "PENDING"
            else:
                self._json({"success": False, "message": "simulated_outcome must be CAPTURED, FAILED, or PENDING."}, 400)
                return
            if not req_row_id:
                self._json({"success": False, "message": "Valid collection_request_id is required."}, 400)
                return

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            col_req = conn.execute(
                """SELECT rcr.*, la.nbfc_institution_id, la.remaining_balance, la.max_collection_amount,
                          rm.status AS mandate_status, rm.provider_name AS mandate_provider, rm.max_debit_per_cycle,
                          rm.valid_until, rm.billing_cycle, rm.autopay_consent_id
                   FROM repayment_collection_requests rcr
                   JOIN loan_applications la ON la.id = rcr.loan_application_id
                   JOIN repayment_mandates rm ON rm.id = rcr.mandate_id
                   WHERE rcr.id=?""",
                (req_row_id,),
            ).fetchone()
            if not col_req or col_req["nbfc_institution_id"] is None or int(col_req["nbfc_institution_id"]) != inst_id:
                conn.close()
                self._json({"success": False, "message": "Collection request not found."}, 404)
                return
            if str(col_req["environment_mode"]).upper() != "SIMULATED" or str(col_req["provider_name"]).upper() != "LOCAL_PAYMENT_SIMULATOR":
                conn.close()
                self._json({"success": False, "message": "Collection request does not belong to LOCAL_PAYMENT_SIMULATOR."}, 400)
                return
            if str(col_req["pdn_status"]).upper() != "PDN_SENT":
                conn.close()
                self._json({"success": False, "message": f"Cannot execute simulated debit before PDN is sent (pdn_status={col_req['pdn_status']})."}, 400)
                return
            cur_deb_st = str(col_req["debit_status"] or "").upper()
            if cur_deb_st in ("CAPTURED", "DEFERRED"):
                conn.close()
                self._json({"success": True, "simulated": True, "duplicate": True, "message": f"Simulated collection request already {cur_deb_st}."}, 200)
                return
            if cur_deb_st == "EXPIRED":
                conn.close()
                self._json({"success": False, "message": "Simulated pre-debit window has expired."}, 400)
                return
            if str(col_req["mandate_status"]).upper() != "ACTIVE" or not col_req["autopay_consent_id"]:
                conn.close()
                self._json({"success": False, "message": f"Mandate is {col_req['mandate_status']}; simulated debit blocked."}, 400)
                return

            today = date.today()
            if col_req["valid_until"] and str(col_req["valid_until"])[:10] < today.isoformat():
                conn.execute("UPDATE repayment_mandates SET status='EXPIRED', last_status_sync_at=CURRENT_TIMESTAMP WHERE id=?", (col_req["mandate_id"],))
                conn.commit()
                conn.close()
                self._json({"success": False, "message": "Simulated mandate expired; debit blocked."}, 400)
                return

            sched_str = str(col_req["pdn_scheduled_debit_date"] or "")[:10]
            if sched_str:
                try:
                    if today > date.fromisoformat(sched_str) + timedelta(days=7):
                        conn.execute("UPDATE repayment_collection_requests SET debit_status='EXPIRED', failure_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (f"Simulated debit window expired (>7d past {sched_str}).", req_row_id))
                        conn.commit()
                        conn.close()
                        self._json({"success": False, "message": f"Execution window expired (>7 days past {sched_str})."}, 400)
                        return
                except ValueError:
                    pass

            req_amt = float(col_req["requested_amount"] or 0.0)
            if req_amt <= 0 or req_amt > float(col_req["max_debit_per_cycle"] or 0.0) or req_amt > float(col_req["remaining_balance"] or 0.0):
                conn.close()
                self._json({"success": False, "message": "Requested simulated debit exceeds mandate ceiling or remaining loan balance."}, 400)
                return

            required_hours = adaptive_repayment_engine.required_pdn_lead_hours(col_req["billing_cycle"])
            override_wait = bool(payload.get("override_simulator_wait"))
            if not override_wait:
                if sched_str and sched_str > today.isoformat():
                    conn.close()
                    self._json({"success": False, "message": f"Scheduled debit date is {sched_str} ({required_hours}h weekly rule). Enable simulator override to test early execution."}, 400)
                    return
                if col_req["pdn_sent_at"]:
                    try:
                        sent_dt = datetime.strptime(str(col_req["pdn_sent_at"])[:19], "%Y-%m-%d %H:%M:%S")
                        if datetime.utcnow() - sent_dt < timedelta(hours=required_hours):
                            conn.close()
                            self._json({"success": False, "message": f"{required_hours}h weekly pre-debit notice window has not elapsed yet."}, 400)
                            return
                    except ValueError:
                        pass

            seq_no = max(2, int(col_req["mandate_seq_no"] or 2))
            invoice_no = str(col_req["invoice_display_number"] or f"SR-APP-{col_req['loan_application_id']}-{str(col_req['cycle_date']).replace('-', '')}-S{seq_no}")
            if cur_deb_st == "PENDING":
                attempt_no = max(1, int(col_req["debit_attempt_count"] or 1))
                active_txnid = str(col_req["debit_txnid"])
            else:
                attempt_no = int(col_req["debit_attempt_count"] or 0) + 1
                base_txnid = re.sub(r"R\d+$", "", str(col_req["debit_txnid"] or ""))
                active_txnid = base_txnid if attempt_no == 1 else f"{base_txnid}R{attempt_no}"

            sim_pay_ref = f"SIM-PAY-{req_row_id}-S{seq_no}-{secrets.token_hex(3).upper()}"
            fail_reason = str(payload.get("failure_reason") or "Simulated bank insufficient balance / transient UPI error") if norm_outcome == "FAILED" else None
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE repayment_collection_requests SET debit_txnid=?, debit_attempt_count=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (active_txnid, attempt_no, req_row_id),
                )
                out = adaptive_repayment_engine.record_provider_debit_outcome(
                    conn,
                    collection_request_id=req_row_id,
                    outcome_status=norm_outcome,
                    provider_payment_id=sim_pay_ref,
                    merchant_txnid=active_txnid,
                    collected_amount=req_amt,
                    provider_response={"simulated": True, "provider": "LOCAL_PAYMENT_SIMULATOR", "outcome": norm_outcome, "mandateSeqNo": seq_no, "invoiceDisplayNumber": invoice_no},
                    failure_reason=fail_reason,
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": f"Failed recording simulated debit: {exc}"}, 500)
                return
            conn.close()
            self._json({**out, "simulated": True, "mandate_seq_no": seq_no, "invoice_display_number": invoice_no, "attempt_no": attempt_no}, 200)
            return

        if path == "/api/simulator/repayment/settle":
            ctx = self._require_nbfc_context(payload, check_csrf=True)
            if not ctx:
                return
            nbfc_id = int(ctx["nbfc_user_id"])
            inst_id = int(ctx["nbfc_institution_id"])
            loan_filter = payload.get("loan_application_id")
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            q = """SELECT rt.id, rt.provider_payment_id, rt.merchant_txnid, rt.collected_amount, rt.loan_application_id
                   FROM repayment_transactions rt
                   JOIN loan_applications la ON la.id = rt.loan_application_id
                   WHERE la.nbfc_institution_id=?
                     AND rt.provider_name='LOCAL_PAYMENT_SIMULATOR'
                     AND rt.environment_mode='SIMULATED'
                     AND rt.status IN ('CAPTURED', 'SIMULATED_CAPTURED')
                     AND rt.settlement_status='PENDING_SETTLEMENT'"""
            params_q: list[Any] = [inst_id]
            if loan_filter:
                q += " AND rt.loan_application_id=?"
                params_q.append(int(loan_filter))
            pending_rows = conn.execute(q, tuple(params_q)).fetchall()

            sim_items = [
                {
                    "mihpayid": r["provider_payment_id"],
                    "txnid": r["merchant_txnid"],
                    "utr": f"SIM-UTR-{r['id']}-{secrets.token_hex(3).upper()}",
                    "settledAmount": float(r["collected_amount"] or 0.0),
                    "settlementCompletedDate": date.today().isoformat(),
                    "status": "SIMULATED_SETTLED",
                }
                for r in pending_rows
            ]
            try:
                conn.execute("BEGIN IMMEDIATE")
                sync_res = adaptive_repayment_engine.apply_settlement_records(
                    conn,
                    settlement_items=sim_items,
                    environment_mode="SIMULATED",
                    provider_name="LOCAL_PAYMENT_SIMULATOR",
                    actor_user_id=nbfc_id,
                    actor_role="NBFC_OFFICER",
                    ip_address=self._client_ip(),
                )
                conn.commit()
            except Exception as exc:
                conn.rollback()
                conn.close()
                self._json({"success": False, "message": str(exc)}, 500)
                return
            conn.close()
            self._json({**sync_res, "simulated": True, "mode": "SIMULATED", "message": f"Settled {sync_res.get('updated_count', 0)} SIMULATED payment(s) with SIM-UTR references."}, 200)
            return

        # -------------------------------------------------------------
        # PLATFORM CONNECTIONS, CONSENT MANAGEMENT & SYNC
        # -------------------------------------------------------------
        if path == "/api/worker/platforms/connect":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            try:
                platform_name = str(payload.get("platform") or "").strip()
                adapter = platform_adapters.get_platform_adapter(platform_name)
                adapter.validate_no_credentials_leaked(payload)
            except ValueError as exc:
                self._json({"success": False, "message": str(exc)}, 400)
                return

            partner_id = str(payload.get("partner_id") or "").strip().upper()
            if len(partner_id) < 3:
                self._json({"success": False, "message": "Enter a valid Platform Partner ID."}, 400)
                return
            if not payload.get("consent_given"):
                self._json({"success": False, "message": "Worker consent is mandatory before linking a platform."}, 400)
                return

            requested_mode = str(payload.get("auth_mode") or "AUTHORIZED_STATEMENT").strip().upper()
            if requested_mode not in ("OAUTH2_LIVE", "AUTHORIZED_STATEMENT", "SIMULATED_TEST"):
                self._json({"success": False, "message": "Unsupported authorization mode."}, 400)
                return

            live_ready = adapter.is_live_api_configured()
            if requested_mode == "OAUTH2_LIVE":
                conn_status = "LIVE_CONNECTED" if live_ready else "AWAITING_PARTNER_API_CREDENTIALS"
                sync_status = "NEVER" if live_ready else "AWAITING_PARTNER_CREDENTIALS"
            elif requested_mode == "SIMULATED_TEST":
                conn_status = "CONNECTED_SIMULATED"
                sync_status = "READY_SIMULATED"
            else:
                conn_status = "CONNECTED_STATEMENT"
                sync_status = "READY_STATEMENT"

            scopes = json.dumps(["earnings.read", "payouts.read", "activity.read"])
            ext_ref = f"EXT-{adapter.platform_name[:3].upper()}-{partner_id}"

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            plat_err = _validate_partner_id_matches_platform(conn, adapter.platform_name, partner_id)
            if plat_err:
                conn.close()
                self._json({"success": False, "message": plat_err}, 400)
                return
            conn.execute(
                """INSERT INTO platform_connections
                   (user_id, platform, partner_id, auth_mode, connection_status, consent_granted,
                    consent_version, consent_granted_at, scopes_json, external_account_ref,
                    auto_sync_enabled, last_sync_status, last_error_message, updated_at)
                   VALUES (?, ?, ?, ?, ?, 1, 'v1.0', CURRENT_TIMESTAMP, ?, ?, ?, ?, NULL, CURRENT_TIMESTAMP)
                   ON CONFLICT(user_id, platform, partner_id) DO UPDATE SET
                    auth_mode=excluded.auth_mode,
                    connection_status=excluded.connection_status,
                    consent_granted=1,
                    consent_granted_at=CURRENT_TIMESTAMP,
                    scopes_json=excluded.scopes_json,
                    auto_sync_enabled=excluded.auto_sync_enabled,
                    last_sync_status=excluded.last_sync_status,
                    last_error_message=NULL,
                    updated_at=CURRENT_TIMESTAMP""",
                (
                    user_id,
                    adapter.platform_name,
                    partner_id,
                    requested_mode,
                    conn_status,
                    scopes,
                    ext_ref,
                    1 if payload.get("auto_sync_enabled", True) else 0,
                    sync_status,
                ),
            )
            conn.execute(
                """INSERT INTO consent_records
                   (user_id, consent_type, consent_version, consent_text, source_label)
                   VALUES (?, 'PLATFORM_DATA_CONNECT', 'v1.0', ?, ?)""",
                (
                    user_id,
                    f"Authorized read-only earnings, payout & activity sync for {adapter.platform_name} ({partner_id}); zero passwords stored.",
                    requested_mode,
                ),
            )
            security_utils.log_audit(
                conn,
                action="PLATFORM_CONNECTION_AUTHORIZED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="platform_connections",
                target_id=f"{adapter.platform_name}:{partner_id}",
                status=conn_status,
                detail=f"Mode={requested_mode}, live_ready={live_ready}",
                ip_address=self._client_ip(),
            )
            conn.commit()
            row = dict(
                conn.execute(
                    "SELECT * FROM platform_connections WHERE user_id=? AND platform=? AND partner_id=?",
                    (user_id, adapter.platform_name, partner_id),
                ).fetchone()
            )
            conn.close()
            self._json(
                {
                    "success": True,
                    "connection": row,
                    "live_api_configured": live_ready,
                    "message": (
                        f"{adapter.platform_name} connected ({conn_status})."
                        if live_ready or requested_mode != "OAUTH2_LIVE"
                        else f"{adapter.platform_name} consent saved; awaiting official Partner API credentials on server."
                    ),
                },
                201,
            )
            return

        if path == "/api/worker/platforms/disconnect":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            try:
                conn_id = int(payload.get("connection_id") or 0)
            except (TypeError, ValueError):
                conn_id = 0
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM platform_connections WHERE id=? AND user_id=?",
                (conn_id, user_id),
            ).fetchone()
            if not row:
                conn.close()
                self._json({"success": False, "message": "Platform connection not found."}, 404)
                return
            conn.execute(
                """UPDATE platform_connections
                   SET connection_status='DISCONNECTED', consent_granted=0, auto_sync_enabled=0,
                       last_sync_status='REVOKED', updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (conn_id,),
            )
            security_utils.log_audit(
                conn,
                action="PLATFORM_CONNECTION_REVOKED",
                actor_user_id=user_id,
                actor_role="GIG_WORKER",
                target_type="platform_connections",
                target_id=conn_id,
                status="DISCONNECTED",
                detail=f"Revoked {row['platform']} ({row['partner_id']})",
                ip_address=self._client_ip(),
            )
            conn.commit()
            conn.close()
            self._json({"success": True, "message": f"Disconnected {row['platform']} ({row['partner_id']}) and revoked consent."})
            return

        if path == "/api/worker/platforms/sync":
            user_id = self._require_worker(payload, check_csrf=True)
            if not user_id:
                return
            try:
                conn_id = int(payload.get("connection_id") or 0)
            except (TypeError, ValueError):
                conn_id = 0
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            if conn_id:
                conns = conn.execute(
                    "SELECT * FROM platform_connections WHERE id=? AND user_id=? AND connection_status<>'DISCONNECTED'",
                    (conn_id, user_id),
                ).fetchall()
            else:
                conns = conn.execute(
                    "SELECT * FROM platform_connections WHERE user_id=? AND connection_status<>'DISCONNECTED'",
                    (user_id,),
                ).fetchall()
            if not conns:
                conn.close()
                self._json({"success": False, "message": "No active consented platform connections to sync."}, 400)
                return

            sync_results = []
            sse_to_push = []
            for pc in conns:
                adapter = platform_adapters.get_platform_adapter(pc["platform"])
                use_sim_fallback = bool(payload.get("use_simulation_fallback"))
                if pc["auth_mode"] == "OAUTH2_LIVE" and not use_sim_fallback:
                    if adapter.is_live_api_configured():
                        try:
                            events = adapter.fetch_live_partner_payouts(
                                partner_id=pc["partner_id"],
                                external_account_ref=pc["external_account_ref"],
                            )
                            ingested_cnt = 0
                            conn.execute("BEGIN IMMEDIATE")
                            for ev in events:
                                ev["connection_id"] = pc["id"]
                                ev["consent_verified"] = bool(pc["consent_granted"])
                                r = adaptive_repayment_engine.ingest_earnings_and_recalculate(
                                    conn,
                                    user_id=user_id,
                                    raw_payload=ev,
                                    trusted_source="LIVE_PLATFORM_API",
                                    trusted_verification_status="VERIFIED_API",
                                    actor_user_id=user_id,
                                    actor_role="GIG_WORKER",
                                    ip_address=self._client_ip(),
                                )
                                if not r.get("duplicate"):
                                    ingested_cnt += 1
                                if r.get("nbfc_sse_events"):
                                    sse_to_push.extend(r["nbfc_sse_events"])
                            conn.execute(
                                "UPDATE platform_connections SET last_sync_at=CURRENT_TIMESTAMP, last_sync_status=?, last_error_message=NULL, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                                ("SYNCED" if ingested_cnt else "NO_NEW_EVENTS", pc["id"]),
                            )
                            conn.commit()
                            sync_results.append({"connection_id": pc["id"], "platform": pc["platform"], "status": "SYNCED", "events_ingested": ingested_cnt})
                        except Exception as exc:
                            conn.rollback()
                            conn.execute(
                                "UPDATE platform_connections SET last_sync_at=CURRENT_TIMESTAMP, last_sync_status='ERROR', last_error_message=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                                (str(exc), pc["id"]),
                            )
                            conn.commit()
                            sync_results.append({"connection_id": pc["id"], "platform": pc["platform"], "status": "ERROR", "error": str(exc)})
                    else:
                        msg = f"Official {pc['platform']} Partner API credentials are not configured on server; awaiting approval/credentials."
                        conn.execute(
                            "UPDATE platform_connections SET last_sync_at=CURRENT_TIMESTAMP, last_sync_status='AWAITING_PARTNER_CREDENTIALS', last_error_message=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                            (msg, pc["id"]),
                        )
                        conn.commit()
                        sync_results.append({"connection_id": pc["id"], "platform": pc["platform"], "status": "AWAITING_PARTNER_CREDENTIALS", "error": msg})
                elif pc["auth_mode"] == "SIMULATED_TEST" or payload.get("use_simulation_fallback"):
                    scenario = str(payload.get("scenario") or "normal_week")
                    sim_ev = adapter.build_simulated_scenario(scenario, activity_date=payload.get("activity_date"))
                    sim_ev["partner_id"] = pc["partner_id"]
                    sim_ev["connection_id"] = pc["id"]
                    sim_ev["event_key"] = str(payload.get("event_key") or f"SYNC-{pc['id']}-{date.today().isoformat()}-{scenario}")
                    sim_ev["payout_reference"] = str(payload.get("payout_reference") or f"SIMPAY-{pc['platform'][:3].upper()}-{date.today().strftime('%Y%m%d')}-{pc['id']}")
                    conn.execute("BEGIN IMMEDIATE")
                    r = adaptive_repayment_engine.ingest_earnings_and_recalculate(
                        conn,
                        user_id=user_id,
                        raw_payload=sim_ev,
                        trusted_source="SIMULATED_TEST_DATA",
                        trusted_verification_status="SIMULATED_ONLY",
                        actor_user_id=user_id,
                        actor_role="GIG_WORKER",
                        ip_address=self._client_ip(),
                    )
                    conn.execute(
                        "UPDATE platform_connections SET last_sync_at=CURRENT_TIMESTAMP, last_sync_status='SYNCED_SIMULATED', last_error_message=NULL, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                        (pc["id"],),
                    )
                    conn.commit()
                    if r.get("nbfc_sse_events"):
                        sse_to_push.extend(r["nbfc_sse_events"])
                    sync_results.append({"connection_id": pc["id"], "platform": pc["platform"], "status": "SYNCED_SIMULATED", "duplicate": bool(r.get("duplicate")), "adjustments": len(r.get("adjustments") or [])})
                else:
                    conn.execute(
                        "UPDATE platform_connections SET last_sync_at=CURRENT_TIMESTAMP, last_sync_status='AUTHORIZED_STATEMENT_MANUAL', updated_at=CURRENT_TIMESTAMP WHERE id=?",
                        (pc["id"],),
                    )
                    conn.commit()
                    sync_results.append({"connection_id": pc["id"], "platform": pc["platform"], "status": "AUTHORIZED_STATEMENT_MANUAL"})

            conn.close()
            if sse_to_push:
                push_nbfc_sse_events(sse_to_push)
            self._json({"success": True, "sync_results": sync_results})
            return

        if path == "/api/simulation/control":
            _, sess, _ = self._get_active_session(payload)
            if not sess:
                self._json({"success": False, "message": "Authentication required."}, 401)
                return
            if not self._verify_csrf(payload):
                self._json({"success": False, "message": "CSRF verification failed. Refresh and try again."}, 403)
                return
            action = str(payload.get("action") or "").strip().upper()
            if action not in ("START", "PAUSE", "RESET", "TICK_ONCE", "CONFIGURE"):
                self._json({"success": False, "message": "Invalid simulation action. Use START, PAUSE, RESET, TICK_ONCE, or CONFIGURE."}, 400)
                return
            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            query = parse_qs(parsed_url.query)
            try:
                if action == "START":
                    st = synthetic_earnings_simulator.set_simulation_running(conn, True)
                    msg = "Synthetic Live Earnings Simulation started."
                elif action == "PAUSE":
                    st = synthetic_earnings_simulator.set_simulation_running(conn, False)
                    msg = "Synthetic Live Earnings Simulation paused."
                elif action == "RESET":
                    st = synthetic_earnings_simulator.reset_simulation(conn)
                    msg = "Synthetic simulation session reset cleanly (real workers, loans, bank accounts, and payments untouched)."
                elif action == "CONFIGURE":
                    st = synthetic_earnings_simulator.ensure_simulation_state(conn)
                    interval = max(5, min(300, int(payload.get("interval_seconds") or st["interval_seconds"])))
                    max_ev = max(10, min(1000, int(payload.get("max_events_per_worker") or st["max_events_per_worker"])))
                    t_scale = max(1.0, min(24.0, float(payload.get("time_scale") or st.get("time_scale") or 1.0)))
                    tpd = max(1, min(20, int(payload.get("ticks_per_day") or st.get("ticks_per_day") or 2)))
                    conn.execute(
                        "UPDATE synthetic_simulation_state SET interval_seconds=?, max_events_per_worker=?, time_scale=?, ticks_per_day=?, updated_at=CURRENT_TIMESTAMP WHERE id=1",
                        (interval, max_ev, t_scale, tpd),
                    )
                    conn.commit()
                    st = synthetic_earnings_simulator.ensure_simulation_state(conn)
                    msg = f"Simulation configured (interval={interval}s, ticks_per_day={tpd}, time_scale={t_scale}x, max_events={max_ev})."
                else:
                    conn.close()
                    tick_res = synthetic_earnings_simulator.run_simulation_tick(DB_PATH, force=True)
                    self._json({"success": True, "message": "Generated 1 synthetic simulation tick.", **tick_res})
                    return
                self._json({"success": True, "message": msg, "state": st})
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            return

        if path == "/api/simulation/emit-event":
            _, sess, _ = self._get_active_session(payload)
            if not sess:
                self._json({"success": False, "message": "Authentication required."}, 401)
                return
            if not self._verify_csrf(payload):
                self._json({"success": False, "message": "CSRF verification failed. Refresh and try again."}, 403)
                return
            role = str(sess.get("role") or "").upper()
            if role == "GIG_WORKER":
                target_uid = int(sess["user_id"])
            elif role == "NBFC_OFFICER":
                try:
                    target_uid = int(payload.get("user_id") or 0)
                except (TypeError, ValueError):
                    target_uid = 0
                if not target_uid:
                    self._json({"success": False, "message": "Valid user_id required."}, 400)
                    return
            else:
                self._json({"success": False, "message": "Access denied."}, 403)
                return

            conn = sqlite3.connect(DB_PATH, timeout=15)
            conn.row_factory = sqlite3.Row
            try:
                if role == "NBFC_OFFICER":
                    inst_id = int(sess.get("nbfc_institution_id") or 0)
                    has_rel = conn.execute(
                        "SELECT 1 FROM loan_applications WHERE user_id=? AND nbfc_institution_id=? LIMIT 1",
                        (target_uid, inst_id),
                    ).fetchone()
                    if not has_rel:
                        self._json({"success": False, "message": "Access denied for worker outside your NBFC institution."}, 403)
                        return
                synthetic_earnings_simulator.ensure_worker_mappings(conn)
                mp = conn.execute(
                    "SELECT * FROM synthetic_worker_mappings WHERE user_id=? AND is_active=1 ORDER BY id LIMIT 1",
                    (target_uid,),
                ).fetchone()
                plat = str(payload.get("platform") or (mp["platform"] if mp else "Zomato")).strip()
                ds_id = str(mp["dataset_worker_id"] if mp else f"GW-SYN-{target_uid:04d}")
                ev_type = str(payload.get("event_type") or ("RIDE_COMPLETED" if plat in synthetic_earnings_simulator.RIDE_PLATFORMS else "DELIVERY_COMPLETED")).strip().upper()
                amt = float(payload.get("net_earnings") if payload.get("net_earnings") is not None else 55.0)
                gross = float(payload.get("gross_earnings") if payload.get("gross_earnings") is not None else round(amt * 1.15, 2))
                ded = round(max(0.0, gross - amt), 2)
                jobs = int(payload.get("completed_jobs") if payload.get("completed_jobs") is not None else (0 if ev_type in ("PAYOUT_SETTLED", "PAYOUT_FAILED") else 1))
                if conn.in_transaction:
                    conn.commit()
                conn.execute("BEGIN IMMEDIATE")
                res = synthetic_earnings_simulator.process_synthetic_event(
                    conn,
                    user_id=target_uid,
                    dataset_worker_id=ds_id,
                    platform=plat,
                    event_type=ev_type,
                    gross_earnings=gross,
                    deductions_amount=ded,
                    net_earnings=amt,
                    completed_jobs=jobs,
                    is_day_off=1 if (ev_type in synthetic_earnings_simulator.EARNING_EVENT_TYPES and amt <= 0) else 0,
                    activity_date=payload.get("activity_date"),
                    event_id=payload.get("event_id"),
                    parent_event_id=payload.get("parent_event_id"),
                    payout_batch_id=payload.get("payout_batch_id"),
                    cycle_number=max(1, int(payload.get("cycle_number") or 1)),
                    day_in_cycle=max(1, min(7, int(payload.get("day_in_cycle") or 1))),
                )
                conn.commit()
                if res.get("sse_events"):
                    push_nbfc_sse_events(res["sse_events"])
                self._json(res, 200)
            except ValueError as exc:
                conn.rollback()
                self._json({"success": False, "message": str(exc)}, 400)
            finally:
                conn.close()
            return

        self._json({"success": False, "message": "Endpoint not found"}, 404)


class SmartRepayHTTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _hydrate_windows_user_pan_env() -> None:
    """Hydrate unset PAN key env vars from Windows HKCU/HKLM Environment into this process.

    Prevents long-lived IDE/terminal sessions on Windows from missing User-level
    SMARTREPAY_PAN_*_FILE variables configured after the parent shell launched.
    Never overwrites explicit process environment variables, never creates or mutates
    key files, and never reveals secret values.
    """
    if os.name != "nt":
        return
    try:
        import winreg
    except ImportError:
        return

    pairs = (
        (security_utils.PAN_ENV_ENC_KEY, security_utils.PAN_ENV_ENC_KEY_FILE),
        (security_utils.PAN_ENV_HMAC_KEY, security_utils.PAN_ENV_HMAC_KEY_FILE),
    )
    hives = (
        (winreg.HKEY_CURRENT_USER, r"Environment"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
    )

    for direct_var, file_var in pairs:
        if os.getenv(direct_var, "").strip() or os.getenv(file_var, "").strip():
            continue
        for root_hive, subkey in hives:
            try:
                with winreg.OpenKey(root_hive, subkey) as reg_key:
                    for candidate_var in (file_var, direct_var):
                        try:
                            raw_val, reg_type = winreg.QueryValueEx(reg_key, candidate_var)
                        except FileNotFoundError:
                            continue
                        val = str(raw_val or "").strip()
                        if not val:
                            continue
                        if reg_type == winreg.REG_EXPAND_SZ:
                            val = winreg.ExpandEnvironmentStrings(val).strip()
                        os.environ[candidate_var] = val
                        break
            except OSError:
                continue
            if os.getenv(direct_var, "").strip() or os.getenv(file_var, "").strip():
                break


def run_server() -> None:
    _hydrate_windows_user_pan_env()
    try:
        security_utils.verify_pan_keys_configured()
        pan_status = "CONFIGURED (distinct encryption and HMAC keys validated)"
    except security_utils.PanConfigurationError as exc:
        pan_status = f"NOT CONFIGURED ({exc})"

    print("=" * 60)
    print("SMARTREPAY BACKEND SERVER (Python Standard Library)")
    print("=" * 60)
    print(f"Directory: {BASE_DIR}")
    print(f"Database:  {DB_PATH}")
    print(f"PAN Keys:  {pan_status}")
    print(f"Server running at: http://localhost:{PORT}")
    print("=" * 60)
    synthetic_earnings_simulator.register_sse_callback(push_nbfc_sse_events)
    synthetic_earnings_simulator.start_background_simulator(DB_PATH)
    with SmartRepayHTTPServer(("", PORT), SmartRepayAPIHandler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down server gracefully...")


if __name__ == "__main__":
    run_server()
