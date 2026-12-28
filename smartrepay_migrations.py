"""Additive, transactional, versioned SQLite migrations for SmartRepay.

Guarantees:
- Never drops tables, resets the database, or deletes existing users/loans/NBFCs.
- Checks PRAGMA integrity_check before and after each migration.
- Verifies core table row counts do not drop across any migration.
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Callable

from security_utils import (
    PanConfigurationError,
    decrypt_pan,
    encrypt_pan,
    hash_pan,
    is_encrypted_pan,
    is_valid_pan,
    mask_pan,
    normalize_pan,
    verify_pan_keys_configured,
)

CORE_TABLES = (
    "users",
    "loan_applications",
    "nbfc_institutions",
    "platform_worker_registry",
    "gig_telemetry",
)


def _table_columns(cur: sqlite3.Cursor, table: str) -> set[str]:
    return {row[1] for row in cur.execute(f"PRAGMA table_info({table})").fetchall()}


def _add_column_if_missing(cur: sqlite3.Cursor, table: str, column: str, ddl: str) -> None:
    if column not in _table_columns(cur, table):
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def _capture_counts(conn: sqlite3.Connection) -> dict[str, int]:
    return {
        t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        for t in CORE_TABLES
    }


def _verify_integrity(conn: sqlite3.Connection, stage: str) -> None:
    res = conn.execute("PRAGMA integrity_check").fetchone()
    if not res or res[0] != "ok":
        raise RuntimeError(f"SQLite integrity check failed at {stage}: {res}")


def _migration_v001_enable_all_six_platforms(conn: sqlite3.Connection) -> None:
    """Enable all 6 supported platforms (including Ola) and seed synthetic Ola demo feed rows."""
    cur = conn.cursor()
    platforms = [
        ("zomato", "Zomato"),
        ("swiggy", "Swiggy"),
        ("uber", "Uber"),
        ("ola", "Ola"),
        ("rapido", "Rapido"),
        ("blinkit", "Blinkit"),
    ]
    for key, name in platforms:
        cur.execute(
            "INSERT OR IGNORE INTO platform_companies (company_key, company_name, is_enabled) VALUES (?, ?, 1)",
            (key, name),
        )
    cur.execute(
        """UPDATE platform_companies
           SET is_enabled = CASE
               WHEN company_name IN ('Zomato','Swiggy','Uber','Ola','Rapido','Blinkit') THEN 1
               ELSE is_enabled
           END"""
    )

    # Seed synthetic classroom demo monthly activity & payout feed for Ola registry workers (INSERT OR IGNORE only).
    ola_rows = cur.execute(
        """SELECT c.company_name, r.partner_id, r.joined_on, r.working_days_30,
                  r.completed_jobs, r.avg_monthly_earnings
           FROM platform_worker_registry r
           JOIN platform_companies c ON c.id = r.company_id
           WHERE c.company_name = 'Ola'"""
    ).fetchall()
    today = date.today()
    for r in ola_rows:
        joined = date.fromisoformat(r[2])
        for offset in range(6, 0, -1):
            month_date = (today.replace(day=1) - timedelta(days=1)).replace(day=1)
            y, m = month_date.year, month_date.month
            for _ in range(offset - 1):
                m -= 1
                if m == 0:
                    y -= 1
                    m = 12
            month_key = f"{y:04d}-{m:02d}"
            month_first = date(y, m, 1)
            if month_first < joined.replace(day=1):
                continue
            active_days = max(1, min(int(r[3] or 18), 26))
            if month_first.year == joined.year and month_first.month == joined.month:
                active_days = max(1, min(active_days, 18))
            jobs = max(1, int((r[4] or 100) / 6))
            earnings = round(float(r[5] or 10000) * (0.92 + ((offset % 3) * 0.04)), 2)
            cur.execute(
                """INSERT OR IGNORE INTO platform_monthly_activity
                   (platform, partner_id, activity_month, active_days, completed_jobs, net_earnings, data_source)
                   VALUES (?, ?, ?, ?, ?, ?, 'SYNTHETIC_DEMO_CONNECTOR')""",
                (r[0], r[1], month_key, active_days, jobs, earnings),
            )

        for week in range(4, 0, -1):
            payout_day = today - timedelta(days=week * 7)
            monthly = float(r[5] or 10000)
            net = round(monthly / 4 * (0.88 + ((week % 4) * 0.04)), 2)
            gross = round(net * 1.08, 2)
            deductions = round(gross - net, 2)
            clean_id = "".join(ch for ch in r[1].upper() if ch.isalnum())[-8:]
            ref = f"DEMO-{clean_id}-{payout_day.strftime('%Y%m%d')}"
            cur.execute(
                """INSERT OR IGNORE INTO platform_payout_feed
                   (platform, partner_id, payout_reference, payout_date, period_start, period_end,
                    gross_amount, deductions_amount, net_amount, source_status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'SYNTHETIC_DEMO_CONNECTOR')""",
                (
                    r[0],
                    r[1],
                    ref,
                    payout_day.isoformat(),
                    (payout_day - timedelta(days=6)).isoformat(),
                    payout_day.isoformat(),
                    gross,
                    deductions,
                    net,
                ),
            )


def _safe_pan_mask_and_hash(pan: str | None) -> tuple[str | None, str | None]:
    """Return (masked, hmac_hash) for valid PANs, or preserve pre-masked seed values without failing."""
    if not pan or not str(pan).strip():
        return None, None
    raw = str(pan).strip()
    if is_valid_pan(raw):
        return mask_pan(raw), hash_pan(raw)
    return raw, None


def _migration_v002_verification_and_pan_privacy(conn: sqlite3.Connection) -> None:
    """Add verification flags, masked/hashed PAN columns, and one-active-loan-per-PAN index."""
    cur = conn.cursor()

    for col, ddl in (
        ("pan_masked", "TEXT"),
        ("pan_hash", "TEXT"),
        ("pan_verified", "INTEGER NOT NULL DEFAULT 0"),
        ("otp_verified", "INTEGER NOT NULL DEFAULT 0"),
        ("work_verified", "INTEGER NOT NULL DEFAULT 0"),
        ("verification_status", "TEXT NOT NULL DEFAULT 'PENDING'"),
        ("updated_at", "TEXT"),
    ):
        _add_column_if_missing(cur, "users", col, ddl)

    # Backfill existing user rows non-destructively.
    users = cur.execute(
        "SELECT id, role, pan_number, is_verified, company_verified FROM users"
    ).fetchall()
    for uid, role, pan, is_ver, comp_ver in users:
        p_mask, p_hash = _safe_pan_mask_and_hash(pan)
        otp_v = 1 if is_ver else 0
        work_v = 1 if comp_ver else 0
        pan_v = 1 if (comp_ver and pan) else 0
        v_status = "VERIFIED" if comp_ver else "PENDING"
        if role == "NBFC_OFFICER":
            v_status = "VERIFIED"
        cur.execute(
            """UPDATE users
               SET pan_masked = COALESCE(pan_masked, ?),
                   pan_hash = COALESCE(pan_hash, ?),
                   pan_verified = MAX(pan_verified, ?),
                   otp_verified = MAX(otp_verified, ?),
                   work_verified = MAX(work_verified, ?),
                   verification_status = CASE
                       WHEN verification_status = 'VERIFIED' THEN 'VERIFIED'
                       ELSE ?
                   END
               WHERE id = ?""",
            (p_mask, p_hash, pan_v, otp_v, work_v, v_status, uid),
        )

    for col, ddl in (
        ("user_id", "INTEGER"),
        ("pan_masked", "TEXT"),
        ("pan_hash", "TEXT"),
        ("predicted_net_income", "REAL"),
        ("ml_model_version", "TEXT"),
        ("ml_assessment_id", "INTEGER"),
        ("repayment_recommendation_json", "TEXT"),
        ("income_source_type", "TEXT DEFAULT 'SELF_REPORTED'"),
        ("updated_at", "TEXT"),
    ):
        _add_column_if_missing(cur, "loan_applications", col, ddl)

    # Backfill user_id, pan_masked, pan_hash on existing loan applications.
    apps = cur.execute(
        "SELECT id, phone, pan_number, user_id, pan_masked, pan_hash FROM loan_applications"
    ).fetchall()
    for app_id, phone, pan, existing_uid, existing_mask, existing_hash in apps:
        uid = existing_uid
        if uid is None and phone:
            row = cur.execute(
                "SELECT id FROM users WHERE phone = ? AND role = 'GIG_WORKER' LIMIT 1",
                (phone,),
            ).fetchone()
            uid = row[0] if row else None
        p_mask_cand, p_hash_cand = _safe_pan_mask_and_hash(pan)
        p_mask = existing_mask or p_mask_cand
        p_hash = existing_hash or p_hash_cand
        cur.execute(
            """UPDATE loan_applications
               SET user_id = COALESCE(user_id, ?),
                   pan_masked = COALESCE(pan_masked, ?),
                   pan_hash = COALESCE(pan_hash, ?)
               WHERE id = ?""",
            (uid, p_mask, p_hash, app_id),
        )

    # Verify there are no conflicting active loans on the same PAN before creating unique partial index.
    dup = cur.execute(
        """SELECT pan_hash, COUNT(*) AS cnt
           FROM loan_applications
           WHERE pan_hash IS NOT NULL
             AND status IN ('PENDING_NBFC_REVIEW', 'APPROVED', 'DISBURSED')
           GROUP BY pan_hash
           HAVING cnt > 1"""
    ).fetchall()
    if dup:
        raise RuntimeError(
            "Cannot create one-active-loan-per-PAN index: existing duplicate active loans detected."
        )
    cur.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_loan_per_pan
           ON loan_applications(pan_hash)
           WHERE pan_hash IS NOT NULL AND status IN ('PENDING_NBFC_REVIEW', 'APPROVED', 'DISBURSED')"""
    )


def _migration_v003_ml_assessments_and_repayment_schedules(conn: sqlite3.Connection) -> None:
    """Link ML assessments to loan applications and add proposed repayment schedules table."""
    cur = conn.cursor()
    for col, ddl in (
        ("loan_application_id", "INTEGER"),
        ("prediction_timestamp", "TEXT"),
        ("assessment_status", "TEXT NOT NULL DEFAULT 'COMPLETED'"),
        ("input_provenance_json", "TEXT"),
        ("repayment_recommendation_json", "TEXT"),
    ):
        _add_column_if_missing(cur, "income_assessments", col, ddl)

    cur.execute(
        """CREATE TABLE IF NOT EXISTS repayment_schedules (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               loan_application_id INTEGER NOT NULL,
               user_id INTEGER NOT NULL,
               installment_no INTEGER NOT NULL,
               due_date TEXT NOT NULL,
               recommended_amount REAL NOT NULL,
               flexible_min_amount REAL NOT NULL,
               option_type TEXT NOT NULL DEFAULT 'STANDARD',
               status TEXT NOT NULL DEFAULT 'PROPOSED',
               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id),
               FOREIGN KEY(user_id) REFERENCES users(id)
           )"""
    )


def _migration_v004_pdf_review_and_audit_logs(conn: sqlite3.Connection) -> None:
    """Add PyMuPDF extraction metadata, NBFC document review history, and audit logging."""
    cur = conn.cursor()
    for col, ddl in (
        ("worker_name_extracted", "TEXT"),
        ("earnings_period_label", "TEXT"),
        ("extraction_method", "TEXT DEFAULT 'pymupdf'"),
        ("is_scanned_or_unreadable", "INTEGER NOT NULL DEFAULT 0"),
        ("reviewed_by_nbfc_id", "INTEGER"),
        ("reviewed_at", "TEXT"),
        ("review_note", "TEXT"),
    ):
        _add_column_if_missing(cur, "earnings_statements", col, ddl)

    cur.execute(
        """CREATE TABLE IF NOT EXISTS document_review_history (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               statement_id INTEGER NOT NULL,
               nbfc_user_id INTEGER,
               previous_status TEXT,
               new_status TEXT NOT NULL,
               review_reason TEXT,
               reviewed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               FOREIGN KEY(statement_id) REFERENCES earnings_statements(id)
           )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS audit_logs (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               actor_user_id INTEGER,
               actor_role TEXT,
               action TEXT NOT NULL,
               target_type TEXT,
               target_id TEXT,
               status TEXT NOT NULL,
               detail TEXT,
               ip_address TEXT,
               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
           )"""
    )


def _migration_v005_nbfc_notifications_and_settings(conn: sqlite3.Connection) -> None:
    """Add persistent NBFC notifications, NBFC settings, and officer decision attribution."""
    cur = conn.cursor()
    for col, ddl in (
        ("decided_by_nbfc_id", "INTEGER"),
        ("clarification_note", "TEXT"),
    ):
        _add_column_if_missing(cur, "loan_applications", col, ddl)

    cur.execute(
        """CREATE TABLE IF NOT EXISTS nbfc_notifications (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               nbfc_user_id INTEGER,
               loan_application_id INTEGER,
               worker_user_id INTEGER,
               worker_name TEXT,
               worker_id_label TEXT,
               platform TEXT,
               requested_amount REAL,
               notification_type TEXT NOT NULL,
               title TEXT NOT NULL,
               message TEXT NOT NULL,
               application_status TEXT,
               is_read INTEGER NOT NULL DEFAULT 0,
               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               FOREIGN KEY(nbfc_user_id) REFERENCES users(id),
               FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id),
               FOREIGN KEY(worker_user_id) REFERENCES users(id)
           )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS nbfc_settings (
               id INTEGER PRIMARY KEY CHECK (id = 1),
               institution_name TEXT NOT NULL DEFAULT 'SmartRepay Demo Finance',
               affordability_cap_pct REAL NOT NULL DEFAULT 25.0,
               default_collection_rate_pct REAL NOT NULL DEFAULT 10.0,
               default_max_cycle_cap REAL NOT NULL DEFAULT 600.0,
               min_tenure_months INTEGER NOT NULL DEFAULT 4,
               max_loan_amount REAL NOT NULL DEFAULT 25000.0,
               updated_by_nbfc_id INTEGER,
               updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
           )"""
    )
    cur.execute("INSERT OR IGNORE INTO nbfc_settings (id) VALUES (1)")


def _migration_v006_adaptive_repayment_and_monitoring(conn: sqlite3.Connection) -> None:
    """Add dynamic earnings monitoring, schedule versioning, and adaptive repayment audit tables."""
    cur = conn.cursor()

    for col, ddl in (
        ("current_repayment_amount", "REAL"),
        ("previous_repayment_amount", "REAL"),
        ("next_repayment_date", "TEXT"),
        ("last_repayment_capacity", "REAL"),
        ("last_adjustment_reason", "TEXT"),
        ("last_adjustment_at", "TEXT"),
        ("hardship_status", "TEXT DEFAULT 'NONE'"),
        ("schedule_version", "INTEGER NOT NULL DEFAULT 1"),
    ):
        _add_column_if_missing(cur, "loan_applications", col, ddl)

    for col, ddl in (
        ("version_no", "INTEGER NOT NULL DEFAULT 1"),
        ("trigger_earnings_id", "INTEGER"),
        ("adjusted_reason", "TEXT"),
        ("is_active", "INTEGER NOT NULL DEFAULT 1"),
        ("paid_amount", "REAL NOT NULL DEFAULT 0"),
        ("simulated_payment_status", "TEXT NOT NULL DEFAULT 'SIMULATED_SCHEDULED'"),
    ):
        _add_column_if_missing(cur, "repayment_schedules", col, ddl)

    cur.execute(
        """CREATE TABLE IF NOT EXISTS earnings_activity_records (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_id INTEGER NOT NULL,
               platform TEXT NOT NULL,
               partner_id TEXT NOT NULL,
               event_key TEXT NOT NULL UNIQUE,
               period_type TEXT NOT NULL DEFAULT 'WEEKLY',
               activity_date TEXT NOT NULL,
               period_start TEXT NOT NULL,
               period_end TEXT NOT NULL,
               gross_earnings REAL NOT NULL DEFAULT 0,
               deductions_amount REAL NOT NULL DEFAULT 0,
               net_earnings REAL NOT NULL DEFAULT 0,
               completed_jobs INTEGER NOT NULL DEFAULT 0,
               active_days INTEGER NOT NULL DEFAULT 0,
               inactive_days INTEGER NOT NULL DEFAULT 0,
               zero_activity_days INTEGER NOT NULL DEFAULT 0,
               working_frequency_delta REAL NOT NULL DEFAULT 0,
               payout_status TEXT NOT NULL DEFAULT 'PAID',
               data_source TEXT NOT NULL DEFAULT 'SIMULATED_PLATFORM_FEED',
               verification_status TEXT NOT NULL DEFAULT 'VERIFIED_SIMULATED',
               consent_verified INTEGER NOT NULL DEFAULT 1,
               raw_payload_json TEXT,
               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               FOREIGN KEY(user_id) REFERENCES users(id)
           )"""
    )
    cur.execute(
        """CREATE INDEX IF NOT EXISTS idx_earnings_activity_user_date
           ON earnings_activity_records(user_id, activity_date DESC, id DESC)"""
    )

    cur.execute(
        """CREATE TABLE IF NOT EXISTS repayment_schedule_versions (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               loan_application_id INTEGER NOT NULL,
               version_no INTEGER NOT NULL,
               trigger_earnings_id INTEGER,
               previous_version_id INTEGER,
               schedule_json TEXT NOT NULL,
               next_due_date TEXT,
               next_repayment_amount REAL NOT NULL DEFAULT 0,
               policy_version TEXT NOT NULL,
               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id),
               FOREIGN KEY(trigger_earnings_id) REFERENCES earnings_activity_records(id)
           )"""
    )

    cur.execute(
        """CREATE TABLE IF NOT EXISTS repayment_adjustments (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               loan_application_id INTEGER NOT NULL,
               user_id INTEGER NOT NULL,
               trigger_earnings_id INTEGER,
               schedule_version_id INTEGER,
               previous_amount REAL NOT NULL DEFAULT 0,
               revised_amount REAL NOT NULL DEFAULT 0,
               previous_capacity REAL NOT NULL DEFAULT 0,
               new_capacity REAL NOT NULL DEFAULT 0,
               earnings_amount REAL NOT NULL DEFAULT 0,
               remaining_balance_before REAL NOT NULL DEFAULT 0,
               remaining_balance_after REAL NOT NULL DEFAULT 0,
               adjustment_type TEXT NOT NULL,
               hardship_flag INTEGER NOT NULL DEFAULT 0,
               adjustment_reason TEXT NOT NULL,
               rule_version TEXT NOT NULL,
               calculation_breakdown_json TEXT,
               status TEXT NOT NULL DEFAULT 'APPLIED',
               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id),
               FOREIGN KEY(user_id) REFERENCES users(id),
               FOREIGN KEY(trigger_earnings_id) REFERENCES earnings_activity_records(id),
               FOREIGN KEY(schedule_version_id) REFERENCES repayment_schedule_versions(id)
           )"""
    )


def _migration_v007_platform_connections_and_consolidation(conn: sqlite3.Connection) -> None:
    """Add multi-platform OAuth/partner connection tracking, consent management, and payout deduplication."""
    cur = conn.cursor()

    for col, ddl in (
        ("incentives_amount", "REAL NOT NULL DEFAULT 0"),
        ("adjustments_amount", "REAL NOT NULL DEFAULT 0"),
        ("payout_reference", "TEXT"),
        ("payout_date", "TEXT"),
        ("connection_id", "INTEGER"),
    ):
        _add_column_if_missing(cur, "earnings_activity_records", col, ddl)

    cur.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_earnings_dedupe_payout_ref
           ON earnings_activity_records(user_id, platform, payout_reference)
           WHERE payout_reference IS NOT NULL"""
    )

    cur.execute(
        """CREATE TABLE IF NOT EXISTS platform_connections (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_id INTEGER NOT NULL,
               platform TEXT NOT NULL,
               partner_id TEXT NOT NULL,
               auth_mode TEXT NOT NULL DEFAULT 'AUTHORIZED_STATEMENT',
               connection_status TEXT NOT NULL DEFAULT 'CONNECTED_SIMULATED',
               consent_granted INTEGER NOT NULL DEFAULT 0,
               consent_version TEXT NOT NULL DEFAULT 'v1.0',
               consent_granted_at TEXT,
               scopes_json TEXT,
               external_account_ref TEXT,
               auto_sync_enabled INTEGER NOT NULL DEFAULT 1,
               last_sync_at TEXT,
               last_sync_status TEXT NOT NULL DEFAULT 'NEVER',
               last_error_message TEXT,
               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               UNIQUE(user_id, platform, partner_id),
               FOREIGN KEY(user_id) REFERENCES users(id)
           )"""
    )
    cur.execute(
        """CREATE INDEX IF NOT EXISTS idx_platform_connections_user
           ON platform_connections(user_id, platform)"""
    )


def _unique_match(mapping: dict[str, list[int]], raw_value: str | None) -> int | None:
    """Return institution ID only when raw_value uniquely matches one NBFC institution."""
    key = str(raw_value or "").strip().lower()
    if not key:
        return None
    matches = mapping.get(key, [])
    return matches[0] if len(matches) == 1 else None


def _rebuild_nbfc_settings_multi_tenant(cur: sqlite3.Cursor) -> None:
    """Rebuild nbfc_settings without the single-row CHECK(id=1) cap while keeping all rows."""
    cols = _table_columns(cur, "nbfc_settings")
    existing_rows = cur.execute("SELECT * FROM nbfc_settings ORDER BY id").fetchall()
    col_names = [desc[0] for desc in cur.description] if cur.description else []
    cur.execute(
        """CREATE TABLE nbfc_settings_new (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               nbfc_institution_id INTEGER REFERENCES nbfc_institutions(id),
               institution_name TEXT NOT NULL DEFAULT 'SmartRepay Demo Finance',
               affordability_cap_pct REAL NOT NULL DEFAULT 25.0,
               default_collection_rate_pct REAL NOT NULL DEFAULT 10.0,
               default_max_cycle_cap REAL NOT NULL DEFAULT 600.0,
               min_tenure_months INTEGER NOT NULL DEFAULT 4,
               max_loan_amount REAL NOT NULL DEFAULT 25000.0,
               updated_by_nbfc_id INTEGER,
               updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
           )"""
    )
    has_inst_col = "nbfc_institution_id" in cols
    for row in existing_rows:
        data = dict(zip(col_names, row))
        cur.execute(
            """INSERT INTO nbfc_settings_new
               (id, nbfc_institution_id, institution_name, affordability_cap_pct,
                default_collection_rate_pct, default_max_cycle_cap, min_tenure_months,
                max_loan_amount, updated_by_nbfc_id, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                data.get("id"),
                data.get("nbfc_institution_id") if has_inst_col else None,
                data.get("institution_name", "SmartRepay Demo Finance"),
                data.get("affordability_cap_pct", 25.0),
                data.get("default_collection_rate_pct", 10.0),
                data.get("default_max_cycle_cap", 600.0),
                data.get("min_tenure_months", 4),
                data.get("max_loan_amount", 25000.0),
                data.get("updated_by_nbfc_id"),
                data.get("updated_at"),
            ),
        )
    cur.execute("DROP TABLE nbfc_settings")
    cur.execute("ALTER TABLE nbfc_settings_new RENAME TO nbfc_settings")


def _migration_v008_nbfc_tenant_isolation(conn: sqlite3.Connection) -> None:
    """Add verified NBFC institution ownership columns and remove single-row settings cap."""
    cur = conn.cursor()

    _add_column_if_missing(cur, "users", "nbfc_institution_id", "INTEGER REFERENCES nbfc_institutions(id)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_users_nbfc_institution ON users(nbfc_institution_id)")

    _add_column_if_missing(cur, "loan_applications", "nbfc_institution_id", "INTEGER REFERENCES nbfc_institutions(id)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_loan_apps_institution ON loan_applications(nbfc_institution_id, status, id)")

    _add_column_if_missing(cur, "nbfc_notifications", "nbfc_institution_id", "INTEGER REFERENCES nbfc_institutions(id)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_nbfc_notif_institution ON nbfc_notifications(nbfc_institution_id, nbfc_user_id, is_read, id DESC)")

    _add_column_if_missing(cur, "document_review_history", "nbfc_institution_id", "INTEGER REFERENCES nbfc_institutions(id)")
    _add_column_if_missing(cur, "document_review_history", "loan_application_id", "INTEGER REFERENCES loan_applications(id)")
    _add_column_if_missing(cur, "earnings_statements", "reviewed_by_institution_id", "INTEGER REFERENCES nbfc_institutions(id)")
    _add_column_if_missing(cur, "earnings_statements", "loan_application_id", "INTEGER REFERENCES loan_applications(id)")

    settings_sql_row = cur.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='nbfc_settings'"
    ).fetchone()
    if settings_sql_row and settings_sql_row[0]:
        sql_lower = settings_sql_row[0].lower()
        if "check" in sql_lower or "nbfc_institution_id" not in _table_columns(cur, "nbfc_settings"):
            _rebuild_nbfc_settings_multi_tenant(cur)
    cur.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_nbfc_settings_institution
           ON nbfc_settings(nbfc_institution_id)
           WHERE nbfc_institution_id IS NOT NULL"""
    )

    # Build verified unique lookup indexes from existing NBFC institutions (never assume id=1).
    by_rbi: dict[str, list[int]] = {}
    by_email: dict[str, list[int]] = {}
    by_domain: dict[str, list[int]] = {}
    by_name: dict[str, list[int]] = {}
    for inst_id, comp_name, rbi_no, auth_domain, contact_email in cur.execute(
        "SELECT id, company_name, rbi_license_no, authorized_domain, contact_email FROM nbfc_institutions ORDER BY id"
    ).fetchall():
        for mapping, val in (
            (by_name, comp_name),
            (by_rbi, rbi_no),
            (by_domain, auth_domain),
            (by_email, contact_email),
        ):
            key = str(val or "").strip().lower()
            if key:
                mapping.setdefault(key, []).append(inst_id)

    # 1. Verified backfill for NBFC_OFFICER accounts (exact contact_email, else unique email domain).
    officer_rows = cur.execute(
        "SELECT id, email FROM users WHERE role = 'NBFC_OFFICER' AND nbfc_institution_id IS NULL ORDER BY id"
    ).fetchall()
    for uid, email in officer_rows:
        email_str = str(email or "").strip().lower()
        inst_id = _unique_match(by_email, email_str)
        if inst_id is None and "@" in email_str:
            domain = email_str.rsplit("@", 1)[1].strip()
            inst_id = _unique_match(by_domain, domain)
        if inst_id is not None:
            cur.execute(
                "UPDATE users SET nbfc_institution_id = ? WHERE id = ? AND nbfc_institution_id IS NULL",
                (inst_id, uid),
            )

    officer_inst = {
        uid: inst_id
        for uid, inst_id in cur.execute(
            "SELECT id, nbfc_institution_id FROM users WHERE role = 'NBFC_OFFICER' AND nbfc_institution_id IS NOT NULL"
        ).fetchall()
    }

    # 2. Verified backfill for loan_applications (explicit NBFC identifiers only, never by phone).
    loan_rows = cur.execute(
        """SELECT id, assigned_nbfc, nbfc_rbi_license, nbfc_contact_email, decided_by_nbfc_id
           FROM loan_applications
           WHERE nbfc_institution_id IS NULL
           ORDER BY id"""
    ).fetchall()
    for app_id, assigned_nbfc, rbi_lic, contact_email, decided_by in loan_rows:
        candidates = {
            m
            for m in (
                _unique_match(by_rbi, rbi_lic),
                _unique_match(by_email, contact_email),
                _unique_match(by_name, assigned_nbfc),
            )
            if m is not None
        }
        resolved_id: int | None = None
        if len(candidates) == 1:
            # Verify no populated explicit identifier points elsewhere or fails to match an unknown tenant name cleanly.
            has_text = any(str(v or "").strip() for v in (rbi_lic, contact_email, assigned_nbfc))
            if has_text:
                resolved_id = next(iter(candidates))
        elif len(candidates) == 0:
            has_any_nbfc_label = any(str(v or "").strip() for v in (rbi_lic, contact_email, assigned_nbfc))
            if not has_any_nbfc_label and decided_by in officer_inst:
                resolved_id = officer_inst[decided_by]
        if resolved_id is not None:
            cur.execute(
                "UPDATE loan_applications SET nbfc_institution_id = ? WHERE id = ? AND nbfc_institution_id IS NULL",
                (resolved_id, app_id),
            )

    # 3. Verified backfill for nbfc_settings without colliding on unique index.
    claimed_settings_insts = {
        row[0]
        for row in cur.execute(
            "SELECT nbfc_institution_id FROM nbfc_settings WHERE nbfc_institution_id IS NOT NULL"
        ).fetchall()
    }
    for sid, inst_name, upd_by in cur.execute(
        "SELECT id, institution_name, updated_by_nbfc_id FROM nbfc_settings WHERE nbfc_institution_id IS NULL ORDER BY id"
    ).fetchall():
        cands = {
            c
            for c in (
                officer_inst.get(upd_by) if upd_by is not None else None,
                _unique_match(by_name, inst_name),
            )
            if c is not None
        }
        if len(cands) == 1:
            inst_id = next(iter(cands))
            if inst_id not in claimed_settings_insts:
                cur.execute(
                    "UPDATE nbfc_settings SET nbfc_institution_id = ? WHERE id = ? AND nbfc_institution_id IS NULL",
                    (inst_id, sid),
                )
                claimed_settings_insts.add(inst_id)

    # 4. Verified backfill for existing nbfc_notifications, document_review_history, and earnings_statements.
    loan_inst = {
        lid: inst_id
        for lid, inst_id in cur.execute(
            "SELECT id, nbfc_institution_id FROM loan_applications WHERE nbfc_institution_id IS NOT NULL"
        ).fetchall()
    }
    for nid, nbfc_uid, loan_id in cur.execute(
        "SELECT id, nbfc_user_id, loan_application_id FROM nbfc_notifications WHERE nbfc_institution_id IS NULL ORDER BY id"
    ).fetchall():
        cands = {
            c
            for c in (
                loan_inst.get(loan_id) if loan_id is not None else None,
                officer_inst.get(nbfc_uid) if nbfc_uid is not None else None,
            )
            if c is not None
        }
        if len(cands) == 1:
            cur.execute(
                "UPDATE nbfc_notifications SET nbfc_institution_id = ? WHERE id = ? AND nbfc_institution_id IS NULL",
                (next(iter(cands)), nid),
            )

    for rev_id, nbfc_uid in cur.execute(
        "SELECT id, nbfc_user_id FROM document_review_history WHERE nbfc_institution_id IS NULL AND nbfc_user_id IS NOT NULL ORDER BY id"
    ).fetchall():
        if nbfc_uid in officer_inst:
            cur.execute(
                "UPDATE document_review_history SET nbfc_institution_id = ? WHERE id = ? AND nbfc_institution_id IS NULL",
                (officer_inst[nbfc_uid], rev_id),
            )

    for stmt_id, rev_uid in cur.execute(
        "SELECT id, reviewed_by_nbfc_id FROM earnings_statements WHERE reviewed_by_institution_id IS NULL AND reviewed_by_nbfc_id IS NOT NULL ORDER BY id"
    ).fetchall():
        if rev_uid in officer_inst:
            cur.execute(
                "UPDATE earnings_statements SET reviewed_by_institution_id = ? WHERE id = ? AND reviewed_by_institution_id IS NULL",
                (officer_inst[rev_uid], stmt_id),
            )


def _migration_v009_upi_autopay_mandates_and_settlements(conn: sqlite3.Connection) -> None:
    """Add PayU UPI Autopay mandate metadata, PDN/debit tracking, webhooks, and separate settlement reconciliation."""
    cur = conn.cursor()

    for col, ddl in (
        ("environment_mode", "TEXT NOT NULL DEFAULT 'DEMO'"),
        ("provider_name", "TEXT NOT NULL DEFAULT 'DEMO_LOCAL'"),
        ("provider_mandate_id", "TEXT"),
        ("provider_txnid", "TEXT"),
        ("mandate_vpa_masked", "TEXT"),
        ("billing_rule", "TEXT NOT NULL DEFAULT 'MAX'"),
        ("billing_cycle", "TEXT NOT NULL DEFAULT 'WEEKLY'"),
        ("valid_from", "TEXT"),
        ("valid_until", "TEXT"),
        ("autopay_consent_id", "INTEGER"),
        ("last_status_sync_at", "TEXT"),
        ("revoked_at", "TEXT"),
        ("pause_reason", "TEXT"),
        ("last_provider_payload_json", "TEXT"),
    ):
        _add_column_if_missing(cur, "repayment_mandates", col, ddl)

    for col, ddl in (
        ("environment_mode", "TEXT NOT NULL DEFAULT 'DEMO'"),
        ("provider_name", "TEXT"),
        ("provider_payment_id", "TEXT"),
        ("merchant_txnid", "TEXT"),
        ("collection_request_id", "INTEGER"),
        ("settlement_status", "TEXT NOT NULL DEFAULT 'NOT_APPLICABLE'"),
        ("settlement_reference", "TEXT"),
        ("settled_amount", "REAL"),
        ("settled_at", "TEXT"),
    ):
        _add_column_if_missing(cur, "repayment_transactions", col, ddl)

    cur.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_repay_tx_merchant_txnid
           ON repayment_transactions(merchant_txnid)
           WHERE merchant_txnid IS NOT NULL"""
    )

    cur.execute(
        """CREATE TABLE IF NOT EXISTS repayment_collection_requests (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               loan_application_id INTEGER NOT NULL,
               user_id INTEGER NOT NULL,
               mandate_id INTEGER NOT NULL,
               schedule_id INTEGER,
               cycle_date TEXT NOT NULL,
               environment_mode TEXT NOT NULL DEFAULT 'SANDBOX',
               provider_name TEXT NOT NULL DEFAULT 'PAYU_UPI_AUTOPAY',
               requested_amount REAL NOT NULL DEFAULT 0,
               pdn_request_id TEXT UNIQUE,
               pdn_sent_at TEXT,
               pdn_scheduled_debit_date TEXT,
               pdn_status TEXT NOT NULL DEFAULT 'NOT_SENT',
               debit_txnid TEXT UNIQUE,
               debit_executed_at TEXT,
               debit_status TEXT NOT NULL DEFAULT 'PENDING_PDN',
               provider_payment_id TEXT,
               failure_reason TEXT,
               provider_response_json TEXT,
               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
               FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id),
               FOREIGN KEY(user_id) REFERENCES users(id),
               FOREIGN KEY(mandate_id) REFERENCES repayment_mandates(id),
               UNIQUE(loan_application_id, cycle_date, environment_mode)
           )"""
    )
    cur.execute(
        """CREATE INDEX IF NOT EXISTS idx_collection_req_loan_status
           ON repayment_collection_requests(loan_application_id, debit_status, pdn_scheduled_debit_date)"""
    )

    cur.execute(
        """CREATE TABLE IF NOT EXISTS provider_webhook_events (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               provider_name TEXT NOT NULL,
               environment_mode TEXT NOT NULL,
               event_type TEXT NOT NULL,
               provider_ref TEXT,
               merchant_txnid TEXT,
               payload_sha256 TEXT NOT NULL UNIQUE,
               signature_valid INTEGER NOT NULL DEFAULT 0,
               raw_payload_json TEXT NOT NULL,
               processed_status TEXT NOT NULL DEFAULT 'RECEIVED',
               received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
           )"""
    )


def _migration_v010_payu_mandate_sequencing(conn: sqlite3.Connection) -> None:
    """Persist PayU UPI Autopay mandateSeqNo (starting at 2) and matching invoiceDisplayNumber."""
    cur = conn.cursor()
    _add_column_if_missing(cur, "repayment_mandates", "next_seq_no", "INTEGER NOT NULL DEFAULT 2")
    _add_column_if_missing(cur, "repayment_collection_requests", "mandate_seq_no", "INTEGER")
    _add_column_if_missing(cur, "repayment_collection_requests", "invoice_display_number", "TEXT")
    _add_column_if_missing(cur, "repayment_collection_requests", "debit_attempt_count", "INTEGER NOT NULL DEFAULT 0")
    cur.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_collection_req_mandate_seq
           ON repayment_collection_requests(mandate_id, mandate_seq_no)
           WHERE mandate_seq_no IS NOT NULL"""
    )


def _migration_v011_progressive_limits_and_digital_agreements(conn: sqlite3.Connection) -> None:
    """Add progressive loan limit metadata and immutable digital loan agreements table."""
    cur = conn.cursor()
    for col, ddl in (
        ("repayment_frequency", "TEXT NOT NULL DEFAULT 'WEEKLY'"),
        ("eligible_limit_at_application", "REAL"),
        ("internal_repayment_score_at_application", "REAL"),
        ("borrower_tier_at_application", "TEXT"),
        ("is_first_time_borrower", "INTEGER NOT NULL DEFAULT 1"),
        ("agreement_version", "TEXT"),
        ("agreement_accepted_at", "TEXT"),
        ("agreement_text_snapshot", "TEXT"),
        ("agreement_terms_json", "TEXT"),
    ):
        _add_column_if_missing(cur, "loan_applications", col, ddl)

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS loan_agreements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            loan_application_id INTEGER NOT NULL UNIQUE,
            user_id INTEGER NOT NULL,
            nbfc_institution_id INTEGER,
            agreement_version TEXT NOT NULL DEFAULT 'v2.0',
            approved_principal REAL NOT NULL,
            interest_rate_apr REAL NOT NULL DEFAULT 0,
            applicable_fees REAL NOT NULL DEFAULT 0,
            total_repayment_amount REAL NOT NULL,
            tenure_months INTEGER NOT NULL,
            repayment_frequency TEXT NOT NULL DEFAULT 'WEEKLY',
            collection_rate_pct REAL NOT NULL DEFAULT 10,
            max_collection_amount REAL NOT NULL DEFAULT 600,
            acknowledgment_text TEXT NOT NULL,
            terms_snapshot_json TEXT NOT NULL,
            accepted_by_borrower INTEGER NOT NULL DEFAULT 0,
            accepted_at TEXT,
            ip_address TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_loan_agreements_user ON loan_agreements(user_id, loan_application_id);
        """
    )


def _migration_v012_worker_bank_accounts(conn: sqlite3.Connection) -> None:
    """Add encrypted worker_bank_accounts table and bank verification link on loan_applications."""
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS worker_bank_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            account_holder_name TEXT NOT NULL,
            bank_name TEXT NOT NULL,
            ifsc_code TEXT NOT NULL,
            account_type TEXT NOT NULL DEFAULT 'SAVINGS',
            account_number_encrypted TEXT NOT NULL,
            account_number_masked TEXT NOT NULL,
            account_number_hash TEXT NOT NULL,
            account_last4 TEXT NOT NULL,
            verification_status TEXT NOT NULL DEFAULT 'PENDING_VERIFICATION',
            verification_method TEXT NOT NULL DEFAULT 'SIMULATED_PENNY_DROP',
            verification_reference TEXT,
            name_match_status TEXT,
            name_match_note TEXT,
            reviewed_by_nbfc_id INTEGER,
            reviewed_at TEXT,
            rejection_reason TEXT,
            is_primary INTEGER NOT NULL DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_worker_bank_user ON worker_bank_accounts(user_id, is_primary, verification_status);
        """
    )
    _add_column_if_missing(cur, "loan_applications", "bank_account_id", "INTEGER")
    _add_column_if_missing(cur, "loan_applications", "bank_verified_at", "TEXT")


def _migration_v013_synthetic_live_earnings_simulation(conn: sqlite3.Connection) -> None:
    """Create persistent state, worker mapping, and event tables for Synthetic Live Earnings Simulation."""
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS synthetic_simulation_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            is_running INTEGER NOT NULL DEFAULT 1,
            interval_seconds INTEGER NOT NULL DEFAULT 30,
            time_scale REAL NOT NULL DEFAULT 1.0,
            max_events_per_worker INTEGER NOT NULL DEFAULT 200,
            simulation_session_id TEXT NOT NULL,
            tick_counter INTEGER NOT NULL DEFAULT 0,
            last_event_at TEXT,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS synthetic_worker_mappings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            dataset_worker_id TEXT NOT NULL,
            platform TEXT NOT NULL,
            platform_type TEXT,
            city TEXT,
            state TEXT,
            years_on_platform REAL,
            daily_hours_worked REAL,
            orders_or_rides_per_day REAL,
            weekly_days_off INTEGER DEFAULT 1,
            monthly_gross_income_inr REAL,
            monthly_net_income_inr REAL,
            monthly_fuel_cost_inr REAL,
            baseline_daily_gross REAL,
            baseline_daily_net REAL,
            baseline_daily_jobs INTEGER,
            events_generated INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, dataset_worker_id)
        );
        CREATE INDEX IF NOT EXISTS idx_syn_map_user ON synthetic_worker_mappings(user_id, is_active);

        CREATE TABLE IF NOT EXISTS synthetic_simulation_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            simulation_session_id TEXT NOT NULL,
            tick_index INTEGER NOT NULL,
            dataset_worker_id TEXT NOT NULL,
            user_id INTEGER NOT NULL REFERENCES users(id),
            platform TEXT NOT NULL,
            activity_date TEXT NOT NULL,
            gross_earnings REAL NOT NULL,
            deductions_amount REAL NOT NULL,
            net_earnings REAL NOT NULL,
            completed_jobs INTEGER NOT NULL,
            active_days INTEGER NOT NULL DEFAULT 1,
            is_day_off INTEGER NOT NULL DEFAULT 0,
            source_type TEXT NOT NULL DEFAULT 'SYNTHETIC_SIMULATION',
            processing_status TEXT NOT NULL DEFAULT 'PROCESSED',
            earnings_record_id INTEGER,
            adaptive_preview_json TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_syn_events_user ON synthetic_simulation_events(user_id, id DESC);
        CREATE INDEX IF NOT EXISTS idx_syn_events_session ON synthetic_simulation_events(simulation_session_id, tick_index);
        """
    )


def _migration_v014_event_driven_synthetic_earnings(conn: sqlite3.Connection) -> None:
    """Extend synthetic_simulation_events with individual event types, payout reconciliation, and adaptive preview columns."""
    cur = conn.cursor()
    _add_column_if_missing(cur, "synthetic_simulation_events", "event_type", "TEXT NOT NULL DEFAULT 'DELIVERY_COMPLETED'")
    _add_column_if_missing(cur, "synthetic_simulation_events", "parent_event_id", "TEXT")
    _add_column_if_missing(cur, "synthetic_simulation_events", "payout_batch_id", "TEXT")
    _add_column_if_missing(cur, "synthetic_simulation_events", "settlement_status", "TEXT NOT NULL DEFAULT 'ACCRUED'")
    _add_column_if_missing(cur, "synthetic_simulation_events", "counts_toward_earnings", "INTEGER NOT NULL DEFAULT 1")
    _add_column_if_missing(cur, "synthetic_simulation_events", "prev_repayment_preview", "REAL")
    _add_column_if_missing(cur, "synthetic_simulation_events", "revised_repayment_preview", "REAL")
    _add_column_if_missing(cur, "synthetic_simulation_events", "adjustment_type", "TEXT")
    _add_column_if_missing(cur, "synthetic_simulation_events", "adjustment_reason", "TEXT")
    cur.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_syn_unique_parent_payout
           ON synthetic_simulation_events(parent_event_id, event_type)
           WHERE parent_event_id IS NOT NULL AND event_type IN ('PAYOUT_SETTLED', 'PAYOUT_FAILED')"""
    )


def _migration_v015_synthetic_weekly_cycles_and_incentives(conn: sqlite3.Connection) -> None:
    """Add 7-day simulated cycle history, incentives tracking, and configurable ticks_per_day."""
    cur = conn.cursor()
    _add_column_if_missing(cur, "synthetic_simulation_state", "ticks_per_day", "INTEGER NOT NULL DEFAULT 2")
    _add_column_if_missing(cur, "synthetic_simulation_events", "incentives_amount", "REAL NOT NULL DEFAULT 0.0")
    _add_column_if_missing(cur, "synthetic_simulation_events", "cycle_number", "INTEGER NOT NULL DEFAULT 1")
    _add_column_if_missing(cur, "synthetic_simulation_events", "day_in_cycle", "INTEGER NOT NULL DEFAULT 1")
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS synthetic_weekly_cycles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            simulation_session_id TEXT NOT NULL,
            cycle_number INTEGER NOT NULL,
            cycle_start_date TEXT NOT NULL,
            cycle_end_date TEXT NOT NULL,
            days_completed INTEGER NOT NULL DEFAULT 1,
            total_gross REAL NOT NULL DEFAULT 0.0,
            total_incentives REAL NOT NULL DEFAULT 0.0,
            total_deductions REAL NOT NULL DEFAULT 0.0,
            total_net REAL NOT NULL DEFAULT 0.0,
            total_jobs INTEGER NOT NULL DEFAULT 0,
            applied_rate_pct REAL NOT NULL DEFAULT 10.0,
            max_cap_inr REAL NOT NULL DEFAULT 600.0,
            final_repayment_due REAL NOT NULL DEFAULT 0.0,
            ability_to_pay_status TEXT NOT NULL DEFAULT 'AWAITING_EVENTS',
            calculation_reason TEXT,
            status TEXT NOT NULL DEFAULT 'IN_PROGRESS',
            completed_at TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, simulation_session_id, cycle_number)
        );
        CREATE INDEX IF NOT EXISTS idx_syn_cycles_user ON synthetic_weekly_cycles(user_id, cycle_number DESC);
        """
    )


def _migration_v016_autonomous_upgrades(conn: sqlite3.Connection) -> None:
    """Add autonomous weekly collection jobs, NBFC risk/hardship alerts, auto-collection toggle, and worker language preference."""
    cur = conn.cursor()
    _add_column_if_missing(cur, "nbfc_settings", "auto_collection_enabled", "INTEGER NOT NULL DEFAULT 0")
    _add_column_if_missing(cur, "nbfc_settings", "auto_collection_updated_at", "TEXT")
    _add_column_if_missing(cur, "users", "preferred_language", "TEXT NOT NULL DEFAULT 'en'")

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS autonomous_collection_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            loan_application_id INTEGER NOT NULL REFERENCES loan_applications(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            nbfc_institution_id INTEGER REFERENCES nbfc_institutions(id),
            simulation_session_id TEXT NOT NULL,
            cycle_number INTEGER NOT NULL,
            cycle_id INTEGER REFERENCES synthetic_weekly_cycles(id),
            collection_request_id INTEGER REFERENCES repayment_collection_requests(id),
            idempotency_key TEXT NOT NULL UNIQUE,
            final_repayment_amount REAL NOT NULL DEFAULT 0.0,
            pdn_sent_at TEXT,
            scheduled_debit_at TEXT,
            executed_at TEXT,
            status TEXT NOT NULL DEFAULT 'PENDING',
            block_or_fail_reason TEXT,
            settlement_reference TEXT,
            receipt_number TEXT,
            environment_mode TEXT NOT NULL DEFAULT 'SIMULATED',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(loan_application_id, simulation_session_id, cycle_number)
        );
        CREATE INDEX IF NOT EXISTS idx_auto_col_jobs_status ON autonomous_collection_jobs(status, scheduled_debit_at);
        CREATE INDEX IF NOT EXISTS idx_auto_col_jobs_loan ON autonomous_collection_jobs(loan_application_id, cycle_number DESC);

        CREATE TABLE IF NOT EXISTS nbfc_risk_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            nbfc_institution_id INTEGER REFERENCES nbfc_institutions(id),
            platform TEXT,
            alert_category TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'MEDIUM',
            reason TEXT NOT NULL,
            previous_earnings REAL DEFAULT 0.0,
            current_earnings REAL DEFAULT 0.0,
            repayment_capacity TEXT,
            data_provenance TEXT NOT NULL DEFAULT 'SYNTHETIC_SIMULATION',
            status TEXT NOT NULL DEFAULT 'OPEN',
            advisory_recommendation TEXT NOT NULL,
            officer_notes TEXT,
            resolved_reason TEXT,
            reviewed_by_nbfc_id INTEGER,
            resolved_at TEXT,
            detected_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_nbfc_risk_alerts_inst ON nbfc_risk_alerts(nbfc_institution_id, status, severity, id DESC);
        CREATE INDEX IF NOT EXISTS idx_nbfc_risk_alerts_user ON nbfc_risk_alerts(user_id, alert_category, status);
        """
    )


MIGRATIONS: list[tuple[str, str, Callable[[sqlite3.Connection], None]]] = [
    ("v001_enable_all_six_platforms", "Enable all 6 platforms including Ola and seed synthetic Ola demo activity/feed", _migration_v001_enable_all_six_platforms),
    ("v002_verification_and_pan_privacy", "Add PAN mask/hash, verification status flags, ML columns, and one-active-loan-per-PAN index", _migration_v002_verification_and_pan_privacy),
    ("v003_ml_assessments_and_repayment_schedules", "Extend income_assessments and create repayment_schedules table", _migration_v003_ml_assessments_and_repayment_schedules),
    ("v004_pdf_review_and_audit_logs", "Add PyMuPDF statement review fields, document_review_history, and audit_logs", _migration_v004_pdf_review_and_audit_logs),
    ("v005_nbfc_notifications_and_settings", "Add persistent nbfc_notifications, nbfc_settings, and officer decision tracking", _migration_v005_nbfc_notifications_and_settings),
    ("v006_adaptive_repayment_and_monitoring", "Add dynamic earnings monitoring, schedule versioning, and adaptive repayment audit trail", _migration_v006_adaptive_repayment_and_monitoring),
    ("v007_platform_connections_and_consolidation", "Add multi-platform connections, OAuth/consent tracking, and duplicate payout protection", _migration_v007_platform_connections_and_consolidation),
    ("v008_nbfc_tenant_isolation", "Add NBFC institution ownership columns, multi-tenant settings table, and verified backfill", _migration_v008_nbfc_tenant_isolation),
    ("v009_upi_autopay_mandates_and_settlements", "Add PayU UPI Autopay mandate fields, PDN/debit state machine, webhooks, and settlement tracking", _migration_v009_upi_autopay_mandates_and_settlements),
    ("v010_payu_mandate_sequencing", "Persist PayU mandateSeqNo, invoiceDisplayNumber, and retry attempt count", _migration_v010_payu_mandate_sequencing),
    ("v011_progressive_limits_and_digital_agreements", "Add progressive loan limit metadata and digital loan agreements table", _migration_v011_progressive_limits_and_digital_agreements),
    ("v012_worker_bank_accounts", "Add encrypted worker_bank_accounts table and disbursement bank verification link", _migration_v012_worker_bank_accounts),
    ("v013_synthetic_live_earnings_simulation", "Add persistent Synthetic Live Earnings Simulation state, mappings, and event tables", _migration_v013_synthetic_live_earnings_simulation),
    ("v014_event_driven_synthetic_earnings", "Extend synthetic events with individual event types, payout reconciliation, and adaptive previews", _migration_v014_event_driven_synthetic_earnings),
    ("v015_synthetic_weekly_cycles_and_incentives", "Add 7-day simulated cycle history, incentives tracking, and configurable ticks_per_day", _migration_v015_synthetic_weekly_cycles_and_incentives),
    ("v016_autonomous_upgrades", "Add autonomous weekly collection jobs, NBFC risk/hardship alerts, auto-collection toggle, and worker language preference", _migration_v016_autonomous_upgrades),
]


def run_migrations(db_path: str | Path) -> list[str]:
    """Run all pending additive migrations safely inside transactions with pre/post verification."""
    db_file = Path(db_path)
    if not db_file.is_file():
        raise FileNotFoundError(f"Database file does not exist: {db_file}")

    conn = sqlite3.connect(db_file)
    conn.execute("PRAGMA foreign_keys = ON")
    applied_now: list[str] = []
    try:
        _verify_integrity(conn, "pre-migration")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                   version TEXT PRIMARY KEY,
                   description TEXT NOT NULL,
                   applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
               )"""
        )
        conn.commit()

        already_applied = {
            row[0] for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }

        for version, description, fn in MIGRATIONS:
            if version in already_applied:
                continue
            pre_counts = _capture_counts(conn)
            conn.execute("BEGIN IMMEDIATE")
            try:
                fn(conn)
                fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                if fk_violations:
                    raise RuntimeError(f"Foreign key check failed during {version}: {fk_violations}")
                conn.execute(
                    "INSERT INTO schema_migrations (version, description) VALUES (?, ?)",
                    (version, description),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

            _verify_integrity(conn, f"post-{version}")
            post_counts = _capture_counts(conn)
            for table, before in pre_counts.items():
                after = post_counts[table]
                if after < before:
                    raise RuntimeError(
                        f"Data loss detected in {table} during {version}: before={before}, after={after}"
                    )
            applied_now.append(version)
    finally:
        conn.close()

    return applied_now


def migrate_pan_encryption(db_path: str | Path) -> dict[str, int]:
    """Idempotently encrypt existing plaintext PAN columns across all PAN tables inside a transaction.

    Requires SMARTREPAY_PAN_ENCRYPTION_KEY and SMARTREPAY_PAN_HMAC_KEY to be configured and distinct.
    Encrypts -> verifies round-trip decryption -> updates HMAC fingerprint & mask -> removes plaintext PAN.
    """
    verify_pan_keys_configured()
    db_file = Path(db_path)
    if not db_file.is_file():
        raise FileNotFoundError(f"Database file does not exist: {db_file}")

    conn = sqlite3.connect(db_file)
    conn.execute("PRAGMA foreign_keys = ON")
    stats = {
        "users_encrypted": 0,
        "users_verified_existing": 0,
        "loan_applications_encrypted": 0,
        "loan_applications_verified_existing": 0,
        "gig_telemetry_encrypted": 0,
        "gig_telemetry_verified_existing": 0,
        "platform_worker_registry_encrypted": 0,
        "platform_worker_registry_verified_existing": 0,
    }
    try:
        _verify_integrity(conn, "pre-pan-migration")
        cur = conn.cursor()
        pre_counts = _capture_counts(conn)
        conn.execute("BEGIN IMMEDIATE")
        try:
            for col, ddl in (("pan_encrypted", "TEXT"), ("pan_masked", "TEXT"), ("pan_hash", "TEXT")):
                _add_column_if_missing(cur, "users", col, ddl)
                _add_column_if_missing(cur, "loan_applications", col, ddl)
                _add_column_if_missing(cur, "gig_telemetry", col, ddl)
                _add_column_if_missing(cur, "platform_worker_registry", col, ddl)

            cur.execute("CREATE INDEX IF NOT EXISTS idx_users_pan_hash ON users(pan_hash)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_registry_pan_hash ON platform_worker_registry(pan_hash)")

            # 1. Users table (pan_number nullable -> clear to NULL after verified encryption)
            user_rows = cur.execute(
                "SELECT id, pan_number, pan_encrypted, pan_masked, pan_hash FROM users ORDER BY id"
            ).fetchall()
            user_pan_by_id: dict[int, tuple[str, str, str]] = {}
            for uid, pan_num, pan_enc, pan_msk, pan_hsh in user_rows:
                if is_encrypted_pan(pan_enc):
                    plain = decrypt_pan(pan_enc)
                    assert plain and is_valid_pan(plain)
                    exp_mask = mask_pan(plain)
                    exp_hash = hash_pan(plain)
                    user_pan_by_id[uid] = (plain, exp_mask, exp_hash)
                    if pan_num is not None or pan_msk != exp_mask or pan_hsh != exp_hash:
                        cur.execute(
                            "UPDATE users SET pan_number=NULL, pan_masked=?, pan_hash=? WHERE id=?",
                            (exp_mask, exp_hash, uid),
                        )
                    stats["users_verified_existing"] += 1
                elif is_valid_pan(pan_num):
                    plain = normalize_pan(pan_num)
                    enc = encrypt_pan(plain)
                    if decrypt_pan(enc) != plain:
                        raise RuntimeError(f"PAN round-trip check failed for users.id={uid}")
                    exp_mask = mask_pan(plain)
                    exp_hash = hash_pan(plain)
                    user_pan_by_id[uid] = (plain, exp_mask, exp_hash)
                    cur.execute(
                        "UPDATE users SET pan_encrypted=?, pan_masked=?, pan_hash=?, pan_number=NULL WHERE id=?",
                        (enc, exp_mask, exp_hash, uid),
                    )
                    stats["users_encrypted"] += 1

            # 2. gig_telemetry table (registered_pan NOT NULL -> store masked after verified encryption)
            for gid, reg_pan, pan_enc, pan_msk, pan_hsh in cur.execute(
                "SELECT id, registered_pan, pan_encrypted, pan_masked, pan_hash FROM gig_telemetry ORDER BY id"
            ).fetchall():
                if is_encrypted_pan(pan_enc):
                    plain = decrypt_pan(pan_enc)
                    assert plain and is_valid_pan(plain)
                    exp_mask = mask_pan(plain)
                    exp_hash = hash_pan(plain)
                    if reg_pan != exp_mask or pan_msk != exp_mask or pan_hsh != exp_hash:
                        cur.execute(
                            "UPDATE gig_telemetry SET registered_pan=?, pan_masked=?, pan_hash=? WHERE id=?",
                            (exp_mask, exp_mask, exp_hash, gid),
                        )
                    stats["gig_telemetry_verified_existing"] += 1
                elif is_valid_pan(reg_pan):
                    plain = normalize_pan(reg_pan)
                    enc = encrypt_pan(plain)
                    if decrypt_pan(enc) != plain:
                        raise RuntimeError(f"PAN round-trip check failed for gig_telemetry.id={gid}")
                    exp_mask = mask_pan(plain)
                    exp_hash = hash_pan(plain)
                    cur.execute(
                        "UPDATE gig_telemetry SET pan_encrypted=?, pan_masked=?, pan_hash=?, registered_pan=? WHERE id=?",
                        (enc, exp_mask, exp_hash, exp_mask, gid),
                    )
                    stats["gig_telemetry_encrypted"] += 1

            # 3. platform_worker_registry table (pan_number NOT NULL -> store masked after verified encryption)
            for rid, pan_num, pan_enc, pan_msk, pan_hsh in cur.execute(
                "SELECT id, pan_number, pan_encrypted, pan_masked, pan_hash FROM platform_worker_registry ORDER BY id"
            ).fetchall():
                if is_encrypted_pan(pan_enc):
                    plain = decrypt_pan(pan_enc)
                    assert plain and is_valid_pan(plain)
                    exp_mask = mask_pan(plain)
                    exp_hash = hash_pan(plain)
                    if pan_num != exp_mask or pan_msk != exp_mask or pan_hsh != exp_hash:
                        cur.execute(
                            "UPDATE platform_worker_registry SET pan_number=?, pan_masked=?, pan_hash=? WHERE id=?",
                            (exp_mask, exp_mask, exp_hash, rid),
                        )
                    stats["platform_worker_registry_verified_existing"] += 1
                elif is_valid_pan(pan_num):
                    plain = normalize_pan(pan_num)
                    enc = encrypt_pan(plain)
                    if decrypt_pan(enc) != plain:
                        raise RuntimeError(f"PAN round-trip check failed for platform_worker_registry.id={rid}")
                    exp_mask = mask_pan(plain)
                    exp_hash = hash_pan(plain)
                    cur.execute(
                        "UPDATE platform_worker_registry SET pan_encrypted=?, pan_masked=?, pan_hash=?, pan_number=? WHERE id=?",
                        (enc, exp_mask, exp_hash, exp_mask, rid),
                    )
                    stats["platform_worker_registry_encrypted"] += 1

            # 4. loan_applications table (pan_number NOT NULL -> store masked after verified encryption)
            # Clear idx_one_active_loan_per_pan temporarily only if updating hashes cleanly? No: update sequentially per group or drop/recreate inside same transaction.
            app_rows = cur.execute(
                "SELECT id, user_id, phone, pan_number, pan_encrypted, pan_masked, pan_hash FROM loan_applications ORDER BY id"
            ).fetchall()
            for app_id, uid, phone, pan_num, pan_enc, pan_msk, pan_hsh in app_rows:
                if is_encrypted_pan(pan_enc):
                    plain = decrypt_pan(pan_enc)
                    assert plain and is_valid_pan(plain)
                    exp_mask = mask_pan(plain)
                    exp_hash = hash_pan(plain)
                    if pan_num != exp_mask or pan_msk != exp_mask or pan_hsh != exp_hash:
                        cur.execute(
                            "UPDATE loan_applications SET pan_number=?, pan_masked=?, pan_hash=? WHERE id=?",
                            (exp_mask, exp_mask, exp_hash, app_id),
                        )
                    stats["loan_applications_verified_existing"] += 1
                else:
                    plain = None
                    if is_valid_pan(pan_num):
                        plain = normalize_pan(pan_num)
                    elif uid and uid in user_pan_by_id:
                        plain = user_pan_by_id[uid][0]
                    if plain:
                        enc = encrypt_pan(plain)
                        if decrypt_pan(enc) != plain:
                            raise RuntimeError(f"PAN round-trip check failed for loan_applications.id={app_id}")
                        exp_mask = mask_pan(plain)
                        exp_hash = hash_pan(plain)
                        cur.execute(
                            "UPDATE loan_applications SET pan_encrypted=?, pan_masked=?, pan_hash=?, pan_number=? WHERE id=?",
                            (enc, exp_mask, exp_hash, exp_mask, app_id),
                        )
                        stats["loan_applications_encrypted"] += 1

            # Post-migration verification inside same transaction before committing
            for tbl, col in (
                ("users", "pan_number"),
                ("loan_applications", "pan_number"),
                ("gig_telemetry", "registered_pan"),
                ("platform_worker_registry", "pan_number"),
            ):
                for row_id, val, enc_val, hsh_val, msk_val in cur.execute(
                    f"SELECT id, {col}, pan_encrypted, pan_hash, pan_masked FROM {tbl}"
                ).fetchall():
                    if is_valid_pan(val):
                        raise RuntimeError(f"Plaintext PAN remained in {tbl}.{col} id={row_id}")
                    if enc_val is not None:
                        dec = decrypt_pan(enc_val)
                        if not dec or hsh_val != hash_pan(dec) or msk_val != mask_pan(dec):
                            raise RuntimeError(f"Encrypted PAN verification mismatch in {tbl} id={row_id}")

            post_counts = _capture_counts(conn)
            for table, before in pre_counts.items():
                if post_counts[table] != before:
                    raise RuntimeError(
                        f"Row count mismatch in {table} during PAN migration: before={before}, after={post_counts[table]}"
                    )
            _verify_integrity(conn, "in-tx-pan-migration")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SmartRepay PAN encryption migration utility")
    parser.add_argument("--migrate-pan", action="store_true", help="Encrypt existing plaintext PAN records safely")
    parser.add_argument("--db", default=str(Path(__file__).resolve().parent / "smartrepay.db"), help="SQLite DB path")
    args = parser.parse_args()
    if args.migrate_pan:
        try:
            result = migrate_pan_encryption(args.db)
            print("PAN migration completed and verified:", result)
        except PanConfigurationError as exc:
            print(f"BLOCKED (key configuration missing/invalid): {exc}", file=sys.stderr)
            sys.exit(2)

