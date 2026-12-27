"""Authorized administrative provisioning CLI for SmartRepay NBFC Officer accounts.

Creates or rotates credentials for NBFC officers on the SmartRepay Demo Finance
institution without embedding default passwords inside any frontend HTML/JS file.

Usage:
    python provision_nbfc_officer.py --email officer2@smartrepay.demo --name "Senior Underwriter"
"""
from __future__ import annotations

import argparse
import getpass
import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import database


def _is_strong_password(password: str) -> bool:
    return bool(
        len(password) >= 8
        and re.search(r"[A-Z]", password)
        and re.search(r"[a-z]", password)
        and re.search(r"\d", password)
        and re.search(r"[^A-Za-z0-9]", password)
    )


def _resolve_institution(
    conn: sqlite3.Connection,
    email: str,
    institution_id: int | None = None,
) -> sqlite3.Row:
    """Resolve and validate the NBFC institution matching the officer email domain."""
    if "@" not in email:
        raise ValueError("Officer email must include a valid domain.")
    domain = email.rsplit("@", 1)[1].strip().lower()
    if not domain:
        raise ValueError("Officer email domain cannot be empty.")

    if institution_id is not None:
        inst = conn.execute(
            "SELECT * FROM nbfc_institutions WHERE id = ?",
            (institution_id,),
        ).fetchone()
        if not inst:
            raise ValueError(f"NBFC institution id={institution_id} not found.")
        expected_domain = str(inst["authorized_domain"] or "").strip().lower()
        if domain != expected_domain:
            raise ValueError(
                f"Officer email domain '{domain}' does not match institution authorized_domain '{expected_domain}'."
            )
        return inst

    matches = conn.execute(
        "SELECT * FROM nbfc_institutions WHERE LOWER(TRIM(authorized_domain)) = ? ORDER BY id",
        (domain,),
    ).fetchall()
    if len(matches) != 1:
        raise ValueError(
            f"Officer email domain '{domain}' must uniquely match an authorized NBFC institution (found {len(matches)})."
        )
    return matches[0]


def provision_officer(
    db_path: Path,
    email: str,
    full_name: str,
    password: str,
    institution_id: int | None = None,
) -> None:
    if not _is_strong_password(password):
        raise ValueError(
            "Password must be at least 8 characters and include uppercase, lowercase, a number, and a special character."
        )
    normalized_email = email.strip().lower()
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        user_cols = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "nbfc_institution_id" not in user_cols:
            raise RuntimeError("Schema missing users.nbfc_institution_id; apply v008 migration before provisioning.")
        inst = _resolve_institution(conn, normalized_email, institution_id=institution_id)
        pw_hash = database.hash_password_secure(password)
        existing = conn.execute(
            "SELECT id, nbfc_institution_id FROM users WHERE LOWER(email)=LOWER(?) AND role='NBFC_OFFICER'",
            (normalized_email,),
        ).fetchone()
        if existing:
            existing_inst = existing["nbfc_institution_id"]
            if existing_inst is not None and existing_inst != inst["id"]:
                raise ValueError(
                    f"Existing officer '{normalized_email}' is bound to institution id={existing_inst}; cannot reassign to id={inst['id']}."
                )
            conn.execute(
                """UPDATE users
                   SET full_name=?, password_hash=?, is_verified=1,
                       nbfc_institution_id=?, updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (full_name, pw_hash, inst["id"], existing["id"]),
            )
            action = "updated"
        else:
            conn.execute(
                """INSERT INTO users
                   (role, email, password_hash, full_name, is_verified, otp_verified, work_verified, verification_status, nbfc_institution_id)
                   VALUES ('NBFC_OFFICER', ?, ?, ?, 1, 1, 1, 'VERIFIED', ?)""",
                (normalized_email, pw_hash, full_name, inst["id"]),
            )
            action = "created"
        conn.commit()
        print(
            f"NBFC officer account {action} successfully: {normalized_email} ({full_name}) [institution_id={inst['id']}]"
        )
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision or rotate an NBFC Officer account securely")
    parser.add_argument("--email", required=True, help="Official officer email address")
    parser.add_argument("--name", required=True, help="Officer full name")
    parser.add_argument("--password", default=None, help="Optional password (prompts interactively if omitted)")
    parser.add_argument("--institution-id", type=int, default=None, help="Target NBFC institution ID (verified against email domain)")
    parser.add_argument("--db", default=str(ROOT / "smartrepay.db"), help="Path to SQLite database")
    args = parser.parse_args()

    pwd = args.password if args.password is not None else getpass.getpass("Enter officer password (min 8 chars): ")
    provision_officer(
        Path(args.db),
        args.email.strip().lower(),
        args.name.strip(),
        pwd,
        institution_id=args.institution_id,
    )


if __name__ == "__main__":
    main()

