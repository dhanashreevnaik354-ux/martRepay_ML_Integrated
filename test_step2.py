"""Step 2 verification tests: additive DB migrations, PyMuPDF PDF extractor, and repayment engine."""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
_PY_DEPS = ROOT / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import fitz
import database
import pdf_extractor
import repayment_engine
import security_utils
import smartrepay_extensions
import smartrepay_migrations

DB_PATH = ROOT / "smartrepay.db"


def snapshot_db(conn: sqlite3.Connection) -> dict:
    tables = [
        "users",
        "loan_applications",
        "nbfc_institutions",
        "platform_worker_registry",
        "gig_telemetry",
        "platform_companies",
        "platform_monthly_activity",
        "platform_payout_feed",
    ]
    counts = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}
    user_hashes = [tuple(r) for r in conn.execute("SELECT id, password_hash FROM users ORDER BY id").fetchall()]
    loan_statuses = [tuple(r) for r in conn.execute("SELECT id, status FROM loan_applications ORDER BY id").fetchall()]
    return {"counts": counts, "user_hashes": user_hashes, "loan_statuses": loan_statuses}


def make_pdf_bytes(lines: list[str]) -> bytes:
    doc = fitz.open()
    page = doc.new_page()
    y = 72
    for line in lines:
        page.insert_text((72, y), line, fontsize=11)
        y += 20
    data = doc.tobytes()
    doc.close()
    return data


def test_migrations() -> None:
    conn = sqlite3.connect(DB_PATH)
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    pre = snapshot_db(conn)
    conn.close()
    print("Pre-migration counts:", pre["counts"])

    # Run via smartrepay_extensions.initialize() (which runs database + migrations)
    database.init_database()
    smartrepay_extensions.initialize()
    # Run migrations a second time to verify idempotency
    second_run = smartrepay_migrations.run_migrations(DB_PATH)
    assert second_run == [], f"Expected idempotent empty run, got {second_run}"

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    post = snapshot_db(conn)
    print("Post-migration counts:", post["counts"])

    # Verify zero data loss and unchanged password hashes / loan statuses
    for t in ("users", "loan_applications", "nbfc_institutions", "platform_worker_registry", "gig_telemetry"):
        assert post["counts"][t] == pre["counts"][t], f"Row count mismatch on {t}"
    assert post["user_hashes"] == pre["user_hashes"], "Existing password hashes changed!"
    assert post["loan_statuses"] == pre["loan_statuses"], "Existing loan statuses changed!"

    # Verify all 6 platforms enabled including Ola
    enabled = [
        r["company_name"]
        for r in conn.execute("SELECT company_name FROM platform_companies WHERE is_enabled=1").fetchall()
    ]
    for p in ("Zomato", "Swiggy", "Uber", "Ola", "Rapido", "Blinkit"):
        assert p in enabled, f"{p} is not enabled!"
    print("Enabled platforms:", enabled)

    # Verify Ola synthetic feed labeling
    ola_act = conn.execute(
        "SELECT COUNT(*), MIN(data_source) FROM platform_monthly_activity WHERE platform='Ola'"
    ).fetchone()
    ola_feed = conn.execute(
        "SELECT COUNT(*), MIN(source_status) FROM platform_payout_feed WHERE platform='Ola'"
    ).fetchone()
    assert ola_act[0] > 0 and ola_act[1] == "SYNTHETIC_DEMO_CONNECTOR"
    assert ola_feed[0] > 0 and ola_feed[1] == "SYNTHETIC_DEMO_CONNECTOR"
    print(f"Ola synthetic rows: activity={ola_act[0]} ({ola_act[1]}), feed={ola_feed[0]} ({ola_feed[1]})")

    # Verify masked PAN backfill and schema_migrations
    applied = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
    print("Applied migrations:", applied)
    expected_versions = [v for v, _, _ in smartrepay_migrations.MIGRATIONS]
    assert len(applied) == len(smartrepay_migrations.MIGRATIONS) >= 7
    assert applied == sorted(expected_versions), f"Applied migrations mismatch: {applied} vs {expected_versions}"

    masked_users = [
        (r["id"], r["pan_masked"], r["pan_verified"], r["work_verified"], r["verification_status"])
        for r in conn.execute("SELECT id, pan_masked, pan_verified, work_verified, verification_status FROM users ORDER BY id").fetchall()
    ]
    print("User verification backfill:", masked_users)

    # Verify partial unique index exists
    idx = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_one_active_loan_per_pan'"
    ).fetchone()
    assert idx is not None, "Missing idx_one_active_loan_per_pan"
    conn.close()


def test_pdf_extractor() -> None:
    # 1. Readable PDF salary slip
    pdf_ok = make_pdf_bytes(
        [
            "Zomato Partner Earnings Statement",
            "Worker Name: Ramesh Kumar",
            "Platform: Zomato",
            "Partner ID: ZOM-BLR-84920",
            "Earnings Period: 01-11-2026 to 30-11-2026",
            "Payout Reference: ZOM-NOV-2026-01",
            "Payout Date: 30-11-2026",
            "Gross Earnings: INR 24,500.00",
            "Total Deductions: INR 1,950.00",
            "Net Payout: INR 22,550.00",
        ]
    )
    safe_name = pdf_extractor.validate_pdf_bytes(pdf_ok, "november_slip.pdf")
    assert safe_name == "november_slip.pdf"
    res = pdf_extractor.extract_pdf_statement(pdf_ok)
    assert res["suggested_status"] == "PENDING_REVIEW", f"Unexpected status: {res}"
    assert res["is_scanned_or_unreadable"] is False
    assert res["fields"]["worker_name"] == "Ramesh Kumar"
    assert res["fields"]["platform"] == "Zomato"
    assert res["fields"]["gross_amount"] == 24500.0
    assert res["fields"]["deductions_amount"] == 1950.0
    assert res["fields"]["net_amount"] == 22550.0
    print("Readable PDF test OK -> status:", res["suggested_status"], "net:", res["fields"]["net_amount"])

    # 2. Scanned / blank PDF (no text) -> MANUAL_REVIEW_REQUIRED, never invented values
    pdf_blank = make_pdf_bytes([])
    res_blank = pdf_extractor.extract_pdf_statement(pdf_blank)
    assert res_blank["is_scanned_or_unreadable"] is True
    assert res_blank["suggested_status"] == "MANUAL_REVIEW_REQUIRED"
    assert res_blank["fields"]["gross_amount"] is None
    assert res_blank["fields"]["net_amount"] is None
    print("Unreadable/scanned PDF test OK -> status:", res_blank["suggested_status"])

    # 3. Invalid non-PDF & oversized checks
    for bad_name, bad_bytes in [
        ("slip.txt", b"hello"),
        ("fake.pdf", b"NOT A REAL PDF"),
        ("big.pdf", b"%PDF-" + b"0" * (5 * 1024 * 1024 + 10)),
    ]:
        try:
            pdf_extractor.validate_pdf_bytes(bad_bytes, bad_name)
            raise AssertionError(f"Expected validation failure for {bad_name}")
        except ValueError:
            pass
    print("PDF validation rejection tests OK")


def test_repayment_engine() -> None:
    rec = repayment_engine.calculate_repayment_recommendation(
        predicted_monthly_net_income=16000.0,
        requested_amount=10000.0,
        duration_months=3,
        existing_emi_burden=2000.0,
        monthly_fuel_cost=3500.0,
    )
    # 25% of 16,000 = 4,000/month cap. 10,000/3 = 3,333.33 <= 4,000 -> affordable!
    # Crucially, must NOT deduct fuel (3500) + EMI (2000) again from 16,000!
    assert rec["max_affordable_monthly_inr"] == 4000.0
    assert rec["recommended_monthly_repayment_inr"] == 3333.33
    assert rec["affordability_fit"] == "AFFORDABLE_WITHIN_CAPACITY"
    assert len(rec["schedule"]) == 3
    assert abs(sum(item["recommended_amount"] for item in rec["schedule"]) - 10000.0) < 0.05

    # Tight income scenario -> recommends extended duration + flexible lower option
    rec2 = repayment_engine.calculate_repayment_recommendation(
        predicted_monthly_net_income=8000.0,
        requested_amount=10000.0,
        duration_months=2,
        existing_emi_burden=1500.0,
        monthly_fuel_cost=2000.0,
    )
    # 25% of 8,000 = 2,000/month cap; 10,000 / 2,000 = 5 months recommended
    assert rec2["max_affordable_monthly_inr"] == 2000.0
    assert rec2["recommended_duration_months"] == 5
    assert rec2["affordability_fit"] == "EXTEND_DURATION_RECOMMENDED"
    assert len(rec2["schedule"]) == 5
    print("Repayment engine tests OK (no double-deduction verified)")


def test_security_utils() -> None:
    import os
    import secrets
    orig_enc = os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY")
    orig_hmac = os.environ.get("SMARTREPAY_PAN_HMAC_KEY")
    os.environ["SMARTREPAY_PAN_ENCRYPTION_KEY"] = secrets.token_hex(32)
    os.environ["SMARTREPAY_PAN_HMAC_KEY"] = secrets.token_hex(32)
    try:
        pan = "ABCDE1234F"
        masked = security_utils.mask_pan(pan)
        assert pan not in masked and masked == "******234F"
        h1 = security_utils.hash_pan(pan)
        h2 = security_utils.hash_pan("abcde1234f")
        assert h1 == h2 and len(h1) == 64
        enc1 = security_utils.encrypt_pan(pan)
        enc2 = security_utils.encrypt_pan(pan)
        assert enc1 != enc2 and security_utils.decrypt_pan(enc1) == pan
        sanitized = security_utils.sanitize_log_detail("Checked ABCDE1234F for 9876543210")
        assert "ABCDE1234F" not in sanitized and "9876543210" not in sanitized
        print("Security utils tests OK:", masked, sanitized)
    finally:
        if orig_enc is None:
            os.environ.pop("SMARTREPAY_PAN_ENCRYPTION_KEY", None)
        else:
            os.environ["SMARTREPAY_PAN_ENCRYPTION_KEY"] = orig_enc
        if orig_hmac is None:
            os.environ.pop("SMARTREPAY_PAN_HMAC_KEY", None)
        else:
            os.environ["SMARTREPAY_PAN_HMAC_KEY"] = orig_hmac


if __name__ == "__main__":
    test_migrations()
    test_pdf_extractor()
    test_repayment_engine()
    test_security_utils()
    print("ALL STEP 2 TESTS PASSED!")

