"""Additive demo services for SmartRepay earnings, verification and repayment.

All platform connector records generated here are synthetic classroom data.
No live platform, bank, NBFC or payment-provider connection is implied.
"""
from __future__ import annotations
import base64, csv, hashlib, io, json, os, re, sqlite3
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "smartrepay.db"
UPLOAD_DIR = BASE_DIR / "uploads" / "earnings"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_PLATFORMS = ("Zomato", "Swiggy", "Uber", "Ola", "Rapido", "Blinkit")


def connect():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def initialize():
    c = connect(); cur = c.cursor()
    # Keep all six agreed platforms enabled without altering historical registry rows.
    cur.execute("UPDATE platform_companies SET is_enabled=CASE WHEN company_name IN ('Zomato','Swiggy','Uber','Ola','Rapido','Blinkit') THEN 1 ELSE 0 END")
    # New workflow columns: application -> worker acceptance -> mandate -> demo disbursement.
    cols = {r[1] for r in cur.execute("PRAGMA table_info(loan_applications)")}
    migrations = {
        "loan_agreement_accepted": "INTEGER NOT NULL DEFAULT 0",
        "repayment_mode": "TEXT NOT NULL DEFAULT 'INCOME_LINKED'",
        "collection_rate_pct": "REAL NOT NULL DEFAULT 10",
        "max_collection_amount": "REAL NOT NULL DEFAULT 600",
        "interest_rate_apr": "REAL NOT NULL DEFAULT 0",
        "disbursed_at": "TEXT",
        "remaining_balance": "REAL"
    }
    for name, ddl in migrations.items():
        if name not in cols: cur.execute(f"ALTER TABLE loan_applications ADD COLUMN {name} {ddl}")

    cur.executescript("""
    CREATE TABLE IF NOT EXISTS consent_records (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
      consent_type TEXT NOT NULL, consent_version TEXT NOT NULL,
      consent_text TEXT NOT NULL, source_label TEXT NOT NULL,
      granted_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS platform_monthly_activity (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      platform TEXT NOT NULL, partner_id TEXT NOT NULL, activity_month TEXT NOT NULL,
      active_days INTEGER NOT NULL DEFAULT 0, completed_jobs INTEGER NOT NULL DEFAULT 0,
      net_earnings REAL NOT NULL DEFAULT 0, data_source TEXT NOT NULL DEFAULT 'SYNTHETIC_DEMO_CONNECTOR',
      UNIQUE(platform, partner_id, activity_month)
    );
    CREATE TABLE IF NOT EXISTS platform_payout_feed (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      platform TEXT NOT NULL, partner_id TEXT NOT NULL, payout_reference TEXT NOT NULL UNIQUE,
      payout_date TEXT NOT NULL, period_start TEXT NOT NULL, period_end TEXT NOT NULL,
      gross_amount REAL NOT NULL, deductions_amount REAL NOT NULL, net_amount REAL NOT NULL,
      source_status TEXT NOT NULL DEFAULT 'SYNTHETIC_DEMO_CONNECTOR', created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS earnings_statements (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
      platform TEXT NOT NULL, partner_id TEXT NOT NULL, file_name TEXT NOT NULL,
      file_path TEXT NOT NULL, file_sha256 TEXT NOT NULL, file_type TEXT NOT NULL,
      payout_reference TEXT, payout_date TEXT, period_start TEXT, period_end TEXT,
      gross_amount REAL, deductions_amount REAL, net_amount REAL,
      verification_status TEXT NOT NULL DEFAULT 'MANUAL_REVIEW',
      verification_reason TEXT, extracted_fields_json TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id), UNIQUE(user_id, file_sha256)
    );
    CREATE TABLE IF NOT EXISTS worker_payouts (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
      statement_id INTEGER, platform TEXT NOT NULL, partner_id TEXT NOT NULL,
      payout_reference TEXT NOT NULL, payout_date TEXT NOT NULL,
      period_start TEXT, period_end TEXT, gross_amount REAL NOT NULL,
      deductions_amount REAL NOT NULL, net_amount REAL NOT NULL,
      verification_status TEXT NOT NULL, data_source TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id), FOREIGN KEY(statement_id) REFERENCES earnings_statements(id),
      UNIQUE(platform, partner_id, payout_reference)
    );
    CREATE TABLE IF NOT EXISTS repayment_mandates (
      id INTEGER PRIMARY KEY AUTOINCREMENT, loan_application_id INTEGER NOT NULL UNIQUE,
      user_id INTEGER NOT NULL, mandate_type TEXT NOT NULL DEFAULT 'DEMO_UPI_AUTOPAY',
      bank_name TEXT, account_last4 TEXT, collection_rate_pct REAL NOT NULL,
      max_debit_per_cycle REAL NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING_WORKER_AUTHORIZATION',
      provider_reference TEXT, authorized_at TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id), FOREIGN KEY(user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS repayment_transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT, loan_application_id INTEGER NOT NULL,
      user_id INTEGER NOT NULL, payout_reference TEXT, cycle_date TEXT NOT NULL,
      payout_net_amount REAL NOT NULL DEFAULT 0, calculated_amount REAL NOT NULL DEFAULT 0,
      collected_amount REAL NOT NULL DEFAULT 0, status TEXT NOT NULL,
      transaction_reference TEXT, note TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(loan_application_id) REFERENCES loan_applications(id), FOREIGN KEY(user_id) REFERENCES users(id)
    );
    """)

    # Preserve existing NBFC institutions, officers, and loan assignments.
    # Only seed the default demo NBFC tenant when the institutions table is empty.
    lender_count = cur.execute("SELECT COUNT(*) FROM nbfc_institutions").fetchone()[0]
    if lender_count == 0:
        cur.execute(
            """INSERT INTO nbfc_institutions
               (company_name, rbi_license_no, authorized_domain, contact_email, status)
               VALUES (?, ?, ?, ?, ?)""",
            (
                "SmartRepay Demo Finance",
                "DEMO-ONLY-NOT-RBI-REGISTERED",
                "smartrepay.demo",
                "officer@smartrepay.demo",
                "DEMO_ONLY",
            ),
        )

    # Demo monthly activity records provide a transparent 4-month activity-history demonstration.
    registry = cur.execute("""SELECT c.company_name, r.partner_id, r.joined_on, r.working_days_30,
        r.completed_jobs, r.avg_monthly_earnings FROM platform_worker_registry r
        JOIN platform_companies c ON c.id=r.company_id
        WHERE c.company_name IN ('Zomato','Swiggy','Uber','Ola','Rapido','Blinkit')""").fetchall()
    today = date.today()
    for r in registry:
        joined = date.fromisoformat(r['joined_on'])
        for offset in range(6, 0, -1):
            month_date = (today.replace(day=1) - timedelta(days=1)).replace(day=1)
            # walk back offset-1 months from previous month
            y, m = month_date.year, month_date.month
            for _ in range(offset-1):
                m -= 1
                if m == 0: y -= 1; m = 12
            month_key = f"{y:04d}-{m:02d}"
            month_first = date(y,m,1)
            if month_first < joined.replace(day=1):
                continue
            active_days = max(1, min(int(r['working_days_30'] or 18), 26))
            # first month may be partial; still show activity, not tenure alone.
            if month_first.year == joined.year and month_first.month == joined.month:
                active_days = max(1, min(active_days, 18))
            jobs = max(1, int((r['completed_jobs'] or 100) / 6))
            earnings = round(float(r['avg_monthly_earnings'] or 10000) * (0.92 + ((offset % 3) * 0.04)), 2)
            cur.execute("""INSERT OR IGNORE INTO platform_monthly_activity
                (platform,partner_id,activity_month,active_days,completed_jobs,net_earnings)
                VALUES (?,?,?,?,?,?)""", (r['company_name'], r['partner_id'], month_key, active_days, jobs, earnings))

    # Synthetic, clearly labelled payout records for connector-comparison demonstrations.
    feed_count = cur.execute("SELECT COUNT(*) FROM platform_payout_feed").fetchone()[0]
    if feed_count == 0:
        for r in registry:
            for week in range(4, 0, -1):
                payout_day = today - timedelta(days=week*7)
                monthly = float(r['avg_monthly_earnings'] or 10000)
                net = round(monthly / 4 * (0.88 + ((week % 4) * 0.04)), 2)
                gross = round(net * 1.08, 2)
                deductions = round(gross-net, 2)
                ref = f"DEMO-{re.sub('[^A-Z0-9]','',r['partner_id'].upper())[-8:]}-{payout_day.strftime('%Y%m%d')}"
                cur.execute("""INSERT OR IGNORE INTO platform_payout_feed
                    (platform,partner_id,payout_reference,payout_date,period_start,period_end,gross_amount,deductions_amount,net_amount)
                    VALUES (?,?,?,?,?,?,?,?,?)""", (r['company_name'],r['partner_id'],ref,payout_day.isoformat(),
                    (payout_day-timedelta(days=6)).isoformat(),payout_day.isoformat(),gross,deductions,net))
    c.commit(); c.close()
    import smartrepay_migrations
    smartrepay_migrations.run_migrations(DB_PATH)


def parse_money(s: str | None):
    if s is None: return None
    clean = re.sub(r"[^0-9.\-]", "", str(s).replace(",", ""))
    try: return float(clean) if clean else None
    except ValueError: return None


def parse_statement(file_bytes: bytes, file_type: str, supplied: dict[str, Any]):
    fields = dict(supplied or {})
    extracted_text = ""
    if file_type == "csv":
        try:
            text = file_bytes.decode("utf-8-sig")
            rows = list(csv.DictReader(io.StringIO(text)))
            if rows:
                row = rows[0]
                for key in ("platform","partner_id","payout_reference","payout_date","period_start","period_end","gross_amount","deductions_amount","net_amount"):
                    if row.get(key) not in (None, ""): fields[key] = row[key]
        except Exception:
            pass
    elif file_type == "pdf":
        import pdf_extractor
        res = pdf_extractor.extract_pdf_statement(file_bytes, supplied)
        extracted_text = res.get("text_preview", "")
        for k, v in res.get("fields", {}).items():
            if v is not None:
                fields[k] = v
        fields["_pdf_meta"] = {
            "extraction_method": res.get("extraction_method"),
            "extracted_text_length": res.get("extracted_text_length"),
            "is_scanned_or_unreadable": res.get("is_scanned_or_unreadable"),
            "suggested_status": res.get("suggested_status"),
            "reason": res.get("reason"),
            "extracted_only": res.get("extracted_only"),
        }
    # Normalize monetary values, allowing UI-entered values to fill fields not extractable from a sample PDF.
    for key in ("gross_amount","deductions_amount","net_amount"):
        fields[key] = parse_money(fields.get(key))
    for key in ("platform","partner_id","payout_reference","payout_date","period_start","period_end"):
        if fields.get(key) is not None: fields[key] = str(fields[key]).strip()
    return fields, extracted_text


def normalize_date(value):
    if not value: return None
    s = str(value).strip()
    for fmt in ("%Y-%m-%d","%d-%m-%Y","%d/%m/%Y","%Y/%m/%d"):
        try: return datetime.strptime(s,fmt).date().isoformat()
        except ValueError: pass
    return None
