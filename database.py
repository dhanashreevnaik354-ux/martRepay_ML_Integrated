import sqlite3
import hashlib
import os
import re
import secrets

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "smartrepay.db")
PBKDF2_ITERATIONS = 310_000
_LEGACY_SEED_SALT = "smartrepay_secure_salt_2026"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _verify_legacy_sha256_hash(password: str, stored_hash: str) -> bool:
    """Verify legacy SHA-256 hashes strictly for transparent login-time upgrade."""
    if not password or not stored_hash or not _SHA256_HEX_RE.fullmatch(stored_hash.lower()):
        return False
    legacy_digest = hashlib.sha256((password + _LEGACY_SEED_SALT).encode("utf-8")).hexdigest()
    return secrets.compare_digest(legacy_digest, stored_hash.lower())


def hash_password_secure(password: str) -> str:
    """Create a per-user salted PBKDF2-HMAC-SHA256 password hash (>= 310,000 iterations)."""
    if not password:
        raise ValueError("Password must not be empty.")
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest.hex()}"


def hash_password(password: str) -> str:
    """Create a salted PBKDF2-HMAC-SHA256 password hash (replaces legacy SHA-256 creation)."""
    return hash_password_secure(password)


def needs_password_rehash(stored_hash: str | None) -> bool:
    """Return True when a stored hash is missing, legacy SHA-256, or below current PBKDF2 strength."""
    if not stored_hash:
        return True
    if not stored_hash.startswith("pbkdf2_sha256$"):
        return True
    parts = stored_hash.split("$")
    if len(parts) == 4:
        try:
            return int(parts[1]) < PBKDF2_ITERATIONS
        except ValueError:
            return True
    if len(parts) == 3:
        return True
    return True


def verify_password(password: str, stored_hash: str | None) -> bool:
    """Verify PBKDF2-HMAC-SHA256 hashes and allow legacy SHA-256 verification for login upgrade."""
    if not password or not stored_hash:
        return False
    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$")
        try:
            if len(parts) == 4:
                _, iter_str, salt, expected = parts
                iterations = int(iter_str)
            elif len(parts) == 3:
                _, salt, expected = parts
                iterations = PBKDF2_ITERATIONS
            else:
                return False
            if iterations < 100_000 or not salt or not expected:
                return False
            actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations).hex()
            return secrets.compare_digest(actual, expected)
        except ValueError:
            return False
    return _verify_legacy_sha256_hash(password, stored_hash)

def init_database():
    print(f"Initializing SmartRepay Database at: {DB_PATH}")
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # 1. Users Table (Core Auth Table for Both Roles)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        role TEXT NOT NULL,                  -- 'GIG_WORKER' or 'NBFC_OFFICER'
        phone TEXT UNIQUE,                   -- Mobile for Gig Workers
        email TEXT UNIQUE,                   -- Corporate Email for NBFC Officers
        password_hash TEXT,                  -- Hashed password for Officers AND Workers
        full_name TEXT NOT NULL,
        pan_number TEXT,                     -- Government PAN (ABCDE1234F)
        partner_id TEXT,                     -- Platform Partner ID (ZOM-BLR-84920)
        primary_platform TEXT,               -- 'Zomato', 'Swiggy', 'Uber'
        is_verified INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """)

    # 2. Verified NBFC Institutions Registry Table (KYB Table)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS nbfc_institutions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        company_name TEXT NOT NULL,
        rbi_license_no TEXT UNIQUE NOT NULL,  -- Official RBI CoR Number
        authorized_domain TEXT UNIQUE NOT NULL, -- e.g., 'smartrepay.demo'
        contact_email TEXT,
        status TEXT DEFAULT 'ACTIVE_VERIFIED'
    );
    """)

    # 3. Gig Operational Telemetry Table (Alternative Credit Footprints)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS gig_telemetry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        platform TEXT NOT NULL,              -- Zomato, Swiggy, Uber
        partner_id TEXT UNIQUE NOT NULL,     -- Official Company Partner ID
        registered_pan TEXT NOT NULL,        -- Real PAN linked to delivery company
        rider_name TEXT NOT NULL,
        active_months INTEGER NOT NULL,      -- Platform Tenure (months)
        total_completed_trips INTEGER,       -- Total Deliveries / Trips
        customer_rating REAL NOT NULL,       -- e.g. 4.85 / 5.0
        avg_weekly_payout REAL NOT NULL,     -- Average Weekly Take-Home (INR)
        completion_rate REAL NOT NULL,       -- Order fulfillment % (e.g. 98.2%)
        salary_months_verified INTEGER DEFAULT 0,  -- Months of verified salary history
        FOREIGN KEY (user_id) REFERENCES users (id)
    );
    """)

    # 4. Loan Applications & Underwriting Submissions Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS loan_applications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        applicant_name TEXT NOT NULL,
        phone TEXT NOT NULL,
        platform TEXT NOT NULL,
        partner_id TEXT NOT NULL,
        pan_number TEXT NOT NULL,
        loan_reason TEXT NOT NULL,
        requested_amount REAL DEFAULT 5000.0,
        ai_credit_score INTEGER DEFAULT 740,
        risk_tier TEXT DEFAULT 'LOW_RISK',
        assigned_nbfc TEXT DEFAULT 'SmartRepay Demo Finance',
        nbfc_rbi_license TEXT DEFAULT '',
        nbfc_contact_email TEXT DEFAULT '',
        salary_months INTEGER DEFAULT 0,
        payout_slip_pdf TEXT DEFAULT 'Weekly_Payout_Summary.pdf',
        amount_repaid REAL DEFAULT 0.0,
        status TEXT DEFAULT 'PENDING_NBFC_REVIEW',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """)

    # Add company-verification and NBFC tenant columns to older/fresh DBs without deleting data.
    existing_user_columns = {row[1] for row in cursor.execute("PRAGMA table_info(users)").fetchall()}
    user_migrations = {
        "company_verified": "INTEGER NOT NULL DEFAULT 0",
        "verified_platform": "TEXT",
        "verified_partner_id": "TEXT",
        "company_verified_at": "TIMESTAMP",
        "nbfc_institution_id": "INTEGER REFERENCES nbfc_institutions(id)"
    }
    for column_name, column_type in user_migrations.items():
        if column_name not in existing_user_columns:
            cursor.execute(f"ALTER TABLE users ADD COLUMN {column_name} {column_type}")

    # Store verified gig-work tenure and NBFC institution ownership on loan applications.
    existing_loan_columns = {row[1] for row in cursor.execute("PRAGMA table_info(loan_applications)").fetchall()}
    if "work_months" not in existing_loan_columns:
        cursor.execute("ALTER TABLE loan_applications ADD COLUMN work_months INTEGER NOT NULL DEFAULT 0")
    if "nbfc_institution_id" not in existing_loan_columns:
        cursor.execute("ALTER TABLE loan_applications ADD COLUMN nbfc_institution_id INTEGER REFERENCES nbfc_institutions(id)")

    # Supported gig-work platforms. These are SmartRepay's demo registry labels,
    # not live integrations with the companies' private systems.
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS platform_companies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        company_key TEXT NOT NULL UNIQUE,
        company_name TEXT NOT NULL UNIQUE,
        is_enabled INTEGER NOT NULL DEFAULT 1
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS platform_worker_registry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        company_id INTEGER NOT NULL,
        partner_id TEXT NOT NULL,
        pan_number TEXT NOT NULL,
        worker_name TEXT NOT NULL,
        joined_on DATE NOT NULL,
        employment_status TEXT NOT NULL DEFAULT 'ACTIVE',
        total_earnings REAL NOT NULL DEFAULT 0,
        avg_monthly_earnings REAL NOT NULL DEFAULT 0,
        working_days_30 INTEGER NOT NULL DEFAULT 0,
        active_hours_30 REAL NOT NULL DEFAULT 0,
        completed_jobs INTEGER NOT NULL DEFAULT 0,
        average_rating REAL NOT NULL DEFAULT 0,
        data_source TEXT NOT NULL DEFAULT 'SYNTHETIC_DEMO',
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(company_id, partner_id),
        FOREIGN KEY (company_id) REFERENCES platform_companies(id)
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS worker_verification_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        company_name TEXT NOT NULL,
        partner_id TEXT NOT NULL,
        result TEXT NOT NULL,
        reason TEXT,
        checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )
    """)

    company_rows = [
        ("zomato", "Zomato"),
        ("swiggy", "Swiggy"),
        ("uber", "Uber"),
        ("ola", "Ola"),
        ("rapido", "Rapido"),
        ("blinkit", "Blinkit"),
    ]
    cursor.executemany(
        "INSERT OR IGNORE INTO platform_companies (company_key, company_name) VALUES (?, ?)",
        company_rows
    )

    # All entries below are fictional records created only for local testing.
    # The first three preserve the IDs already used by the older SmartRepay demo.
    demo_workers = [
        ("Zomato", "ZOM-BLR-84920", "ABCDE1234F", "Ramesh Kumar", "2026-04-03", "ACTIVE", 126000, 18000, 24, 156, 1142, 4.85),
        ("Zomato", "ZOM-DEMO-1002", "QWERT1234Y", "Demo Zomato Worker", "2026-08-15", "ACTIVE", 18000, 9000, 18, 92, 180, 4.70),
        ("Swiggy", "SWG-BLR-10293", "CMNPR9182S", "Priya Sharma", "2026-06-03", "ACTIVE", 95000, 19000, 25, 162, 890, 4.90),
        ("Swiggy", "SWG-DEMO-2002", "ASDFG2345H", "Demo Swiggy Worker", "2026-08-15", "ACTIVE", 17000, 8500, 17, 88, 165, 4.65),
        ("Uber", "UB-BLR-66291", "BKLPQ5678R", "Suresh Gowda", "2026-03-03", "ACTIVE", 144000, 18000, 26, 188, 1420, 4.80),
        ("Uber", "UBR-DEMO-3002", "ZXCVB3456J", "Demo Uber Driver", "2026-08-15", "ACTIVE", 16000, 8000, 16, 84, 150, 4.60),
        ("Rapido", "RAP-DEMO-5001", "LKJHG5678M", "Demo Rapido Captain", "2025-12-03", "ACTIVE", 165000, 15000, 24, 170, 2100, 4.82),
        ("Rapido", "RAP-DEMO-5002", "VBNMQ6789P", "New Rapido Captain", "2026-08-15", "ACTIVE", 14000, 7000, 14, 72, 120, 4.50),
        ("Blinkit", "BLK-DEMO-6001", "MNBVC6789N", "Demo Blinkit Partner", "2025-12-03", "ACTIVE", 174000, 15800, 26, 180, 2350, 4.88),
        ("Blinkit", "BLK-DEMO-6002", "RTYUI7890K", "New Blinkit Partner", "2026-08-15", "ACTIVE", 15500, 7750, 15, 80, 145, 4.62),
    ]
    for row in demo_workers:
        company_name, partner_id, pan_number, worker_name, joined_on, status, total, monthly, days, hours, jobs, rating = row
        cursor.execute("SELECT id FROM platform_companies WHERE company_name = ?", (company_name,))
        company = cursor.fetchone()
        # Never store plaintext PAN at rest on fresh DB init: encrypt when keys exist, else store masked only.
        stored_pan = pan_number
        try:
            import security_utils
            security_utils.verify_pan_keys_configured()
            stored_pan = security_utils.mask_pan(pan_number) or "**********"
            enc_pan = security_utils.encrypt_pan(pan_number)
            hsh_pan = security_utils.hash_pan(pan_number)
            for cdef in (("pan_encrypted", "TEXT"), ("pan_masked", "TEXT"), ("pan_hash", "TEXT")):
                cols = {r[1] for r in cursor.execute("PRAGMA table_info(platform_worker_registry)").fetchall()}
                if cdef[0] not in cols:
                    cursor.execute(f"ALTER TABLE platform_worker_registry ADD COLUMN {cdef[0]} {cdef[1]}")
            cursor.execute("""
                INSERT OR IGNORE INTO platform_worker_registry
                (company_id, partner_id, pan_number, pan_encrypted, pan_masked, pan_hash,
                 worker_name, joined_on, employment_status,
                 total_earnings, avg_monthly_earnings, working_days_30, active_hours_30,
                 completed_jobs, average_rating, data_source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SYNTHETIC_DEMO')
            """, (company[0], partner_id, stored_pan, enc_pan, stored_pan, hsh_pan,
                  worker_name, joined_on, status, total, monthly, days, hours, jobs, rating))
            continue
        except Exception:
            stored_pan = f"******{pan_number[-4:]}"
        cursor.execute("""
            INSERT OR IGNORE INTO platform_worker_registry
            (company_id, partner_id, pan_number, worker_name, joined_on, employment_status,
             total_earnings, avg_monthly_earnings, working_days_30, active_hours_30,
             completed_jobs, average_rating, data_source)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SYNTHETIC_DEMO')
        """, (company[0], partner_id, stored_pan, worker_name, joined_on, status,
              total, monthly, days, hours, jobs, rating))

    # Seed demo records only when the database is empty. Never erase real/demo
    # registrations when the launcher is run again.
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] > 0:
        conn.commit()
        conn.close()
        print("Existing SmartRepay data found; keeping it unchanged.")
        return

    # ==========================================
    # SEED 1: One fictional classroom NBFC tenant
    # ==========================================
    cursor.execute("""
    INSERT INTO nbfc_institutions (company_name, rbi_license_no, authorized_domain, contact_email)
    VALUES ('SmartRepay Demo Finance', 'DEMO-ONLY-NOT-RBI-REGISTERED', 'smartrepay.demo', 'officer@smartrepay.demo');
    """)
    demo_nbfc_id = cursor.lastrowid

    # ==========================================
    # SEED 2: NBFC Credit Officer User (no default password embedded)
    # Use SMARTREPAY_BOOTSTRAP_OFFICER_PASSWORD or provision_nbfc_officer.py to set credentials.
    # ==========================================
    bootstrap_officer_pw = os.getenv("SMARTREPAY_BOOTSTRAP_OFFICER_PASSWORD", "").strip()
    officer_hash = hash_password_secure(bootstrap_officer_pw) if bootstrap_officer_pw else None
    cursor.execute("""
    INSERT INTO users (role, email, password_hash, full_name, is_verified, nbfc_institution_id)
    VALUES 
    ('NBFC_OFFICER', 'officer@smartrepay.demo', ?, 'Demo Credit Officer', 1, ?);
    """, (officer_hash, demo_nbfc_id))

    # ==========================================
    # SEED 3: Sample Gig Workers (no default/shared passwords embedded)
    # ==========================================
    bootstrap_worker_pw = os.getenv("SMARTREPAY_BOOTSTRAP_WORKER_PASSWORD", "").strip()

    # Worker A: Ramesh Kumar (Zomato Delivery Rider) - no plaintext PAN seeded at rest
    cursor.execute("""
    INSERT INTO users (role, phone, password_hash, full_name, pan_number, partner_id, primary_platform, is_verified)
    VALUES ('GIG_WORKER', '9876543210', ?, 'Ramesh Kumar', NULL, 'ZOM-BLR-84920', 'Zomato', 1);
    """, (hash_password_secure(bootstrap_worker_pw) if bootstrap_worker_pw else None,))
    ramesh_id = cursor.lastrowid

    cursor.execute("""
    INSERT INTO gig_telemetry (user_id, platform, partner_id, registered_pan, rider_name, active_months, total_completed_trips, customer_rating, avg_weekly_payout, completion_rate, salary_months_verified)
    VALUES (?, 'Zomato', 'ZOM-BLR-84920', '******234F', 'Ramesh Kumar', 7, 1142, 4.85, 4250.00, 98.2, 7);
    """, (ramesh_id,))

    # Worker B: Suresh Gowda (Uber Auto / Cab Driver)
    cursor.execute("""
    INSERT INTO users (role, phone, password_hash, full_name, pan_number, partner_id, primary_platform, is_verified)
    VALUES ('GIG_WORKER', '9123456780', ?, 'Suresh Gowda', NULL, 'UB-BLR-66291', 'Uber', 1);
    """, (hash_password_secure(bootstrap_worker_pw) if bootstrap_worker_pw else None,))
    suresh_id = cursor.lastrowid

    cursor.execute("""
    INSERT INTO gig_telemetry (user_id, platform, partner_id, registered_pan, rider_name, active_months, total_completed_trips, customer_rating, avg_weekly_payout, completion_rate, salary_months_verified)
    VALUES (?, 'Uber', 'UB-BLR-66291', '******678R', 'Suresh Gowda', 8, 1420, 4.80, 4800.00, 97.5, 8);
    """, (suresh_id,))

    # Worker C: Priya Sharma (Swiggy Delivery Executive)
    cursor.execute("""
    INSERT INTO users (role, phone, password_hash, full_name, pan_number, partner_id, primary_platform, is_verified)
    VALUES ('GIG_WORKER', '9988776655', ?, 'Priya Sharma', NULL, 'SWG-BLR-10293', 'Swiggy', 1);
    """, (hash_password_secure(bootstrap_worker_pw) if bootstrap_worker_pw else None,))
    priya_id = cursor.lastrowid

    cursor.execute("""
    INSERT INTO gig_telemetry (user_id, platform, partner_id, registered_pan, rider_name, active_months, total_completed_trips, customer_rating, avg_weekly_payout, completion_rate, salary_months_verified)
    VALUES (?, 'Swiggy', 'SWG-BLR-10293', '******182S', 'Priya Sharma', 5, 890, 4.90, 3800.00, 99.1, 5);
    """, (priya_id,))

    # ==========================================
    # SEED 4: Initial Loan Applications for NBFC (masked PAN only)
    # ==========================================
    cursor.execute("""
    INSERT INTO loan_applications (applicant_name, phone, platform, partner_id, pan_number, loan_reason, requested_amount, ai_credit_score, risk_tier, nbfc_institution_id, assigned_nbfc, nbfc_rbi_license, nbfc_contact_email, salary_months, amount_repaid, status)
    VALUES 
    ('Ramesh Kumar', '9876543210', 'Zomato', 'ZOM-BLR-84920', '******234F', 'Two-Wheeler Servicing & Engine Repair', 5000.0, 740, 'LOW_RISK', ?, 'SmartRepay Demo Finance', 'DEMO-ONLY-NOT-RBI-REGISTERED', 'officer@smartrepay.demo', 7, 1850.0, 'APPROVED'),
    ('Ramesh Kumar', '9876543210', 'Zomato', 'ZOM-BLR-84920', '******234F', 'Work Smartphone Screen / Replacement', 3500.0, 695, 'LOW_RISK', ?, 'SmartRepay Demo Finance', 'DEMO-ONLY-NOT-RBI-REGISTERED', 'officer@smartrepay.demo', 6, 3500.0, 'CLOSED'),
    ('Suresh Gowda', '9123456780', 'Uber', 'UB-BLR-66291', '******678R', 'Vehicle Commercial Permit & Insurance', 8500.0, 715, 'LOW_RISK', ?, 'SmartRepay Demo Finance', 'DEMO-ONLY-NOT-RBI-REGISTERED', 'officer@smartrepay.demo', 8, 0.0, 'PENDING_NBFC_REVIEW'),
    ('Priya Sharma', '9988776655', 'Swiggy', 'SWG-BLR-10293', '******182S', 'Work Smartphone Screen / Replacement', 4000.0, 780, 'VERY_LOW_RISK', ?, 'SmartRepay Demo Finance', 'DEMO-ONLY-NOT-RBI-REGISTERED', 'officer@smartrepay.demo', 5, 4000.0, 'CLOSED');
    """, (demo_nbfc_id, demo_nbfc_id, demo_nbfc_id, demo_nbfc_id))

    conn.commit()
    conn.close()
    print("Database initialization complete! Tables and Seed Records created successfully.")

if __name__ == "__main__":
    init_database()
