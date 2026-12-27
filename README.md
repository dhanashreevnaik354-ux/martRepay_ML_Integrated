# SmartRepay — Alternative Credit Assessment & Income-Based Flexible Repayment Framework

MCA Major Project by **Dhanashree Naik (USN: 1DT25MC014)**, Dept. of MCA, DSATM, Bangalore.

## Key Capabilities

1. **Worker Authentication & Single Registration**
   - Registration (`login.html` → Create Account): collects mobile number, password, gig platform (`Zomato`, `Swiggy`, `Uber`, `Ola`, `Rapido`, `Blinkit`), and platform worker ID (no loan purpose asked during registration).
   - Returning Login: mobile number and password only; automatically loads saved platform and worker ID.
   - Show/hide password toggles, PBKDF2-SHA256 salted password hashing, OTP-assisted password recovery (demo mode), rate limiting, CSRF protection, and secure `HttpOnly` sessions.

2. **Worker Verification Center**
   - Pre-populates saved platform and worker ID.
   - Separate status checks for demonstration OTP, PAN (always masked as `AB*****34F` in UI/API/logs), Platform Worker ID match against local synthetic registry, 4-month completed tenure eligibility, and income verification.

3. **Salary Slip / Earnings PDF Upload (`pdf_extractor.py`)**
   - Accepts PDF documents only (max 5 MB, `%PDF-` header & PyMuPDF structure check).
   - Stored with server-generated filenames inside `uploads/earnings/` (blocked from public URLs; accessed only via authenticated, authorized endpoints).
   - Uses **PyMuPDF (`fitz`)** to extract worker name, platform, earnings period, gross earnings, deductions, and net payout.
   - Scanned/unreadable PDFs route automatically to `MANUAL_REVIEW_REQUIRED`; readable PDFs submit as `PENDING_REVIEW` (never auto-verified).

4. **Supervised Machine Learning (`ml/`) + Preserved Rule-Based Score**
   - **Random Forest Regressor** (`ml/train_model.py`, `ml/predict_income.py`) trained on `india_gig_economy_platform_workers_v2.csv` (50,000 rows; 2023–2025 train / 2026 holdout test) to predict `monthly_net_income_inr`.
   - **Rule-Based Alternative Credit Score (300–900)** is preserved separately using tenure, monthly earnings, completed jobs, and rating.
   - ML never predicts loan defaults, authenticates PDFs, or auto-approves loans.

5. **Flexible Income-Based Repayment (`repayment_engine.py`)**
   - Uses ML-predicted monthly net income (which already accounts for fuel, existing EMI, and platform deductions — avoiding double deduction) to compute affordable monthly/weekly repayments, flexible lower options, and proposed schedules starting next payout/salary cycle.
   - Zero-payout cycles record ₹0 collection without penalties.

6. **Single-NBFC Operations Portal & Full Application Dossier**
   - Single fictional demo NBFC: **SmartRepay Demo Finance** (`smartrepay.demo`; officer accounts provisioned via `provision_nbfc_officer.py`).
   - Functional 15-item sidebar, search/filter/sort/pagination, Chart.js analytics from live SQLite aggregates, persistent & real-time SSE notifications (`/api/nbfc/notifications/stream`), and a 7-tab Worker Application Details page (`nbfc_application.html`) with inline PDF preview/zoom/download and Approve/Reject/Request Info controls.

---

## Project Structure

```text
SmartRepay_ML_Integrated/
├── ml/
│   ├── __init__.py
│   ├── train_model.py          # Random Forest training & evaluation script
│   ├── predict_income.py       # Strict-schema inference & missing-model handling
│   ├── income_model.joblib     # Trained preprocessing + RandomForest pipeline
│   ├── model_metrics.json      # Holdout evaluation & baseline comparison metrics
│   └── test_ml.py              # ML unit/smoke tests
├── uploads/earnings/           # Protected PDF storage (non-public)
├── .py_deps/                   # Local PyMuPDF (fitz) dependency directory
├── database.py                 # Core SQLite schema & legacy/demo seed helpers
├── smartrepay_migrations.py    # Versioned, additive, transactional migrations
├── smartrepay_extensions.py    # Platform/repayment initialization & helpers
├── security_utils.py           # PAN masking/hashing, phone masking, audit logs
├── pdf_extractor.py            # PyMuPDF PDF validation & text extraction
├── repayment_engine.py         # Flexible income-based repayment calculator
├── server.py                   # Threaded HTTP server & REST/SSE APIs
├── index.html                  # Landing page
├── login.html                  # Worker sign in, registration & password reset
├── dashboard.html              # Responsive worker dashboard
├── nbfc_login.html             # NBFC officer login
├── nbfc_dashboard.html         # Responsive NBFC operations dashboard
├── nbfc_application.html       # 7-tab worker application dossier & PDF viewer
├── start_demo.bat              # Windows startup launcher
└── smartrepay.db               # Preserved SQLite database
```

---

## Setup, Training & Startup Commands (Windows)

### 1. Python Dependencies
Required packages: `pandas`, `numpy`, `scikit-learn`, `joblib`, `pymupdf` (`fitz`).

```powershell
# Using Anaconda Python (or your active Python environment with scikit-learn/pandas):
& "C:\Users\Dhanashree Naik\anaconda3\python.exe" -m pip install --target ".\.py_deps" pymupdf==1.25.5
```

### 2. Train the Random Forest Model
```powershell
& "C:\Users\Dhanashree Naik\anaconda3\python.exe" ml\train_model.py --data "D:\SmartRepay_Data\india-gig-and-platform-economy-worker-20232026.zip" --output-dir ml
```

**Observed 2026 Holdout Evaluation (`smartrepay-rf-income-2026.2`):**
- Training rows (2023–2025): `39,006` | Unseen test rows (2026): `10,994`
- Random Forest: **MAE = ₹206.13** | **RMSE = ₹325.99** | **R² = 0.99856**
- Baseline (`gross - fuel - EMI`): MAE = ₹1,119.63 | RMSE = ₹1,313.02 | R² = 0.97667
- Baseline (`mean`): MAE = ₹6,807.13 | RMSE = ₹8,596.24 | R² = -0.00006

### 3. Configure and Back Up PAN Encryption & HMAC Keys (Required Before PAN Operations)
SmartRepay uses **AES-256-GCM** for PAN encryption at rest and a separate **keyed HMAC-SHA256** secret for PAN lookup/deduplication (`security_utils.py`). Keys are **never hardcoded** and must be provided outside source control:

```powershell
# Generate two separate 256-bit (32-byte) random hex keys (do NOT reuse the same value):
& "C:\Users\Dhanashree Naik\anaconda3\python.exe" -c "import secrets; print('ENC=', secrets.token_hex(32)); print('HMAC=', secrets.token_hex(32))"

# Option A: Environment variables in the current shell / service manager
$env:SMARTREPAY_PAN_ENCRYPTION_KEY = "<64-char hex or 32-byte base64>"
$env:SMARTREPAY_PAN_HMAC_KEY       = "<distinct 64-char hex or 32+ byte base64>"

# Option B: External restricted key files outside the repository directory
# $env:SMARTREPAY_PAN_ENCRYPTION_KEY_FILE = "C:\secure\smartrepay\pan_enc.key"
# $env:SMARTREPAY_PAN_HMAC_KEY_FILE       = "C:\secure\smartrepay\pan_hmac.key"
```

To encrypt existing plaintext PAN records after configuring & backing up your keys (and taking a DB backup):
```powershell
& "C:\Users\Dhanashree Naik\anaconda3\python.exe" smartrepay_migrations.py --migrate-pan
```
**Key backup rules:** Back up `SMARTREPAY_PAN_ENCRYPTION_KEY` and `SMARTREPAY_PAN_HMAC_KEY` in an offline encrypted vault / OS secret store separate from `smartrepay.db` and DB backups. Never commit `.key` or `.env` files to Git or place them under the project web directory. Losing the encryption key makes encrypted PANs unrecoverable; rotating `SMARTREPAY_PAN_HMAC_KEY` requires re-running `migrate_pan_encryption` with the active encryption key.

### 4. Run the Application
```powershell
& "C:\Users\Dhanashree Naik\anaconda3\python.exe" server.py
```
Or double-click `start_demo.bat`, then open:
- Landing Page: `http://localhost:8000/index.html`
- Worker Portal: `http://localhost:8000/login.html` (sign in with registered mobile & password, or activate an account)
- NBFC Portal: `http://localhost:8000/nbfc_login.html` (sign in with provisioned institution officer credentials)

---

## Automated Test Suites
- `ml\test_ml.py` — ML inference across all 6 platforms + missing-model guard
- `test_step2.py` — DB migrations, PyMuPDF extraction, repayment engine, PAN privacy
- `test_step3_api.py` — End-to-end API, security, SSE/notifications, and loan workflow tests (isolated DB copy)
- `test_step4_e2e.py` — Read-only live DB verification & HTML/frontend serving checks

---

## Known Academic Prototype Limitations
- Platform registry records, OTP delivery (local test-only sink in dev; fail-closed in production without a configured provider), and repayment mandates/collections are simulated for academic demonstration; no live Zomato/Swiggy/Uber/Ola/Rapido/Blinkit APIs, UIDAI/PAN APIs, or bank auto-debit gateways are connected.
- The ML model is trained on a cross-sectional Kaggle gig-worker dataset and predicts monthly net income only; it does not predict default risk or verify PDF authenticity.
- `SmartRepay Demo Finance` is a fictional single-tenant classroom NBFC.

