SMARTREPAY — CONSOLIDATED PRESENTATION PROTOTYPE
================================================

WHAT THIS VERSION INCLUDES
--------------------------
- Worker registration/login and separate demo NBFC officer login.
- Five worker platforms: Zomato, Swiggy, Uber, Rapido and Blinkit. Ola is excluded.
- Four-month active-work check using clearly labelled synthetic monthly activity.
- Aubergine, jade and warm-ivory visual theme on worker and NBFC dashboards.
- Worker earnings area: PDF/CSV upload, parsed payout fields, duplicate-file detection,
  payout ledger, weekly/monthly/irregular records and expected next payout estimate
  based on observed payout intervals.
- Statement reconciliation against a local synthetic platform payout feed.
- Three distinct outcomes: MATCHED_DEMO_SOURCE, MANUAL_REVIEW and MISMATCH.
- Random Forest monthly net-income estimation using the included trained model.
- NBFC overview with application counts, statement checks, outstanding demo balances,
  filters/search and full worker application profile.
- Officer approval/rejection, worker notifications, agreement acceptance, masked
  bank-detail capture, simulated mandate, demo disbursement and repayment ledger.
- Income-linked collection simulation (percentage of matched net payout, capped amount).
- A no-payout cycle records ₹0 collection; the outstanding balance remains.
- Consent audit records for platform demo verification, statement processing and
  simulated repayment mandate authorization.

IMPORTANT LIMITATIONS
---------------------
- No live Zomato, Swiggy, Uber, Rapido or Blinkit API is connected. The connector feed
  is synthetic classroom data. A PDF parser alone cannot prove genuineness; only a
  match to an authorized authoritative source can establish source verification.
- The ML model estimates monthly net income. It does NOT predict default, verify a PDF,
  or guarantee the next payout. The expected date uses observed demo payout intervals.
- The NBFC is a fictional single-tenant demo named SmartRepay Demo Finance. It is not
  a regulated institution or a claimed partnership.
- Agreement, mandate, disbursement and repayment are simulated. No funds move and no
  bank account is debited. Never enter bank passwords, UPI PINs or OTPs.

UPDATE YOUR EXISTING PROJECT WITHOUT LOSING DATA
------------------------------------------------
1. BACK UP your current project folder.
2. Extract this patch ZIP into your current project root and allow code files to replace.
3. KEEP your existing smartrepay.db and .venv folders; this patch ZIP does not include them.
4. In your current active Python 3.14 virtual environment, install the PDF parser if needed:
     python -m pip install pypdf==5.9.0
   Your already-installed ML packages (Pandas 2.3.3, NumPy 2.3.5, scikit-learn 1.8.0,
   joblib 1.5.3) are compatible with this project.
5. Start: python server.py
6. Open http://localhost:8000/index.html

The server applies additive database migrations and retains existing workers and loans.
For a fresh test database, keep a separate backup and use the supplied demo records.
