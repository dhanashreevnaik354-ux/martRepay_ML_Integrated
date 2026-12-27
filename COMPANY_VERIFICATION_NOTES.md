# SmartRepay company verification (local demo)

## What was added
- Five supported platforms: Zomato, Swiggy, Uber, Rapido and Blinkit.
- `platform_companies`: master list of enabled companies.
- `platform_worker_registry`: synthetic company/worker records used for exact company + Partner ID + PAN matching.
- `worker_verification_logs`: records successful and failed verification attempts.
- New `users` fields: `company_verified`, `verified_platform`, `verified_partner_id`, `company_verified_at`.
- Worker login creates a short-lived in-memory session token.
- `/api/verify-worker-company` checks the signed-in worker's selected company, Partner ID, PAN and active status.
- `/api/worker-profile` is used by the worker dashboard to confirm the session and company-verification status.
- A verified worker can enter the worker dashboard. A worker with under four months' tenure can still see the dashboard, but the API reports that they do not yet meet the loan-tenure rule.
- The worker dashboard no longer exposes the NBFC portal switcher. NBFC work remains separate.

## Run
1. Extract all project files into the same SmartRepay folder.
2. Run `start_demo.bat` (or run `python server.py` from the project folder).
3. Open `http://localhost:8000/login.html`.
4. Create a worker account with demo OTP `1234`, or use the seeded demo worker account.
5. Sign in, select one of the six companies, choose a loan purpose, and enter a matching Partner ID + PAN from `DEMO_COMPANY_RECORDS.txt`.
6. Only a matching active demo record passes company verification and unlocks `dashboard.html`.

## Important demo limitations
- Registry rows are fictional and are not live data from any platform company.
- The fixed OTP is for local demonstration only.
- Session tokens are held in server memory and are intended for this single-process local demo, not production deployment.
- Real deployment requires authorized platform data-sharing/API access or a separately implemented document verification process, real SMS OTP, secure persistent sessions, and appropriate privacy/security controls.
- The server also protects direct requests for `dashboard.html`: a valid login session and a successful active-company match are required. The NBFC role switcher was removed from the worker dashboard/login route; NBFC authentication remains a separate unfinished module.
- The four-month result is calculated from the registry joining date. It controls the worker dashboard's tenure status and loan-entry button. The full credit-assessment and loan-submission workflow is still a later development step; this update does not claim that loan applications are fully operational.
