"""Master Test Runner & Formal Test Report Generator for SmartRepay.

Discovers and executes all `test_*.py` suites in isolated subprocesses with
`SMARTREPAY_DISABLE_BG_SIM=1` so the background synthetic simulator never
interferes with tests, and writes `TEST_CASES.md` and `TEST_CASES.csv`.
"""

from __future__ import annotations

import csv
from datetime import datetime
import os
from pathlib import Path
import subprocess
import sys
import time

BASE_DIR = Path(__file__).resolve().parent

SUITE_METADATA: dict[str, dict[str, str]] = {
    "test_three_algos_and_docs.py": {
        "module": "Algorithms 1-3 & Docs",
        "scenario": "Rule-based credit scoring, ML income estimator, adaptive repayment, and document review",
        "preconditions": "Isolated test DB with seeded worker and loan data",
        "input": "Worker profile, platform metrics, and earnings statement",
        "expected": "All three algorithms compute deterministic scores/estimates and pass assertions",
    },
    "test_step2.py": {
        "module": "Core Eligibility & Scoring",
        "scenario": "Step 2 credit scoring and loan application validation",
        "preconditions": "Isolated test environment",
        "input": "Sample worker loan applications",
        "expected": "Valid applications score and save correctly",
    },
    "test_step3_api.py": {
        "module": "Worker & NBFC APIs",
        "scenario": "Step 3 HTTP API endpoints for worker and NBFC operations",
        "preconditions": "Local test HTTP server with isolated DB",
        "input": "Authenticated REST API requests",
        "expected": "Expected HTTP status codes and JSON payloads returned",
    },
    "test_step4_e2e.py": {
        "module": "End-to-End Loan Flow",
        "scenario": "Full application, approval, and repayment end-to-end flow",
        "preconditions": "Local test HTTP server with isolated DB",
        "input": "Worker application + NBFC approval + repayment simulation",
        "expected": "End-to-end workflow completes without errors",
    },
    "test_step5_adaptive.py": {
        "module": "Algorithm 3 Adaptive Repayment",
        "scenario": "Dynamic earnings triggers, affordability guardrail, and schedule versioning",
        "preconditions": "Isolated test DB with approved loan",
        "input": "Low/zero/high earnings events",
        "expected": "Repayment adjusts proportionally or defers on hardship without erasing principal",
    },
    "test_min_tenure_4_months.py": {
        "module": "4-Month Gig-Work Eligibility",
        "scenario": "Enforce minimum 4-month gig-work tenure rule",
        "preconditions": "Isolated test DB",
        "input": "Workers with <4 months vs >=4 months tenure",
        "expected": "Workers under 4 months are blocked; >=4 months eligible",
    },
    "test_progressive_limit_and_agreement.py": {
        "module": "Progressive Limits & Digital Agreement",
        "scenario": "Tiered limits (₹2k/₹4k/₹5k) and explicit Digital Loan Agreement acceptance",
        "preconditions": "Isolated test DB",
        "input": "First-time vs repeat borrower and agreement acceptance",
        "expected": "Limits enforced and agreement acceptance recorded before disbursement",
    },
    "test_bank_verification.py": {
        "module": "Bank Account Verification",
        "scenario": "Encrypted payout bank account storage, IFSC validation, and disbursement gate",
        "preconditions": "Isolated test DB and SMARTREPAY_PAN_KEY",
        "input": "Bank account details, IFSC, and verification actions",
        "expected": "Account encrypted/masked; disbursement blocked until VERIFIED",
    },
    "test_upi_autopay_sandbox.py": {
        "module": "PayU UPI Autopay Sandbox",
        "scenario": "PayU Sandbox mandate registration, 48h PDN, and debit/settlement state machine",
        "preconditions": "Isolated test DB",
        "input": "Mandate initiation, PDN staging, and webhook/callback payloads",
        "expected": "Mandate sequence, 48h rule, and settlement reconciliation enforced",
    },
    "test_local_payment_simulator.py": {
        "module": "Local Payment Simulator",
        "scenario": "Simulated UPI Autopay mandate, PDN, debit outcomes, and SIM-UTR settlement",
        "preconditions": "Isolated test DB",
        "input": "Simulated CAPTURED, FAILED, and PENDING outcomes",
        "expected": "Only CAPTURED updates demo balance; FAILED/PENDING leave balance untouched",
    },
    "test_synthetic_live_earnings.py": {
        "module": "Synthetic Live Earnings & 7-Day Cycles",
        "scenario": "Event-driven synthetic rides/deliveries, 7-day cycle history, and Worker/NBFC sync",
        "preconditions": "Isolated test DB with CSV dataset",
        "input": "Simulation ticks and cycle progression",
        "expected": "Worker & NBFC dashboards match; payouts do not double-count",
    },
    "test_autonomous_upgrades.py": {
        "module": "Autonomous Upgrades 1-5",
        "scenario": "Auto-collection 48h PDN/idempotency, Risk Co-Pilot, 5 PDFs, Regional i18n, Chart sync",
        "preconditions": "Isolated test DB with auto-collection disabled by default",
        "input": "Completed 7-day cycle, hardship events, PDF generation, chart/language queries",
        "expected": "All safety checks, alerts, PDFs, language persistence, and chart parity pass",
    },
    "test_c2_otp.py": {
        "module": "Authentication & OTP (C2)",
        "scenario": "OTP generation, expiry, and verification security",
        "preconditions": "Isolated test DB",
        "input": "Valid, invalid, and expired OTPs",
        "expected": "Only valid unexpired OTPs succeed",
    },
    "test_c3_passwords.py": {
        "module": "Password Hashing (C3)",
        "scenario": "PBKDF2/secure password hashing and legacy hash migration",
        "preconditions": "None",
        "input": "Plaintext passwords and legacy SHA-256 hashes",
        "expected": "Secure hashes verify and legacy hashes upgrade cleanly",
    },
    "test_c4_pan.py": {
        "module": "PAN Encryption & Masking (C4)",
        "scenario": "AES-256-GCM PAN encryption, HMAC hashing, and masking",
        "preconditions": "SMARTREPAY_PAN_KEY configured",
        "input": "Valid and invalid PAN strings",
        "expected": "PANs encrypt/decrypt accurately and mask in UI/logs",
    },
    "test_c5_stage2_auth.py": {
        "module": "Session Auth & CSRF (C5 Stage 2)",
        "scenario": "Cookie/token authentication and CSRF protection",
        "preconditions": "Isolated test server",
        "input": "Authenticated vs unauthenticated and missing-CSRF requests",
        "expected": "Unauthorized or CSRF-invalid requests are rejected",
    },
    "test_c5_stage3_isolation.py": {
        "module": "NBFC Tenant Isolation (C5 Stage 3)",
        "scenario": "Cross-tenant NBFC data access prevention",
        "preconditions": "Isolated test server with two NBFC institutions",
        "input": "NBFC A officer requesting NBFC B worker/loan data",
        "expected": "Cross-tenant access denied with 403/404",
    },
}


def discover_test_files() -> list[Path]:
    files = sorted(p for p in BASE_DIR.glob("test_*.py") if p.name != "test_helpers.py")
    ml_test = BASE_DIR / "ml" / "test_ml.py"
    if ml_test.is_file():
        files.append(ml_test)
    return files


def run_suite(test_file: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["SMARTREPAY_DISABLE_BG_SIM"] = "1"
    env.setdefault("SMARTREPAY_PAN_KEY", "test-pan-key-for-isolated-unit-tests-32b!")
    t0 = time.time()
    proc = subprocess.run(
        [sys.executable, str(test_file)],
        cwd=str(BASE_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    elapsed = time.time() - t0
    out_combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if "SKIPPED" in out_combined.upper() and proc.returncode == 0 and "OK" not in out_combined:
        status = "SKIPPED"
    elif proc.returncode == 0:
        status = "PASS"
    else:
        status = "FAIL"

    meta = SUITE_METADATA.get(
        test_file.name,
        {
            "module": test_file.stem,
            "scenario": f"Execute {test_file.name}",
            "preconditions": "Isolated test DB",
            "input": "Automated test suite inputs",
            "expected": "Exit code 0 with all assertions passing",
        },
    )
    last_lines = [ln.strip() for ln in out_combined.strip().splitlines() if ln.strip()][-3:]
    actual = f"Exit {proc.returncode} ({elapsed:.2f}s): " + (" | ".join(last_lines) if last_lines else "Completed")
    return {
        "module": meta["module"],
        "scenario": meta["scenario"],
        "preconditions": meta["preconditions"],
        "input": meta["input"],
        "expected": meta["expected"],
        "actual": actual[:260],
        "status": status,
        "remarks": f"File: {test_file.name}",
    }


def main() -> int:
    files = discover_test_files()
    rows: list[dict[str, str]] = []
    for idx, tf in enumerate(files, start=1):
        print(f"[{idx}/{len(files)}] Running {tf.name} ...", flush=True)
        res = run_suite(tf)
        res["test_id"] = f"TC-{idx:03d}"
        rows.append(res)
        print(f"    -> {res['status']} | {res['actual'][:120]}", flush=True)

    total = len(rows)
    passed = sum(1 for r in rows if r["status"] == "PASS")
    failed = sum(1 for r in rows if r["status"] == "FAIL")
    skipped = sum(1 for r in rows if r["status"] == "SKIPPED")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    csv_path = BASE_DIR / "TEST_CASES.csv"
    try:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "Test ID",
                    "Module",
                    "Scenario",
                    "Preconditions",
                    "Input",
                    "Expected Result",
                    "Actual Result",
                    "PASS/FAIL",
                    "Remarks",
                ],
            )
            writer.writeheader()
            for r in rows:
                writer.writerow(
                    {
                        "Test ID": r["test_id"],
                        "Module": r["module"],
                        "Scenario": r["scenario"],
                        "Preconditions": r["preconditions"],
                        "Input": r["input"],
                        "Expected Result": r["expected"],
                        "Actual Result": r["actual"],
                        "PASS/FAIL": r["status"],
                        "Remarks": r["remarks"],
                    }
                )
    except PermissionError:
        csv_path = BASE_DIR / "TEST_CASES_latest.csv"
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "Test ID",
                    "Module",
                    "Scenario",
                    "Preconditions",
                    "Input",
                    "Expected Result",
                    "Actual Result",
                    "PASS/FAIL",
                    "Remarks",
                ],
            )
            writer.writeheader()
            for r in rows:
                writer.writerow(
                    {
                        "Test ID": r["test_id"],
                        "Module": r["module"],
                        "Scenario": r["scenario"],
                        "Preconditions": r["preconditions"],
                        "Input": r["input"],
                        "Expected Result": r["expected"],
                        "Actual Result": r["actual"],
                        "PASS/FAIL": r["status"],
                        "Remarks": r["remarks"],
                    }
                )

    md_path = BASE_DIR / "TEST_CASES.md"
    md_lines = [
        "# SmartRepay — Formal Automated Test Report",
        "",
        f"**Execution Date & Time:** {now_str}",
        "",
        "## Summary",
        "",
        f"- **Total Test Suites:** {total}",
        f"- **Passed:** {passed}",
        f"- **Failed:** {failed}",
        f"- **Skipped:** {skipped}",
        "",
        "## Test Cases",
        "",
        "| Test ID | Module | Scenario | Preconditions | Input | Expected Result | Actual Result | PASS/FAIL | Remarks |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        def _md(s: str) -> str:
            return str(s).replace("|", "\\|").replace("\n", " ")

        md_lines.append(
            f"| {_md(r['test_id'])} | {_md(r['module'])} | {_md(r['scenario'])} | {_md(r['preconditions'])} | "
            f"{_md(r['input'])} | {_md(r['expected'])} | {_md(r['actual'])} | **{_md(r['status'])}** | {_md(r['remarks'])} |"
        )
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print(f"\nSummary: Total={total}, Passed={passed}, Failed={failed}, Skipped={skipped}")
    print(f"Generated: {md_path} and {csv_path}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

