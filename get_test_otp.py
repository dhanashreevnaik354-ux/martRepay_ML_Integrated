"""Local development-only CLI helper to inspect active test-sink OTPs.

Reads from the local outbox written by otp_service when running outside production mode.
Never exposed over HTTP, never reads or mutates smartrepay.db, and strictly fails closed
when SMARTREPAY_ENV/APP_ENV=production or OTP_MODE=live|production.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import otp_service


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Local development-only helper to retrieve active SmartRepay test OTPs.",
    )
    parser.add_argument("--phone", help="10-digit worker mobile number (optional filter).")
    parser.add_argument(
        "--purpose",
        choices=sorted(otp_service.VALID_PURPOSES),
        help="OTP flow purpose: signup (registration), verify (activation), or reset (password reset).",
    )
    parser.add_argument("--user-id", type=int, help="Optional worker user_id filter.")
    parser.add_argument("--code-only", action="store_true", help="Print only the latest matching 6-digit OTP.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print matching entries as JSON.")
    parser.add_argument("--clear", action="store_true", help="Clear all active entries from the local dev outbox.")
    args = parser.parse_args(argv)

    try:
        if args.clear:
            otp_service.clear_dev_outbox()
            print(f"Cleared local development OTP outbox: {otp_service.resolve_dev_outbox_path()}")
            return 0

        entries = otp_service.list_test_otps(
            purpose=args.purpose,
            phone=args.phone,
            user_id=args.user_id,
        )
    except (PermissionError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if not entries:
        print(
            f"No active local dev OTP found (outbox: {otp_service.resolve_dev_outbox_path()}).",
            file=sys.stderr,
        )
        return 2

    if args.code_only:
        print(entries[0]["code"])
        return 0

    if args.as_json:
        print(json.dumps({"outbox_path": str(otp_service.resolve_dev_outbox_path()), "entries": entries}, indent=2))
        return 0

    print(f"Local dev OTP outbox: {otp_service.resolve_dev_outbox_path()}")
    for item in entries:
        uid_label = item["user_id"] if item["user_id"] is not None else "anon"
        print(
            f"  purpose={item['purpose']:<6} phone={item['phone']} user_id={uid_label} "
            f"otp={item['code']} expires_in={item['expires_in_seconds']}s"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

