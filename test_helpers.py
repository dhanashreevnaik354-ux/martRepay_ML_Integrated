"""Shared test setup helpers for SmartRepay real-world fintech pre-apply and pre-approval gates."""

from __future__ import annotations

import base64
from pathlib import Path
import sys
from typing import Any

_ROOT = Path(__file__).resolve().parent
_PY_DEPS = _ROOT / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import fitz


def make_salary_slip_b64(platform: str, partner_id: str, holder_name: str = "Test Worker", net_payout: int = 21000) -> str:
    doc = fitz.open()
    pg = doc.new_page()
    pg.insert_text(
        (72, 72),
        f"Partner: {holder_name}\n"
        f"Platform: {platform}\n"
        f"Partner ID: {partner_id}\n"
        "Earnings Period: 01-11-2026 to 30-11-2026\n"
        f"Payout Reference: {partner_id}-NOV-01\n"
        f"Gross Earnings: {net_payout + 1000}\n"
        "Deductions: 1000\n"
        f"Net Payout: {net_payout}\n",
    )
    raw = doc.tobytes()
    doc.close()
    return base64.b64encode(raw).decode("ascii")


def _call(client: Any, method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    res = client.req(method, path, body)
    if len(res) == 3:
        return int(res[0]), res[2]
    return int(res[0]), res[1]


def prepare_worker_for_apply(
    worker_client: Any,
    *,
    platform: str | None = None,
    partner_id: str | None = None,
    holder_name: str | None = None,
    account_number: str = "501001234567",
    ifsc_code: str = "HDFC0001234",
    bank_name: str = "HDFC Bank",
) -> tuple[int, int]:
    """Upload a salary slip PDF and link a payout bank account so /api/apply-loan passes real fintech gates."""
    _, prof = _call(worker_client, "GET", "/api/worker-profile", {})
    u = prof.get("user") or {}
    plat = platform or u.get("verified_platform") or u.get("primary_platform") or "Swiggy"
    pid = partner_id or u.get("verified_partner_id") or u.get("partner_id") or "SWG-BLR-10293"
    name = holder_name or u.get("full_name") or "Test Worker"

    st, up = _call(
        worker_client,
        "POST",
        "/api/worker/earnings/upload",
        {
            "file_name": f"{pid.lower()}_slip.pdf",
            "file_base64": make_salary_slip_b64(plat, pid, name),
            "consent_given": True,
        },
    )
    assert st == 201 and up.get("statement_id"), f"Upload failed: {st} {up}"

    st2, bk = _call(
        worker_client,
        "POST",
        "/api/worker/bank-account",
        {
            "account_holder_name": name,
            "bank_name": bank_name,
            "ifsc_code": ifsc_code,
            "account_number": account_number,
            "account_type": "SAVINGS",
        },
    )
    assert st2 == 201 and (bk.get("bank_account") or {}).get("id"), f"Bank link failed: {st2} {bk}"
    return int(up["statement_id"]), int(bk["bank_account"]["id"])


def verify_worker_docs_and_bank_for_approval(
    nbfc_client: Any,
    *,
    app_id: int,
    statement_id: int,
    bank_account_id: int,
) -> None:
    """Verify earnings statement and payout bank account before /api/nbfc/decision APPROVED."""
    st1, r1 = _call(
        nbfc_client,
        "POST",
        "/api/nbfc/review-document",
        {"statement_id": int(statement_id), "decision": "VERIFIED", "review_reason": "Verified slip"},
    )
    assert st1 == 200, f"Document verify failed: {st1} {r1}"
    st2, r2 = _call(
        nbfc_client,
        "POST",
        "/api/nbfc/verify-bank-account",
        {"application_id": int(app_id), "bank_account_id": int(bank_account_id), "decision": "VERIFIED"},
    )
    assert st2 == 200, f"Bank verify failed: {st2} {r2}"

