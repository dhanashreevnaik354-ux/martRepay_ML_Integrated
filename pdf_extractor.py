"""PyMuPDF (fitz) earnings statement / salary slip extraction & validation for SmartRepay.

Rules:
- Accepts PDF documents only (validated by extension, size <= 5 MB, %PDF- magic bytes, and PyMuPDF open).
- Uses PyMuPDF (fitz) to extract text; never fabricates missing fields.
- Scanned/image-only/unreadable PDFs are routed to MANUAL_REVIEW_REQUIRED.
- Readable PDFs are saved as PENDING_REVIEW; never auto-verified upon upload.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any

# Include project-local .py_deps if PyMuPDF was installed there.
_PY_DEPS = Path(__file__).resolve().parent / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import fitz  # PyMuPDF

MAX_PDF_BYTES = 5 * 1024 * 1024  # 5 MB
KNOWN_PLATFORMS = ("Zomato", "Swiggy", "Uber", "Ola", "Rapido", "Blinkit")


def parse_money(raw: Any) -> float | None:
    if raw is None:
        return None
    cleaned = re.sub(r"[^0-9.\-]", "", str(raw).replace(",", ""))
    if not cleaned:
        return None
    try:
        val = float(cleaned)
        return round(val, 2) if val >= 0 else None
    except ValueError:
        return None


def validate_pdf_bytes(file_bytes: bytes, file_name: str) -> str:
    """Validate extension, size, PDF header, and readable structure via PyMuPDF."""
    safe_orig = os.path.basename(str(file_name or "").strip())
    if not safe_orig.lower().endswith(".pdf"):
        raise ValueError("Only PDF documents (.pdf) are accepted for salary slip / earnings statement uploads.")
    if not file_bytes or len(file_bytes) > MAX_PDF_BYTES:
        raise ValueError("PDF file size must be between 1 byte and 5 MB.")
    if not file_bytes.lstrip().startswith(b"%PDF-"):
        raise ValueError("Invalid file content: uploaded file is not a valid PDF document.")
    try:
        doc = fitz.open(stream=file_bytes, filetype="pdf")
    except Exception as exc:
        raise ValueError(f"Unable to open PDF document: {exc}") from exc
    if doc.page_count < 1:
        doc.close()
        raise ValueError("Uploaded PDF contains no pages.")
    doc.close()
    return safe_orig


def extract_pdf_statement(file_bytes: bytes, supplied: dict[str, Any] | None = None) -> dict[str, Any]:
    """Extract earnings fields from a PDF using PyMuPDF without inventing missing data.

    Returns dict with keys:
      extracted_text_length, is_scanned_or_unreadable, fields, extracted_only,
      suggested_status, reason
    """
    supplied = dict(supplied or {})
    doc = fitz.open(stream=file_bytes, filetype="pdf")
    try:
        pages_text = []
        for idx in range(min(doc.page_count, 10)):
            pages_text.append(doc[idx].get_text("text") or "")
        raw_text = "\n".join(pages_text).strip()
    finally:
        doc.close()

    is_unreadable = len(raw_text) < 30
    extracted: dict[str, Any] = {
        "worker_name": None,
        "platform": None,
        "partner_id": None,
        "earnings_period": None,
        "period_start": None,
        "period_end": None,
        "payout_date": None,
        "payout_reference": None,
        "gross_amount": None,
        "deductions_amount": None,
        "net_amount": None,
    }

    if not is_unreadable:
        patterns = {
            "worker_name": r"(?:Worker\s*Name|Partner\s*Name|Employee\s*Name|Rider\s*Name|Driver\s*Name|Name)\s*[:\-]\s*([A-Za-z][A-Za-z\s.]{1,60})",
            "platform": r"(?:Platform|Company|Aggregator)\s*[:\-]\s*([A-Za-z ]{2,30})",
            "partner_id": r"(?:Partner\s*ID|Worker\s*ID|Rider\s*ID|Driver\s*ID)\s*[:\-]\s*([A-Za-z0-9\-_]+)",
            "earnings_period": r"(?:Earnings\s*Period|Pay\s*Period|Statement\s*Period|Period|Month)\s*[:\-]\s*([A-Za-z0-9\s,/\-to]{3,50})",
            "period_start": r"(?:Period\s*Start|From\s*Date|From)\s*[:\-]\s*([0-9]{2,4}[/\-][0-9]{1,2}[/\-][0-9]{2,4})",
            "period_end": r"(?:Period\s*End|To\s*Date|To)\s*[:\-]\s*([0-9]{2,4}[/\-][0-9]{1,2}[/\-][0-9]{2,4})",
            "payout_date": r"(?:Payout\s*Date|Payment\s*Date|Pay\s*Date|Date)\s*[:\-]\s*([0-9]{2,4}[/\-][0-9]{1,2}[/\-][0-9]{2,4})",
            "payout_reference": r"(?:Payout\s*Reference|Reference\s*(?:No|Number|ID)?|Transaction\s*ID|Slip\s*No)\s*[:\-]\s*([A-Za-z0-9\-_]+)",
            "gross_amount": r"(?:Gross\s*(?:Earnings|Income|Salary|Pay|Amount)|Total\s*Earnings)\s*[:\-]?\s*(?:INR|Rs\.?|₹)?\s*([0-9,]+(?:\.[0-9]{1,2})?)",
            "deductions_amount": r"(?:Total\s*Deductions|Deductions|Platform\s*Fee\s*&\s*Tax)\s*[:\-]?\s*(?:INR|Rs\.?|₹)?\s*([0-9,]+(?:\.[0-9]{1,2})?)",
            "net_amount": r"(?:Net\s*(?:Payout|Earnings|Salary|Pay|Amount)|Take[\s\-]*Home|Amount\s*Credited)\s*[:\-]?\s*(?:INR|Rs\.?|₹)?\s*([0-9,]+(?:\.[0-9]{1,2})?)",
        }
        for key, pat in patterns.items():
            m = re.search(pat, raw_text, re.IGNORECASE)
            if m:
                val = m.group(1).strip().splitlines()[0].strip()
                if key in ("gross_amount", "deductions_amount", "net_amount"):
                    extracted[key] = parse_money(val)
                else:
                    extracted[key] = val

        # Fallback platform keyword detection if not explicitly labeled "Platform: ..."
        if not extracted["platform"]:
            for plat in KNOWN_PLATFORMS:
                if re.search(rf"\b{plat}\b", raw_text, re.IGNORECASE):
                    extracted["platform"] = plat
                    break

        if not extracted["earnings_period"] and (extracted["period_start"] or extracted["period_end"]):
            extracted["earnings_period"] = f"{extracted['period_start'] or '?'} to {extracted['period_end'] or '?'}"

    # Merge any worker-confirmed overrides only as separate merged fields; keep extracted_only pure.
    merged = dict(extracted)
    for k, v in supplied.items():
        if k in merged and merged[k] is None and v not in (None, ""):
            if k in ("gross_amount", "deductions_amount", "net_amount"):
                merged[k] = parse_money(v)
            else:
                merged[k] = str(v).strip()

    # Determine status — NEVER auto-verify!
    if is_unreadable:
        suggested_status = "MANUAL_REVIEW_REQUIRED"
        reason = "Scanned or unreadable PDF (no extractable text). Routed to NBFC officer for Manual Review Required."
    elif extracted["gross_amount"] is None and extracted["net_amount"] is None:
        suggested_status = "MANUAL_REVIEW_REQUIRED"
        reason = "PDF text was extracted, but gross/net earnings could not be reliably parsed. Routed for Manual Review Required."
    else:
        suggested_status = "PENDING_REVIEW"
        reason = "Income fields extracted via PyMuPDF. Submitted for NBFC officer verification."

    return {
        "extraction_method": "pymupdf",
        "extracted_text_length": len(raw_text),
        "is_scanned_or_unreadable": is_unreadable,
        "extracted_only": extracted,
        "fields": merged,
        "suggested_status": suggested_status,
        "reason": reason,
        "text_preview": raw_text[:600] if raw_text else "",
    }

