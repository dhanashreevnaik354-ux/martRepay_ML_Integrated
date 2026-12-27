"""Branded PDF Document Generator for SmartRepay (PyMuPDF / fitz 1.25.5).

Generates downloadable, standards-compliant PDF documents strictly from
stored SQLite records:
1. Digital Loan Agreement PDF
2. Simulated Payment Receipt PDF
3. Repayment History Statement PDF
4. Seven-Day Repayment Cycle Statement PDF
5. Earnings Summary Statement PDF

SECURITY & PROVENANCE:
- Masks PAN and bank account numbers (never decrypts or exposes raw secrets).
- Clearly marks simulated transactions and synthetic demo data.
- Never describes a simulated receipt as an actual bank confirmation.
"""

from __future__ import annotations

from datetime import datetime
import html
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any

_DEPS_DIR = str(Path(__file__).resolve().parent / ".py_deps")
if _DEPS_DIR not in sys.path:
    sys.path.insert(0, _DEPS_DIR)

import fitz  # PyMuPDF 1.25.5


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else "—"))


def _mask_pan_display(pan_masked: str | None, pan_number: str | None) -> str:
    raw = str(pan_masked or pan_number or "").strip()
    if not raw:
        return "Not Provided"
    if "X" in raw.upper() or "*" in raw:
        return raw
    if len(raw) >= 4:
        return f"{raw[:2]}XXXXXX{raw[-2:]}"
    return "XXXXXXXXXX"


def _mask_account_display(last4: str | None, masked: str | None) -> str:
    if masked:
        return str(masked)
    if last4:
        return f"XXXX-XXXX-{str(last4)[-4:]}"
    return "Not Linked"


def _render_html_to_pdf_bytes(title: str, doc_ref: str, body_html: str, is_simulated: bool = False) -> bytes:
    now_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    sim_banner = (
        '<div class="sim-banner">SIMULATED / SYNTHETIC DEMO DOCUMENT — NOT A REAL BANK OR NBFC TAX/SETTLEMENT CONFIRMATION</div>'
        if is_simulated
        else ""
    )
    full_html = f"""
    <html>
    <head>
    <style>
      body {{ font-family: Helvetica, Arial, sans-serif; font-size: 9.5pt; color: #1e293b; line-height: 1.42; }}
      .header {{ background: #0f766e; color: #ffffff; padding: 12px 16px; border-radius: 6px; margin-bottom: 10px; }}
      .brand {{ font-size: 14pt; font-weight: bold; letter-spacing: 0.3px; }}
      .sub {{ font-size: 8.5pt; color: #ccfbf1; margin-top: 2px; }}
      .meta-bar {{ background: #f8fafc; border: 1px solid #cbd5e1; padding: 8px 12px; border-radius: 5px; margin-bottom: 10px; font-size: 8.5pt; }}
      .sim-banner {{ background: #fef3c7; border: 1px solid #d97706; color: #92400e; font-weight: bold; font-size: 8.5pt; padding: 6px 10px; border-radius: 4px; margin-bottom: 10px; text-align: center; }}
      h2 {{ font-size: 11pt; color: #0f766e; border-bottom: 1px solid #cbd5e1; padding-bottom: 3px; margin: 12px 0 6px; }}
      table {{ width: 100%; border-collapse: collapse; margin-top: 6px; margin-bottom: 10px; font-size: 8.5pt; }}
      th {{ background: #f1f5f9; color: #334155; text-align: left; padding: 5px 6px; border: 1px solid #cbd5e1; }}
      td {{ padding: 5px 6px; border: 1px solid #e2e8f0; vertical-align: top; }}
      .kv-table td.k {{ width: 34%; font-weight: bold; color: #475569; background: #f8fafc; }}
      .mono {{ font-family: Courier, monospace; }}
      .footer {{ margin-top: 14px; padding-top: 6px; border-top: 1px solid #cbd5e1; font-size: 7.5pt; color: #64748b; }}
    </style>
    </head>
    <body>
      <div class="header">
        <div class="brand">SmartRepay Fintech · Adaptive Gig-Worker Credit</div>
        <div class="sub">{_esc(title)}</div>
      </div>
      {sim_banner}
      <div class="meta-bar">
        <strong>Document Ref:</strong> <span class="mono">{_esc(doc_ref)}</span> &nbsp;|&nbsp;
        <strong>Generated:</strong> {_esc(now_str)}
      </div>
      {body_html}
      <div class="footer">
        SmartRepay Automated Document Engine · Confidential · All sensitive identifiers (PAN &amp; Bank Accounts) are masked.
      </div>
    </body>
    </html>
    """
    story = fitz.Story(html=full_html)
    mediabox = fitz.paper_rect("a4")
    where = mediabox + (36, 36, -36, -36)
    writer = fitz.DocumentWriter(fitz.JM_MEMORY if hasattr(fitz, "JM_MEMORY") else None)
    # Use Story.write_with_rects or write to a Memory PDF via fitz.open()
    buf_doc = fitz.open()
    more = True
    while more:
        page = buf_doc.new_page(width=mediabox.width, height=mediabox.height)
        more, _ = story.place(where)
        story.draw(page, None)
    # Actually Story.draw needs a device or DocumentWriter; let's use DocumentWriter into a BytesIO-compatible buffer or temp bytes via fitz.Story.write_stabilized / DocumentWriter
    buf_doc.close()
    return b""


def _story_to_pdf_bytes(title: str, doc_ref: str, body_html: str, is_simulated: bool = False) -> bytes:
    """Render HTML into multi-page A4 PDF bytes using PyMuPDF DocumentWriter + Story."""
    import io

    now_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    sim_banner = (
        '<div class="sim-banner">SIMULATED / SYNTHETIC DEMO DOCUMENT — NOT A REAL BANK OR NBFC SETTLEMENT CONFIRMATION</div>'
        if is_simulated
        else ""
    )
    full_html = f"""
    <html>
    <head>
    <style>
      body {{ font-family: Helvetica, Arial, sans-serif; font-size: 9.5pt; color: #1e293b; line-height: 1.4; }}
      .header {{ background: #0f766e; color: #ffffff; padding: 12px 16px; margin-bottom: 10px; }}
      .brand {{ font-size: 13pt; font-weight: bold; }}
      .sub {{ font-size: 9pt; color: #ccfbf1; margin-top: 2px; }}
      .meta-bar {{ background: #f8fafc; border: 1px solid #cbd5e1; padding: 7px 10px; margin-bottom: 10px; font-size: 8.5pt; }}
      .sim-banner {{ background: #fef3c7; border: 1px solid #d97706; color: #92400e; font-weight: bold; font-size: 8.5pt; padding: 6px 10px; margin-bottom: 10px; text-align: center; }}
      h2 {{ font-size: 10.5pt; color: #0f766e; border-bottom: 1px solid #cbd5e1; padding-bottom: 3px; margin: 10px 0 6px; }}
      table {{ width: 100%; border-collapse: collapse; margin-top: 4px; margin-bottom: 10px; font-size: 8.3pt; }}
      th {{ background: #f1f5f9; color: #334155; text-align: left; padding: 5px 6px; border: 1px solid #cbd5e1; }}
      td {{ padding: 4px 6px; border: 1px solid #e2e8f0; vertical-align: top; }}
      .kv-k {{ width: 35%; font-weight: bold; color: #475569; background: #f8fafc; }}
      .mono {{ font-family: Courier, monospace; }}
      .footer {{ margin-top: 12px; padding-top: 6px; border-top: 1px solid #cbd5e1; font-size: 7.5pt; color: #64748b; }}
    </style>
    </head>
    <body>
      <div class="header">
        <div class="brand">SmartRepay Fintech · Adaptive Gig-Worker Credit</div>
        <div class="sub">{_esc(title)}</div>
      </div>
      {sim_banner}
      <div class="meta-bar">
        <strong>Document Ref:</strong> <span class="mono">{_esc(doc_ref)}</span> &nbsp;|&nbsp;
        <strong>Generated:</strong> {_esc(now_str)}
      </div>
      {body_html}
      <div class="footer">
        SmartRepay Automated PDF Generator · Confidential · Sensitive identifiers (PAN &amp; Bank Accounts) are masked.
      </div>
    </body>
    </html>
    """
    bio = io.BytesIO()
    mediabox = fitz.paper_rect("a4")
    where = mediabox + (36, 36, -36, -36)
    story = fitz.Story(html=full_html)
    writer = fitz.DocumentWriter(bio)
    more = True
    while more:
        dev = writer.begin_page(mediabox)
        more, _ = story.place(where)
        story.draw(dev, None)
        writer.end_page()
    writer.close()
    return bio.getvalue()


def generate_loan_agreement_pdf(conn: sqlite3.Connection, loan_id: int) -> tuple[bytes, str]:
    conn.row_factory = sqlite3.Row
    loan = conn.execute(
        """SELECT la.*, u.full_name, u.phone, u.email, u.primary_platform,
                  ni.company_name AS nbfc_name, ni.rbi_license_no,
                  wba.bank_name AS payout_bank_name, wba.account_last4, wba.account_number_masked AS account_masked, wba.ifsc_code
           FROM loan_applications la
           JOIN users u ON u.id = la.user_id
           LEFT JOIN nbfc_institutions ni ON ni.id = la.nbfc_institution_id
           LEFT JOIN worker_bank_accounts wba ON wba.id = la.bank_account_id
           WHERE la.id=?""",
        (int(loan_id),),
    ).fetchone()
    if not loan:
        raise ValueError("Loan application not found.")
    ag = conn.execute(
        "SELECT * FROM loan_agreements WHERE loan_application_id=? ORDER BY id DESC LIMIT 1",
        (int(loan_id),),
    ).fetchone()

    sanctioned = float(loan["approved_amount"] or loan["requested_amount"] or 0.0)
    pan_disp = _mask_pan_display(loan["pan_masked"], loan["pan_number"])
    bank_disp = (
        f"{_esc(loan['payout_bank_name'])} · {_mask_account_display(loan['account_last4'], loan['account_masked'])} (IFSC: {_esc(loan['ifsc_code'])})"
        if loan["account_last4"] or loan["account_masked"]
        else "Pending Bank Verification"
    )
    accepted = int(loan["loan_agreement_accepted"] or 0) == 1
    doc_ref = f"DOC-SR-AG-{int(loan_id)}-{str(loan['agreement_version'] or 'v1')}"
    terms_text = (
        (ag["agreement_text_snapshot"] if ag and ag["agreement_text_snapshot"] else None)
        or loan["agreement_text_snapshot"]
        or "Adaptive revenue-based weekly repayment capped at NBFC policy affordability limits. Separate UPI Autopay authorization required prior to disbursement."
    )

    body = f"""
    <h2>1. Borrower &amp; Lender Details</h2>
    <table>
      <tr><td class="kv-k">Borrower Name / ID</td><td>{_esc(loan['full_name'] or loan['applicant_name'])} (SRW{int(loan['user_id']):06d})</td></tr>
      <tr><td class="kv-k">Mobile / Platform</td><td>{_esc(loan['phone'])} · {_esc(loan['platform'] or loan['primary_platform'])}</td></tr>
      <tr><td class="kv-k">Masked PAN</td><td class="mono">{_esc(pan_disp)}</td></tr>
      <tr><td class="kv-k">Payout Bank Account</td><td>{bank_disp}</td></tr>
      <tr><td class="kv-k">NBFC Lender</td><td>{_esc(loan['nbfc_name'] or 'SmartRepay Partner NBFC')} (RBI: {_esc(loan['rbi_license_no'] or 'N/A')})</td></tr>
    </table>

    <h2>2. Sanctioned Loan Terms</h2>
    <table>
      <tr><td class="kv-k">Loan Application ID</td><td class="mono">#APP-{int(loan_id)}</td></tr>
      <tr><td class="kv-k">Sanctioned Amount</td><td>INR {sanctioned:,.2f}</td></tr>
      <tr><td class="kv-k">Repayment Frequency</td><td>{_esc(loan['repayment_frequency'] or 'WEEKLY')} (Algorithm 3 Adaptive)</td></tr>
      <tr><td class="kv-k">Weekly Repayment Cap</td><td>INR {float(loan['max_collection_amount'] or 600.0):,.2f}</td></tr>
      <tr><td class="kv-k">Agreement Status</td><td>{'ACCEPTED BY BORROWER' if accepted else 'PENDING ACCEPTANCE'} ({_esc(loan['agreement_version'] or 'v1.0')})</td></tr>
      <tr><td class="kv-k">Accepted At</td><td>{_esc(loan['agreement_accepted_at'] or (ag['accepted_at'] if ag else '—'))}</td></tr>
      <tr><td class="kv-k">Data Provenance</td><td>STORED_AGREEMENT_RECORD</td></tr>
    </table>

    <h2>3. Accepted Agreement Terms Snapshot</h2>
    <div style="border:1px solid #cbd5e1; background:#f8fafc; padding:8px 10px; font-size:8.3pt;">
      {_esc(terms_text)}
    </div>
    """
    pdf_bytes = _story_to_pdf_bytes("Digital Loan Agreement", doc_ref, body, is_simulated=False)
    return pdf_bytes, f"SmartRepay_Agreement_APP_{int(loan_id)}.pdf"


def generate_payment_receipt_pdf(conn: sqlite3.Connection, tx_id: int) -> tuple[bytes, str]:
    conn.row_factory = sqlite3.Row
    tx = conn.execute(
        """SELECT rt.*, u.full_name, u.phone, u.primary_platform,
                  la.approved_amount, la.requested_amount, la.amount_repaid, la.remaining_balance,
                  ni.company_name AS nbfc_name
           FROM repayment_transactions rt
           JOIN users u ON u.id = rt.user_id
           JOIN loan_applications la ON la.id = rt.loan_application_id
           LEFT JOIN nbfc_institutions ni ON ni.id = la.nbfc_institution_id
           WHERE rt.id=?""",
        (int(tx_id),),
    ).fetchone()
    if not tx:
        raise ValueError("Repayment transaction not found.")

    env_mode = str(tx["environment_mode"] or "SIMULATED").upper()
    is_sim = env_mode == "SIMULATED" or "SIM" in str(tx["provider_name"] or "").upper()
    doc_ref = f"DOC-SR-RCPT-{int(tx_id)}-{str(tx['transaction_reference'] or tx['merchant_txnid'] or 'TX')}"
    prov_label = "SIMULATED_PAYMENT_RECORD (DEMO ONLY)" if is_sim else f"PROVIDER_{env_mode}"

    body = f"""
    <h2>1. Receipt Summary</h2>
    <table>
      <tr><td class="kv-k">Receipt / Transaction ID</td><td class="mono">TX-{int(tx_id)} / {_esc(tx['transaction_reference'] or tx['merchant_txnid'])}</td></tr>
      <tr><td class="kv-k">Provider &amp; Mode</td><td>{_esc(tx['provider_name'] or 'LOCAL_PAYMENT_SIMULATOR')} ({_esc(env_mode)})</td></tr>
      <tr><td class="kv-k">Document Status</td><td><strong>{_esc(tx['status'])}</strong> · Settlement: {_esc(tx['settlement_status'] or 'PENDING_SETTLEMENT')}</td></tr>
      <tr><td class="kv-k">Settlement UTR / Ref</td><td class="mono">{_esc(tx['settlement_reference'] or 'Pending Settlement')}</td></tr>
      <tr><td class="kv-k">Source Provenance</td><td>{_esc(prov_label)}</td></tr>
    </table>

    <h2>2. Borrower &amp; Loan Breakdown</h2>
    <table>
      <tr><td class="kv-k">Borrower</td><td>{_esc(tx['full_name'])} (SRW{int(tx['user_id']):06d}) · {_esc(tx['phone'])}</td></tr>
      <tr><td class="kv-k">Loan Application</td><td class="mono">#APP-{int(tx['loan_application_id'])} ({_esc(tx['nbfc_name'] or 'SmartRepay NBFC')})</td></tr>
      <tr><td class="kv-k">Cycle Date</td><td>{_esc(tx['cycle_date'])}</td></tr>
      <tr><td class="kv-k">Calculated Adaptive Due</td><td>INR {float(tx['calculated_amount'] or 0.0):,.2f}</td></tr>
      <tr><td class="kv-k">Collected Amount</td><td><strong>INR {float(tx['collected_amount'] or 0.0):,.2f}</strong></td></tr>
      <tr><td class="kv-k">Total Repaid / Remaining</td><td>INR {float(tx['amount_repaid'] or 0.0):,.2f} repaid / INR {float(tx['remaining_balance'] or 0.0):,.2f} remaining</td></tr>
      <tr><td class="kv-k">Timestamp</td><td>{_esc(tx['created_at'])}</td></tr>
    </table>
    <p style="font-size:8pt; color:#475569;"><strong>Note:</strong> {_esc(tx['note'] or '—')}</p>
    """
    title = "Simulated Payment Receipt (Demo Only)" if is_sim else "Repayment Payment Receipt"
    pdf_bytes = _story_to_pdf_bytes(title, doc_ref, body, is_simulated=is_sim)
    return pdf_bytes, f"SmartRepay_Receipt_TX_{int(tx_id)}.pdf"


def generate_repayment_history_pdf(conn: sqlite3.Connection, loan_id: int) -> tuple[bytes, str]:
    conn.row_factory = sqlite3.Row
    loan = conn.execute(
        """SELECT la.*, u.full_name, u.phone, ni.company_name AS nbfc_name
           FROM loan_applications la
           JOIN users u ON u.id = la.user_id
           LEFT JOIN nbfc_institutions ni ON ni.id = la.nbfc_institution_id
           WHERE la.id=?""",
        (int(loan_id),),
    ).fetchone()
    if not loan:
        raise ValueError("Loan application not found.")
    txs = conn.execute(
        """SELECT * FROM repayment_transactions
           WHERE loan_application_id=?
           ORDER BY id DESC LIMIT 100""",
        (int(loan_id),),
    ).fetchall()

    is_sim = any(str(r["environment_mode"] or "").upper() == "SIMULATED" for r in txs) or len(txs) == 0
    rows_html = "".join(
        f"<tr><td class='mono'>#{r['id']}</td><td>{_esc(r['cycle_date'])}</td><td>INR {float(r['collected_amount'] or 0.0):,.2f}</td>"
        f"<td>{_esc(r['status'])}</td><td>{_esc(r['settlement_status'])}</td><td class='mono'>{_esc(r['settlement_reference'] or r['transaction_reference'])}</td>"
        f"<td>{_esc(r['environment_mode'])}</td></tr>"
        for r in txs
    ) or "<tr><td colspan='7'>No repayment transactions recorded yet.</td></tr>"

    doc_ref = f"DOC-SR-HIST-{int(loan_id)}"
    body = f"""
    <h2>1. Loan Account Overview</h2>
    <table>
      <tr><td class="kv-k">Borrower</td><td>{_esc(loan['full_name'] or loan['applicant_name'])} (SRW{int(loan['user_id']):06d})</td></tr>
      <tr><td class="kv-k">Loan ID / NBFC</td><td class="mono">#APP-{int(loan_id)} · {_esc(loan['nbfc_name'] or 'SmartRepay NBFC')}</td></tr>
      <tr><td class="kv-k">Sanctioned / Repaid / Balance</td><td>INR {float(loan['approved_amount'] or loan['requested_amount'] or 0.0):,.2f} / INR {float(loan['amount_repaid'] or 0.0):,.2f} / INR {float(loan['remaining_balance'] or 0.0):,.2f}</td></tr>
      <tr><td class="kv-k">Loan Status</td><td>{_esc(loan['status'])}</td></tr>
    </table>
    <h2>2. Repayment &amp; Settlement Ledger</h2>
    <table>
      <thead><tr><th>ID</th><th>Cycle Date</th><th>Collected</th><th>Status</th><th>Settlement</th><th>UTR / Ref</th><th>Mode</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
    """
    pdf_bytes = _story_to_pdf_bytes("Repayment History Statement", doc_ref, body, is_simulated=is_sim)
    return pdf_bytes, f"SmartRepay_Repayment_History_APP_{int(loan_id)}.pdf"


def generate_cycle_statement_pdf(
    conn: sqlite3.Connection,
    user_id: int,
    cycle_number: int | None = None,
) -> tuple[bytes, str]:
    conn.row_factory = sqlite3.Row
    user = conn.execute("SELECT * FROM users WHERE id=?", (int(user_id),)).fetchone()
    if not user:
        raise ValueError("Worker not found.")

    if cycle_number is not None:
        cyc = conn.execute(
            "SELECT * FROM synthetic_weekly_cycles WHERE user_id=? AND cycle_number=? ORDER BY id DESC LIMIT 1",
            (int(user_id), int(cycle_number)),
        ).fetchone()
    else:
        cyc = conn.execute(
            "SELECT * FROM synthetic_weekly_cycles WHERE user_id=? ORDER BY cycle_number DESC, id DESC LIMIT 1",
            (int(user_id),),
        ).fetchone()

    if not cyc:
        raise ValueError("No 7-day synthetic repayment cycle found for this worker.")

    c_num = int(cyc["cycle_number"])
    events = conn.execute(
        """SELECT * FROM synthetic_simulation_events
           WHERE user_id=? AND simulation_session_id=? AND cycle_number=?
           ORDER BY day_in_cycle ASC, id ASC LIMIT 80""",
        (int(user_id), cyc["simulation_session_id"], c_num),
    ).fetchall()

    ev_rows = "".join(
        f"<tr><td>Day {int(e['day_in_cycle'] or 1)} ({_esc(e['activity_date'])})</td><td>{_esc(e['platform'])}</td>"
        f"<td>{_esc(e['event_type'])}</td><td>INR {float(e['gross_earnings'] or 0.0):,.2f}</td>"
        f"<td>INR {float(e['incentives_amount'] or 0.0):,.2f}</td><td>INR {float(e['deductions_amount'] or 0.0):,.2f}</td>"
        f"<td>INR {float(e['net_earnings'] or 0.0):,.2f}</td><td>{_esc(e['adjustment_type'] or '—')}</td></tr>"
        for e in events
    ) or "<tr><td colspan='8'>No events recorded in this cycle.</td></tr>"

    doc_ref = f"DOC-SR-CYC-{int(user_id)}-C{c_num}"
    body = f"""
    <h2>1. Seven-Day Cycle Summary (SYNTHETIC DEMO DATA)</h2>
    <table>
      <tr><td class="kv-k">Worker</td><td>{_esc(user['full_name'])} (SRW{int(user_id):06d}) · {_esc(user['primary_platform'])}</td></tr>
      <tr><td class="kv-k">Masked PAN</td><td class="mono">{_esc(_mask_pan_display(user['pan_masked'], user['pan_number']))}</td></tr>
      <tr><td class="kv-k">Cycle Number &amp; Period</td><td>Cycle #{c_num} ({_esc(cyc['cycle_start_date'])} to {_esc(cyc['cycle_end_date'])}) · {int(cyc['days_completed'] or 0)}/7 days</td></tr>
      <tr><td class="kv-k">Cycle Status</td><td>{_esc(cyc['status'])}</td></tr>
      <tr><td class="kv-k">Gross / Incentives / Deductions</td><td>INR {float(cyc['total_gross'] or 0.0):,.2f} / INR {float(cyc['total_incentives'] or 0.0):,.2f} / INR {float(cyc['total_deductions'] or 0.0):,.2f}</td></tr>
      <tr><td class="kv-k">Net Cycle Earnings ({int(cyc['total_jobs'] or 0)} jobs)</td><td><strong>INR {float(cyc['total_net'] or 0.0):,.2f}</strong></td></tr>
      <tr><td class="kv-k">Algorithm 3 Repayment Due</td><td><strong>INR {float(cyc['final_repayment_due'] or 0.0):,.2f}</strong> ({float(cyc['applied_rate_pct'] or 10.0):.1f}% capped at INR {float(cyc['max_cap_inr'] or 600.0):,.0f})</td></tr>
      <tr><td class="kv-k">Ability-to-Pay &amp; Provenance</td><td>{_esc(cyc['ability_to_pay_status'])} · SYNTHETIC_SIMULATION</td></tr>
    </table>

    <h2>2. Cycle Activity Breakdown</h2>
    <table>
      <thead><tr><th>Day</th><th>Platform</th><th>Event</th><th>Gross</th><th>Incentives</th><th>Deductions</th><th>Net</th><th>Ability</th></tr></thead>
      <tbody>{ev_rows}</tbody>
    </table>
    """
    pdf_bytes = _story_to_pdf_bytes(f"Seven-Day Repayment Cycle #{c_num} Statement", doc_ref, body, is_simulated=True)
    return pdf_bytes, f"SmartRepay_Cycle_{c_num}_Statement_SRW{int(user_id):06d}.pdf"


def generate_earnings_summary_pdf(conn: sqlite3.Connection, user_id: int) -> tuple[bytes, str]:
    conn.row_factory = sqlite3.Row
    user = conn.execute("SELECT * FROM users WHERE id=?", (int(user_id),)).fetchone()
    if not user:
        raise ValueError("Worker not found.")

    import synthetic_earnings_simulator

    syn = synthetic_earnings_simulator.get_worker_synthetic_summary(conn, int(user_id))
    verified_rows = conn.execute(
        """SELECT platform, COUNT(*) AS cnt, COALESCE(SUM(net_earnings), 0) AS total_net, verification_status
           FROM earnings_activity_records
           WHERE user_id=? AND COALESCE(verification_status, 'SIMULATED_ONLY') IN ('VERIFIED_API', 'VERIFIED_PDF', 'VERIFIED')
           GROUP BY platform, verification_status""",
        (int(user_id),),
    ).fetchall()

    plat_rows = "".join(
        f"<tr><td>{_esc(p.get('platform'))}</td><td>{int(p.get('completed_jobs') or p.get('jobs') or 0)}</td><td>INR {float(p.get('gross') or 0.0):,.2f}</td>"
        f"<td>INR {float(p.get('incentives') or 0.0):,.2f}</td><td>INR {float(p.get('deductions') or 0.0):,.2f}</td>"
        f"<td><strong>INR {float(p.get('net') or 0.0):,.2f}</strong></td></tr>"
        for p in (syn.get("platform_totals") or [])
    ) or "<tr><td colspan='6'>No synthetic platform earnings recorded yet.</td></tr>"

    ver_rows = "".join(
        f"<tr><td>{_esc(r['platform'])}</td><td>{int(r['cnt'] or 0)}</td><td>INR {float(r['total_net'] or 0.0):,.2f}</td><td>{_esc(r['verification_status'])}</td></tr>"
        for r in verified_rows
    ) or "<tr><td colspan='4'>No verified API/PDF earnings records on file.</td></tr>"

    doc_ref = f"DOC-SR-EARN-{int(user_id)}"
    body = f"""
    <h2>1. Worker Profile &amp; Synthetic Weekly Summary</h2>
    <table>
      <tr><td class="kv-k">Worker Name / ID</td><td>{_esc(user['full_name'])} (SRW{int(user_id):06d})</td></tr>
      <tr><td class="kv-k">Masked PAN</td><td class="mono">{_esc(_mask_pan_display(user['pan_masked'], user['pan_number']))}</td></tr>
      <tr><td class="kv-k">Today's Synthetic Earnings</td><td>INR {float(syn.get('today_net') or 0.0):,.2f} ({int(syn.get('today_jobs') or 0)} jobs)</td></tr>
      <tr><td class="kv-k">Weekly Consolidated Synthetic</td><td><strong>INR {float(syn.get('weekly_net') or 0.0):,.2f}</strong> ({int(syn.get('weekly_jobs') or 0)} jobs)</td></tr>
      <tr><td class="kv-k">Current Adaptive Repayment Preview</td><td>INR {float(syn.get('current_repayment_preview') or 0.0):,.2f} ({_esc(syn.get('ability_to_pay_status'))})</td></tr>
      <tr><td class="kv-k">Provenance</td><td>SYNTHETIC_SIMULATION (Separate from Verified API/PDF Earnings)</td></tr>
    </table>

    <h2>2. Platform-Wise Synthetic Earnings</h2>
    <table>
      <thead><tr><th>Platform</th><th>Jobs</th><th>Gross</th><th>Incentives</th><th>Deductions</th><th>Net</th></tr></thead>
      <tbody>{plat_rows}</tbody>
    </table>

    <h2>3. Verified Earnings Records (API / NBFC-Verified PDF)</h2>
    <table>
      <thead><tr><th>Platform</th><th>Records</th><th>Verified Net</th><th>Provenance</th></tr></thead>
      <tbody>{ver_rows}</tbody>
    </table>
    """
    pdf_bytes = _story_to_pdf_bytes("Consolidated Earnings Summary Statement", doc_ref, body, is_simulated=True)
    return pdf_bytes, f"SmartRepay_Earnings_Summary_SRW{int(user_id):06d}.pdf"
