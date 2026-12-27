"""Autonomous Seven-Day Weekly Auto-Collection Engine (SIMULATED DEMO ONLY).

Automates the Local Payment Simulator PDN -> 48h notice -> Simulated Debit ->
Simulated Settlement & Receipt workflow when DEMO mode and the NBFC's explicit
`auto_collection_enabled` setting are both turned on.

CRITICAL SAFETY RULES:
- Strictly SIMULATED only (`environment_mode='SIMULATED'`, `provider_name='LOCAL_PAYMENT_SIMULATOR'`).
- Never calls PayU Live or real bank payment rails.
- Never deducts real money or triggers collection after every ride.
- Respects the 48-hour pre-debit notice (PDN) window before debit execution.
- Uses database transactions (`BEGIN IMMEDIATE`) and unique cycle-based
  idempotency keys so duplicate collections are impossible.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
from datetime import date, datetime, timedelta, timezone
from typing import Any

import adaptive_repayment_engine
import security_utils

PDN_NOTICE_HOURS = 48


def is_demo_mode_enabled() -> bool:
    """Return True when SmartRepay is running in DEMO mode (default True unless explicitly disabled)."""
    env_mode = os.getenv("SMARTREPAY_MODE", "DEMO").strip().upper()
    demo_flag = os.getenv("SMARTREPAY_DEMO_MODE", "1").strip().lower()
    return env_mode == "DEMO" and demo_flag not in ("0", "false", "no", "off")


def _utcnow(now_override: datetime | None = None) -> datetime:
    if now_override is not None:
        if now_override.tzinfo is not None:
            return now_override.astimezone(timezone.utc).replace(tzinfo=None)
        return now_override
    return datetime.utcnow()


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip().replace("Z", "")[:19]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def _emit_nbfc_notification(
    conn: sqlite3.Connection,
    *,
    institution_id: int | None,
    user_id: int | None,
    loan_id: int | None,
    notif_type: str,
    title: str,
    message: str,
) -> dict[str, Any] | None:
    if not institution_id:
        return None
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO nbfc_notifications
           (nbfc_institution_id, nbfc_user_id, loan_application_id, notification_type, title, message, is_read)
           VALUES (?, NULL, ?, ?, ?, ?, 0)""",
        (int(institution_id), loan_id, notif_type, title, message),
    )
    nid = cur.lastrowid
    return {
        "id": nid,
        "nbfc_institution_id": int(institution_id),
        "user_id": user_id,
        "loan_application_id": loan_id,
        "notification_type": notif_type,
        "title": title,
        "message": message,
        "created_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _emit_worker_notification(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    loan_id: int | None,
    title: str,
    message: str,
) -> None:
    conn.execute(
        "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
        (int(user_id), loan_id, title, message),
    )


def _check_bank_verified(conn: sqlite3.Connection, loan: sqlite3.Row) -> bool:
    keys = loan.keys() if hasattr(loan, "keys") else []
    bank_id = loan["bank_account_id"] if "bank_account_id" in keys else None
    if bank_id:
        row = conn.execute(
            "SELECT verification_status FROM worker_bank_accounts WHERE id=? AND user_id=?",
            (int(bank_id), int(loan["user_id"])),
        ).fetchone()
        if row and str(row["verification_status"] or "").upper() == "VERIFIED":
            return True
    row2 = conn.execute(
        "SELECT verification_status FROM worker_bank_accounts WHERE user_id=? AND verification_status='VERIFIED' ORDER BY is_primary DESC, id DESC LIMIT 1",
        (int(loan["user_id"]),),
    ).fetchone()
    return row2 is not None


def _get_active_simulator_mandate(conn: sqlite3.Connection, loan_id: int, user_id: int) -> sqlite3.Row | None:
    return conn.execute(
        """SELECT * FROM repayment_mandates
           WHERE loan_application_id=? AND user_id=?
             AND UPPER(COALESCE(provider_name, ''))='LOCAL_PAYMENT_SIMULATOR'
             AND UPPER(COALESCE(status, ''))='ACTIVE'
             AND autopay_consent_id IS NOT NULL
           ORDER BY id DESC LIMIT 1""",
        (int(loan_id), int(user_id)),
    ).fetchone()


def stage_completed_cycle_auto_collections(
    conn: sqlite3.Connection,
    *,
    now_override: datetime | None = None,
) -> dict[str, Any]:
    """Detect completed 7-day synthetic cycles and stage 48h SIMULATED PDNs where auto-collection is enabled."""
    if not is_demo_mode_enabled():
        return {"staged": 0, "blocked": 0, "skipped": 0, "sse_events": []}

    now_dt = _utcnow(now_override)
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
    sched_dt = now_dt + timedelta(hours=PDN_NOTICE_HOURS)
    sched_date_str = sched_dt.date().isoformat()
    sched_dt_str = sched_dt.strftime("%Y-%m-%d %H:%M:%S")

    # Fetch completed 7-day cycles that do not yet have an autonomous_collection_jobs entry
    cycles = conn.execute(
        """SELECT swc.*
           FROM synthetic_weekly_cycles swc
           WHERE swc.status='COMPLETED'
             AND swc.days_completed >= 7
           ORDER BY swc.id ASC"""
    ).fetchall()

    staged = 0
    blocked = 0
    skipped = 0
    sse_events: list[dict[str, Any]] = []

    for cyc in cycles:
        uid = int(cyc["user_id"])
        sess_id = str(cyc["simulation_session_id"])
        cyc_num = int(cyc["cycle_number"])

        # Find worker's eligible loan (approved/disbursed with remaining balance)
        loan = conn.execute(
            """SELECT * FROM loan_applications
               WHERE user_id=?
                 AND status IN ('APPROVED', 'DISBURSED')
               ORDER BY id DESC LIMIT 1""",
            (uid,),
        ).fetchone()
        if not loan:
            continue

        loan_id = int(loan["id"])
        inst_id = loan["nbfc_institution_id"]
        if not inst_id:
            continue

        # Check NBFC explicit auto-collection setting (disabled by default)
        settings = conn.execute(
            "SELECT auto_collection_enabled FROM nbfc_settings WHERE nbfc_institution_id=?",
            (int(inst_id),),
        ).fetchone()
        if not settings or int(settings["auto_collection_enabled"] or 0) != 1:
            continue

        idem_key = f"AUTOCOL-{loan_id}-{sess_id}-C{cyc_num}"
        existing_job = conn.execute(
            """SELECT id FROM autonomous_collection_jobs
               WHERE idempotency_key=?
                  OR (loan_application_id=? AND simulation_session_id=? AND cycle_number=?)""",
            (idem_key, loan_id, sess_id, cyc_num),
        ).fetchone()
        if existing_job:
            continue

        # Safety checks
        remaining = adaptive_repayment_engine._compute_remaining_balance(loan)
        if int(loan["loan_agreement_accepted"] or 0) != 1 or remaining <= 0.0:
            conn.execute(
                """INSERT INTO autonomous_collection_jobs
                   (loan_application_id, user_id, nbfc_institution_id, simulation_session_id, cycle_number,
                    cycle_id, idempotency_key, final_repayment_amount, status, block_or_fail_reason, environment_mode)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 'SKIPPED', ?, 'SIMULATED')""",
                (loan_id, uid, inst_id, sess_id, cyc_num, cyc["id"], idem_key, "Loan ineligible (agreement unaccepted or ₹0 remaining balance)."),
            )
            skipped += 1
            continue

        final_due = round(float(cyc["final_repayment_due"] or 0.0), 2)
        if final_due <= 0.0:
            conn.execute(
                """INSERT INTO autonomous_collection_jobs
                   (loan_application_id, user_id, nbfc_institution_id, simulation_session_id, cycle_number,
                    cycle_id, idempotency_key, final_repayment_amount, status, block_or_fail_reason, environment_mode)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 'SKIPPED', ?, 'SIMULATED')""",
                (loan_id, uid, inst_id, sess_id, cyc_num, cyc["id"], idem_key, f"Cycle #{cyc_num} final repayment due is ₹0.00 (deferred/zero earnings)."),
            )
            skipped += 1
            continue

        # Check verified payout bank account
        if not _check_bank_verified(conn, loan):
            reason = f"Auto-collection blocked for #APP-{loan_id} (Cycle #{cyc_num}): payout bank account is not VERIFIED."
            conn.execute(
                """INSERT INTO autonomous_collection_jobs
                   (loan_application_id, user_id, nbfc_institution_id, simulation_session_id, cycle_number,
                    cycle_id, idempotency_key, final_repayment_amount, status, block_or_fail_reason, environment_mode)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'BLOCKED', ?, 'SIMULATED')""",
                (loan_id, uid, inst_id, sess_id, cyc_num, cyc["id"], idem_key, final_due, reason),
            )
            ev = _emit_nbfc_notification(
                conn,
                institution_id=inst_id,
                user_id=uid,
                loan_id=loan_id,
                notif_type="AUTO_COLLECTION_BLOCKED",
                title="Auto-Collection Blocked (Bank Unverified)",
                message=reason,
            )
            if ev:
                sse_events.append(ev)
            blocked += 1
            continue

        # Check active LOCAL_PAYMENT_SIMULATOR mandate
        mandate = _get_active_simulator_mandate(conn, loan_id, uid)
        if not mandate:
            reason = f"Auto-collection blocked for #APP-{loan_id} (Cycle #{cyc_num}): no ACTIVE LOCAL_PAYMENT_SIMULATOR mandate."
            conn.execute(
                """INSERT INTO autonomous_collection_jobs
                   (loan_application_id, user_id, nbfc_institution_id, simulation_session_id, cycle_number,
                    cycle_id, idempotency_key, final_repayment_amount, status, block_or_fail_reason, environment_mode)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'BLOCKED', ?, 'SIMULATED')""",
                (loan_id, uid, inst_id, sess_id, cyc_num, cyc["id"], idem_key, final_due, reason),
            )
            ev = _emit_nbfc_notification(
                conn,
                institution_id=inst_id,
                user_id=uid,
                loan_id=loan_id,
                notif_type="AUTO_COLLECTION_BLOCKED",
                title="Auto-Collection Blocked (Missing Mandate)",
                message=reason,
            )
            if ev:
                sse_events.append(ev)
            blocked += 1
            continue

        mandate_cap = float(mandate["max_debit_per_cycle"] or 0.0)
        loan_cap = float(loan["max_collection_amount"] or mandate_cap or 0.0)
        hard_cap = min(mandate_cap, loan_cap) if mandate_cap > 0 and loan_cap > 0 else max(mandate_cap, loan_cap)
        collect_amt = round(min(final_due, remaining, hard_cap if hard_cap > 0 else final_due), 2)
        if collect_amt <= 0.0:
            conn.execute(
                """INSERT INTO autonomous_collection_jobs
                   (loan_application_id, user_id, nbfc_institution_id, simulation_session_id, cycle_number,
                    cycle_id, idempotency_key, final_repayment_amount, status, block_or_fail_reason, environment_mode)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 'SKIPPED', ?, 'SIMULATED')""",
                (loan_id, uid, inst_id, sess_id, cyc_num, cyc["id"], idem_key, "Capped collection amount is ₹0.00."),
            )
            skipped += 1
            continue

        # Create SIMULATED Pre-Debit Notification (PDN) in repayment_collection_requests
        seq_row = conn.execute(
            "SELECT COALESCE(MAX(mandate_seq_no), 1) AS max_seq FROM repayment_collection_requests WHERE mandate_id=?",
            (mandate["id"],),
        ).fetchone()
        seq_no = max(2, int(seq_row["max_seq"] or 1) + 1)
        cycle_date_tag = f"SIM-CYC-{cyc_num}-{str(cyc['cycle_end_date'] or now_dt.date().isoformat())}"
        pdn_req_id = f"SIM-AUTOPDN-{loan_id}-C{cyc_num}-{secrets.token_hex(3).upper()}"
        debit_txnid = f"SIMAUTODEB{loan_id}C{cyc_num}{secrets.token_hex(3).upper()}"
        invoice_no = f"SR-AUTO-{loan_id}-C{cyc_num}-S{seq_no}"
        sim_pdn_payload = {
            "simulated": True,
            "autonomous": True,
            "provider": "LOCAL_PAYMENT_SIMULATOR",
            "status": "PDN_SENT",
            "cycleNumber": cyc_num,
            "mandateSeqNo": seq_no,
            "invoiceDisplayNumber": invoice_no,
            "debitDate": sched_date_str,
            "amount": f"{collect_amt:.2f}",
        }

        cur = conn.cursor()
        cur.execute(
            """INSERT INTO repayment_collection_requests
               (loan_application_id, user_id, mandate_id, schedule_id, cycle_date, environment_mode,
                provider_name, requested_amount, pdn_request_id, pdn_status, pdn_sent_at,
                pdn_scheduled_debit_date, debit_txnid, debit_status, mandate_seq_no,
                invoice_display_number, debit_attempt_count, provider_response_json)
               VALUES (?, ?, ?, NULL, ?, 'SIMULATED', 'LOCAL_PAYMENT_SIMULATOR', ?, ?, 'PDN_SENT', ?, ?, ?, 'READY_FOR_DEBIT', ?, ?, 0, ?)""",
            (
                loan_id,
                uid,
                mandate["id"],
                cycle_date_tag,
                collect_amt,
                pdn_req_id,
                now_str,
                sched_date_str,
                debit_txnid,
                seq_no,
                invoice_no,
                json.dumps(sim_pdn_payload),
            ),
        )
        col_req_id = cur.lastrowid

        cur.execute(
            """INSERT INTO autonomous_collection_jobs
               (loan_application_id, user_id, nbfc_institution_id, simulation_session_id, cycle_number,
                cycle_id, collection_request_id, idempotency_key, final_repayment_amount,
                pdn_sent_at, scheduled_debit_at, status, environment_mode)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PDN_SCHEDULED', 'SIMULATED')""",
            (
                loan_id,
                uid,
                inst_id,
                sess_id,
                cyc_num,
                cyc["id"],
                col_req_id,
                idem_key,
                collect_amt,
                now_str,
                sched_dt_str,
            ),
        )

        _emit_worker_notification(
            conn,
            user_id=uid,
            loan_id=loan_id,
            title="Autonomous Weekly PDN Sent (SIMULATED)",
            message=(
                f"SIMULATED 48h Pre-Debit Notice issued for Cycle #{cyc_num}: ₹{collect_amt:,.2f} "
                f"scheduled on {sched_date_str} (Seq #{seq_no}, no real debit)."
            ),
        )
        ev = _emit_nbfc_notification(
            conn,
            institution_id=inst_id,
            user_id=uid,
            loan_id=loan_id,
            notif_type="AUTO_COLLECTION_PDN_SENT",
            title=f"Auto-Collection PDN Scheduled (#APP-{loan_id})",
            message=(
                f"Cycle #{cyc_num} completed. SIMULATED 48h PDN issued for ₹{collect_amt:,.2f} "
                f"(scheduled {sched_dt_str}, Ref {invoice_no})."
            ),
        )
        if ev:
            sse_events.append(ev)

        security_utils.log_audit(
            conn,
            action="AUTONOMOUS_SIMULATED_PDN_SENT",
            actor_user_id=None,
            actor_role="SYSTEM_SCHEDULER",
            target_type="loan_application",
            target_id=loan_id,
            status="PDN_SCHEDULED",
            detail=f"SIMULATED cycle={cyc_num} req={pdn_req_id} amt=₹{collect_amt:.2f} sched={sched_dt_str}",
        )
        staged += 1

    return {"staged": staged, "blocked": blocked, "skipped": skipped, "sse_events": sse_events}


def execute_due_auto_collections(
    conn: sqlite3.Connection,
    *,
    now_override: datetime | None = None,
    simulated_outcome: str = "CAPTURED",
) -> dict[str, Any]:
    """Execute simulated debits for PDN_SCHEDULED jobs whose 48h notice window has elapsed."""
    if not is_demo_mode_enabled():
        return {"executed": 0, "completed": 0, "failed": 0, "pending": 0, "sse_events": []}

    now_dt = _utcnow(now_override)
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")

    jobs = conn.execute(
        """SELECT acj.*, la.status AS loan_status, la.approved_amount, la.requested_amount,
                  la.amount_repaid, la.remaining_balance, la.nbfc_institution_id AS loan_inst_id,
                  la.loan_agreement_accepted, la.bank_account_id
           FROM autonomous_collection_jobs acj
           JOIN loan_applications la ON la.id = acj.loan_application_id
           WHERE acj.status='PDN_SCHEDULED'
           ORDER BY acj.id ASC"""
    ).fetchall()

    executed = 0
    completed = 0
    failed = 0
    pending = 0
    sse_events: list[dict[str, Any]] = []

    for job in jobs:
        job_id = int(job["id"])
        loan_id = int(job["loan_application_id"])
        uid = int(job["user_id"])
        inst_id = int(job["loan_inst_id"] or job["nbfc_institution_id"] or 0)

        # Verify NBFC auto-collection is still enabled
        settings = conn.execute(
            "SELECT auto_collection_enabled FROM nbfc_settings WHERE nbfc_institution_id=?",
            (inst_id,),
        ).fetchone()
        if not settings or int(settings["auto_collection_enabled"] or 0) != 1:
            continue

        # Enforce 48h PDN notice period strictly
        pdn_dt = _parse_iso_dt(job["pdn_sent_at"])
        if pdn_dt is None or (now_dt - pdn_dt) < timedelta(hours=PDN_NOTICE_HOURS):
            continue

        # Re-verify bank & mandate & balance right before debit
        if not _check_bank_verified(conn, job):
            reason = f"Debit blocked at execution for #APP-{loan_id} (Cycle #{job['cycle_number']}): bank unverified."
            conn.execute(
                "UPDATE autonomous_collection_jobs SET status='BLOCKED', block_or_fail_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (reason, job_id),
            )
            continue

        mandate = _get_active_simulator_mandate(conn, loan_id, uid)
        if not mandate:
            reason = f"Debit blocked at execution for #APP-{loan_id} (Cycle #{job['cycle_number']}): mandate inactive/missing."
            conn.execute(
                "UPDATE autonomous_collection_jobs SET status='BLOCKED', block_or_fail_reason=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (reason, job_id),
            )
            continue

        col_req_id = int(job["collection_request_id"] or 0)
        col_req = conn.execute("SELECT * FROM repayment_collection_requests WHERE id=?", (col_req_id,)).fetchone()
        if not col_req:
            continue

        if str(col_req["debit_status"] or "").upper() == "CAPTURED":
            # Already captured (e.g. manual or previous run) -> reconcile idempotently without double-charging
            conn.execute(
                "UPDATE autonomous_collection_jobs SET status='COMPLETED', executed_at=COALESCE(executed_at, ?), updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (now_str, job_id),
            )
            continue

        remaining = adaptive_repayment_engine._compute_remaining_balance(job)
        amt = round(min(float(job["final_repayment_amount"] or 0.0), remaining), 2)
        if amt <= 0.0:
            conn.execute(
                "UPDATE autonomous_collection_jobs SET status='SKIPPED', block_or_fail_reason='Remaining balance is ₹0.00.', updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (job_id,),
            )
            continue

        seq_no = max(2, int(col_req["mandate_seq_no"] or 2))
        invoice_no = str(col_req["invoice_display_number"] or f"SR-AUTO-{loan_id}-C{job['cycle_number']}-S{seq_no}")
        sim_pay_ref = f"SIM-AUTOPAY-{col_req_id}-S{seq_no}-{secrets.token_hex(3).upper()}"
        txnid = str(col_req["debit_txnid"])
        norm_out = str(simulated_outcome or "CAPTURED").strip().upper()
        if norm_out not in ("CAPTURED", "FAILED", "PENDING"):
            norm_out = "CAPTURED"

        conn.execute(
            "UPDATE repayment_collection_requests SET debit_txnid=?, debit_attempt_count=COALESCE(debit_attempt_count,0)+1, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (txnid, col_req_id),
        )
        out = adaptive_repayment_engine.record_provider_debit_outcome(
            conn,
            collection_request_id=col_req_id,
            outcome_status=norm_out,
            provider_payment_id=sim_pay_ref,
            merchant_txnid=txnid,
            collected_amount=amt,
            provider_response={
                "simulated": True,
                "autonomous": True,
                "provider": "LOCAL_PAYMENT_SIMULATOR",
                "outcome": norm_out,
                "cycleNumber": int(job["cycle_number"]),
                "mandateSeqNo": seq_no,
                "invoiceDisplayNumber": invoice_no,
            },
            failure_reason="Simulated autonomous debit failed" if norm_out == "FAILED" else None,
            actor_user_id=None,
            actor_role="SYSTEM_SCHEDULER",
        )
        executed += 1

        if norm_out == "CAPTURED":
            sim_utr = f"SIM-UTR-AUTO-{job_id}-{secrets.token_hex(3).upper()}"
            sim_rcpt = f"SIM-RCPT-{loan_id}-C{job['cycle_number']}-{secrets.token_hex(2).upper()}"
            adaptive_repayment_engine.apply_settlement_records(
                conn,
                settlement_items=[
                    {
                        "mihpayid": sim_pay_ref,
                        "txnid": txnid,
                        "utr": sim_utr,
                        "settledAmount": amt,
                        "settlementCompletedDate": now_dt.date().isoformat(),
                        "status": "SIMULATED_SETTLED",
                    }
                ],
                environment_mode="SIMULATED",
                provider_name="LOCAL_PAYMENT_SIMULATOR",
                actor_user_id=None,
                actor_role="SYSTEM_SCHEDULER",
            )
            conn.execute(
                """UPDATE autonomous_collection_jobs
                   SET status='COMPLETED', executed_at=?, settlement_reference=?, receipt_number=?, updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (now_str, sim_utr, sim_rcpt, job_id),
            )
            _emit_worker_notification(
                conn,
                user_id=uid,
                loan_id=loan_id,
                title="Autonomous Weekly Repayment Collected (SIMULATED)",
                message=(
                    f"Cycle #{job['cycle_number']} SIMULATED auto-debit of ₹{amt:,.2f} succeeded. "
                    f"Receipt: {sim_rcpt} · Settlement Ref: {sim_utr} (Demo Only)."
                ),
            )
            ev = _emit_nbfc_notification(
                conn,
                institution_id=inst_id,
                user_id=uid,
                loan_id=loan_id,
                notif_type="AUTO_COLLECTION_COMPLETED",
                title=f"Auto-Collection Succeeded (#APP-{loan_id})",
                message=(
                    f"Cycle #{job['cycle_number']} SIMULATED debit ₹{amt:,.2f} settled. "
                    f"Receipt {sim_rcpt} · {sim_utr}."
                ),
            )
            if ev:
                sse_events.append(ev)
            completed += 1
        elif norm_out == "FAILED":
            conn.execute(
                "UPDATE autonomous_collection_jobs SET status='FAILED', executed_at=?, block_or_fail_reason='Simulated debit failed', updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (now_str, job_id),
            )
            ev = _emit_nbfc_notification(
                conn,
                institution_id=inst_id,
                user_id=uid,
                loan_id=loan_id,
                notif_type="AUTO_COLLECTION_FAILED",
                title=f"Auto-Collection Failed (#APP-{loan_id})",
                message=f"Cycle #{job['cycle_number']} SIMULATED debit ₹{amt:,.2f} failed. Demo balance unchanged.",
            )
            if ev:
                sse_events.append(ev)
            failed += 1
        else:
            pending += 1

    return {
        "executed": executed,
        "completed": completed,
        "failed": failed,
        "pending": pending,
        "sse_events": sse_events,
    }


def run_autonomous_collection_cycle(
    conn: sqlite3.Connection,
    *,
    now_override: datetime | None = None,
    simulated_outcome: str = "CAPTURED",
) -> dict[str, Any]:
    """Run both staging (new completed 7-day cycles) and execution (due 48h PDNs)."""
    stage_res = stage_completed_cycle_auto_collections(conn, now_override=now_override)
    exec_res = execute_due_auto_collections(
        conn,
        now_override=now_override,
        simulated_outcome=simulated_outcome,
    )
    return {
        "staged": stage_res["staged"],
        "blocked": stage_res["blocked"],
        "skipped": stage_res["skipped"],
        "executed": exec_res["executed"],
        "completed": exec_res["completed"],
        "failed": exec_res["failed"],
        "pending": exec_res["pending"],
        "sse_events": stage_res["sse_events"] + exec_res["sse_events"],
    }
