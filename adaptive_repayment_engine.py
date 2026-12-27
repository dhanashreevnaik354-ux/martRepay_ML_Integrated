"""Dynamic Income Monitoring and Adaptive Repayment Engine for SmartRepay.

Implements event-driven backend recalculation whenever new verified or simulated
earnings data arrives:
New Earnings Received -> Earnings Record Saved -> Repayment Capacity Recalculated ->
Upcoming Repayment Adjusted -> Updated Schedule Saved -> Notifications Sent.

Safety guarantees:
- Atomic SQLite transaction with idempotency protection via unique event_key.
- Rejected or unconsented earnings records are logged cleanly without mutating repayment schedules.
- Preserves completed payments, maintains versioned schedules, respects remaining loan balance,
  and never erases or silently forgives debt on zero-income cycles.
"""
from __future__ import annotations

import hashlib
import json
import math
import secrets
import sqlite3
from datetime import date, datetime, timedelta
from typing import Any

import platform_adapters
import security_utils

ENGINE_RULE_VERSION = "smartrepay-adaptive-v1.0"
MIN_AFFORDABLE_FLOOR_INR = 50.0
VERIFIED_DATA_SOURCES = frozenset({"LIVE_PLATFORM_API", "UPLOADED_PDF_NBFC_VERIFIED", "NBFC_OFFICER_VERIFIED"})
VERIFIED_STATUSES = frozenset({"VERIFIED_API", "VERIFIED_PDF", "VERIFIED_NBFC"})


def is_verified_binding_record(data_source: str | None, verification_status: str | None) -> bool:
    """Return True only when earnings carry server-verified provenance and verification status."""
    return (
        str(data_source or "").strip().upper() in VERIFIED_DATA_SOURCES
        and str(verification_status or "").strip().upper() in VERIFIED_STATUSES
    )


def _compute_remaining_balance(loan_row: sqlite3.Row) -> float:
    approved = loan_row["approved_amount"]
    principal = float(approved if approved is not None else (loan_row["requested_amount"] or 0.0))
    repaid = float(loan_row["amount_repaid"] or 0.0)
    if loan_row["remaining_balance"] is not None:
        return round(max(0.0, float(loan_row["remaining_balance"])), 2)
    return round(max(0.0, principal - repaid), 2)


def _is_loan_eligible_for_adaptive(loan_row: sqlite3.Row) -> bool:
    status = str(loan_row["status"] or "").upper()
    if status in ("CLOSED", "REJECTED", "PENDING_NBFC_REVIEW", "UNDER_REVIEW", "CLARIFICATION_REQUESTED"):
        return False
    rem = _compute_remaining_balance(loan_row)
    if rem <= 0.0:
        return False
    if status in ("DISBURSED", "ACTIVE"):
        return True
    # Also support APPROVED loans once the worker accepted terms & authorized a mandate
    if status == "APPROVED":
        return bool(loan_row["loan_agreement_accepted"])
    return False


def _default_weekly_rate(loan_row: sqlite3.Row, settings_row: sqlite3.Row | None) -> float:
    rate = float(loan_row["collection_rate_pct"] or 0.0)
    if rate <= 0 and settings_row:
        rate = float(settings_row["default_collection_rate_pct"] or 12.0)
    # Clamp sensible collection band (5% - 35%)
    return max(5.0, min(35.0, rate if rate > 0 else 12.0))


def _default_max_cap(loan_row: sqlite3.Row, settings_row: sqlite3.Row | None) -> float:
    cap = float(loan_row["max_collection_amount"] or 0.0)
    if cap <= 0 and settings_row:
        cap = float(settings_row["default_max_cycle_cap"] or 700.0)
    return max(100.0, cap if cap > 0 else 700.0)


def compute_adaptive_adjustment(
    *,
    loan: sqlite3.Row,
    earnings: dict[str, Any],
    recent_records: list[dict[str, Any]],
    settings: sqlite3.Row | None,
) -> dict[str, Any]:
    """Compute new repayment capacity, upcoming installment amount, and adjustment rationale."""
    remaining_balance = _compute_remaining_balance(loan)
    prev_amount = float(
        loan["current_repayment_amount"]
        if loan["current_repayment_amount"] is not None
        else (loan["max_collection_amount"] or 600.0)
    )
    prev_capacity = float(loan["last_repayment_capacity"] or prev_amount)
    rate_pct = _default_weekly_rate(loan, settings)
    max_cap = _default_max_cap(loan, settings)
    affordability_cap_pct = float(settings["affordability_cap_pct"] if settings else 25.0)

    period_type = str(earnings["period_type"]).upper()
    raw_net = float(earnings["net_earnings"] or 0.0)
    payout_status = str(earnings["payout_status"] or "PAID").upper()
    active_days = int(earnings["active_days"] or 0)
    inactive_days = int(earnings["inactive_days"] or 0)
    zero_days = int(earnings["zero_activity_days"] or 0)

    # Compute weekly-equivalent for incoming platform, then consolidate across other connected platforms in current 7-day cycle.
    cur_plat = str(earnings.get("platform") or "")
    try:
        cur_date = date.fromisoformat(str(earnings.get("activity_date") or date.today().isoformat()))
    except ValueError:
        cur_date = date.today()
    cycle_start = (cur_date - timedelta(days=6)).isoformat()
    cur_date_iso = cur_date.isoformat()

    if period_type == "DAILY":
        same_plat_daily_7d = sum(
            float(r["net_earnings"] or 0.0)
            for r in recent_records[:6]
            if str(r.get("platform") or cur_plat) == cur_plat and str(r.get("period_type") or "").upper() == "DAILY"
        )
        same_platform_weekly = round(raw_net + same_plat_daily_7d, 2)
    elif period_type == "MONTHLY":
        same_platform_weekly = round(raw_net / 4.0, 2)
    else:
        same_platform_weekly = round(raw_net, 2)

    # Consolidate distinct OTHER connected platforms active in the same 7-day cycle (excluding delayed/rejected)
    other_by_platform: dict[str, float] = {}
    for r in recent_records:
        rp = str(r.get("platform") or "")
        rd = str(r.get("activity_date") or "")
        rst = str(r.get("payout_status") or "PAID").upper()
        if not rp or rp == cur_plat or rst == "DELAYED":
            continue
        if rd < cycle_start or rd > cur_date_iso:
            continue
        rpt = str(r.get("period_type") or "WEEKLY").upper()
        rnet = float(r.get("net_earnings") or 0.0)
        if rnet <= 0:
            continue
        if rpt == "DAILY":
            other_by_platform[rp] = round(other_by_platform.get(rp, 0.0) + rnet, 2)
        elif rp not in other_by_platform:
            other_by_platform[rp] = round(rnet / 4.0 if rpt == "MONTHLY" else rnet, 2)

    consolidated_extra = round(sum(other_by_platform.values()), 2)
    weekly_equiv_income = round(same_platform_weekly + consolidated_extra, 2)
    consolidated_platforms = [cur_plat] + sorted(other_by_platform.keys()) if cur_plat else sorted(other_by_platform.keys())

    # Smooth capacity slightly if multiple recent weekly records exist, while staying responsive to shocks.
    prior_weeklies = [
        float(r["net_earnings"] or 0.0) * (0.25 if str(r.get("period_type")).upper() == "MONTHLY" else 1.0)
        for r in recent_records[:3]
        if str(r.get("period_type") or "WEEKLY").upper() in ("WEEKLY", "MONTHLY")
    ]
    avg_recent_weekly = round(sum(prior_weeklies) / len(prior_weeklies), 2) if prior_weeklies else weekly_equiv_income

    # Hardship conditions: ₹0 consolidated earnings, delayed payout, or full-week zero activity
    if (raw_net <= 0.0 and consolidated_extra <= 0.0) or weekly_equiv_income <= 0.0 or zero_days >= 7 or (active_days == 0 and raw_net <= 0.0 and consolidated_extra <= 0.0):
        return {
            "previous_amount": round(prev_amount, 2),
            "revised_amount": 0.0,
            "previous_capacity": round(prev_capacity, 2),
            "new_capacity": 0.0,
            "remaining_balance": remaining_balance,
            "adjustment_type": "HARDSHIP_DEFER",
            "hardship_flag": 1,
            "hardship_status": "DEFERRED_ZERO_EARNINGS",
            "reason": (
                f"Zero earnings recorded ({period_type} net ₹0, {zero_days} zero-activity days). "
                "Hardship safeguard applied: ₹0 forced deduction; installment deferred and NBFC notified without erasing principal."
            ),
            "breakdown": {
                "rule_version": ENGINE_RULE_VERSION,
                "period_type": period_type,
                "incoming_net_earnings": raw_net,
                "same_platform_weekly": same_platform_weekly,
                "consolidated_other_platforms": other_by_platform,
                "platforms_consolidated": consolidated_platforms,
                "weekly_equivalent_income": weekly_equiv_income,
                "active_days": active_days,
                "inactive_days": inactive_days,
                "payout_status": payout_status,
                "applied_rate_pct": 0.0,
                "max_cycle_cap": max_cap,
            },
        }

    if payout_status == "DELAYED":
        return {
            "previous_amount": round(prev_amount, 2),
            "revised_amount": 0.0,
            "previous_capacity": round(prev_capacity, 2),
            "new_capacity": round(weekly_equiv_income * (rate_pct / 100.0), 2),
            "remaining_balance": remaining_balance,
            "adjustment_type": "HARDSHIP_DEFER",
            "hardship_flag": 1,
            "hardship_status": "DEFERRED_DELAYED_PAYOUT",
            "reason": (
                f"Platform payout status is DELAYED for ₹{raw_net:,.0f} net earnings. "
                "Upcoming deduction paused (₹0 due immediately) until payout settles; principal remains preserved."
            ),
            "breakdown": {
                "rule_version": ENGINE_RULE_VERSION,
                "period_type": period_type,
                "incoming_net_earnings": raw_net,
                "weekly_equivalent_income": weekly_equiv_income,
                "payout_status": payout_status,
                "max_cycle_cap": max_cap,
            },
        }

    # Normal positive-earnings adaptive formula:
    # Weekly capacity = min(agreed max cycle cap, weekly_equiv_income * rate_pct / 100, monthly affordability share / 4)
    raw_capacity = round(weekly_equiv_income * (rate_pct / 100.0), 2)
    monthly_afford_weekly_cap = round((max(weekly_equiv_income, avg_recent_weekly) * (affordability_cap_pct / 100.0)), 2)

    # Apply low-activity cushion if inactive_days >= 3 in a weekly cycle (do not over-deduct after missed days)
    activity_factor = 0.85 if (period_type == "WEEKLY" and inactive_days >= 4 and weekly_equiv_income < 2000) else 1.0
    effective_capacity = round(raw_capacity * activity_factor, 2)

    capped_by_policy = min(effective_capacity, max_cap, monthly_afford_weekly_cap)
    revised = round(max(0.0, min(remaining_balance, capped_by_policy)), 2)

    # If revised < ₹50 but remaining_balance >= ₹50 and earnings are tiny (<₹400), defer rather than tiny micro-debit
    if 0 < revised < MIN_AFFORDABLE_FLOOR_INR and remaining_balance >= MIN_AFFORDABLE_FLOOR_INR:
        revised = 0.0
        adj_type = "HARDSHIP_DEFER"
        hardship_flag = 1
        hardship_status = "DEFERRED_LOW_CAPACITY"
        reason = (
            f"Weekly earnings ₹{weekly_equiv_income:,.0f} yield capacity ₹{effective_capacity:,.0f} below minimum affordable threshold "
            f"₹{MIN_AFFORDABLE_FLOOR_INR:,.0f}. Deferred safely without penalty."
        )
    else:
        hardship_flag = 0
        hardship_status = "NONE"
        consolidation_tag = (
            f" [Consolidated across {', '.join(consolidated_platforms)}]"
            if len(consolidated_platforms) > 1
            else ""
        )
        if revised >= remaining_balance and remaining_balance < capped_by_policy:
            adj_type = "CAPPED_BY_BALANCE"
            reason = (
                f"Earnings updated to ₹{weekly_equiv_income:,.0f} ({period_type}{consolidation_tag}); repayment capped at remaining principal "
                f"balance ₹{remaining_balance:,.2f}."
            )
        elif revised < prev_amount - 0.01:
            adj_type = "DECREASE"
            reason = (
                f"Earnings fell to ₹{weekly_equiv_income:,.0f} ({period_type}{consolidation_tag}, {active_days} active / {inactive_days} inactive days). "
                f"Upcoming repayment automatically reduced from ₹{prev_amount:,.0f} to ₹{revised:,.0f} ({rate_pct:.1f}% adaptive rule)."
            )
        elif revised > prev_amount + 0.01:
            adj_type = "INCREASE"
            reason = (
                f"Earnings rose to ₹{weekly_equiv_income:,.0f} ({period_type}{consolidation_tag}, {active_days} active days). "
                f"Upcoming repayment increased from ₹{prev_amount:,.0f} to ₹{revised:,.0f} within agreed ceiling ₹{max_cap:,.0f}."
            )
        else:
            adj_type = "UNCHANGED"
            reason = (
                f"Earnings update ₹{weekly_equiv_income:,.0f} ({period_type}{consolidation_tag}) keeps upcoming repayment at ₹{revised:,.0f}."
            )

    return {
        "previous_amount": round(prev_amount, 2),
        "revised_amount": round(revised, 2),
        "previous_capacity": round(prev_capacity, 2),
        "new_capacity": round(effective_capacity, 2),
        "remaining_balance": remaining_balance,
        "adjustment_type": adj_type,
        "hardship_flag": hardship_flag,
        "hardship_status": hardship_status,
        "reason": reason,
        "breakdown": {
            "rule_version": ENGINE_RULE_VERSION,
            "period_type": period_type,
            "incoming_net_earnings": raw_net,
            "same_platform_weekly": same_platform_weekly,
            "consolidated_other_platforms": other_by_platform,
            "platforms_consolidated": consolidated_platforms,
            "weekly_equivalent_income": weekly_equiv_income,
            "recent_weekly_avg": avg_recent_weekly,
            "applied_rate_pct": rate_pct,
            "activity_factor": activity_factor,
            "raw_capacity": raw_capacity,
            "effective_capacity": effective_capacity,
            "max_cycle_cap": max_cap,
            "monthly_afford_weekly_cap": monthly_afford_weekly_cap,
            "remaining_balance": remaining_balance,
        },
    }


def _rebuild_versioned_schedule(
    conn: sqlite3.Connection,
    *,
    loan_id: int,
    user_id: int,
    trigger_earnings_id: int,
    new_version_no: int,
    revised_next_amount: float,
    remaining_balance: float,
    reason: str,
    hardship_flag: int,
    max_cap: float,
) -> tuple[int, str, list[dict[str, Any]]]:
    """Archive inactive future rows, preserve PAID rows, and insert versioned schedule."""
    cur = conn.cursor()

    prev_ver_row = cur.execute(
        "SELECT id FROM repayment_schedule_versions WHERE loan_application_id=? ORDER BY version_no DESC, id DESC LIMIT 1",
        (loan_id,),
    ).fetchone()
    prev_ver_id = prev_ver_row["id"] if prev_ver_row else None

    # Preserve completed (PAID) rows untouched; mark previous unpaid active rows superseded.
    cur.execute(
        """UPDATE repayment_schedules
           SET is_active = 0
           WHERE loan_application_id = ? AND status NOT IN ('PAID', 'SETTLED')""",
        (loan_id,),
    )

    today = date.today()
    first_due = today + timedelta(days=7 if hardship_flag == 0 else 14)

    new_rows: list[dict[str, Any]] = []
    if remaining_balance > 0:
        max_paid_no_row = cur.execute(
            "SELECT COALESCE(MAX(installment_no), 0) FROM repayment_schedules WHERE loan_application_id=? AND status IN ('PAID', 'SETTLED')",
            (loan_id,),
        ).fetchone()
        start_no = int(max_paid_no_row[0] or 0) + 1

        if hardship_flag or revised_next_amount <= 0:
            # First installment deferred at ₹0; remaining principal shifted to subsequent baseline cycle
            baseline = round(min(remaining_balance, max_cap * 0.8), 2)
            new_rows.append(
                {
                    "installment_no": start_no,
                    "due_date": (today + timedelta(days=7)).isoformat(),
                    "recommended_amount": 0.0,
                    "flexible_min_amount": 0.0,
                    "option_type": "HARDSHIP_DEFERRED",
                    "status": "DEFERRED",
                    "simulated_payment_status": "SIMULATED_DEFERRED",
                }
            )
            rem_after = remaining_balance
            idx = start_no + 1
            step = 1
            while rem_after > 0.01 and step <= 12:
                amt = round(min(rem_after, baseline if step < 12 else rem_after), 2)
                new_rows.append(
                    {
                        "installment_no": idx,
                        "due_date": (today + timedelta(days=7 * (step + 1))).isoformat(),
                        "recommended_amount": amt,
                        "flexible_min_amount": round(amt * 0.5, 2),
                        "option_type": "ADAPTIVE_POST_HARDSHIP",
                        "status": "UPCOMING",
                        "simulated_payment_status": "SIMULATED_SCHEDULED",
                    }
                )
                rem_after = round(rem_after - amt, 2)
                idx += 1
                step += 1
        else:
            # Upcoming installment uses the dynamically adjusted amount; future installments balance remainder cleanly
            rem_after = round(remaining_balance - revised_next_amount, 2)
            new_rows.append(
                {
                    "installment_no": start_no,
                    "due_date": first_due.isoformat(),
                    "recommended_amount": revised_next_amount,
                    "flexible_min_amount": round(revised_next_amount * 0.6, 2),
                    "option_type": "ADAPTIVE_LIVE",
                    "status": "UPCOMING",
                    "simulated_payment_status": "SIMULATED_SCHEDULED",
                }
            )
            follow_amt = max(revised_next_amount, min(max_cap, round(rem_after / 3.0, 2))) if rem_after > 0 else 0.0
            idx = start_no + 1
            step = 1
            while rem_after > 0.01 and step <= 11:
                amt = round(min(rem_after, follow_amt if step < 11 else rem_after), 2)
                new_rows.append(
                    {
                        "installment_no": idx,
                        "due_date": (first_due + timedelta(days=7 * step)).isoformat(),
                        "recommended_amount": amt,
                        "flexible_min_amount": round(amt * 0.6, 2),
                        "option_type": "ADAPTIVE_PROJECTED",
                        "status": "SCHEDULED",
                        "simulated_payment_status": "SIMULATED_SCHEDULED",
                    }
                )
                rem_after = round(rem_after - amt, 2)
                idx += 1
                step += 1

    for row in new_rows:
        cur.execute(
            """INSERT INTO repayment_schedules
               (loan_application_id, user_id, installment_no, due_date, recommended_amount, flexible_min_amount,
                option_type, status, version_no, trigger_earnings_id, adjusted_reason, is_active, simulated_payment_status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
            (
                loan_id,
                user_id,
                row["installment_no"],
                row["due_date"],
                row["recommended_amount"],
                row["flexible_min_amount"],
                row["option_type"],
                row["status"],
                new_version_no,
                trigger_earnings_id,
                reason,
                row["simulated_payment_status"],
            ),
        )

    next_due = new_rows[0]["due_date"] if new_rows else None
    cur.execute(
        """INSERT INTO repayment_schedule_versions
           (loan_application_id, version_no, trigger_earnings_id, previous_version_id, schedule_json,
            next_due_date, next_repayment_amount, policy_version)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            loan_id,
            new_version_no,
            trigger_earnings_id,
            prev_ver_id,
            json.dumps(new_rows),
            next_due,
            revised_next_amount,
            ENGINE_RULE_VERSION,
        ),
    )
    return cur.lastrowid, (next_due or date.today().isoformat()), new_rows


def _resolve_institution_officer_id(cur: sqlite3.Cursor, inst_id: int | None, preferred_officer_id: int | None = None) -> int | None:
    """Resolve an active verified NBFC officer belonging strictly to inst_id."""
    if not inst_id:
        return None
    if preferred_officer_id:
        row = cur.execute(
            "SELECT id FROM users WHERE id=? AND role='NBFC_OFFICER' AND nbfc_institution_id=? AND is_verified=1",
            (preferred_officer_id, inst_id),
        ).fetchone()
        if row:
            return int(row[0])
    row = cur.execute(
        "SELECT id FROM users WHERE role='NBFC_OFFICER' AND nbfc_institution_id=? AND is_verified=1 ORDER BY id LIMIT 1",
        (inst_id,),
    ).fetchone()
    return int(row[0]) if row else None


def _load_institution_settings(cur: sqlite3.Cursor, inst_id: int | None) -> sqlite3.Row | None:
    """Load policy settings strictly for inst_id (never cross-tenant)."""
    if not inst_id:
        return None
    return cur.execute(
        "SELECT * FROM nbfc_settings WHERE nbfc_institution_id = ?",
        (int(inst_id),),
    ).fetchone()


def ingest_earnings_and_recalculate(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    raw_payload: dict[str, Any],
    trusted_source: str = "WORKER_SELF_REPORTED",
    trusted_verification_status: str = "PENDING_REVIEW",
    actor_user_id: int | None = None,
    actor_role: str = "SYSTEM",
    nbfc_institution_id: int | None = None,
    ip_address: str = "127.0.0.1",
) -> dict[str, Any]:
    """Atomically save an earnings record and trigger binding recalculation ONLY when verified."""
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    worker = cur.execute(
        """SELECT id, full_name, phone, primary_platform, verified_platform, partner_id, verified_partner_id
           FROM users WHERE id=? AND role='GIG_WORKER'""",
        (user_id,),
    ).fetchone()
    if not worker:
        raise ValueError("Worker account not found.")

    platform = str(raw_payload.get("platform") or worker["verified_platform"] or worker["primary_platform"] or "").strip()
    partner_id = str(raw_payload.get("partner_id") or worker["verified_partner_id"] or worker["partner_id"] or f"SRW{user_id:06d}").strip()
    adapter = platform_adapters.get_platform_adapter(platform)
    normalized = adapter.normalize_update(
        raw_payload,
        partner_id=partner_id,
        trusted_source=trusted_source,
        trusted_verification_status=trusted_verification_status,
    )

    if not normalized["consent_verified"]:
        raise ValueError("Worker data-source consent is required before processing earnings updates.")

    explicit_key = str(raw_payload.get("event_key") or "").strip()
    if explicit_key:
        event_key = explicit_key
    else:
        fingerprint = f"{user_id}|{normalized['platform']}|{normalized['period_type']}|{normalized['activity_date']}|{normalized['net_earnings']}|{normalized['completed_jobs']}|{normalized['payout_status']}|{normalized['data_source']}"
        event_key = "EVT-" + hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:24].upper()

    # Prevent duplicate processing of identical earnings event OR duplicate platform payout_reference
    existing_evt = cur.execute(
        "SELECT id, verification_status, net_earnings FROM earnings_activity_records WHERE event_key=?",
        (event_key,),
    ).fetchone()
    if not existing_evt and normalized.get("payout_reference"):
        existing_evt = cur.execute(
            "SELECT id, verification_status, net_earnings FROM earnings_activity_records WHERE user_id=? AND platform=? AND payout_reference=?",
            (user_id, normalized["platform"], normalized["payout_reference"]),
        ).fetchone()
    if existing_evt:
        return {
            "success": True,
            "duplicate": True,
            "earnings_id": existing_evt["id"],
            "event_key": event_key,
            "payout_reference": normalized.get("payout_reference"),
            "adjustments": [],
            "message": f"Duplicate earnings or payout reference ignored safely (existing record #{existing_evt['id']}).",
        }

    # Save incoming earnings & work-activity record
    cur.execute(
        """INSERT INTO earnings_activity_records
           (user_id, platform, partner_id, event_key, period_type, activity_date, period_start, period_end,
            gross_earnings, deductions_amount, net_earnings, completed_jobs, active_days, inactive_days,
            zero_activity_days, working_frequency_delta, payout_status, data_source, verification_status,
            consent_verified, raw_payload_json, incentives_amount, adjustments_amount, payout_reference,
            payout_date, connection_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            user_id,
            normalized["platform"],
            normalized["partner_id"],
            event_key,
            normalized["period_type"],
            normalized["activity_date"],
            normalized["period_start"],
            normalized["period_end"],
            normalized["gross_earnings"],
            normalized["deductions_amount"],
            normalized["net_earnings"],
            normalized["completed_jobs"],
            normalized["active_days"],
            normalized["inactive_days"],
            normalized["zero_activity_days"],
            normalized["working_frequency_delta"],
            normalized["payout_status"],
            normalized["data_source"],
            normalized["verification_status"],
            1 if normalized["consent_verified"] else 0,
            json.dumps(raw_payload),
            normalized["incentives_amount"],
            normalized["adjustments_amount"],
            normalized["payout_reference"],
            normalized["payout_date"],
            normalized["connection_id"],
        ),
    )
    earnings_id = cur.lastrowid

    # If record itself was rejected, log and do NOT alter repayment schedules
    if normalized["verification_status"] == "REJECTED":
        security_utils.log_audit(
            conn,
            action="EARNINGS_RECORD_REJECTED",
            actor_user_id=actor_user_id or user_id,
            actor_role=actor_role,
            target_type="earnings_activity_records",
            target_id=earnings_id,
            status="REJECTED",
            detail=f"Rejected earnings update {event_key}; no repayment recalculation performed.",
            ip_address=ip_address,
        )
        return {
            "success": True,
            "duplicate": False,
            "rejected": True,
            "earnings_id": earnings_id,
            "event_key": event_key,
            "normalized": normalized,
            "adjustments": [],
            "message": "Earnings record flagged REJECTED; repayment schedule was NOT altered.",
        }

    # Check verified provenance gate BEFORE touching any loan repayment schedule
    is_sim = (
        normalized["verification_status"] == "SIMULATED_ONLY"
        or normalized["data_source"] in ("SIMULATED_TEST_DATA", "SYNTHETIC_SIMULATION")
    )
    if nbfc_institution_id is not None:
        loans = cur.execute(
            """SELECT * FROM loan_applications
               WHERE user_id = ? AND nbfc_institution_id = ?
               ORDER BY id DESC""",
            (user_id, int(nbfc_institution_id)),
        ).fetchall()
    else:
        loans = cur.execute(
            """SELECT * FROM loan_applications
               WHERE user_id = ?
               ORDER BY id DESC""",
            (user_id,),
        ).fetchall()

    if is_sim:
        sim_recent = [
            dict(r)
            for r in cur.execute(
                """SELECT id, platform, period_type, activity_date, net_earnings, active_days, inactive_days, payout_status
                   FROM earnings_activity_records
                   WHERE user_id=? AND id<>? AND verification_status IN ('VERIFIED_API','VERIFIED_PDF','VERIFIED_NBFC','SIMULATED_ONLY')
                   ORDER BY activity_date DESC, id DESC LIMIT 25""",
                (user_id, earnings_id),
            ).fetchall()
        ]
        simulated_preview = [
            {
                "loan_application_id": loan["id"],
                **compute_adaptive_adjustment(
                    loan=loan,
                    earnings=normalized,
                    recent_records=sim_recent,
                    settings=_load_institution_settings(cur, loan["nbfc_institution_id"]),
                ),
            }
            for loan in loans
            if _is_loan_eligible_for_adaptive(loan)
        ]
        security_utils.log_audit(
            conn,
            action="SIMULATED_EARNINGS_PREVIEWED",
            actor_user_id=actor_user_id or user_id,
            actor_role=actor_role,
            target_type="earnings_activity_records",
            target_id=earnings_id,
            status="SIMULATED_ONLY",
            detail=f"Simulated earnings #{earnings_id} (₹{normalized['net_earnings']}) recorded; real loan schedules untouched.",
            ip_address=ip_address,
        )
        return {
            "success": True,
            "duplicate": False,
            "rejected": False,
            "simulation_only": True,
            "binding_recalculation": False,
            "earnings_id": earnings_id,
            "event_key": event_key,
            "normalized": normalized,
            "adjustments": [],
            "simulated_preview": simulated_preview,
            "nbfc_sse_events": [],
            "message": "Simulated test data saved as SIMULATED_ONLY; real loan servicing schedules were NOT modified.",
        }

    if not is_verified_binding_record(normalized["data_source"], normalized["verification_status"]):
        target_inst_ids: list[int] = []
        if nbfc_institution_id is not None:
            target_inst_ids = [int(nbfc_institution_id)]
        else:
            seen_inst: set[int] = set()
            for ln in loans:
                ln_inst = ln["nbfc_institution_id"]
                if ln_inst is not None and int(ln_inst) not in seen_inst:
                    seen_inst.add(int(ln_inst))
                    target_inst_ids.append(int(ln_inst))
            if not target_inst_ids:
                active_insts = cur.execute(
                    "SELECT id FROM nbfc_institutions WHERE UPPER(TRIM(status)) IN ('ACTIVE_VERIFIED', 'DEMO_ONLY') ORDER BY id"
                ).fetchall()
                if len(active_insts) == 1:
                    target_inst_ids = [int(active_insts[0][0])]

        nbfc_title = "Earnings Update Pending Verification"
        nbfc_msg = (
            f"{worker['full_name']} ({normalized['platform']}) submitted unverified earnings "
            f"₹{normalized['net_earnings']:,.0f} (#EARN-{earnings_id}, {normalized['data_source']}). Awaiting verification."
        )
        pending_sse_events: list[dict[str, Any]] = []
        for inst_id in target_inst_ids:
            nbfc_uid = _resolve_institution_officer_id(cur, inst_id)
            cur.execute(
                """INSERT INTO nbfc_notifications
                   (nbfc_institution_id, nbfc_user_id, worker_user_id, worker_name, worker_id_label,
                    platform, notification_type, title, message, application_status)
                   VALUES (?, ?, ?, ?, ?, ?, 'EARNINGS_PENDING_VERIFICATION', ?, ?, 'PENDING_REVIEW')""",
                (inst_id, nbfc_uid, user_id, worker["full_name"], f"SRW{user_id:06d}", normalized["platform"], nbfc_title, nbfc_msg),
            )
            pending_sse_events.append(
                {
                    "id": cur.lastrowid,
                    "nbfc_institution_id": inst_id,
                    "nbfc_user_id": nbfc_uid,
                    "worker_name": worker["full_name"],
                    "platform": normalized["platform"],
                    "title": nbfc_title,
                    "message": nbfc_msg,
                    "notification_type": "EARNINGS_PENDING_VERIFICATION",
                }
            )
        security_utils.log_audit(
            conn,
            action="EARNINGS_PENDING_VERIFICATION",
            actor_user_id=actor_user_id or user_id,
            actor_role=actor_role,
            target_type="earnings_activity_records",
            target_id=earnings_id,
            status="PENDING_REVIEW",
            detail=f"Unverified earnings #{earnings_id} (₹{normalized['net_earnings']}, {normalized['data_source']}) stored without binding recalculation.",
            ip_address=ip_address,
        )
        return {
            "success": True,
            "duplicate": False,
            "rejected": False,
            "unverified": True,
            "binding_recalculation": False,
            "earnings_id": earnings_id,
            "event_key": event_key,
            "normalized": normalized,
            "adjustments": [],
            "nbfc_sse_events": pending_sse_events,
            "message": "Earnings recorded as PENDING_REVIEW (unverified). Real repayment schedules are unchanged until verified by NBFC or live API.",
        }

    adjustments, nbfc_sse_events = _apply_binding_recalculation(
        conn,
        user_id=user_id,
        earnings_id=earnings_id,
        worker=worker,
        normalized=normalized,
        loans=loans,
        settings_row=None,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        ip_address=ip_address,
    )

    return {
        "success": True,
        "duplicate": False,
        "rejected": False,
        "unverified": False,
        "simulation_only": False,
        "binding_recalculation": True,
        "earnings_id": earnings_id,
        "event_key": event_key,
        "normalized": normalized,
        "adjustments": adjustments,
        "nbfc_sse_events": nbfc_sse_events,
        "message": (
            f"Verified earnings saved and {len(adjustments)} loan schedule(s) automatically recalculated."
            if adjustments
            else "Verified earnings saved. No active adaptive loan required schedule adjustment."
        ),
    }


def _apply_binding_recalculation(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    earnings_id: int,
    worker: sqlite3.Row,
    normalized: dict[str, Any],
    loans: list[sqlite3.Row],
    settings_row: sqlite3.Row | None,
    actor_user_id: int | None,
    actor_role: str,
    ip_address: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Execute binding adaptive schedule recalculation strictly from verified earnings records."""
    cur = conn.cursor()
    recent_records = [
        dict(r)
        for r in cur.execute(
            """SELECT id, platform, period_type, activity_date, net_earnings, active_days, inactive_days, payout_status
               FROM earnings_activity_records
               WHERE user_id=? AND id<>?
                 AND verification_status IN ('VERIFIED_API', 'VERIFIED_PDF', 'VERIFIED_NBFC')
                 AND data_source IN ('LIVE_PLATFORM_API', 'UPLOADED_PDF_NBFC_VERIFIED', 'NBFC_OFFICER_VERIFIED')
               ORDER BY activity_date DESC, id DESC LIMIT 25""",
            (user_id, earnings_id),
        ).fetchall()
    ]

    adjustments: list[dict[str, Any]] = []
    nbfc_sse_events: list[dict[str, Any]] = []

    for loan in loans:
        if not _is_loan_eligible_for_adaptive(loan):
            continue

        loan_inst_id = int(loan["nbfc_institution_id"]) if loan["nbfc_institution_id"] is not None else None
        loan_settings = settings_row if settings_row is not None else _load_institution_settings(cur, loan_inst_id)
        calc = compute_adaptive_adjustment(
            loan=loan,
            earnings=normalized,
            recent_records=recent_records,
            settings=loan_settings,
        )

        new_ver = int(loan["schedule_version"] or 1) + 1
        max_cap = _default_max_cap(loan, loan_settings)
        sched_ver_id, next_due, _ = _rebuild_versioned_schedule(
            conn,
            loan_id=loan["id"],
            user_id=user_id,
            trigger_earnings_id=earnings_id,
            new_version_no=new_ver,
            revised_next_amount=calc["revised_amount"],
            remaining_balance=calc["remaining_balance"],
            reason=calc["reason"],
            hardship_flag=calc["hardship_flag"],
            max_cap=max_cap,
        )

        cur.execute(
            """UPDATE loan_applications
               SET current_repayment_amount = ?,
                   previous_repayment_amount = ?,
                   next_repayment_date = ?,
                   last_repayment_capacity = ?,
                   last_adjustment_reason = ?,
                   last_adjustment_at = CURRENT_TIMESTAMP,
                   hardship_status = ?,
                   schedule_version = ?,
                   remaining_balance = ?,
                   updated_at = CURRENT_TIMESTAMP
               WHERE id = ?""",
            (
                calc["revised_amount"],
                calc["previous_amount"],
                next_due,
                calc["new_capacity"],
                calc["reason"],
                calc["hardship_status"],
                new_ver,
                calc["remaining_balance"],
                loan["id"],
            ),
        )

        cur.execute(
            """INSERT INTO repayment_adjustments
               (loan_application_id, user_id, trigger_earnings_id, schedule_version_id,
                previous_amount, revised_amount, previous_capacity, new_capacity, earnings_amount,
                remaining_balance_before, remaining_balance_after, adjustment_type, hardship_flag,
                adjustment_reason, rule_version, calculation_breakdown_json, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'APPLIED')""",
            (
                loan["id"],
                user_id,
                earnings_id,
                sched_ver_id,
                calc["previous_amount"],
                calc["revised_amount"],
                calc["previous_capacity"],
                calc["new_capacity"],
                normalized["net_earnings"],
                calc["remaining_balance"],
                calc["remaining_balance"],
                calc["adjustment_type"],
                calc["hardship_flag"],
                calc["reason"],
                ENGINE_RULE_VERSION,
                json.dumps(calc["breakdown"]),
            ),
        )
        adj_id = cur.lastrowid

        worker_title = (
            "Hardship Deferral Applied (₹0 Due)"
            if calc["hardship_flag"]
            else "Repayment Automatically Revised"
        )
        worker_msg = (
            f"Your repayment amount has been automatically revised from ₹{calc['previous_amount']:,.0f} "
            f"to ₹{calc['revised_amount']:,.0f} because your verified earnings changed "
            f"(₹{normalized['net_earnings']:,.0f} {normalized['period_type'].lower()}, next due {next_due}). {calc['reason']}"
        )
        cur.execute(
            "INSERT INTO worker_notifications (user_id, loan_application_id, title, message) VALUES (?, ?, ?, ?)",
            (user_id, loan["id"], worker_title, worker_msg),
        )

        nbfc_title = (
            f"Hardship Alert on Loan #{loan['id']}"
            if calc["hardship_flag"]
            else f"Adaptive Repayment Updated #{loan['id']}"
        )
        nbfc_msg = (
            f"{worker['full_name']} ({normalized['platform']}): {calc['adjustment_type']} "
            f"₹{calc['previous_amount']:,.0f} -> ₹{calc['revised_amount']:,.0f} after ₹{normalized['net_earnings']:,.0f} verified earnings. "
            f"Remaining balance: ₹{calc['remaining_balance']:,.0f}."
        )
        nbfc_user_id = _resolve_institution_officer_id(
            cur,
            loan_inst_id,
            preferred_officer_id=actor_user_id if actor_role == "NBFC_OFFICER" else loan["decided_by_nbfc_id"],
        )
        cur.execute(
            """INSERT INTO nbfc_notifications
               (nbfc_institution_id, nbfc_user_id, loan_application_id, worker_user_id, worker_name, worker_id_label,
                platform, requested_amount, notification_type, title, message, application_status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                loan_inst_id,
                nbfc_user_id,
                loan["id"],
                user_id,
                worker["full_name"],
                f"SRW{user_id:06d}",
                normalized["platform"],
                loan["requested_amount"],
                "HARDSHIP_REVIEW" if calc["hardship_flag"] else "ADAPTIVE_REPAYMENT_ADJUSTED",
                nbfc_title,
                nbfc_msg,
                loan["status"],
            ),
        )
        nbfc_notif_id = cur.lastrowid
        nbfc_sse_events.append(
            {
                "id": nbfc_notif_id,
                "nbfc_institution_id": loan_inst_id,
                "nbfc_user_id": nbfc_user_id,
                "loan_application_id": loan["id"],
                "worker_name": worker["full_name"],
                "platform": normalized["platform"],
                "title": nbfc_title,
                "message": nbfc_msg,
                "notification_type": "HARDSHIP_REVIEW" if calc["hardship_flag"] else "ADAPTIVE_REPAYMENT_ADJUSTED",
            }
        )

        security_utils.log_audit(
            conn,
            action="ADAPTIVE_REPAYMENT_RECALCULATED",
            actor_user_id=actor_user_id or user_id,
            actor_role=actor_role,
            target_type="loan_application",
            target_id=loan["id"],
            status=calc["adjustment_type"],
            detail=(
                f"Verified Earnings #{earnings_id} (₹{normalized['net_earnings']}) -> Schedule v{new_ver}: "
                f"₹{calc['previous_amount']} -> ₹{calc['revised_amount']}"
            ),
            ip_address=ip_address,
        )

        adjustments.append(
            {
                "adjustment_id": adj_id,
                "loan_application_id": loan["id"],
                "schedule_version": new_ver,
                "next_due_date": next_due,
                **calc,
            }
        )

    if not adjustments:
        security_utils.log_audit(
            conn,
            action="EARNINGS_RECORDED_NO_ACTIVE_LOAN",
            actor_user_id=actor_user_id or user_id,
            actor_role=actor_role,
            target_type="earnings_activity_records",
            target_id=earnings_id,
            status="SAVED",
            detail=f"Verified earnings #{earnings_id} saved (₹{normalized['net_earnings']}); worker has no active adaptive loan.",
            ip_address=ip_address,
        )

    return adjustments, nbfc_sse_events


def review_earnings_record(
    conn: sqlite3.Connection,
    *,
    earnings_id: int,
    decision: str,
    review_note: str,
    actor_nbfc_id: int,
    nbfc_institution_id: int | None = None,
    ip_address: str = "127.0.0.1",
) -> dict[str, Any]:
    """Authorized NBFC officer verification/rejection of a pending self-reported earnings record."""
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    decision_u = str(decision or "").strip().upper()
    if decision_u not in ("VERIFIED", "REJECTED"):
        raise ValueError("Decision must be VERIFIED or REJECTED.")

    rec = cur.execute("SELECT * FROM earnings_activity_records WHERE id=?", (earnings_id,)).fetchone()
    if not rec:
        raise ValueError("Earnings record not found.")

    if nbfc_institution_id is not None:
        has_rel = cur.execute(
            "SELECT 1 FROM loan_applications WHERE user_id = ? AND nbfc_institution_id = ? LIMIT 1",
            (rec["user_id"], int(nbfc_institution_id)),
        ).fetchone()
        if not has_rel:
            raise PermissionError("Earnings record does not belong to your NBFC institution.")

    if str(rec["data_source"] or "").upper() == "SIMULATED_TEST_DATA" or str(rec["verification_status"] or "").upper() == "SIMULATED_ONLY":
        raise ValueError("Simulated test data cannot be verified or promoted into real loan servicing.")
    if str(rec["verification_status"] or "").upper() != "PENDING_REVIEW":
        raise ValueError(f"Earnings record #{earnings_id} has already been finalized ({rec['verification_status']}).")

    worker = cur.execute(
        "SELECT id, full_name, phone, primary_platform, verified_platform, partner_id, verified_partner_id FROM users WHERE id=? AND role='GIG_WORKER'",
        (rec["user_id"],),
    ).fetchone()
    if not worker:
        raise ValueError("Target worker account not found.")

    if decision_u == "REJECTED":
        cur.execute(
            "UPDATE earnings_activity_records SET verification_status='REJECTED' WHERE id=?",
            (earnings_id,),
        )
        cur.execute(
            "INSERT INTO worker_notifications (user_id, title, message) VALUES (?, ?, ?)",
            (
                worker["id"],
                "Earnings submission rejected",
                f"Your earnings submission #EARN-{earnings_id} (₹{float(rec['net_earnings'] or 0):,.0f}) was rejected by the NBFC officer. {review_note}".strip(),
            ),
        )
        security_utils.log_audit(
            conn,
            action="NBFC_EARNINGS_REJECTED",
            actor_user_id=actor_nbfc_id,
            actor_role="NBFC_OFFICER",
            target_type="earnings_activity_records",
            target_id=earnings_id,
            status="REJECTED",
            detail=review_note or f"Rejected earnings #{earnings_id}",
            ip_address=ip_address,
        )
        return {
            "success": True,
            "earnings_id": earnings_id,
            "decision": "REJECTED",
            "adjustments": [],
            "nbfc_sse_events": [],
            "message": f"Earnings record #{earnings_id} rejected; repayment schedules unchanged.",
        }

    new_source = "NBFC_OFFICER_VERIFIED"
    new_status = "VERIFIED_NBFC"
    cur.execute(
        "UPDATE earnings_activity_records SET verification_status=?, data_source=? WHERE id=?",
        (new_status, new_source, earnings_id),
    )
    normalized = {
        "platform": rec["platform"],
        "partner_id": rec["partner_id"],
        "period_type": rec["period_type"],
        "activity_date": rec["activity_date"],
        "net_earnings": float(rec["net_earnings"] or 0.0),
        "active_days": int(rec["active_days"] or 0),
        "inactive_days": int(rec["inactive_days"] or 0),
        "zero_activity_days": int(rec["zero_activity_days"] or 0),
        "payout_status": rec["payout_status"],
        "data_source": new_source,
        "verification_status": new_status,
    }
    if nbfc_institution_id is not None:
        loans = cur.execute(
            "SELECT * FROM loan_applications WHERE user_id = ? AND nbfc_institution_id = ? ORDER BY id DESC",
            (worker["id"], int(nbfc_institution_id)),
        ).fetchall()
    else:
        loans = cur.execute(
            "SELECT * FROM loan_applications WHERE user_id = ? ORDER BY id DESC",
            (worker["id"],),
        ).fetchall()
    adjustments, nbfc_sse_events = _apply_binding_recalculation(
        conn,
        user_id=int(worker["id"]),
        earnings_id=earnings_id,
        worker=worker,
        normalized=normalized,
        loans=loans,
        settings_row=None,
        actor_user_id=actor_nbfc_id,
        actor_role="NBFC_OFFICER",
        ip_address=ip_address,
    )
    security_utils.log_audit(
        conn,
        action="NBFC_EARNINGS_VERIFIED",
        actor_user_id=actor_nbfc_id,
        actor_role="NBFC_OFFICER",
        target_type="earnings_activity_records",
        target_id=earnings_id,
        status=new_status,
        detail=review_note or f"Verified earnings #{earnings_id}; triggered {len(adjustments)} recalculation(s).",
        ip_address=ip_address,
    )
    return {
        "success": True,
        "earnings_id": earnings_id,
        "decision": new_status,
        "adjustments": adjustments,
        "nbfc_sse_events": nbfc_sse_events,
        "message": f"Earnings #{earnings_id} verified ({new_status}); {len(adjustments)} loan schedule(s) updated.",
    }


def record_simulated_payment(
    conn: sqlite3.Connection,
    *,
    loan_id: int,
    actor_user_id: int,
    actor_role: str,
    nbfc_institution_id: int | None = None,
    simulate_outcome: str = "SIMULATED_COLLECTED",
    ip_address: str = "127.0.0.1",
) -> dict[str, Any]:
    """Execute a clearly-labelled simulated payment cycle without touching real bank APIs."""
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    loan = cur.execute("SELECT * FROM loan_applications WHERE id=?", (loan_id,)).fetchone()
    if not loan:
        raise ValueError("Loan application not found.")
    if nbfc_institution_id is not None:
        loan_inst = loan["nbfc_institution_id"]
        if loan_inst is None or int(loan_inst) != int(nbfc_institution_id):
            raise PermissionError("Loan does not belong to this NBFC institution.")
    if not _is_loan_eligible_for_adaptive(loan):
        raise ValueError("Loan has no remaining balance or is not in an active servicing status.")

    outcome = str(simulate_outcome or "SIMULATED_COLLECTED").strip().upper()
    if outcome not in ("SIMULATED_COLLECTED", "SIMULATED_FAILED", "SIMULATED_DEFERRED"):
        raise ValueError("simulate_outcome must be SIMULATED_COLLECTED, SIMULATED_FAILED, or SIMULATED_DEFERRED.")

    remaining = _compute_remaining_balance(loan)
    scheduled_amt = float(
        loan["current_repayment_amount"]
        if loan["current_repayment_amount"] is not None
        else (loan["max_collection_amount"] or 600.0)
    )
    due_amt = round(min(remaining, max(0.0, scheduled_amt)), 2)

    upcoming_row = cur.execute(
        """SELECT * FROM repayment_schedules
           WHERE loan_application_id=? AND is_active=1 AND status IN ('UPCOMING', 'SCHEDULED', 'PROPOSED')
           ORDER BY installment_no ASC LIMIT 1""",
        (loan_id,),
    ).fetchone()

    cycle_date = upcoming_row["due_date"] if upcoming_row else (loan["next_repayment_date"] or date.today().isoformat())
    tx_ref = f"SIM-TXN-{loan_id}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"

    collected = due_amt if outcome == "SIMULATED_COLLECTED" else 0.0
    new_repaid = round(float(loan["amount_repaid"] or 0.0) + collected, 2)
    new_remaining = round(max(0.0, remaining - collected), 2)
    new_status = "CLOSED" if new_remaining <= 0.0 and outcome == "SIMULATED_COLLECTED" else loan["status"]

    cur.execute(
        """INSERT INTO repayment_transactions
           (loan_application_id, user_id, payout_reference, cycle_date, payout_net_amount,
            calculated_amount, collected_amount, status, transaction_reference, note)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            loan_id,
            loan["user_id"],
            tx_ref,
            cycle_date,
            0.0,
            due_amt,
            collected,
            outcome,
            tx_ref,
            f"Simulated NACH/UPI Autopay execution ({outcome}); no live bank debit occurred.",
        ),
    )

    if upcoming_row:
        cur.execute(
            """UPDATE repayment_schedules
               SET status = ?, paid_amount = ?, simulated_payment_status = ?
               WHERE id = ?""",
            (
                "PAID" if outcome == "SIMULATED_COLLECTED" else ("FAILED" if outcome == "SIMULATED_FAILED" else "DEFERRED"),
                collected,
                outcome,
                upcoming_row["id"],
            ),
        )

    cur.execute(
        """UPDATE loan_applications
           SET amount_repaid = ?, remaining_balance = ?, status = ?, updated_at = CURRENT_TIMESTAMP
           WHERE id = ?""",
        (new_repaid, new_remaining, new_status, loan_id),
    )

    security_utils.log_audit(
        conn,
        action="SIMULATED_REPAYMENT_EVENT",
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        target_type="loan_application",
        target_id=loan_id,
        status=outcome,
        detail=f"Collected ₹{collected}, remaining ₹{new_remaining} (simulated only).",
        ip_address=ip_address,
    )

    return {
        "success": True,
        "loan_application_id": loan_id,
        "outcome": outcome,
        "collected_amount": collected,
        "amount_repaid": new_repaid,
        "remaining_balance": new_remaining,
        "loan_status": new_status,
        "transaction_reference": tx_ref,
        "simulated_notice": "Simulated payment execution only; no live bank API or real money transfer.",
    }


def _apply_ledger_outcome(
    cur: sqlite3.Cursor,
    *,
    loan: sqlite3.Row,
    schedule_id: int | None,
    schedule_status: str,
    schedule_payment_status: str,
    collected_amount: float,
) -> tuple[float, float, str]:
    """Update repayment_schedules and loan_applications balances atomically for a collected or deferred cycle."""
    remaining = _compute_remaining_balance(loan)
    collected = round(min(remaining, max(0.0, float(collected_amount or 0.0))), 2)
    new_repaid = round(float(loan["amount_repaid"] or 0.0) + collected, 2)
    new_remaining = round(max(0.0, remaining - collected), 2)
    new_status = "CLOSED" if (new_remaining <= 0.0 and schedule_status == "PAID") else loan["status"]

    if schedule_id is not None:
        cur.execute(
            """UPDATE repayment_schedules
               SET status = ?, paid_amount = ?, simulated_payment_status = ?
               WHERE id = ?""",
            (schedule_status, collected, schedule_payment_status, int(schedule_id)),
        )

    cur.execute(
        """UPDATE loan_applications
           SET amount_repaid = ?, remaining_balance = ?, status = ?, updated_at = CURRENT_TIMESTAMP
           WHERE id = ?""",
        (new_repaid, new_remaining, new_status, int(loan["id"])),
    )
    return new_repaid, new_remaining, new_status


def required_pdn_lead_hours(billing_cycle: str | None) -> int:
    """Return NPCI/PayU pre-debit notification lead hours (48h for WEEKLY/MONTHLY, 24h for DAILY/ADHOC)."""
    cycle = str(billing_cycle or "WEEKLY").strip().upper()
    if cycle in ("DAILY", "ADHOC", "ONCE"):
        return 24
    return 48


def stage_autopay_collection_request(
    conn: sqlite3.Connection,
    *,
    loan_id: int,
    actor_user_id: int,
    actor_role: str,
    nbfc_institution_id: int | None = None,
    debit_date: str | None = None,
    environment_mode: str = "SANDBOX",
    ip_address: str = "127.0.0.1",
) -> dict[str, Any]:
    """Validate mandate, consent, adaptive cap, 48h weekly PDN rule, sequence state, and hardship rules."""
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    mode = str(environment_mode or "SANDBOX").strip().upper()
    if mode not in ("SANDBOX", "LIVE", "SIMULATED"):
        raise ValueError("environment_mode must be SANDBOX, LIVE, or SIMULATED.")

    loan = cur.execute("SELECT * FROM loan_applications WHERE id=?", (loan_id,)).fetchone()
    if not loan:
        raise ValueError("Loan application not found.")
    if nbfc_institution_id is not None:
        loan_inst = loan["nbfc_institution_id"]
        if loan_inst is None or int(loan_inst) != int(nbfc_institution_id):
            raise PermissionError("Loan does not belong to this NBFC institution.")
    if int(loan["loan_agreement_accepted"] or 0) != 1:
        raise ValueError("Borrower must explicitly accept loan agreement terms before collection.")
    if not _is_loan_eligible_for_adaptive(loan):
        raise ValueError("Loan has no remaining balance or is not in an active servicing status.")

    mandate = cur.execute(
        "SELECT * FROM repayment_mandates WHERE loan_application_id = ?",
        (loan_id,),
    ).fetchone()
    allowed_providers = ("LOCAL_PAYMENT_SIMULATOR",) if mode == "SIMULATED" else ("PAYU_UPI_AUTOPAY",)
    if not mandate or str(mandate["provider_name"] or "").upper() not in allowed_providers:
        raise ValueError(
            "No Local Payment Simulator UPI Autopay mandate registered for this loan."
            if mode == "SIMULATED"
            else "No PayU UPI Autopay mandate registered for this loan."
        )
    if str(mandate["environment_mode"] or "").upper() != mode:
        raise ValueError(
            f"Mandate mode ({mandate['environment_mode']}) does not match active payment mode ({mode})."
        )
    if str(mandate["status"] or "").upper() != "ACTIVE":
        raise ValueError(f"Mandate is {mandate['status']} and cannot be debited.")
    if not mandate["provider_mandate_id"]:
        raise ValueError("Mandate lacks confirmed provider reference.")
    if not mandate["autopay_consent_id"]:
        raise ValueError("Explicit worker Autopay consent record is missing for this mandate.")

    today = date.today()
    valid_until_str = str(mandate["valid_until"] or "")[:10]
    if valid_until_str:
        try:
            if date.fromisoformat(valid_until_str) < today:
                cur.execute(
                    "UPDATE repayment_mandates SET status='EXPIRED', last_status_sync_at=CURRENT_TIMESTAMP WHERE id=?",
                    (mandate["id"],),
                )
                raise ValueError("UPI Autopay mandate has expired; worker must authorize a new mandate.")
        except ValueError as exc:
            if "expired" in str(exc):
                raise

    lead_hours = required_pdn_lead_hours(mandate["billing_cycle"])
    lead_days = 2 if lead_hours >= 48 else 1
    min_pdn_date = (today + timedelta(days=lead_days)).isoformat()

    explicit_debit_date = str(debit_date)[:10] if debit_date else None
    if explicit_debit_date:
        try:
            date.fromisoformat(explicit_debit_date)
        except ValueError as exc:
            raise ValueError(f"Invalid debit_date format '{explicit_debit_date}'. Expected YYYY-MM-DD.") from exc
        if explicit_debit_date < min_pdn_date:
            raise ValueError(
                f"{str(mandate['billing_cycle'] or 'WEEKLY').upper()} UPI Autopay requires at least "
                f"{lead_hours} hours pre-debit notice (earliest valid debit date: {min_pdn_date})."
            )
        if valid_until_str and explicit_debit_date > valid_until_str:
            raise ValueError(
                f"Scheduled debit date {explicit_debit_date} exceeds mandate validity end date {valid_until_str}."
            )

    upcoming_row = cur.execute(
        """SELECT * FROM repayment_schedules
           WHERE loan_application_id=? AND is_active=1 AND status IN ('UPCOMING', 'SCHEDULED', 'DEFERRED', 'FAILED')
           ORDER BY due_date ASC, installment_no ASC LIMIT 1""",
        (loan_id,),
    ).fetchone()

    cycle_date = str(
        explicit_debit_date
        or (upcoming_row["due_date"] if upcoming_row else None)
        or loan["next_repayment_date"]
        or min_pdn_date
    )[:10]

    existing_req = cur.execute(
        """SELECT * FROM repayment_collection_requests
           WHERE loan_application_id=? AND cycle_date=? AND environment_mode=?
           ORDER BY id DESC LIMIT 1""",
        (loan_id, cycle_date, mode),
    ).fetchone()
    if existing_req:
        pdn_st = str(existing_req["pdn_status"] or "").upper()
        deb_st = str(existing_req["debit_status"] or "").upper()
        if pdn_st in ("NOT_SENT", "PDN_FAILED") and deb_st not in ("CAPTURED", "DEFERRED", "EXPIRED"):
            sched_retry_date = str(existing_req["pdn_scheduled_debit_date"] or explicit_debit_date or min_pdn_date)[:10]
            if sched_retry_date < min_pdn_date:
                sched_retry_date = min_pdn_date
            seq_no = max(2, int(existing_req["mandate_seq_no"] or mandate["next_seq_no"] or 2))
            inv_no = existing_req["invoice_display_number"] or f"SR-APP-{loan_id}-{cycle_date.replace('-', '')}-S{seq_no}"
            cur.execute(
                """UPDATE repayment_collection_requests
                   SET pdn_scheduled_debit_date=?, mandate_seq_no=?, invoice_display_number=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (sched_retry_date, seq_no, inv_no, existing_req["id"]),
            )
            retried = cur.execute("SELECT * FROM repayment_collection_requests WHERE id=?", (existing_req["id"],)).fetchone()
            return {
                "success": True,
                "deferred": False,
                "duplicate": False,
                "retry": True,
                "collection_request": dict(retried),
                "mandate": dict(mandate),
                "loan": dict(loan),
            }
        return {
            "success": True,
            "duplicate": True,
            "collection_request": dict(existing_req),
            "message": f"Collection request already exists for cycle {cycle_date} ({existing_req['debit_status']}).",
        }

    remaining = _compute_remaining_balance(loan)
    hardship_state = str(loan["hardship_status"] or "NONE").upper()
    raw_due = float(
        (upcoming_row["recommended_amount"] if upcoming_row else None)
        if (upcoming_row and upcoming_row["recommended_amount"] is not None)
        else (loan["current_repayment_amount"] if loan["current_repayment_amount"] is not None else 0.0)
    )
    mandate_cap = float(mandate["max_debit_per_cycle"] or 0.0)
    loan_cap = float(loan["max_collection_amount"] or mandate_cap or 0.0)
    hard_cap = min(mandate_cap, loan_cap) if mandate_cap > 0 and loan_cap > 0 else max(mandate_cap, loan_cap)

    is_hardship_defer = (
        hardship_state.startswith("DEFERRED")
        or raw_due <= 0.0
        or (0 < raw_due < MIN_AFFORDABLE_FLOOR_INR and remaining >= MIN_AFFORDABLE_FLOOR_INR)
    )

    mandate_provider = str(mandate["provider_name"] or "PAYU_UPI_AUTOPAY").upper()

    if is_hardship_defer:
        cur.execute(
            """INSERT INTO repayment_collection_requests
               (loan_application_id, user_id, mandate_id, schedule_id, cycle_date, environment_mode,
                provider_name, requested_amount, pdn_status, debit_status, failure_reason)
               VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 'SKIPPED_HARDSHIP', 'DEFERRED', ?)""",
            (
                loan_id,
                loan["user_id"],
                mandate["id"],
                upcoming_row["id"] if upcoming_row else None,
                cycle_date,
                mode,
                mandate_provider,
                f"Skipped debit under SmartRepay hardship/floor protection ({hardship_state or 'ZERO_DUE'}).",
            ),
        )
        req_id = cur.lastrowid
        cur.execute(
            """INSERT INTO repayment_transactions
               (loan_application_id, user_id, payout_reference, cycle_date, payout_net_amount,
                calculated_amount, collected_amount, status, transaction_reference, note,
                environment_mode, provider_name, collection_request_id, settlement_status)
               VALUES (?, ?, NULL, ?, ?, 0.0, 0.0, 'DEFERRED', ?, ?, ?, ?, ?, 'NOT_APPLICABLE')""",
            (
                loan_id,
                loan["user_id"],
                cycle_date,
                float(loan["last_repayment_capacity"] or 0.0),
                f"DEFER-{loan_id}-{cycle_date.replace('-', '')}",
                (
                    "LOCAL_PAYMENT_SIMULATOR (SIMULATED): Adaptive hardship/zero-income protection — ₹0.00 requested; no debit triggered."
                    if mode == "SIMULATED"
                    else "Adaptive hardship/zero-income protection: ₹0.00 requested; no PayU debit sent."
                ),
                mode,
                mandate_provider,
                req_id,
            ),
        )
        security_utils.log_audit(
            conn,
            action="AUTOPAY_HARDSHIP_DEFERRED",
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            target_type="loan_application",
            target_id=loan_id,
            status="DEFERRED",
            detail=f"Cycle {cycle_date} deferred (₹0.00); no pre-debit or charge triggered.",
            ip_address=ip_address,
        )
        saved = cur.execute("SELECT * FROM repayment_collection_requests WHERE id=?", (req_id,)).fetchone()
        return {
            "success": True,
            "deferred": True,
            "collection_request": dict(saved),
            "message": "Cycle deferred under adaptive hardship protection (₹0.00; no debit triggered).",
        }

    # Verify approved collection rate & hard cap bounds strictly.
    capped_amt = round(min(raw_due, hard_cap, remaining), 2)
    if capped_amt <= 0 or capped_amt > mandate_cap:
        raise ValueError(f"Requested amount ₹{capped_amt} violates mandate ceiling ₹{mandate_cap}.")

    sched_debit_date = explicit_debit_date or cycle_date
    if sched_debit_date < min_pdn_date:
        sched_debit_date = min_pdn_date
    if valid_until_str and sched_debit_date > valid_until_str:
        raise ValueError(
            f"Earliest valid {lead_hours}h debit date {sched_debit_date} exceeds mandate expiry {valid_until_str}."
        )

    seq_no = max(2, int(mandate["next_seq_no"] or 2))
    invoice_no = f"SR-APP-{loan_id}-{cycle_date.replace('-', '')}-S{seq_no}"
    pdn_req_id = f"PDN-{loan_id}-{cycle_date.replace('-', '')}-S{seq_no}-{secrets.token_hex(3).upper()}"
    debit_txnid = f"SRP{loan_id}D{cycle_date.replace('-', '')}S{seq_no}{secrets.token_hex(2).upper()}"

    cur.execute(
        """INSERT INTO repayment_collection_requests
           (loan_application_id, user_id, mandate_id, schedule_id, cycle_date, environment_mode,
            provider_name, requested_amount, pdn_request_id, pdn_scheduled_debit_date,
            pdn_status, debit_txnid, debit_status, mandate_seq_no, invoice_display_number, debit_attempt_count)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'NOT_SENT', ?, 'PENDING_PDN', ?, ?, 0)""",
        (
            loan_id,
            loan["user_id"],
            mandate["id"],
            upcoming_row["id"] if upcoming_row else None,
            cycle_date,
            mode,
            mandate_provider,
            capped_amt,
            pdn_req_id,
            sched_debit_date,
            debit_txnid,
            seq_no,
            invoice_no,
        ),
    )
    req_row_id = cur.lastrowid
    cur.execute(
        "UPDATE repayment_mandates SET next_seq_no = ? WHERE id = ?",
        (seq_no + 1, mandate["id"]),
    )
    security_utils.log_audit(
        conn,
        action="AUTOPAY_COLLECTION_STAGED",
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        target_type="loan_application",
        target_id=loan_id,
        status="SUCCESS",
        detail=f"Staged {mode} req #{req_row_id} cycle={cycle_date} seq={seq_no} inv={invoice_no} amount=₹{capped_amt:.2f} debitDate={sched_debit_date}.",
        ip_address=ip_address,
    )
    saved = cur.execute("SELECT * FROM repayment_collection_requests WHERE id=?", (req_row_id,)).fetchone()
    return {
        "success": True,
        "deferred": False,
        "duplicate": False,
        "retry": False,
        "collection_request": dict(saved),
        "mandate": dict(mandate),
        "loan": dict(loan),
    }


def record_provider_debit_outcome(
    conn: sqlite3.Connection,
    *,
    collection_request_id: int,
    outcome_status: str,
    provider_payment_id: str | None = None,
    merchant_txnid: str | None = None,
    collected_amount: float = 0.0,
    provider_response: dict[str, Any] | None = None,
    failure_reason: str | None = None,
    actor_user_id: int | None = None,
    actor_role: str = "SYSTEM",
    ip_address: str = "127.0.0.1",
) -> dict[str, Any]:
    """Atomically record PayU debit result (CAPTURED/FAILED/PENDING) without fabricating settlements."""
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    col_req = cur.execute(
        "SELECT * FROM repayment_collection_requests WHERE id=?",
        (collection_request_id,),
    ).fetchone()
    if not col_req:
        raise ValueError("Collection request not found.")

    norm_status = str(outcome_status or "").strip().upper()
    if norm_status not in ("CAPTURED", "FAILED", "PENDING", "DEBIT_INITIATED"):
        raise ValueError(f"Unsupported provider debit outcome: {norm_status}")

    txnid = str(merchant_txnid or col_req["debit_txnid"] or "").strip()
    if not txnid:
        raise ValueError("Missing merchant txnid for collection request.")

    # Idempotency guard: never credit balance twice for an already captured collection request or merchant_txnid.
    existing_tx = cur.execute(
        "SELECT * FROM repayment_transactions WHERE merchant_txnid=?",
        (txnid,),
    ).fetchone()
    if norm_status == "CAPTURED" and (
        str(col_req["debit_status"] or "").upper() == "CAPTURED"
        or (existing_tx and str(existing_tx["status"] or "").upper() in ("CAPTURED", "SIMULATED_CAPTURED", "SUCCESS", "PAID"))
    ):
        loan = cur.execute("SELECT * FROM loan_applications WHERE id=?", (col_req["loan_application_id"],)).fetchone()
        existing_any = existing_tx or cur.execute(
            "SELECT * FROM repayment_transactions WHERE collection_request_id=? ORDER BY id DESC LIMIT 1",
            (collection_request_id,),
        ).fetchone()
        return {
            "success": True,
            "duplicate": True,
            "transaction": dict(existing_any) if existing_any else {},
            "amount_repaid": float(loan["amount_repaid"] or 0.0),
            "remaining_balance": _compute_remaining_balance(loan),
            "loan_status": loan["status"],
        }

    loan = cur.execute("SELECT * FROM loan_applications WHERE id=?", (col_req["loan_application_id"],)).fetchone()
    if not loan:
        raise ValueError("Loan application not found.")

    mode = str(col_req["environment_mode"] or "SANDBOX").upper()
    provider_name = str(col_req["provider_name"] or "PAYU_UPI_AUTOPAY").upper()
    is_sim = (mode == "SIMULATED" or provider_name == "LOCAL_PAYMENT_SIMULATOR")
    req_amt = float(col_req["requested_amount"] or 0.0)
    actual_collected = round(min(req_amt, float(collected_amount or req_amt)), 2) if norm_status == "CAPTURED" else 0.0

    if is_sim:
        tx_status = (
            "SIMULATED_CAPTURED"
            if norm_status == "CAPTURED"
            else ("SIMULATED_FAILED" if norm_status == "FAILED" else "SIMULATED_PENDING")
        )
        note_text = (
            f"LOCAL_PAYMENT_SIMULATOR (SIMULATED): UPI Autopay {tx_status} "
            f"(txnid={txnid}, seq={col_req['mandate_seq_no'] or 2}, inv={col_req['invoice_display_number'] or '—'}"
            + (f", ref={provider_payment_id}" if provider_payment_id else "")
            + (f", reason={failure_reason}" if failure_reason else "")
            + "). Simulated only — no actual money transferred."
        )
    else:
        tx_status = norm_status
        env_label = "TEST / PayU Sandbox" if mode == "SANDBOX" else "PayU Live"
        note_text = (
            f"{env_label} UPI Autopay {norm_status} (txnid={txnid}"
            + (f", mihpayid={provider_payment_id}" if provider_payment_id else "")
            + (f", reason={failure_reason}" if failure_reason else "")
            + "). Settlement tracked separately."
        )

    cur.execute(
        """UPDATE repayment_collection_requests
           SET debit_status=?, provider_payment_id=COALESCE(?, provider_payment_id),
               debit_executed_at=COALESCE(debit_executed_at, CURRENT_TIMESTAMP),
               failure_reason=?, provider_response_json=?, updated_at=CURRENT_TIMESTAMP
           WHERE id=?""",
        (
            norm_status,
            provider_payment_id,
            failure_reason,
            json.dumps(provider_response or {}),
            collection_request_id,
        ),
    )

    if norm_status == "CAPTURED":
        sched_status = "PAID"
        sched_pay_status = "SIMULATED_CAPTURED" if is_sim else f"PAYU_{mode}_CAPTURED"
        settle_status = "PENDING_SETTLEMENT"
    elif norm_status == "FAILED":
        sched_status = "FAILED"
        sched_pay_status = "SIMULATED_FAILED" if is_sim else f"PAYU_{mode}_FAILED"
        settle_status = "NOT_APPLICABLE"
    else:
        sched_status = "UPCOMING"
        sched_pay_status = "SIMULATED_PENDING" if is_sim else f"PAYU_{mode}_PENDING"
        settle_status = "NOT_APPLICABLE"

    new_repaid, new_remaining, new_loan_status = _apply_ledger_outcome(
        cur,
        loan=loan,
        schedule_id=col_req["schedule_id"],
        schedule_status=sched_status,
        schedule_payment_status=sched_pay_status,
        collected_amount=actual_collected if norm_status == "CAPTURED" else 0.0,
    )

    if existing_tx:
        cur.execute(
            """UPDATE repayment_transactions
               SET collected_amount=?, status=?, provider_payment_id=COALESCE(?, provider_payment_id),
                   transaction_reference=COALESCE(?, transaction_reference),
                   note=?, settlement_status=?
               WHERE id=?""",
            (
                actual_collected,
                tx_status,
                provider_payment_id,
                provider_payment_id or txnid,
                note_text,
                settle_status if existing_tx["settlement_status"] not in ("SETTLED", "SIMULATED_SETTLED") else existing_tx["settlement_status"],
                existing_tx["id"],
            ),
        )
        tx_id = existing_tx["id"]
    else:
        cur.execute(
            """INSERT INTO repayment_transactions
               (loan_application_id, user_id, payout_reference, cycle_date, payout_net_amount,
                calculated_amount, collected_amount, status, transaction_reference, note,
                environment_mode, provider_name, provider_payment_id, merchant_txnid,
                collection_request_id, settlement_status)
               VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                col_req["loan_application_id"],
                col_req["user_id"],
                col_req["cycle_date"],
                float(loan["last_repayment_capacity"] or 0.0),
                req_amt,
                actual_collected,
                tx_status,
                provider_payment_id or txnid,
                note_text,
                mode,
                provider_name,
                provider_payment_id,
                txnid,
                collection_request_id,
                settle_status,
            ),
        )
        tx_id = cur.lastrowid

    audit_prefix = "SIMULATOR_DEBIT" if is_sim else "PAYU_DEBIT"
    security_utils.log_audit(
        conn,
        action=f"{audit_prefix}_{norm_status}",
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        target_type="loan_application",
        target_id=col_req["loan_application_id"],
        status=tx_status,
        detail=f"{mode} ({provider_name}) debit txnid={txnid} collected=₹{actual_collected:.2f} remaining=₹{new_remaining:.2f}",
        ip_address=ip_address,
    )

    tx_row = cur.execute("SELECT * FROM repayment_transactions WHERE id=?", (tx_id,)).fetchone()
    return {
        "success": True,
        "duplicate": False,
        "transaction": dict(tx_row),
        "amount_repaid": new_repaid,
        "remaining_balance": new_remaining,
        "loan_status": new_loan_status,
    }


def apply_settlement_records(
    conn: sqlite3.Connection,
    *,
    settlement_items: list[dict[str, Any]],
    environment_mode: str = "SANDBOX",
    provider_name: str = "PAYU_UPI_AUTOPAY",
    actor_user_id: int | None = None,
    actor_role: str = "NBFC_OFFICER",
    ip_address: str = "127.0.0.1",
) -> dict[str, Any]:
    """Reconcile payment settlement reports (UTR, settled amount/date) onto captured transactions."""
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    updated = 0
    matched_refs: list[dict[str, Any]] = []
    mode = str(environment_mode or "SANDBOX").upper()
    prov = str(provider_name or ("LOCAL_PAYMENT_SIMULATOR" if mode == "SIMULATED" else "PAYU_UPI_AUTOPAY")).upper()

    for item in settlement_items:
        mihpayid = str(item.get("mihpayid") or item.get("payuId") or item.get("transactionId") or "").strip()
        txnid = str(item.get("txnid") or item.get("merchantTransactionId") or "").strip()
        utr = str(item.get("utr") or item.get("settlementId") or item.get("UTR") or "").strip()
        settled_amt_raw = item.get("settledAmount") or item.get("settlementAmount") or item.get("amount")
        settled_date = str(item.get("settlementCompletedDate") or item.get("settlementDate") or datetime.utcnow().isoformat())
        raw_status = str(item.get("status") or item.get("settlementStatus") or "SETTLED").strip().upper()
        if not (mihpayid or txnid) or not utr:
            continue

        tx = cur.execute(
            """SELECT * FROM repayment_transactions
               WHERE provider_name=? AND environment_mode=?
                 AND ((? != '' AND provider_payment_id=?) OR (? != '' AND merchant_txnid=?))
               ORDER BY id DESC LIMIT 1""",
            (prov, mode, mihpayid, mihpayid, txnid, txnid),
        ).fetchone()
        if not tx:
            continue

        if mode == "SIMULATED" or prov == "LOCAL_PAYMENT_SIMULATOR":
            new_settle_status = "SIMULATED_SETTLED"
        else:
            new_settle_status = "SETTLED" if ("SETTLED" in raw_status or "COMPLETED" in raw_status or "PROCESSED" in raw_status or utr) else "IN_SETTLEMENT"
        settled_amt = float(settled_amt_raw) if settled_amt_raw is not None else float(tx["collected_amount"] or 0.0)
        cur.execute(
            """UPDATE repayment_transactions
               SET settlement_status=?, settlement_reference=?, settled_amount=?, settled_at=?
               WHERE id=?""",
            (new_settle_status, utr, round(settled_amt, 2), settled_date, tx["id"]),
        )
        updated += 1
        matched_refs.append(
            {
                "transaction_id": tx["id"],
                "loan_application_id": tx["loan_application_id"],
                "settlement_status": new_settle_status,
                "settlement_reference": utr,
                "settled_amount": round(settled_amt, 2),
                "settled_at": settled_date,
            }
        )

    if updated:
        security_utils.log_audit(
            conn,
            action="SIMULATOR_SETTLEMENT_SYNCED" if mode == "SIMULATED" else "PAYU_SETTLEMENT_SYNCED",
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            target_type="repayment_transactions",
            target_id=mode,
            status="SUCCESS",
            detail=f"Updated settlement/UTR details on {updated} {mode} ({prov}) transaction(s).",
            ip_address=ip_address,
        )

    return {"success": True, "updated_count": updated, "matched": matched_refs}


