"""Progressive Credit Limit & Internal SmartRepay Repayment Score Engine.

Important distinctions & guardrails:
1. This module computes an INTERNAL SmartRepay Repayment Score (0-100 scale)
   used solely for internal SmartRepay limit progression (₹2,000 -> ₹4,000 -> ₹5,000).
2. It is NOT a CIBIL or external credit bureau score and NEVER claims to update
   the worker's CIBIL report.
3. It is separate from Algorithm 1 (the 300-900 Rule-Based Alternative Credit Score
   used for initial onboarding gig-profile assessment).
4. Eligible limits (₹2,000 / ₹4,000 / ₹5,000) are maximum eligibility ceilings,
   NOT automatic loan approvals. NBFC officers retain final sanction authority.
5. Hardship deferrals and approved income-based reductions are NEVER penalized
   as missed or overdue payments.
6. Limits NEVER increase when outstanding dues or affordability checks make the
   worker ineligible.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import date
from typing import Any

FIRST_TIME_MAX_LIMIT = 2000.0
GOOD_HISTORY_MAX_LIMIT = 4000.0
STRONG_HISTORY_MAX_LIMIT = 5000.0
MIN_REQUEST_AMOUNT = 500.0

AGREEMENT_VERSION = "v2.0"
BORROWER_ACKNOWLEDGMENT_TEXT = (
    "I confirm that I have reviewed and understood the loan amount, interest, "
    "applicable charges and repayment terms. I agree to repay the loan according "
    "to the accepted agreement. If I experience repayment difficulties, I will "
    "inform the lender and follow the applicable resolution process."
)

# Documented weights (sum = 100)
WEIGHT_ON_TIME_HISTORY = 35
WEIGHT_COMPLETED_LOANS = 20
WEIGHT_NO_MISSED_PENALTY = 20
WEIGHT_OUTSTANDING_DISCIPLINE = 10
WEIGHT_VERIFIED_AFFORDABILITY = 15


def evaluate_worker_limit_and_repayment_score(
    conn: sqlite3.Connection,
    user_id: int,
) -> dict[str, Any]:
    """Compute transparent internal repayment score (0-100) and progressive loan limit."""
    conn.row_factory = sqlite3.Row

    worker = conn.execute(
        """SELECT u.id, u.full_name, u.verified_platform, u.verified_partner_id,
                  r.avg_monthly_earnings, r.employment_status
           FROM users u
           LEFT JOIN platform_companies c ON c.company_name = u.verified_platform
           LEFT JOIN platform_worker_registry r ON r.company_id = c.id AND r.partner_id = u.verified_partner_id
           WHERE u.id = ? AND u.role = 'GIG_WORKER'""",
        (user_id,),
    ).fetchone()

    loans = conn.execute(
        """SELECT id, status, requested_amount, approved_amount, amount_repaid, remaining_balance,
                  created_at, disbursed_at
           FROM loan_applications
           WHERE user_id = ?
           ORDER BY id DESC""",
        (user_id,),
    ).fetchall()

    completed_loans = [
        r for r in loans
        if str(r["status"] or "").upper() in ("CLOSED", "REPAID", "COMPLETED")
        or (str(r["status"] or "").upper() == "DISBURSED" and float(r["remaining_balance"] or 0.0) <= 0.0)
    ]
    active_disbursed = [
        r for r in loans
        if str(r["status"] or "").upper() == "DISBURSED" and float(r["remaining_balance"] or 0.0) > 0.0
    ]
    outstanding_balance = round(sum(float(r["remaining_balance"] or 0.0) for r in active_disbursed), 2)
    completed_count = len(completed_loans)
    is_first_time = completed_count == 0

    # Repayment schedule and transaction signals
    sched_rows = conn.execute(
        """SELECT id, loan_application_id, status, simulated_payment_status, due_date, recommended_amount
           FROM repayment_schedules
           WHERE user_id = ?""",
        (user_id,),
    ).fetchall()

    tx_rows = conn.execute(
        """SELECT id, loan_application_id, cycle_date, collected_amount, status, note
           FROM repayment_transactions
           WHERE user_id = ?""",
        (user_id,),
    ).fetchall()

    adj_rows = conn.execute(
        """SELECT id, loan_application_id, adjustment_type, hardship_flag
           FROM repayment_adjustments
           WHERE user_id = ?""",
        (user_id,),
    ).fetchall()

    hardship_deferrals_excluded = sum(
        1 for a in adj_rows
        if int(a["hardship_flag"] or 0) == 1 or str(a["adjustment_type"] or "").upper() == "HARDSHIP_DEFER"
    )
    hardship_deferrals_excluded += sum(
        1 for s in sched_rows
        if str(s["status"] or "").upper() in ("DEFERRED", "DEFERRED_HARDSHIP", "HARDSHIP_DEFERRED", "PAUSED_HARDSHIP")
        or str(s["simulated_payment_status"] or "").upper() in ("SIMULATED_DEFERRED", "NO_PAYOUT_ZERO_COLLECTION")
    )
    approved_reductions_excluded = sum(
        1 for a in adj_rows
        if str(a["adjustment_type"] or "").upper() == "DECREASE" and int(a["hardship_flag"] or 0) == 0
    )

    paid_sched_count = sum(
        1 for s in sched_rows if str(s["status"] or "").upper() in ("PAID", "SETTLED")
    )
    paid_tx_count = sum(
        1 for t in tx_rows
        if str(t["status"] or "").upper() in ("SIMULATED_COLLECTED", "PAID", "SETTLED", "CAPTURED", "SUCCESS")
    )
    on_time_count = paid_sched_count if paid_sched_count > 0 else paid_tx_count

    # Missed / overdue count (explicitly excludes hardship deferrals and approved reductions)
    overdue_sched_count = sum(
        1 for s in sched_rows
        if str(s["status"] or "").upper() in ("OVERDUE", "MISSED", "DEFAULTED")
    )
    failed_tx_count = sum(
        1 for t in tx_rows
        if str(t["status"] or "").upper() in ("OVERDUE", "MISSED", "BOUNCED", "FAILED", "SIMULATED_FAILED")
        and "hardship" not in str(t["note"] or "").lower()
        and "zero payout" not in str(t["note"] or "").lower()
    )
    missed_or_overdue_count = overdue_sched_count + failed_tx_count

    # Verified earnings & affordability check (never uses ML prediction as verified income)
    pdf_ver = conn.execute(
        "SELECT COALESCE(SUM(net_amount), 0) FROM earnings_statements WHERE user_id=? AND verification_status='VERIFIED'",
        (user_id,),
    ).fetchone()[0]
    payout_ver = conn.execute(
        "SELECT COALESCE(SUM(net_amount), 0) FROM worker_payouts WHERE user_id=? AND payout_date>=date('now','-30 day')",
        (user_id,),
    ).fetchone()[0]
    activity_ver = conn.execute(
        """SELECT COALESCE(SUM(net_earnings), 0) FROM earnings_activity_records
           WHERE user_id=? AND activity_date>=date('now','-30 day') AND verification_status IN ('VERIFIED','CONNECTED_VERIFIED')""",
        (user_id,),
    ).fetchone()[0]

    verified_earnings_monthly = None
    earnings_source_label = "No verified earnings uploaded yet"
    if float(pdf_ver or 0) > 0:
        verified_earnings_monthly = round(float(pdf_ver), 2)
        earnings_source_label = "Verified PDF Earnings Statement"
    elif float(activity_ver or 0) > 0:
        verified_earnings_monthly = round(float(activity_ver), 2)
        earnings_source_label = "Verified Platform Activity Feed (30d)"
    elif float(payout_ver or 0) > 0:
        verified_earnings_monthly = round(float(payout_ver), 2)
        earnings_source_label = "Verified Platform Payout Feed (30d)"

    registry_avg = float(worker["avg_monthly_earnings"] or 0.0) if worker else 0.0
    affordability_base = verified_earnings_monthly if verified_earnings_monthly is not None else registry_avg
    monthly_affordability_capacity = round(affordability_base * 0.25, 2)
    affordability_eligible = monthly_affordability_capacity >= 500.0

    # 1. On-time repayment history (35 pts)
    total_decided_cycles = on_time_count + missed_or_overdue_count
    if total_decided_cycles == 0:
        pts_on_time = 18  # neutral baseline for first-time borrower
        on_time_detail = "No past repayment cycles yet (neutral baseline 18/35)."
    else:
        ratio = on_time_count / total_decided_cycles
        pts_on_time = round(WEIGHT_ON_TIME_HISTORY * ratio)
        on_time_detail = f"{on_time_count}/{total_decided_cycles} cycles paid on time ({round(ratio*100)}%)."

    # 2. Completed loans (20 pts)
    if completed_count == 0:
        pts_completed = 5
        completed_detail = "0 completed loans (first-time borrower baseline 5/20)."
    elif completed_count == 1:
        pts_completed = 14
        completed_detail = "1 completed loan in good standing (14/20)."
    else:
        pts_completed = WEIGHT_COMPLETED_LOANS
        completed_detail = f"{completed_count} completed loans in good standing (20/20)."

    # 3. Missed / overdue penalty discipline (20 pts)
    pts_no_missed = max(0, WEIGHT_NO_MISSED_PENALTY - (missed_or_overdue_count * 7))
    missed_detail = (
        f"{missed_or_overdue_count} missed/overdue cycle(s). "
        f"Excluded {hardship_deferrals_excluded} hardship deferral(s) and {approved_reductions_excluded} income-based reduction(s)."
    )

    # 4. Outstanding balance discipline (10 pts)
    if outstanding_balance <= 0 and missed_or_overdue_count == 0:
        pts_outstanding = WEIGHT_OUTSTANDING_DISCIPLINE
        outstanding_detail = "No unpaid active loan balance (10/10)."
    elif missed_or_overdue_count == 0:
        pts_outstanding = 5
        outstanding_detail = f"Active balance ₹{outstanding_balance:,.0f} within repayment schedule (5/10)."
    else:
        pts_outstanding = 0
        outstanding_detail = f"Unresolved overdue cycles with ₹{outstanding_balance:,.0f} outstanding (0/10)."

    # 5. Verified earnings & affordability (15 pts)
    if verified_earnings_monthly is not None and monthly_affordability_capacity >= 1250:
        pts_afford = WEIGHT_VERIFIED_AFFORDABILITY
        afford_detail = f"Verified monthly earnings ₹{verified_earnings_monthly:,.0f} comfortably support progressive limits (15/15)."
    elif verified_earnings_monthly is not None and monthly_affordability_capacity >= 500:
        pts_afford = 12
        afford_detail = f"Verified monthly earnings ₹{verified_earnings_monthly:,.0f} meet baseline affordability (12/15)."
    elif registry_avg >= 4000:
        pts_afford = 10
        afford_detail = f"Platform registry avg ₹{registry_avg:,.0f}/mo (upload verified PDF to strengthen affordability score) (10/15)."
    else:
        pts_afford = 4
        afford_detail = "Limited earnings evidence for affordability capacity (4/15)."

    internal_score = int(
        max(0, min(100, pts_on_time + pts_completed + pts_no_missed + pts_outstanding + pts_afford))
    )

    # Determine progressive tier & eligible limit
    has_unresolved_dues = outstanding_balance > 0 or missed_or_overdue_count > 0

    if is_first_time:
        tier = "FIRST_TIME_BORROWER"
        eligible_max_limit = FIRST_TIME_MAX_LIMIT
        limit_reason = (
            "First-time SmartRepay borrower: maximum eligible loan limit is ₹2,000 "
            "(maximum eligibility limit, subject to NBFC review)."
        )
        next_tier = "GOOD_REPAYMENT_HISTORY"
        next_limit = GOOD_HISTORY_MAX_LIMIT
        progress_pct = min(90, int((on_time_count / 4) * 50)) if on_time_count > 0 else 15
        progress_note = (
            "Complete your first SmartRepay loan with on-time repayments and zero missed cycles "
            "to unlock consideration up to ₹4,000."
        )
    elif has_unresolved_dues or not affordability_eligible:
        tier = "FIRST_TIME_BORROWER" if completed_count == 0 else "LIMIT_HOLD_DUE_TO_DUES_OR_AFFORDABILITY"
        eligible_max_limit = FIRST_TIME_MAX_LIMIT
        reasons = []
        if outstanding_balance > 0:
            reasons.append(f"active unpaid balance ₹{outstanding_balance:,.0f}")
        if missed_or_overdue_count > 0:
            reasons.append(f"{missed_or_overdue_count} missed/overdue cycle(s)")
        if not affordability_eligible:
            reasons.append("insufficient verified/registered affordability capacity")
        limit_reason = (
            f"Limit held at ₹2,000 because {', '.join(reasons)}. "
            "Limits never increase while dues remain unresolved or affordability fails."
        )
        next_tier = "GOOD_REPAYMENT_HISTORY"
        next_limit = GOOD_HISTORY_MAX_LIMIT
        progress_pct = 25
        progress_note = "Resolve any outstanding dues/overdue cycles and maintain verified affordability to restore higher limit consideration."
    elif (
        completed_count >= 2
        and missed_or_overdue_count == 0
        and internal_score >= 82
        and monthly_affordability_capacity >= 1250
    ):
        tier = "STRONG_REPAYMENT_HISTORY"
        eligible_max_limit = STRONG_HISTORY_MAX_LIMIT
        limit_reason = (
            f"Strong SmartRepay repayment history ({completed_count} completed loans, {on_time_count} on-time cycles, "
            f"0 missed payments, score {internal_score}/100): eligible for consideration up to ₹5,000."
        )
        next_tier = None
        next_limit = None
        progress_pct = 100
        progress_note = "Maximum SmartRepay progressive tier (₹5,000 eligibility ceiling) unlocked."
    elif (
        completed_count >= 1
        and missed_or_overdue_count == 0
        and internal_score >= 65
        and monthly_affordability_capacity >= 1000
    ):
        tier = "GOOD_REPAYMENT_HISTORY"
        eligible_max_limit = GOOD_HISTORY_MAX_LIMIT
        limit_reason = (
            f"Good completed repayment history ({completed_count} completed loan(s), {on_time_count} on-time cycles, "
            f"score {internal_score}/100): eligible for consideration up to ₹4,000."
        )
        next_tier = "STRONG_REPAYMENT_HISTORY"
        next_limit = STRONG_HISTORY_MAX_LIMIT
        progress_pct = 65 if completed_count == 1 else 85
        progress_note = (
            "Complete 2 loans total with zero missed payments and score ≥ 82/100 "
            "(with ≥ ₹5,000/mo verified affordability) to unlock consideration up to ₹5,000."
        )
    else:
        tier = "FIRST_TIME_BORROWER"
        eligible_max_limit = FIRST_TIME_MAX_LIMIT
        limit_reason = (
            f"Eligible limit remains ₹2,000 (score {internal_score}/100, completed loans: {completed_count})."
        )
        next_tier = "GOOD_REPAYMENT_HISTORY"
        next_limit = GOOD_HISTORY_MAX_LIMIT
        progress_pct = 40
        progress_note = "Maintain on-time repayments (score ≥ 65/100) to qualify for up to ₹4,000."

    factor_breakdown = [
        {
            "factor": "On-Time Repayment History",
            "weight_max": WEIGHT_ON_TIME_HISTORY,
            "points_awarded": pts_on_time,
            "detail": on_time_detail,
        },
        {
            "factor": "Completed Loans",
            "weight_max": WEIGHT_COMPLETED_LOANS,
            "points_awarded": pts_completed,
            "detail": completed_detail,
        },
        {
            "factor": "Missed / Overdue Discipline",
            "weight_max": WEIGHT_NO_MISSED_PENALTY,
            "points_awarded": pts_no_missed,
            "detail": missed_detail,
        },
        {
            "factor": "Outstanding Balance Discipline",
            "weight_max": WEIGHT_OUTSTANDING_DISCIPLINE,
            "points_awarded": pts_outstanding,
            "detail": outstanding_detail,
        },
        {
            "factor": "Verified Earnings & Affordability",
            "weight_max": WEIGHT_VERIFIED_AFFORDABILITY,
            "points_awarded": pts_afford,
            "detail": afford_detail,
        },
    ]

    return {
        "internal_repayment_score": internal_score,
        "score_scale": "0-100",
        "score_label": (
            "Strong" if internal_score >= 82 else ("Good" if internal_score >= 65 else "Starter / Developing")
        ),
        "score_disclaimer": "Internal SmartRepay Repayment Score only — NOT a CIBIL score and does NOT update any credit bureau.",
        "purpose_distinction": (
            "Separate from the 300–900 Alternative Credit Score (which evaluates onboarding gig profile). "
            "This 0–100 internal score measures SmartRepay repayment behavior and progressive limit eligibility."
        ),
        "is_first_time_borrower": is_first_time,
        "borrower_status_label": "First-Time Borrower" if is_first_time else f"Repeat Borrower ({completed_count} completed)",
        "completed_loans_count": completed_count,
        "active_loans_count": len(active_disbursed),
        "outstanding_balance": outstanding_balance,
        "on_time_repayments_count": on_time_count,
        "missed_or_overdue_count": missed_or_overdue_count,
        "hardship_deferrals_excluded_count": hardship_deferrals_excluded,
        "approved_reductions_excluded_count": approved_reductions_excluded,
        "tier": tier,
        "eligible_max_limit": eligible_max_limit,
        "min_request_amount": MIN_REQUEST_AMOUNT,
        "is_automatic_approval": False,
        "limit_reason": limit_reason,
        "next_tier": next_tier,
        "next_limit": next_limit,
        "progress_pct": progress_pct,
        "progress_to_next_limit": progress_note,
        "verified_earnings_monthly": verified_earnings_monthly,
        "earnings_source_label": earnings_source_label,
        "monthly_affordability_capacity": monthly_affordability_capacity,
        "affordability_eligible": affordability_eligible,
        "factor_breakdown": factor_breakdown,
    }


def build_digital_agreement_payload(
    conn: sqlite3.Connection,
    app_row: sqlite3.Row,
    institution_row: sqlite3.Row | None = None,
) -> dict[str, Any]:
    """Build a complete, transparent Digital Loan Agreement payload for review and acceptance."""
    app_id = int(app_row["id"])
    principal = round(float(app_row["approved_amount"] or app_row["requested_amount"] or 0.0), 2)
    apr = round(float(app_row["interest_rate_apr"] or 0.0), 2)
    tenure = int(app_row["tenure_months"] or 3)
    frequency = str(app_row["repayment_frequency"] or "WEEKLY").upper()
    rate_pct = round(float(app_row["collection_rate_pct"] or 10.0), 1)
    max_cap = round(float(app_row["max_collection_amount"] or 600.0), 2)

    interest_amount = round(principal * (apr / 100.0) * (tenure / 12.0), 2)
    applicable_fees = 0.0
    total_repayment = round(principal + interest_amount + applicable_fees, 2)

    inst_name = (
        institution_row["company_name"] if institution_row and "company_name" in institution_row.keys()
        else (app_row["assigned_nbfc"] or "SmartRepay Demo Finance")
    )
    rbi_license = (
        institution_row["rbi_license_no"] if institution_row and "rbi_license_no" in institution_row.keys()
        else (app_row["nbfc_rbi_license"] or "DEMO-ONLY")
    )
    support_email = (
        institution_row["contact_email"] if institution_row and "contact_email" in institution_row.keys()
        else (app_row["nbfc_contact_email"] or "grievance@smartrepay.demo")
    ) or "grievance@smartrepay.demo"

    existing_agreement = conn.execute(
        "SELECT * FROM loan_agreements WHERE loan_application_id = ?",
        (app_id,),
    ).fetchone()

    accepted = bool(int(app_row["loan_agreement_accepted"] or 0) == 1)
    if existing_agreement and int(existing_agreement["accepted_by_borrower"] or 0) == 1:
        accepted = True

    accepted_at = (
        (existing_agreement["accepted_at"] if existing_agreement else None)
        or (app_row["agreement_accepted_at"] if "agreement_accepted_at" in app_row.keys() else None)
    )
    version = (
        (existing_agreement["agreement_version"] if existing_agreement else None)
        or (app_row["agreement_version"] if "agreement_version" in app_row.keys() else None)
        or AGREEMENT_VERSION
    )

    return {
        "loan_application_id": app_id,
        "agreement_version": version,
        "accepted": accepted,
        "accepted_at": accepted_at,
        "approved_principal": principal,
        "interest_rate_apr": apr,
        "interest_amount": interest_amount,
        "applicable_fees": applicable_fees,
        "fees_description": "₹0 SmartRepay processing fee (Demo Pilot). Any ₹1 UPI mandate verification is separate.",
        "total_repayment_amount": total_repayment,
        "tenure_months": tenure,
        "repayment_frequency": frequency,
        "expected_repayment_date": app_row["expected_repayment_date"],
        "next_repayment_date": app_row["next_repayment_date"],
        "collection_rate_pct": rate_pct,
        "max_collection_amount": max_cap,
        "adaptive_conditions": (
            f"Repayments adjust dynamically to verified platform earnings at {rate_pct}% of verified cycle net earnings, "
            f"capped at ₹{max_cap:,.0f} per cycle and never exceeding remaining loan balance."
        ),
        "zero_or_low_earnings_policy": (
            "If verified earnings decrease, the cycle repayment reduces proportionally. "
            "If verified earnings are ₹0 (or an approved hardship deferral is recorded), ₹0 is collected for that cycle "
            "without hidden penalty fees and without treating hardship as a missed payment."
        ),
        "overdue_and_missed_policy": (
            "Unresolved missed/overdue non-hardship cycles trigger lender reminders and pause progressive credit limit increases "
            "until resolved. No borrower statutory rights are waived."
        ),
        "upi_mandate_separation_notice": (
            "Accepting this Digital Loan Agreement does NOT authorize UPI Autopay debits. "
            "UPI Autopay / bank mandate authorization is a separate explicit consent step required before disbursement."
        ),
        "cancellation_and_grievance": (
            f"Lender: {inst_name} ({rbi_license}). You may cancel before disbursement without penalty. "
            f"For grievances, repayment support, or hardship requests, contact {support_email}."
        ),
        "acknowledgment_text": BORROWER_ACKNOWLEDGMENT_TEXT,
    }

