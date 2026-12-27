"""Flexible income-based repayment recommendation engine for SmartRepay (Phase 9).

Important design rule:
- The Random Forest model predicts `monthly_net_income_inr` which ALREADY accounts for
  fuel cost, existing monthly EMI burden, and platform deductions.
- Therefore, this module NEVER deducts fuel or existing EMI a second time from
  `predicted_monthly_net_income_inr`.
- Generates transparent repayment recommendations and schedules only; does NOT invent
  interest rates or automatically debit any bank account. NBFC officers retain full
  control over final approved loan terms.
"""
from __future__ import annotations

import math
from datetime import date, timedelta
from typing import Any

DEFAULT_AFFORDABILITY_PCT = 25.0   # % of estimated monthly net income allocated safely
FLEXIBLE_FLOOR_PCT = 15.0        # Lower flexible repayment option % for lean cycles
MAX_AFFORDABILITY_PCT = 35.0
MIN_DURATION_MONTHS = 1
MAX_DURATION_MONTHS = 12


def _add_months(start: date, months: int) -> date:
    month_idx = start.month - 1 + months
    year = start.year + month_idx // 12
    month = (month_idx % 12) + 1
    # Clamp day to 28 so all calendar months are valid without month-end edge errors.
    day = min(start.day, 28)
    return date(year, month, day)


def calculate_repayment_recommendation(
    *,
    predicted_monthly_net_income: float,
    requested_amount: float,
    duration_months: int = 3,
    verified_monthly_income: float | None = None,
    existing_emi_burden: float = 0.0,
    monthly_fuel_cost: float = 0.0,
    affordability_pct: float = DEFAULT_AFFORDABILITY_PCT,
    next_cycle_date: str | None = None,
) -> dict[str, Any]:
    """Calculate transparent income-based repayment recommendation & schedule."""
    if predicted_monthly_net_income <= 0:
        raise ValueError("Predicted monthly net income must be positive.")
    if requested_amount <= 0:
        raise ValueError("Requested loan amount must be positive.")

    duration = max(MIN_DURATION_MONTHS, min(MAX_DURATION_MONTHS, int(duration_months)))
    pct = max(10.0, min(MAX_AFFORDABILITY_PCT, float(affordability_pct)))

    # Use conservative base if verified income evidence is available and lower than ML prediction.
    if verified_monthly_income is not None and verified_monthly_income > 0:
        assessment_income = min(float(predicted_monthly_net_income), float(verified_monthly_income))
        income_basis = "CONSERVATIVE_MIN_OF_ML_AND_VERIFIED"
    else:
        assessment_income = float(predicted_monthly_net_income)
        income_basis = "ML_PREDICTED_NET_INCOME"

    # Note: assessment_income is ALREADY net of fuel & existing EMI (no double deduction).
    max_affordable_monthly = round(assessment_income * (pct / 100.0), 2)
    flex_monthly_floor = round(assessment_income * (FLEXIBLE_FLOOR_PCT / 100.0), 2)

    raw_monthly_principal = round(requested_amount / duration, 2)
    recommended_monthly = min(raw_monthly_principal, max_affordable_monthly) if max_affordable_monthly > 0 else raw_monthly_principal

    # Suggest extended tenure if requested amount / chosen duration exceeds affordable monthly cap.
    if max_affordable_monthly > 0 and raw_monthly_principal > max_affordable_monthly:
        needed_months = min(MAX_DURATION_MONTHS, max(duration, int(math.ceil(requested_amount / max_affordable_monthly))))
        affordability_fit = "EXTEND_DURATION_RECOMMENDED"
    else:
        needed_months = duration
        affordability_fit = "AFFORDABLE_WITHIN_CAPACITY"

    recommended_weekly = round(recommended_monthly / 4.0, 2)
    flexible_weekly = round(min(recommended_weekly, flex_monthly_floor / 4.0), 2)
    suggested_collection_rate_pct = round(min(20.0, max(5.0, (recommended_monthly / assessment_income) * 100.0)), 1)

    if next_cycle_date:
        try:
            first_due = date.fromisoformat(next_cycle_date)
        except ValueError:
            first_due = date.today() + timedelta(days=7)
    else:
        # Next expected monthly salary/payout cycle (7 days for weekly-cycle start or +30d for monthly).
        first_due = _add_months(date.today(), 1)

    # Build proposed monthly schedule (principal-only illustration; no invented lender APR).
    schedule: list[dict[str, Any]] = []
    remaining = round(float(requested_amount), 2)
    installment_target = round(requested_amount / needed_months, 2)
    for idx in range(1, needed_months + 1):
        due = _add_months(first_due, idx - 1)
        amt = round(remaining if idx == needed_months else min(remaining, installment_target), 2)
        flex_amt = round(min(amt, max(flexible_weekly * 4.0, amt * 0.6)), 2)
        schedule.append(
            {
                "installment_no": idx,
                "due_date": due.isoformat(),
                "recommended_amount": amt,
                "flexible_min_amount": flex_amt,
                "option_type": "INCOME_LINKED_FLEXIBLE" if affordability_fit != "AFFORDABLE_WITHIN_CAPACITY" else "STANDARD_AFFORDABLE",
                "status": "PROPOSED",
            }
        )
        remaining = round(max(0.0, remaining - amt), 2)

    return {
        "estimated_monthly_net_income_inr": round(float(predicted_monthly_net_income), 2),
        "verified_monthly_income_inr": round(float(verified_monthly_income), 2) if verified_monthly_income else None,
        "assessment_income_base_inr": round(assessment_income, 2),
        "income_basis": income_basis,
        "reported_existing_emi_inr": round(float(existing_emi_burden or 0.0), 2),
        "reported_monthly_fuel_inr": round(float(monthly_fuel_cost or 0.0), 2),
        "configurable_affordability_pct": pct,
        "max_affordable_monthly_inr": max_affordable_monthly,
        "requested_amount_inr": round(float(requested_amount), 2),
        "requested_duration_months": duration,
        "recommended_duration_months": needed_months,
        "recommended_monthly_repayment_inr": round(recommended_monthly, 2),
        "recommended_weekly_repayment_inr": recommended_weekly,
        "flexible_lower_monthly_option_inr": round(min(recommended_monthly, flex_monthly_floor), 2),
        "flexible_lower_weekly_option_inr": flexible_weekly,
        "suggested_collection_rate_pct": suggested_collection_rate_pct,
        "affordability_fit": affordability_fit,
        "first_cycle_start_date": first_due.isoformat(),
        "schedule": schedule,
        "assumptions": {
            "affordability_cap_pct_of_net_income": pct,
            "flexible_floor_pct_of_net_income": FLEXIBLE_FLOOR_PCT,
            "interest_rate_assumed": "None (0% principal illustration; lender sets final terms)",
            "no_double_deduction_rule": (
                "Predicted monthly net income already reflects monthly fuel cost, existing EMI burden, "
                "and platform deductions; they are not deducted a second time."
            ),
        },
        "disclaimer": (
            "Advisory repayment recommendation and schedule only. SmartRepay does not invent lender interest rates "
            "or debit bank accounts automatically. The NBFC officer determines final loan terms."
        ),
    }

