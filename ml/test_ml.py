"""Smoke tests for SmartRepay ML prediction and missing-model handling."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml import predict_income


def run_tests() -> None:
    status = predict_income.get_model_status()
    assert status["available"] is True, f"Model unavailable: {status}"
    print("Model Status:", status["model_version"], status["metrics"])

    for plat in ("Zomato", "Swiggy", "Uber", "Ola", "Rapido", "Blinkit"):
        res = predict_income.estimate_monthly_net_income(
            {
                "platform": plat,
                "years_on_platform": 1.5,
                "daily_hours_worked": 8.0,
                "orders_or_rides_per_day": 18,
                "weekly_days_off": 1,
                "vehicle_type": "Car (own)" if plat in ("Uber", "Ola") else "Motorcycle (own)",
                "monthly_fuel_cost_inr": 3500,
                "monthly_emi_burden_inr": 1500,
                "monthly_gross_income_inr": 22000,
                "festive_peak_income_spike_pct": 10,
                "platform_rating_out_of_5": 4.8,
                "order_cancellation_rate_pct": 2.5,
            }
        )
        assert res["success"] is True
        assert res["estimated_monthly_net_income_inr"] > 0
        print(f"  {plat:8s} -> INR {res['estimated_monthly_net_income_inr']:,.2f}")

    # Verify missing model error handling without altering disk artifacts
    orig_path = predict_income.MODEL_PATH
    try:
        predict_income.reset_cached_model()
        predict_income.MODEL_PATH = ROOT / "ml" / "__nonexistent__.joblib"
        missing_status = predict_income.get_model_status()
        assert missing_status["available"] is False
        try:
            predict_income.estimate_monthly_net_income(
                {"platform": "Zomato", "monthly_gross_income_inr": 20000}
            )
            raise AssertionError("Expected FileNotFoundError when model is missing")
        except FileNotFoundError as exc:
            print("Missing-model handling OK:", exc)
    finally:
        predict_income.MODEL_PATH = orig_path
        predict_income.reset_cached_model()

    # Read-only DB metadata check
    conn = sqlite3.connect(ROOT / "smartrepay.db")
    print("DB Indexes:")
    for r in conn.execute(
        "SELECT name, tbl_name, sql FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
    ).fetchall():
        print(" ", r)
    print("DB Platforms:")
    for r in conn.execute(
        "SELECT id, company_key, company_name, is_enabled FROM platform_companies ORDER BY id"
    ).fetchall():
        print(" ", r)
    print("DB NBFC:")
    for r in conn.execute(
        "SELECT id, company_name, rbi_license_no, authorized_domain, contact_email, status FROM nbfc_institutions"
    ).fetchall():
        print(" ", r)
    conn.close()


if __name__ == "__main__":
    run_tests()

