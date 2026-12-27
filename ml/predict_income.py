"""Runtime inference helper for SmartRepay's Random Forest monthly net-income model."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

ML_DIR = Path(__file__).resolve().parent
MODEL_PATH = ML_DIR / "income_model.joblib"
METRICS_PATH = ML_DIR / "model_metrics.json"
MODEL_VERSION = "smartrepay-rf-income-2026.2"

CATEGORICAL_FEATURES = ["platform", "platform_type", "vehicle_type"]
NUMERIC_FEATURES = [
    "years_on_platform",
    "daily_hours_worked",
    "orders_or_rides_per_day",
    "weekly_days_off",
    "monthly_fuel_cost_inr",
    "monthly_emi_burden_inr",
    "monthly_gross_income_inr",
    "festive_peak_income_spike_pct",
    "platform_rating_out_of_5",
    "order_cancellation_rate_pct",
]
FEATURES = CATEGORICAL_FEATURES + NUMERIC_FEATURES

PLATFORM_TYPE_MAP = {
    "Zomato": "food_delivery",
    "Swiggy": "food_delivery",
    "Blinkit": "quick_commerce",
    "Uber": "ride_hailing",
    "Ola": "ride_hailing",
    "Rapido": "bike_taxi",
}

_MODEL = None
_METRICS: dict[str, Any] | None = None


def reset_cached_model() -> None:
    """Clear in-memory cached pipeline (useful in tests or after retraining)."""
    global _MODEL, _METRICS
    _MODEL = None
    _METRICS = None


def _load_model():
    global _MODEL, _METRICS
    if _MODEL is None:
        if not MODEL_PATH.is_file():
            raise FileNotFoundError(
                "Income prediction model is unavailable (ml/income_model.joblib not found). "
                "Run `python ml/train_model.py` first."
            )
        _MODEL = joblib.load(MODEL_PATH)
        if METRICS_PATH.is_file():
            _METRICS = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        else:
            _METRICS = {"model_version": MODEL_VERSION, "metrics": {}}
    return _MODEL


def get_model_status() -> dict[str, Any]:
    """Report model availability and training evaluation metadata without fabricating results."""
    if not MODEL_PATH.is_file():
        return {
            "available": False,
            "model_version": MODEL_VERSION,
            "error": "Model file ml/income_model.joblib is missing. Train the model first.",
        }
    metrics_data: dict[str, Any] = {}
    if METRICS_PATH.is_file():
        try:
            metrics_data = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        except Exception:
            metrics_data = {}
    return {
        "available": True,
        "model_version": metrics_data.get("model_version", MODEL_VERSION),
        "model_type": metrics_data.get("model_type", "RandomForestRegressor"),
        "metrics": metrics_data.get("metrics", {}),
        "baselines": metrics_data.get("baselines", {}),
        "trained_at_utc": metrics_data.get("trained_at_utc"),
        "features": FEATURES,
    }


def estimate_monthly_net_income(features: dict[str, Any]) -> dict[str, Any]:
    """Validate input schema strictly matching training pipeline and return predicted monthly net income."""
    model = _load_model()

    if not isinstance(features, dict):
        raise ValueError("Input features must be a dictionary.")

    row: dict[str, Any] = {}
    for name in FEATURES:
        row[name] = features.get(name)

    if not row["platform"]:
        raise ValueError("Platform is required for income estimation.")
    platform_clean = str(row["platform"]).strip()
    row["platform"] = platform_clean

    if not row["platform_type"]:
        inferred_type = PLATFORM_TYPE_MAP.get(platform_clean)
        if not inferred_type:
            raise ValueError(f"Unsupported platform '{platform_clean}' for income model.")
        row["platform_type"] = inferred_type
    else:
        row["platform_type"] = str(row["platform_type"]).strip()

    if row["vehicle_type"] in ("", None):
        row["vehicle_type"] = None
    else:
        row["vehicle_type"] = str(row["vehicle_type"]).strip()

    for field in NUMERIC_FEATURES:
        val = row[field]
        if val in ("", None):
            row[field] = None
        else:
            try:
                row[field] = float(val)
            except (TypeError, ValueError):
                raise ValueError(f"{field} must be a valid number or null.") from None

    gross = row["monthly_gross_income_inr"]
    if gross is None or not (0 < gross <= 250000):
        raise ValueError("Monthly gross income must be greater than ₹0 and at most ₹2,50,000.")

    bounds = {
        "years_on_platform": (0, 40),
        "daily_hours_worked": (0, 24),
        "orders_or_rides_per_day": (0, 200),
        "weekly_days_off": (0, 7),
        "monthly_fuel_cost_inr": (0, 150000),
        "monthly_emi_burden_inr": (0, 150000),
        "festive_peak_income_spike_pct": (0, 200),
        "platform_rating_out_of_5": (0, 5),
        "order_cancellation_rate_pct": (0, 100),
    }
    for field, (low, high) in bounds.items():
        val = row[field]
        if val is not None and not (low <= val <= high):
            raise ValueError(f"{field} must be between {low} and {high}.")

    frame = pd.DataFrame([row], columns=FEATURES)
    predicted = max(0.0, float(model.predict(frame)[0]))
    meta = _METRICS or {}
    return {
        "success": True,
        "model_version": meta.get("model_version", MODEL_VERSION),
        "model_type": "RandomForestRegressor",
        "target": "monthly_net_income_inr",
        "estimated_monthly_net_income_inr": round(predicted, 2),
        "prediction_timestamp": datetime.now(timezone.utc).isoformat(),
        "validation_metrics": meta.get("metrics", {}),
        "notice": (
            "Random Forest Regression estimates monthly net income from operational and expense inputs. "
            "It does NOT predict loan default, creditworthiness, or document authenticity."
        ),
    }

