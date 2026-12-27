"""Train SmartRepay's monthly net-income estimation model.

Usage (Windows):
    py -m pip install -r requirements-ml.txt
    py train_income_model.py --data "C:/path/to/india_gig_economy_platform_workers_v2.csv"

The model estimates monthly net income from worker/platform operational and
financial features. It is NOT a loan-default model and does not verify payslips.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestRegressor
from sklearn.impute import SimpleImputer
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

MODEL_VERSION = "smartrepay-income-rf-2026.1"
TARGET = "monthly_net_income_inr"
FEATURES = [
    "platform",
    "platform_type",
    "years_on_platform",
    "daily_hours_worked",
    "orders_or_rides_per_day",
    "weekly_days_off",
    "vehicle_type",
    "monthly_fuel_cost_inr",
    "monthly_emi_burden_inr",
    "monthly_gross_income_inr",
    "festive_peak_income_spike_pct",
    "platform_rating_out_of_5",
    "order_cancellation_rate_pct",
]
CATEGORICAL = ["platform", "platform_type", "vehicle_type"]
NUMERIC = [c for c in FEATURES if c not in CATEGORICAL]


def build_pipeline() -> Pipeline:
    numeric_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
    ])
    categorical_pipe = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("onehot", OneHotEncoder(handle_unknown="ignore")),
    ])
    preprocessor = ColumnTransformer([
        ("numeric", numeric_pipe, NUMERIC),
        ("categorical", categorical_pipe, CATEGORICAL),
    ])
    model = RandomForestRegressor(
        n_estimators=50,
        max_depth=12,
        min_samples_leaf=8,
        max_features=0.8,
        n_jobs=2,
        random_state=42,
    )
    return Pipeline([("preprocess", preprocessor), ("model", model)])


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SmartRepay income estimation model")
    parser.add_argument("--data", required=True, help="Path to the Kaggle CSV dataset")
    parser.add_argument("--output-dir", default="ml_artifacts", help="Output directory")
    args = parser.parse_args()

    data_path = Path(args.data).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    if not data_path.is_file():
        raise FileNotFoundError(f"Dataset not found: {data_path}")

    df = pd.read_csv(data_path)
    required = set(FEATURES + [TARGET, "survey_year"])
    missing = sorted(required - set(df.columns))
    if missing:
        raise ValueError("Dataset is missing required columns: " + ", ".join(missing))

    # Keep only rows with a valid target and remove non-finite target values.
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=[TARGET, "survey_year"]).copy()
    df[TARGET] = pd.to_numeric(df[TARGET], errors="coerce")
    df = df.dropna(subset=[TARGET])

    # Out-of-time validation: train on 2023–2025 and test on 2026.
    train_df = df[df["survey_year"] < 2026]
    test_df = df[df["survey_year"] == 2026]
    if train_df.empty or test_df.empty:
        raise ValueError("Expected training rows from 2023–2025 and holdout rows from 2026.")

    X_train, y_train = train_df[FEATURES], train_df[TARGET]
    X_test, y_test = test_df[FEATURES], test_df[TARGET]

    pipeline = build_pipeline()
    pipeline.fit(X_train, y_train)
    predictions = pipeline.predict(X_test)

    # Aggregate one-hot and numeric feature importance back to source columns.
    transformed_names = pipeline.named_steps["preprocess"].get_feature_names_out()
    raw_importance = pipeline.named_steps["model"].feature_importances_
    importance_by_source = {}
    for transformed_name, importance in zip(transformed_names, raw_importance):
        source_name = str(transformed_name).split("__", 1)[-1]
        if source_name not in FEATURES:
            source_name = next((f for f in FEATURES if source_name.startswith(f + "_")), source_name)
        importance_by_source[source_name] = importance_by_source.get(source_name, 0.0) + float(importance)
    top_features = [
        {"feature": name, "importance": round(value, 5)}
        for name, value in sorted(importance_by_source.items(), key=lambda item: item[1], reverse=True)[:8]
    ]

    mae = float(mean_absolute_error(y_test, predictions))
    rmse = float(mean_squared_error(y_test, predictions) ** 0.5)
    r2 = float(r2_score(y_test, predictions))

    # Transparent non-ML comparator: gross income minus declared fuel and EMI.
    baseline = (
        pd.to_numeric(X_test["monthly_gross_income_inr"], errors="coerce").fillna(0)
        - pd.to_numeric(X_test["monthly_fuel_cost_inr"], errors="coerce").fillna(0)
        - pd.to_numeric(X_test["monthly_emi_burden_inr"], errors="coerce").fillna(0)
    ).clip(lower=0).to_numpy()
    baseline_mae = float(mean_absolute_error(y_test, baseline))
    baseline_rmse = float(mean_squared_error(y_test, baseline) ** 0.5)
    baseline_r2 = float(r2_score(y_test, baseline))

    model_path = output_dir / "income_model.joblib"
    joblib.dump(pipeline, model_path)

    metadata = {
        "model_version": MODEL_VERSION,
        "model_type": "RandomForestRegressor",
        "target": TARGET,
        "features": FEATURES,
        "categorical_features": CATEGORICAL,
        "numeric_features": NUMERIC,
        "dataset_file": data_path.name,
        "dataset_rows_used": int(len(df)),
        "training_rows": int(len(train_df)),
        "validation_rows": int(len(test_df)),
        "training_survey_years": sorted(int(v) for v in train_df["survey_year"].unique()),
        "validation_survey_year": 2026,
        "metrics": {
            "mae_inr": round(mae, 2),
            "rmse_inr": round(rmse, 2),
            "r2": round(r2, 5),
        },
        "top_features_by_model_importance": top_features,
        "baseline_gross_minus_fuel_minus_emi": {
            "mae_inr": round(baseline_mae, 2),
            "rmse_inr": round(baseline_rmse, 2),
            "r2": round(baseline_r2, 5),
        },
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "scikit_learn_version": sklearn.__version__,
        "limitations": [
            "This is monthly net-income regression, not loan-default prediction.",
            "The source file is a Kaggle dataset, not verified live platform data.",
            "The dataset is a cross-sectional worker dataset, not a sequence of actual payout transactions.",
            "Validation metrics apply to the 2026 dataset holdout and must not be interpreted as guaranteed real-world accuracy.",
            "A prediction does not authenticate an uploaded earnings statement or confirm the next payout date.",
        ],
    }
    metadata_path = output_dir / "income_model_metrics.json"
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    sample = X_test.iloc[[0]].copy()
    sample_result = {
        "input": {k: (None if pd.isna(v) else v.item() if hasattr(v, "item") else v) for k, v in sample.iloc[0].to_dict().items()},
        "actual_monthly_net_income_inr": float(y_test.iloc[0]),
        "predicted_monthly_net_income_inr": round(float(pipeline.predict(sample)[0]), 2),
    }
    (output_dir / "sample_prediction.json").write_text(json.dumps(sample_result, indent=2), encoding="utf-8")

    print("SmartRepay income model trained successfully")
    print(f"Model: {model_path}")
    print(f"Metrics: {metadata_path}")
    print(f"Rows: {len(train_df):,} train / {len(test_df):,} validation")
    print(f"MAE: ₹{mae:,.2f} | RMSE: ₹{rmse:,.2f} | R²: {r2:.5f}")
    print(f"Baseline MAE (gross - fuel - EMI): ₹{baseline_mae:,.2f}")


if __name__ == "__main__":
    main()
