"""Train SmartRepay's Random Forest Regressor for monthly net-income estimation.

Usage:
    python ml/train_model.py --data "D:/SmartRepay_Data/india-gig-and-platform-economy-worker-20232026.zip"
    python ml/train_model.py --data "path/to/india_gig_economy_platform_workers_v2.csv"

Notes:
- Target variable: monthly_net_income_inr
- Leakage & PII prevention: excludes worker_id, names, phones, PAN, demographics,
  and any target-derived columns.
- Predicts estimated monthly net income only; does NOT predict loan default or creditworthiness.
"""
from __future__ import annotations

import argparse
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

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

MODEL_VERSION = "smartrepay-rf-income-2026.2"
TARGET = "monthly_net_income_inr"
CSV_FILENAME = "india_gig_economy_platform_workers_v2.csv"

CATEGORICAL_FEATURES = [
    "platform",
    "platform_type",
    "vehicle_type",
]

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

DEFAULT_DATASET_CANDIDATES = [
    Path(r"D:\SmartRepay_Data\india-gig-and-platform-economy-worker-20232026.zip"),
    Path(__file__).resolve().parent.parent / "data" / CSV_FILENAME,
]


def load_dataset(data_path: Path) -> tuple[pd.DataFrame, str]:
    """Load the Kaggle dataset directly from CSV or ZIP archive."""
    if not data_path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {data_path}")

    if data_path.suffix.lower() == ".zip":
        with zipfile.ZipFile(data_path, "r") as zf:
            csv_members = [m for m in zf.namelist() if m.lower().endswith(".csv")]
            if not csv_members:
                raise ValueError(f"No CSV file found inside ZIP archive: {data_path}")
            target_member = next(
                (m for m in csv_members if Path(m).name == CSV_FILENAME),
                csv_members[0],
            )
            with zf.open(target_member) as handle:
                df = pd.read_csv(handle)
            return df, f"{data_path.name}:{target_member}"

    df = pd.read_csv(data_path)
    return df, data_path.name


def build_pipeline() -> Pipeline:
    """Create preprocessing + RandomForestRegressor pipeline."""
    numeric_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
        ]
    )
    categorical_transformer = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore")),
        ]
    )
    preprocessor = ColumnTransformer(
        transformers=[
            ("numeric", numeric_transformer, NUMERIC_FEATURES),
            ("categorical", categorical_transformer, CATEGORICAL_FEATURES),
        ]
    )
    regressor = RandomForestRegressor(
        n_estimators=80,
        max_depth=14,
        min_samples_leaf=5,
        max_features=0.8,
        n_jobs=2,
        random_state=42,
    )
    return Pipeline(steps=[("preprocess", preprocessor), ("model", regressor)])


def clean_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Validate required columns, coerce numeric types, and drop invalid target rows."""
    required_cols = set(FEATURES + [TARGET, "survey_year"])
    missing = sorted(required_cols - set(df.columns))
    if missing:
        raise ValueError("Dataset is missing required columns: " + ", ".join(missing))

    cleaned = df[FEATURES + [TARGET, "survey_year"]].copy()
    cleaned = cleaned.replace([np.inf, -np.inf], np.nan)

    for col in NUMERIC_FEATURES + [TARGET, "survey_year"]:
        cleaned[col] = pd.to_numeric(cleaned[col], errors="coerce")

    for col in CATEGORICAL_FEATURES:
        cleaned[col] = cleaned[col].where(cleaned[col].notna(), np.nan)
        mask = cleaned[col].notna()
        cleaned.loc[mask, col] = cleaned.loc[mask, col].astype(str).str.strip()

    cleaned = cleaned.dropna(subset=[TARGET, "survey_year"]).copy()
    cleaned = cleaned[cleaned[TARGET] >= 0].copy()
    return cleaned


def compute_feature_importance(pipeline: Pipeline) -> list[dict[str, float | str]]:
    """Aggregate one-hot encoded and numeric importances back to input feature names."""
    transformed_names = pipeline.named_steps["preprocess"].get_feature_names_out()
    raw_importance = pipeline.named_steps["model"].feature_importances_
    by_source: dict[str, float] = {}
    for transformed_name, importance in zip(transformed_names, raw_importance):
        source_name = str(transformed_name).split("__", 1)[-1]
        if source_name not in FEATURES:
            source_name = next((f for f in FEATURES if source_name.startswith(f + "_")), source_name)
        by_source[source_name] = by_source.get(source_name, 0.0) + float(importance)

    ranked = sorted(by_source.items(), key=lambda item: item[1], reverse=True)
    return [{"feature": name, "importance": round(val, 5)} for name, val in ranked]


def evaluate_predictions(y_true: pd.Series, y_pred: np.ndarray) -> dict[str, float]:
    """Compute MAE, RMSE, and R2 metrics."""
    mae = float(mean_absolute_error(y_true, y_pred))
    rmse = float(mean_squared_error(y_true, y_pred) ** 0.5)
    r2 = float(r2_score(y_true, y_pred))
    return {
        "mae_inr": round(mae, 2),
        "rmse_inr": round(rmse, 2),
        "r2": round(r2, 5),
    }


def resolve_default_data_path(explicit_path: str | None) -> Path:
    if explicit_path:
        return Path(explicit_path).expanduser().resolve()
    for candidate in DEFAULT_DATASET_CANDIDATES:
        if candidate.is_file():
            return candidate.resolve()
    raise FileNotFoundError(
        "No dataset path provided and default dataset not found. Pass --data <path-to-csv-or-zip>."
    )


def train_and_save(data_path: Path, output_dir: Path) -> dict:
    """Run full training, holdout evaluation, baseline comparison, and artifact persistence."""
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_df, source_desc = load_dataset(data_path)
    df = clean_dataframe(raw_df)

    # Temporal split: 2023-2025 for training, 2026 unseen holdout for testing.
    train_df = df[df["survey_year"] < 2026].copy()
    test_df = df[df["survey_year"] == 2026].copy()
    if train_df.empty or test_df.empty:
        raise ValueError("Expected training rows for years < 2026 and test rows for year == 2026.")

    X_train, y_train = train_df[FEATURES], train_df[TARGET]
    X_test, y_test = test_df[FEATURES], test_df[TARGET]

    pipeline = build_pipeline()
    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    model_metrics = evaluate_predictions(y_test, y_pred)

    # Baseline 1: Mean predictor on training target
    mean_pred = np.full(shape=len(y_test), fill_value=float(y_train.mean()), dtype=float)
    mean_baseline_metrics = evaluate_predictions(y_test, mean_pred)

    # Baseline 2: Simple arithmetic heuristic (gross - fuel - EMI, clipped at 0)
    heuristic_pred = (
        pd.to_numeric(X_test["monthly_gross_income_inr"], errors="coerce").fillna(0.0)
        - pd.to_numeric(X_test["monthly_fuel_cost_inr"], errors="coerce").fillna(0.0)
        - pd.to_numeric(X_test["monthly_emi_burden_inr"], errors="coerce").fillna(0.0)
    ).clip(lower=0.0).to_numpy()
    heuristic_baseline_metrics = evaluate_predictions(y_test, heuristic_pred)

    feature_importance = compute_feature_importance(pipeline)

    model_path = output_dir / "income_model.joblib"
    joblib.dump(pipeline, model_path, compress=3)

    metadata = {
        "model_version": MODEL_VERSION,
        "model_type": "RandomForestRegressor",
        "hyperparameters": {
            "n_estimators": 80,
            "max_depth": 14,
            "min_samples_leaf": 5,
            "max_features": 0.8,
            "random_state": 42,
        },
        "target": TARGET,
        "features": FEATURES,
        "categorical_features": CATEGORICAL_FEATURES,
        "numeric_features": NUMERIC_FEATURES,
        "dataset_source": source_desc,
        "dataset_total_rows": int(len(raw_df)),
        "dataset_rows_used": int(len(df)),
        "training_rows": int(len(train_df)),
        "testing_rows": int(len(test_df)),
        "split_strategy": "temporal_holdout_2023_2025_train_2026_test",
        "training_survey_years": sorted(int(y) for y in train_df["survey_year"].unique()),
        "testing_survey_years": sorted(int(y) for y in test_df["survey_year"].unique()),
        "metrics": model_metrics,
        "baselines": {
            "mean_predictor": mean_baseline_metrics,
            "gross_minus_fuel_minus_emi": heuristic_baseline_metrics,
        },
        "feature_importances": feature_importance,
        "supported_platforms_in_dataset": sorted(str(v) for v in df["platform"].dropna().unique()),
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "scikit_learn_version": sklearn.__version__,
        "limitations": [
            "Supervised regression for monthly net-income estimation only; does not predict loan default or creditworthiness.",
            "Trained on the Kaggle India Gig and Platform Economy Workers (2023-2026) dataset, not live platform APIs.",
            "Evaluation metrics reflect unseen 2026 survey holdout rows from the same dataset.",
            "Does not verify authenticity of uploaded PDF documents.",
        ],
    }

    metrics_path = output_dir / "model_metrics.json"
    metrics_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    sample_row = X_test.iloc[[0]].copy()
    sample_payload = {
        "input": {
            k: (None if pd.isna(v) else v.item() if hasattr(v, "item") else v)
            for k, v in sample_row.iloc[0].to_dict().items()
        },
        "actual_monthly_net_income_inr": float(y_test.iloc[0]),
        "predicted_monthly_net_income_inr": round(float(pipeline.predict(sample_row)[0]), 2),
        "model_version": MODEL_VERSION,
    }
    (output_dir / "sample_prediction.json").write_text(
        json.dumps(sample_payload, indent=2), encoding="utf-8"
    )
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SmartRepay Random Forest income model")
    parser.add_argument("--data", default=None, help="Path to CSV or ZIP dataset")
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parent),
        help="Directory to write income_model.joblib and model_metrics.json",
    )
    args = parser.parse_args()

    data_path = resolve_default_data_path(args.data)
    output_dir = Path(args.output_dir).expanduser().resolve()
    metadata = train_and_save(data_path, output_dir)

    m = metadata["metrics"]
    b_mean = metadata["baselines"]["mean_predictor"]
    b_heur = metadata["baselines"]["gross_minus_fuel_minus_emi"]
    print(f"Model trained: {metadata['model_version']} (scikit-learn {metadata['scikit_learn_version']})")
    print(f"Dataset: {metadata['dataset_source']} ({metadata['training_rows']:,} train / {metadata['testing_rows']:,} test)")
    print(f"Test MAE: INR {m['mae_inr']:,.2f} | RMSE: INR {m['rmse_inr']:,.2f} | R2: {m['r2']:.5f}")
    print(f"Baseline (gross-fuel-EMI) MAE: INR {b_heur['mae_inr']:,.2f} | RMSE: INR {b_heur['rmse_inr']:,.2f} | R2: {b_heur['r2']:.5f}")
    print(f"Baseline (mean)           MAE: INR {b_mean['mae_inr']:,.2f} | RMSE: INR {b_mean['rmse_inr']:,.2f} | R2: {b_mean['r2']:.5f}")


if __name__ == "__main__":
    main()

