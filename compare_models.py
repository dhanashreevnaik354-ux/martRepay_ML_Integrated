"""Compare 4 income models on the SAME split as SmartRepay's Random Forest.

Put this file in the project root (next to the 'ml' folder) and run:
    py compare_models.py --data "D:\\path\\to\\india_gig_economy_platform_workers_v2.csv"
It prints MAE, RMSE and R2 for each model plus LaTeX rows for Table IV.
"""
import argparse
from pathlib import Path

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingRegressor, RandomForestRegressor
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LinearRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from sklearn.tree import DecisionTreeRegressor

from ml.train_model import (CATEGORICAL_FEATURES, FEATURES, NUMERIC_FEATURES,
                            TARGET, clean_dataframe, evaluate_predictions,
                            load_dataset)


def preprocessor():
    num = Pipeline([("imp", SimpleImputer(strategy="median"))])
    cat = Pipeline([("imp", SimpleImputer(strategy="most_frequent")),
                    ("oh", OneHotEncoder(handle_unknown="ignore"))])
    return ColumnTransformer([("numeric", num, NUMERIC_FEATURES),
                              ("categorical", cat, CATEGORICAL_FEATURES)])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    args = ap.parse_args()

    raw, _ = load_dataset(Path(args.data))
    df = clean_dataframe(raw)
    train, test = df[df["survey_year"] < 2026], df[df["survey_year"] == 2026]
    Xtr, ytr, Xte, yte = train[FEATURES], train[TARGET], test[FEATURES], test[TARGET]
    print(f"Records: {len(df)} | train {len(train)} | test {len(test)}\n")

    models = {
        "Linear Regression": LinearRegression(),
        "Decision Tree": DecisionTreeRegressor(random_state=42),
        "Gradient Boosting": GradientBoostingRegressor(random_state=42),
        "Random Forest (proposed)": RandomForestRegressor(
            n_estimators=80, max_depth=14, min_samples_leaf=5,
            max_features=0.8, n_jobs=2, random_state=42),
    }
    rows = []
    for name, reg in models.items():
        pipe = Pipeline([("pre", preprocessor()), ("model", reg)])
        pipe.fit(Xtr, ytr)
        m = evaluate_predictions(yte, pipe.predict(Xte))
        print(f"{name}: MAE={m['mae_inr']}  RMSE={m['rmse_inr']}  R2={m['r2']}")
        rows.append(f"{name} & {m['mae_inr']:,.2f} & {m['rmse_inr']:,.2f} & {m['r2']:.4f}\\\\")

    heur = (Xte["monthly_gross_income_inr"].fillna(0) - Xte["monthly_fuel_cost_inr"].fillna(0)
            - Xte["monthly_emi_burden_inr"].fillna(0)).clip(lower=0).to_numpy()
    h = evaluate_predictions(yte, heur)
    print(f"Gross - fuel - EMI baseline: MAE={h['mae_inr']}  RMSE={h['rmse_inr']}  R2={h['r2']}")
    rows.append(f"Gross$-$fuel$-$EMI baseline & {h['mae_inr']:,.2f} & {h['rmse_inr']:,.2f} & {h['r2']:.4f}\\\\")

    print("\nLaTeX rows for Table IV (copy into the table):")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
