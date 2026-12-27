SMARTREPAY ML MODULE — MONTHLY NET-INCOME ESTIMATION
====================================================

WHAT THIS MODEL DOES
--------------------
This is a supervised regression model. It estimates a worker's monthly net
income from platform, work-activity and financial input features.
It is NOT a loan-default model, credit approval engine, payslip authentication
system or next-payout-date predictor.

DATASET
-------
Source file expected:
  india_gig_economy_platform_workers_v2.csv

The CSV has 50,000 rows and 41 columns. The target is monthly_net_income_inr.
The model uses a time-based split: survey years 2023-2025 for training and 2026
for validation. It does not access live Zomato/Swiggy/Uber/Rapido/Blinkit data.
Current holdout results from the included model: MAE about INR 215, RMSE about
INR 347, R-squared about 0.9984. A simple gross-minus-fuel-minus-EMI baseline
has MAE about INR 1,120 on the same holdout. The model's largest feature
importance is monthly gross income, followed by existing EMI burden, fuel cost
and platform. These are dataset-specific metrics, not a claim of real-world
performance. Because gross earnings are an input, the system must obtain them
from a trusted earnings source in a real deployment.

TRAIN ON WINDOWS
----------------
1. Open Command Prompt in this project folder.
2. Install dependencies:
     py -m pip install -r requirements-ml.txt
3. Extract the Kaggle ZIP and locate the CSV file.
4. Train:
     py train_income_model.py --data "D:\path\to\india_gig_economy_platform_workers_v2.csv"
5. The model and metrics are written to ml_artifacts\.

ALREADY TRAINED ARTIFACT
------------------------
ml_artifacts\income_model.joblib is included. The backend can use it directly;
retraining is not required to run the inference endpoint.

RUNTIME
-------
income_ml.py exports estimate_monthly_net_income(features).
The backend endpoint /api/ml/income-estimate is authenticated and is intended
for the signed-in worker. Platform identity/tenure are read from the local demo
registry; the worker supplies the remaining fields for this prototype.

LIMITATIONS TO EXPLAIN IN THE PRESENTATION
------------------------------------------
- The Kaggle CSV is not a live platform connection or an official worker record.
- It is a cross-sectional dataset, not transaction-by-transaction payout history.
- MAE/RMSE/R2 are measured on the 2026 holdout from this same dataset source.
- Good holdout performance does not prove accuracy on real platform earnings.
- The model estimates income; it does not detect forged PDFs or predict loan default.
- Real document verification requires reconciliation against an authorized
  platform or banking source. A parsed PDF alone is not proof of authenticity.

The runtime requirements in requirements-ml.txt use Pandas 2.3.3 for Python 3.14 wheel support.
