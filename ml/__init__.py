"""SmartRepay ML package for monthly net-income estimation."""
from ml.predict_income import (
    FEATURES,
    MODEL_VERSION,
    PLATFORM_TYPE_MAP,
    estimate_monthly_net_income,
    get_model_status,
)

__all__ = [
    "FEATURES",
    "MODEL_VERSION",
    "PLATFORM_TYPE_MAP",
    "estimate_monthly_net_income",
    "get_model_status",
]
