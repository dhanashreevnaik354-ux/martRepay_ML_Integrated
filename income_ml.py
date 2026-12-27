"""Runtime inference compatibility wrapper delegating to `ml.predict_income`."""
from ml.predict_income import (
    FEATURES,
    MODEL_PATH,
    MODEL_VERSION,
    PLATFORM_TYPE_MAP,
    estimate_monthly_net_income,
    get_model_status,
)

__all__ = [
    "FEATURES",
    "MODEL_PATH",
    "MODEL_VERSION",
    "PLATFORM_TYPE_MAP",
    "estimate_monthly_net_income",
    "get_model_status",
]
