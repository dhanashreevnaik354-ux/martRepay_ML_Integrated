"""Genuine & Fallback Platform Integration Layer for SmartRepay.

Supports Zomato, Blinkit, Swiggy, Uber, Ola, and Rapido through separate adapter
classes ready for official Partner APIs / OAuth2 / Webhook credentials via environment
variables (`SMARTREPAY_<PLATFORM>_CLIENT_ID`, `SMARTREPAY_<PLATFORM>_CLIENT_SECRET`).

Privacy & honesty guarantees:
- NEVER accepts, collects, or stores worker platform passwords.
- Rejects payloads containing password fields.
- Never pretends a live partner API integration is active when official credentials
  are not configured in environment variables; falls back only to worker-consented
  Authorized Statement Upload or clearly labelled Simulated Test Data.
"""
from __future__ import annotations

import os
from datetime import date, timedelta
from typing import Any


SUPPORTED_PLATFORMS = ("Zomato", "Blinkit", "Swiggy", "Uber", "Ola", "Rapido")

ALLOWED_TRUSTED_SOURCES = frozenset(
    {
        "LIVE_PLATFORM_API",
        "UPLOADED_PDF_NBFC_VERIFIED",
        "NBFC_OFFICER_VERIFIED",
        "WORKER_NO_PAYOUT_REPORT",
        "WORKER_SELF_REPORTED",
        "SIMULATED_TEST_DATA",
        "SYNTHETIC_SIMULATION",
    }
)

ALLOWED_TRUSTED_STATUSES = frozenset(
    {
        "VERIFIED_API",
        "VERIFIED_PDF",
        "VERIFIED_NBFC",
        "PENDING_REVIEW",
        "REJECTED",
        "SIMULATED_ONLY",
    }
)


def reject_forged_client_provenance(raw: dict[str, Any]) -> None:
    """Reject worker/client payloads attempting to assert verified or live provenance."""
    if not isinstance(raw, dict):
        return
    if "data_source" in raw and raw.get("data_source") not in (None, ""):
        raise PermissionError(
            "Client-supplied data_source is not permitted. Provenance is assigned exclusively by trusted server verification."
        )
    if "verification_status" in raw and raw.get("verification_status") not in (None, ""):
        raise PermissionError(
            "Client-supplied verification_status is not permitted. Earnings verification requires authorized NBFC or live API confirmation."
        )

SIMULATION_SCENARIOS: dict[str, dict[str, Any]] = {
    "normal_week": {
        "label": "Simulated Week: ₹5,000 net (68 orders/rides)",
        "period_type": "WEEKLY",
        "gross_earnings": 5250.0,
        "incentives_amount": 350.0,
        "adjustments_amount": -100.0,
        "deductions_amount": 500.0,
        "net_earnings": 5000.0,
        "completed_jobs": 68,
        "active_days": 6,
        "inactive_days": 1,
        "zero_activity_days": 0,
        "payout_status": "PAID",
    },
    "income_drop": {
        "label": "Simulated Earnings Drop: ₹2,500 net (34 orders/rides)",
        "period_type": "WEEKLY",
        "gross_earnings": 2650.0,
        "incentives_amount": 120.0,
        "adjustments_amount": 0.0,
        "deductions_amount": 270.0,
        "net_earnings": 2500.0,
        "completed_jobs": 34,
        "active_days": 4,
        "inactive_days": 3,
        "zero_activity_days": 1,
        "payout_status": "PAID",
    },
    "severe_drop": {
        "label": "Simulated Partial Week: ₹1,000 net (14 orders/rides)",
        "period_type": "WEEKLY",
        "gross_earnings": 1080.0,
        "incentives_amount": 40.0,
        "adjustments_amount": 0.0,
        "deductions_amount": 120.0,
        "net_earnings": 1000.0,
        "completed_jobs": 14,
        "active_days": 2,
        "inactive_days": 5,
        "zero_activity_days": 3,
        "payout_status": "PAID",
    },
    "income_spike": {
        "label": "Simulated High-Demand Week: ₹6,000 net (84 orders/rides)",
        "period_type": "WEEKLY",
        "gross_earnings": 6100.0,
        "incentives_amount": 550.0,
        "adjustments_amount": 0.0,
        "deductions_amount": 650.0,
        "net_earnings": 6000.0,
        "completed_jobs": 84,
        "active_days": 7,
        "inactive_days": 0,
        "zero_activity_days": 0,
        "payout_status": "PAID",
    },
    "zero_earnings": {
        "label": "Simulated Zero-Earnings Week (₹0 · 7 inactive days)",
        "period_type": "WEEKLY",
        "gross_earnings": 0.0,
        "incentives_amount": 0.0,
        "adjustments_amount": 0.0,
        "deductions_amount": 0.0,
        "net_earnings": 0.0,
        "completed_jobs": 0,
        "active_days": 0,
        "inactive_days": 7,
        "zero_activity_days": 7,
        "payout_status": "NO_PAYOUT",
    },
    "delayed_payout": {
        "label": "Simulated Delayed Payout (₹3,200 earned · DELAYED)",
        "period_type": "WEEKLY",
        "gross_earnings": 3450.0,
        "incentives_amount": 100.0,
        "adjustments_amount": 0.0,
        "deductions_amount": 350.0,
        "net_earnings": 3200.0,
        "completed_jobs": 44,
        "active_days": 5,
        "inactive_days": 2,
        "zero_activity_days": 0,
        "payout_status": "DELAYED",
    },
    "daily_shift": {
        "label": "Simulated Daily Shift (₹850 net · 12 orders/rides)",
        "period_type": "DAILY",
        "gross_earnings": 890.0,
        "incentives_amount": 50.0,
        "adjustments_amount": 0.0,
        "deductions_amount": 90.0,
        "net_earnings": 850.0,
        "completed_jobs": 12,
        "active_days": 1,
        "inactive_days": 0,
        "zero_activity_days": 0,
        "payout_status": "PAID",
    },
}


class BasePlatformAdapter:
    """Common interface for gig-economy platform connectors (OAuth2/Webhook/Statement/Simulation)."""

    platform_name: str = "Generic"
    activity_unit: str = "orders"
    default_commission_pct: float = 8.0

    @property
    def env_prefix(self) -> str:
        return f"SMARTREPAY_{self.platform_name.upper()}"

    def is_live_api_configured(self) -> bool:
        """True only when official partner OAuth2/API credentials exist in environment."""
        cid = os.getenv(f"{self.env_prefix}_CLIENT_ID", "").strip()
        secret = os.getenv(f"{self.env_prefix}_CLIENT_SECRET", "").strip()
        return bool(cid and secret)

    def get_integration_capabilities(self) -> dict[str, Any]:
        live_ready = self.is_live_api_configured()
        return {
            "platform": self.platform_name,
            "activity_unit": self.activity_unit,
            "live_api_configured": live_ready,
            "auth_methods_supported": ["OAUTH2_PARTNER_CONSENT", "AUTHORIZED_STATEMENT_UPLOAD", "SIMULATED_TEST_FALLBACK"],
            "required_env_vars": [
                f"{self.env_prefix}_CLIENT_ID",
                f"{self.env_prefix}_CLIENT_SECRET",
                f"{self.env_prefix}_WEBHOOK_SECRET",
            ],
            "password_collection_prohibited": True,
            "status_summary": (
                "Official Partner API Credentials Configured"
                if live_ready
                else "Awaiting Official Partner API Credentials (Statement Upload & Simulated Test Available)"
            ),
        }

    def validate_no_credentials_leaked(self, raw: dict[str, Any]) -> None:
        forbidden = {"password", "platform_password", "passcode", "pin", "otp_secret", "login_password"}
        present = [k for k in raw.keys() if str(k).strip().lower() in forbidden]
        if present:
            raise ValueError(
                f"Security policy prohibits collecting or transmitting platform passwords ({', '.join(present)}). "
                "Use OAuth partner consent or authorized statement uploads instead."
            )

    def normalize_update(
        self,
        raw: dict[str, Any],
        *,
        partner_id: str,
        trusted_source: str = "WORKER_SELF_REPORTED",
        trusted_verification_status: str = "PENDING_REVIEW",
    ) -> dict[str, Any]:
        self.validate_no_credentials_leaked(raw)

        period_type = str(raw.get("period_type") or "WEEKLY").strip().upper()
        if period_type not in ("DAILY", "WEEKLY", "MONTHLY"):
            raise ValueError("period_type must be DAILY, WEEKLY, or MONTHLY.")

        act_date = str(raw.get("activity_date") or date.today().isoformat()).strip()
        try:
            parsed_end = date.fromisoformat(act_date)
        except ValueError:
            raise ValueError("activity_date must be a valid YYYY-MM-DD date.") from None

        if period_type == "DAILY":
            default_start = parsed_end
            default_days = 1
        elif period_type == "MONTHLY":
            default_start = parsed_end - timedelta(days=29)
            default_days = 26
        else:
            default_start = parsed_end - timedelta(days=6)
            default_days = 6

        period_start = str(raw.get("period_start") or default_start.isoformat()).strip()
        period_end = str(raw.get("period_end") or parsed_end.isoformat()).strip()

        net_earnings = raw.get("net_earnings")
        gross_earnings = raw.get("gross_earnings")
        deductions = raw.get("deductions_amount")
        incentives = float(raw.get("incentives_amount") or 0.0)
        adjustments = float(raw.get("adjustments_amount") or 0.0)

        if net_earnings is None and gross_earnings is None:
            raise ValueError("Provide at least net_earnings or gross_earnings.")

        net_val = float(
            net_earnings
            if net_earnings is not None
            else max(0.0, float(gross_earnings) + incentives + adjustments - float(deductions or 0.0))
        )
        if net_val < 0:
            raise ValueError("net_earnings cannot be negative.")

        if gross_earnings is None:
            gross_val = round(max(0.0, net_val * (1.0 + self.default_commission_pct / 100.0) - incentives - adjustments), 2) if net_val > 0 else 0.0
        else:
            gross_val = float(gross_earnings)
        if gross_val < 0:
            raise ValueError("gross_earnings cannot be negative.")
        ded_val = float(deductions) if deductions is not None else round(max(0.0, gross_val + incentives + adjustments - net_val), 2)

        completed_jobs = int(
            raw.get("completed_jobs")
            if raw.get("completed_jobs") is not None
            else (0 if net_val <= 0 else max(1, round(net_val / 75.0)))
        )
        if completed_jobs < 0:
            raise ValueError("completed_jobs cannot be negative.")

        active_days = int(raw.get("active_days") if raw.get("active_days") is not None else (0 if net_val <= 0 else default_days))
        inactive_days = int(
            raw.get("inactive_days")
            if raw.get("inactive_days") is not None
            else max(0, (7 if period_type == "WEEKLY" else 1) - active_days)
        )
        zero_days = int(
            raw.get("zero_activity_days")
            if raw.get("zero_activity_days") is not None
            else (inactive_days if net_val <= 0 else 0)
        )

        payout_status = str(raw.get("payout_status") or ("NO_PAYOUT" if net_val <= 0 else "PAID")).strip().upper()
        if payout_status not in ("PAID", "PENDING", "DELAYED", "NO_PAYOUT"):
            raise ValueError("payout_status must be PAID, PENDING, DELAYED, or NO_PAYOUT.")

        live_api = self.is_live_api_configured()
        data_source = str(trusted_source or "WORKER_SELF_REPORTED").strip().upper()
        if data_source not in ALLOWED_TRUSTED_SOURCES:
            raise ValueError(f"Unsupported trusted data_source '{data_source}'.")
        if data_source == "LIVE_PLATFORM_API" and not live_api:
            raise ValueError(
                f"{self.platform_name} official Partner API credentials are not configured; LIVE_PLATFORM_API cannot be asserted."
            )

        verification_status = str(trusted_verification_status or "PENDING_REVIEW").strip().upper()
        if verification_status not in ALLOWED_TRUSTED_STATUSES:
            raise ValueError(f"Unsupported trusted verification_status '{verification_status}'.")
        if verification_status in ("VERIFIED_API",) and not live_api:
            raise ValueError("VERIFIED_API status requires configured live partner credentials.")

        payout_ref = str(raw.get("payout_reference") or "").strip() or None
        payout_date = str(raw.get("payout_date") or parsed_end.isoformat()).strip()
        consent_verified = bool(raw.get("consent_verified", True))

        return {
            "platform": self.platform_name,
            "partner_id": partner_id,
            "adapter_class": self.__class__.__name__,
            "activity_unit": self.activity_unit,
            "is_live_api": live_api and data_source == "LIVE_PLATFORM_API",
            "period_type": period_type,
            "activity_date": parsed_end.isoformat(),
            "period_start": period_start,
            "period_end": period_end,
            "payout_reference": payout_ref,
            "payout_date": payout_date,
            "gross_earnings": round(gross_val, 2),
            "incentives_amount": round(incentives, 2),
            "adjustments_amount": round(adjustments, 2),
            "deductions_amount": round(ded_val, 2),
            "net_earnings": round(net_val, 2),
            "completed_jobs": completed_jobs,
            "active_days": max(0, active_days),
            "inactive_days": max(0, inactive_days),
            "zero_activity_days": max(0, zero_days),
            "working_frequency_delta": float(raw.get("working_frequency_delta") or 0.0),
            "payout_status": payout_status,
            "verification_status": verification_status,
            "data_source": data_source,
            "consent_verified": consent_verified,
            "connection_id": raw.get("connection_id"),
        }

    def fetch_live_partner_payouts(self, *, partner_id: str, external_account_ref: str | None = None) -> list[dict[str, Any]]:
        """Placeholder for future official OAuth2 Partner API call once credentials are provisioned."""
        if not self.is_live_api_configured():
            raise RuntimeError(
                f"{self.platform_name} official Partner API credentials ({self.env_prefix}_CLIENT_ID / _CLIENT_SECRET) "
                "are not configured on this server."
            )
        # Future HTTP GET against official partner payout API using OAuth2 client credentials / token exchange
        return []

    def build_simulated_scenario(self, scenario_key: str, *, activity_date: str | None = None) -> dict[str, Any]:
        preset = SIMULATION_SCENARIOS.get(scenario_key)
        if not preset:
            raise ValueError(f"Unknown simulation scenario '{scenario_key}'.")
        payload = dict(preset)
        payload["activity_date"] = activity_date or date.today().isoformat()
        payload["consent_verified"] = True
        return payload


class ZomatoAdapter(BasePlatformAdapter):
    platform_name = "Zomato"
    activity_unit = "deliveries"
    default_commission_pct = 7.5


class BlinkitAdapter(BasePlatformAdapter):
    platform_name = "Blinkit"
    activity_unit = "deliveries"
    default_commission_pct = 7.0


class SwiggyAdapter(BasePlatformAdapter):
    platform_name = "Swiggy"
    activity_unit = "deliveries"
    default_commission_pct = 8.0


class UberAdapter(BasePlatformAdapter):
    platform_name = "Uber"
    activity_unit = "rides"
    default_commission_pct = 12.0


class OlaAdapter(BasePlatformAdapter):
    platform_name = "Ola"
    activity_unit = "rides"
    default_commission_pct = 11.5


class RapidoAdapter(BasePlatformAdapter):
    platform_name = "Rapido"
    activity_unit = "rides"
    default_commission_pct = 9.0


ADAPTERS: dict[str, BasePlatformAdapter] = {
    "zomato": ZomatoAdapter(),
    "blinkit": BlinkitAdapter(),
    "swiggy": SwiggyAdapter(),
    "uber": UberAdapter(),
    "ola": OlaAdapter(),
    "rapido": RapidoAdapter(),
}


def get_platform_adapter(platform_name: str | None) -> BasePlatformAdapter:
    key = str(platform_name or "").strip().lower()
    adapter = ADAPTERS.get(key)
    if not adapter:
        raise ValueError(
            f"Unsupported platform '{platform_name}'. Supported platforms: {', '.join(SUPPORTED_PLATFORMS)}."
        )
    return adapter


def get_all_connector_statuses() -> list[dict[str, Any]]:
    return [ADAPTERS[k].get_integration_capabilities() for k in ("zomato", "blinkit", "swiggy", "uber", "ola", "rapido")]
