"""Event-Driven Synthetic Live Gig-Worker Earnings Engine for SmartRepay.

Processes individual simulated worker events (`RIDE_COMPLETED`, `DELIVERY_COMPLETED`,
`EARNING_ACCRUED`, `PAYOUT_SETTLED`, `PAYOUT_FAILED`) derived from the existing
`SmartRepay_Updated_Gig_Worker_Dataset.csv` baselines.

Key guarantees:
- Idempotent processing via unique `event_id` and `idx_syn_unique_parent_payout`.
- Payout settlement (`PAYOUT_SETTLED` / `PAYOUT_FAILED`) sets `counts_toward_earnings = 0`
  so settled payouts NEVER double-count the original ride/delivery earnings.
- Eligible earning events immediately trigger Algorithm 3 (`adaptive_repayment_engine`)
  as `SYNTHETIC_SIMULATION` / `SIMULATED_ONLY` without mutating real verified earnings,
  loan balances, PayU mandates, or real payment settlements.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import secrets
import sqlite3
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import adaptive_repayment_engine
import platform_adapters

ROOT_DIR = Path(__file__).resolve().parent
DEFAULT_CSV_PATH = ROOT_DIR / "data" / "SmartRepay_Updated_Gig_Worker_Dataset.csv"
FALLBACK_CSV_PATH = Path(r"D:\SmartRepay_Integrated_Project\data\SmartRepay_Updated_Gig_Worker_Dataset.csv")

EVENT_TYPES = frozenset(
    {
        "RIDE_COMPLETED",
        "DELIVERY_COMPLETED",
        "EARNING_ACCRUED",
        "PAYOUT_SETTLED",
        "PAYOUT_FAILED",
    }
)
EARNING_EVENT_TYPES = frozenset({"RIDE_COMPLETED", "DELIVERY_COMPLETED", "EARNING_ACCRUED"})
PAYOUT_EVENT_TYPES = frozenset({"PAYOUT_SETTLED", "PAYOUT_FAILED"})
RIDE_PLATFORMS = frozenset({"Uber", "Ola", "Rapido"})

_CSV_CACHE: dict[str, list[dict[str, Any]]] | None = None
_CSV_CACHE_LOCK = threading.Lock()
_SIM_THREAD: threading.Thread | None = None
_SIM_STOP_EVENT = threading.Event()
_SIM_LOCK_HANDLE: Any = None
_SIM_LOCK_MUTEX = threading.Lock()
_SSE_CALLBACK: Any = None


def register_sse_callback(fn: Any) -> None:
    """Register an optional server callback(events: list[dict]) for real-time NBFC SSE push."""
    global _SSE_CALLBACK
    _SSE_CALLBACK = fn


def resolve_csv_path(csv_path: str | Path | None = None) -> Path:
    if csv_path:
        p = Path(csv_path)
        if p.is_file():
            return p
    if DEFAULT_CSV_PATH.is_file():
        return DEFAULT_CSV_PATH
    if FALLBACK_CSV_PATH.is_file():
        return FALLBACK_CSV_PATH
    raise FileNotFoundError(f"Synthetic gig-worker CSV dataset not found at {DEFAULT_CSV_PATH}")


def _to_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _to_int(val: Any, default: int = 0) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def load_dataset_profiles(csv_path: str | Path | None = None, per_platform_limit: int = 40) -> dict[str, list[dict[str, Any]]]:
    """Load representative worker baseline profiles per platform from the CSV dataset."""
    global _CSV_CACHE
    resolved = resolve_csv_path(csv_path)
    with _CSV_CACHE_LOCK:
        if _CSV_CACHE is not None and csv_path is None:
            return _CSV_CACHE
        by_platform: dict[str, list[dict[str, Any]]] = {p: [] for p in platform_adapters.SUPPORTED_PLATFORMS}
        with resolved.open("r", encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                plat = str(row.get("platform") or "").strip()
                if plat not in by_platform:
                    continue
                if len(by_platform[plat]) >= per_platform_limit:
                    if all(len(v) >= per_platform_limit for v in by_platform.values()):
                        break
                    continue
                gross = _to_float(row.get("monthly_gross_income_inr"), 0.0)
                net = _to_float(row.get("monthly_net_income_inr"), 0.0)
                jobs = _to_float(row.get("orders_or_rides_per_day"), 0.0)
                if gross <= 0 or net <= 0 or jobs <= 0:
                    continue
                days_off = max(0, min(3, _to_int(row.get("weekly_days_off"), 1)))
                work_days_mo = max(16, round(30.0 - days_off * 4.3))
                by_platform[plat].append(
                    {
                        "dataset_worker_id": str(row.get("worker_id") or "").strip(),
                        "platform": plat,
                        "platform_type": str(row.get("platform_type") or "").strip(),
                        "city": str(row.get("city") or "").strip(),
                        "state": str(row.get("state") or "").strip(),
                        "years_on_platform": _to_float(row.get("years_on_platform"), 1.0),
                        "daily_hours_worked": _to_float(row.get("daily_hours_worked"), 8.0),
                        "orders_or_rides_per_day": jobs,
                        "weekly_days_off": days_off,
                        "monthly_gross_income_inr": gross,
                        "monthly_net_income_inr": net,
                        "monthly_fuel_cost_inr": _to_float(row.get("monthly_fuel_cost_inr"), 0.0),
                        "baseline_daily_gross": round(gross / work_days_mo, 2),
                        "baseline_daily_net": round(net / work_days_mo, 2),
                        "baseline_daily_jobs": max(1, int(round(jobs))),
                    }
                )
        if csv_path is None:
            _CSV_CACHE = by_platform
        return by_platform


def ensure_simulation_state(conn: sqlite3.Connection) -> dict[str, Any]:
    """Ensure singleton state row (id=1) exists and return it."""
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM synthetic_simulation_state WHERE id = 1").fetchone()
    if not row:
        sess_id = f"SIMSES-{date.today().strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
        conn.execute(
            """INSERT INTO synthetic_simulation_state
               (id, is_running, interval_seconds, time_scale, max_events_per_worker, simulation_session_id, tick_counter)
               VALUES (1, 1, 15, 1.0, 200, ?, 0)""",
            (sess_id,),
        )
        row = conn.execute("SELECT * FROM synthetic_simulation_state WHERE id = 1").fetchone()
    return dict(row)


def ensure_worker_mappings(conn: sqlite3.Connection, csv_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Map SmartRepay demo GIG_WORKER accounts to synthetic CSV profiles safely."""
    conn.row_factory = sqlite3.Row
    profiles = load_dataset_profiles(csv_path)
    workers = conn.execute(
        """SELECT id, verified_platform, primary_platform
           FROM users WHERE role='GIG_WORKER' ORDER BY id ASC"""
    ).fetchall()

    for w in workers:
        uid = int(w["id"])
        plat_set: list[str] = []
        prim = str(w["verified_platform"] or w["primary_platform"] or "Zomato").strip()
        if prim in profiles:
            plat_set.append(prim)
        for pc in conn.execute(
            "SELECT DISTINCT platform FROM platform_connections WHERE user_id=? AND connection_status<>'DISCONNECTED'",
            (uid,),
        ).fetchall():
            p_name = str(pc["platform"] or "").strip()
            if p_name in profiles and p_name not in plat_set:
                plat_set.append(p_name)
        if not plat_set:
            plat_set = ["Zomato"]

        for plat in plat_set:
            existing = conn.execute(
                "SELECT id FROM synthetic_worker_mappings WHERE user_id=? AND platform=? AND is_active=1",
                (uid, plat),
            ).fetchone()
            if existing:
                continue
            pool = profiles.get(plat) or []
            if not pool:
                continue
            prof = pool[(uid - 1) % len(pool)]
            conn.execute(
                """INSERT OR IGNORE INTO synthetic_worker_mappings
                   (user_id, dataset_worker_id, platform, platform_type, city, state,
                    years_on_platform, daily_hours_worked, orders_or_rides_per_day, weekly_days_off,
                    monthly_gross_income_inr, monthly_net_income_inr, monthly_fuel_cost_inr,
                    baseline_daily_gross, baseline_daily_net, baseline_daily_jobs, events_generated, is_active)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1)""",
                (
                    uid,
                    prof["dataset_worker_id"],
                    prof["platform"],
                    prof["platform_type"],
                    prof["city"],
                    prof["state"],
                    prof["years_on_platform"],
                    prof["daily_hours_worked"],
                    prof["orders_or_rides_per_day"],
                    prof["weekly_days_off"],
                    prof["monthly_gross_income_inr"],
                    prof["monthly_net_income_inr"],
                    prof["monthly_fuel_cost_inr"],
                    prof["baseline_daily_gross"],
                    prof["baseline_daily_net"],
                    prof["baseline_daily_jobs"],
                ),
            )
    conn.execute(
        """UPDATE synthetic_worker_mappings
           SET is_active=0
           WHERE is_active=1
             AND user_id NOT IN (SELECT id FROM users WHERE role='GIG_WORKER')"""
    )
    return [
        dict(r)
        for r in conn.execute("SELECT * FROM synthetic_worker_mappings WHERE is_active=1 ORDER BY user_id, id").fetchall()
    ]


def _deterministic_variation(session_id: str, dataset_worker_id: str, tick_index: int) -> float:
    digest = hashlib.sha256(f"{session_id}|{dataset_worker_id}|{tick_index}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") / float(2**64)


def _build_nbfc_sse_events(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    event_id: str,
    event_type: str,
    platform: str,
    net_earnings: float,
    previews: list[dict[str, Any]],
    timestamp: str,
) -> list[dict[str, Any]]:
    inst_rows = conn.execute(
        """SELECT DISTINCT nbfc_institution_id FROM loan_applications
           WHERE user_id=? AND nbfc_institution_id IS NOT NULL""",
        (user_id,),
    ).fetchall()
    w_row = conn.execute("SELECT full_name FROM users WHERE id=?", (user_id,)).fetchone()
    w_name = w_row["full_name"] if w_row else f"Worker #{user_id}"
    first_prev = previews[0] if previews else {}
    events: list[dict[str, Any]] = []
    for ir in inst_rows:
        events.append(
            {
                "event": "SYNTHETIC_EARNINGS_EVENT",
                "nbfc_institution_id": int(ir["nbfc_institution_id"]),
                "user_id": user_id,
                "worker_name": w_name,
                "event_id": event_id,
                "event_type": event_type,
                "platform": platform,
                "net_earnings": net_earnings,
                "prev_repayment_preview": first_prev.get("previous_amount"),
                "revised_repayment_preview": first_prev.get("revised_amount"),
                "adjustment_type": first_prev.get("adjustment_type"),
                "adjustment_reason": first_prev.get("reason"),
                "timestamp": timestamp,
            }
        )
    return events


def process_synthetic_event(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    dataset_worker_id: str,
    platform: str,
    event_type: str,
    gross_earnings: float,
    deductions_amount: float,
    net_earnings: float,
    incentives_amount: float = 0.0,
    completed_jobs: int = 1,
    active_days: int = 1,
    is_day_off: int = 0,
    activity_date: str | None = None,
    event_id: str | None = None,
    parent_event_id: str | None = None,
    payout_batch_id: str | None = None,
    tick_index: int = 0,
    cycle_number: int = 1,
    day_in_cycle: int = 1,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Process one individual synthetic event idempotently with duplicate and double-count prevention."""
    conn.row_factory = sqlite3.Row
    ev_type = str(event_type or "DELIVERY_COMPLETED").strip().upper()
    if ev_type not in EVENT_TYPES:
        raise ValueError(f"Unsupported event_type '{ev_type}'.")

    state = ensure_simulation_state(conn)
    sess_id = session_id or str(state["simulation_session_id"])
    ev_id = str(event_id or f"SYN-{sess_id}-{dataset_worker_id}-{ev_type[:4]}-{secrets.token_hex(4).upper()}").strip()
    act_date = str(activity_date or date.today().isoformat())[:10]
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    # 1. Idempotency check on event_id
    dup = conn.execute(
        "SELECT id, event_type, settlement_status, counts_toward_earnings FROM synthetic_simulation_events WHERE event_id=?",
        (ev_id,),
    ).fetchone()
    if dup:
        return {
            "success": True,
            "duplicate": True,
            "event_id": ev_id,
            "event_type": dup["event_type"],
            "sse_events": [],
            "message": f"Duplicate event {ev_id} ignored safely.",
        }

    # 2. Payout settlement / failure reconciliation (NEVER double-counts ride/delivery earnings)
    if ev_type in PAYOUT_EVENT_TYPES:
        parent_row = None
        if parent_event_id:
            parent_row = conn.execute(
                "SELECT * FROM synthetic_simulation_events WHERE event_id=? AND user_id=?",
                (parent_event_id, user_id),
            ).fetchone()
            if not parent_row:
                raise ValueError(f"Parent earning event '{parent_event_id}' not found for worker #{user_id}.")
            existing_settle = conn.execute(
                "SELECT id FROM synthetic_simulation_events WHERE parent_event_id=? AND event_type=?",
                (parent_event_id, ev_type),
            ).fetchone()
            if existing_settle:
                return {
                    "success": True,
                    "duplicate": True,
                    "event_id": ev_id,
                    "parent_event_id": parent_event_id,
                    "sse_events": [],
                    "message": f"Duplicate {ev_type} for {parent_event_id} ignored safely.",
                }
        new_parent_status = "SETTLED" if ev_type == "PAYOUT_SETTLED" else "PAYOUT_FAILED"
        if parent_row:
            conn.execute(
                "UPDATE synthetic_simulation_events SET settlement_status=? WHERE id=?",
                (new_parent_status, parent_row["id"]),
            )
            settle_amt = float(parent_row["net_earnings"] if net_earnings <= 0 else net_earnings)
        else:
            settle_amt = round(max(0.0, float(net_earnings or 0.0)), 2)

        batch_ref = payout_batch_id or f"SYNBAT-{sess_id[-4:]}-{secrets.token_hex(3).upper()}"
        conn.execute(
            """INSERT INTO synthetic_simulation_events
               (event_id, simulation_session_id, tick_index, dataset_worker_id, user_id, platform,
                activity_date, gross_earnings, deductions_amount, net_earnings, completed_jobs,
                active_days, is_day_off, source_type, processing_status, event_type, parent_event_id,
                payout_batch_id, settlement_status, counts_toward_earnings, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0.0, ?, 0, 0, 0, 'SYNTHETIC_SIMULATION', 'RECONCILED', ?, ?, ?, ?, 0, ?)""",
            (
                ev_id,
                sess_id,
                tick_index,
                dataset_worker_id,
                user_id,
                platform,
                act_date,
                settle_amt,
                settle_amt,
                ev_type,
                parent_event_id,
                batch_ref,
                new_parent_status,
                now_iso,
            ),
        )
        sse_events = _build_nbfc_sse_events(
            conn,
            user_id=user_id,
            event_id=ev_id,
            event_type=ev_type,
            platform=platform,
            net_earnings=settle_amt,
            previews=[],
            timestamp=now_iso,
        )
        return {
            "success": True,
            "duplicate": False,
            "reconciled": True,
            "counts_toward_earnings": 0,
            "event_id": ev_id,
            "event_type": ev_type,
            "parent_event_id": parent_event_id,
            "payout_batch_id": batch_ref,
            "net_earnings": settle_amt,
            "sse_events": sse_events,
        }

    # 3. Individual Ride / Delivery / Accrual event -> record + immediately recalculate Algorithm 3 preview
    gross = round(max(0.0, float(gross_earnings)), 2)
    inc = round(max(0.0, float(incentives_amount)), 2)
    ded = round(max(0.0, float(deductions_amount)), 2)
    net = round(max(0.0, float(net_earnings)), 2)
    jobs = max(0, int(completed_jobs))
    payout_ref = f"SYNPAY-{dataset_worker_id}-{ev_id[-8:]}"

    # Finalize any earlier 7-day cycle before accumulating into the new cycle_number
    if cycle_number > 1:
        conn.execute(
            """UPDATE synthetic_weekly_cycles
               SET status='COMPLETED', completed_at=COALESCE(completed_at, ?)
               WHERE user_id=? AND simulation_session_id=? AND cycle_number < ? AND status='IN_PROGRESS'""",
            (now_iso, user_id, sess_id, cycle_number),
        )

    # Compute cumulative earnings for the current 7-day cycle so Algorithm 3 reflects accumulated ride/delivery earnings
    if is_day_off or net <= 0:
        eval_net = 0.0
        eval_gross = 0.0
        eval_ded = 0.0
        eval_jobs = 0
        eval_active = 0
        eval_inactive = 1
        eval_zero = 1
        eval_payout_status = "NO_PAYOUT"
        period_type = "WEEKLY"
    else:
        prior_row = conn.execute(
            """SELECT COALESCE(SUM(net_earnings), 0) AS s_net,
                      COALESCE(SUM(gross_earnings), 0) AS s_gross,
                      COALESCE(SUM(completed_jobs), 0) AS s_jobs
               FROM synthetic_simulation_events
               WHERE user_id=? AND counts_toward_earnings=1 AND simulation_session_id=? AND COALESCE(cycle_number, 1)=?""",
            (user_id, sess_id, cycle_number),
        ).fetchone()
        eval_net = round(float(prior_row["s_net"] or 0.0) + net, 2)
        eval_gross = round(float(prior_row["s_gross"] or 0.0) + gross, 2)
        eval_ded = round(max(0.0, eval_gross - eval_net), 2)
        eval_jobs = int(prior_row["s_jobs"] or 0) + jobs
        eval_active = day_in_cycle
        eval_inactive = 0
        eval_zero = 0
        eval_payout_status = "PAID"
        period_type = "WEEKLY"

    ingest_res = adaptive_repayment_engine.ingest_earnings_and_recalculate(
        conn,
        user_id=user_id,
        raw_payload={
            "platform": platform,
            "event_key": ev_id,
            "payout_reference": payout_ref,
            "period_type": period_type,
            "activity_date": act_date,
            "period_start": act_date,
            "period_end": act_date,
            "gross_earnings": eval_gross if not is_day_off else 0.0,
            "incentives_amount": inc if not is_day_off else 0.0,
            "deductions_amount": eval_ded if not is_day_off else 0.0,
            "net_earnings": eval_net if not is_day_off else 0.0,
            "completed_jobs": eval_jobs,
            "active_days": eval_active,
            "inactive_days": eval_inactive,
            "zero_activity_days": eval_zero,
            "payout_status": eval_payout_status,
            "consent_verified": True,
        },
        trusted_source="SYNTHETIC_SIMULATION",
        trusted_verification_status="SIMULATED_ONLY",
        actor_role="SYNTHETIC_SIMULATOR",
    )

    previews = ingest_res.get("simulated_preview") or []
    first_prev = previews[0] if previews else {}
    conn.execute(
        """INSERT INTO synthetic_simulation_events
           (event_id, simulation_session_id, tick_index, dataset_worker_id, user_id, platform,
            activity_date, gross_earnings, incentives_amount, deductions_amount, net_earnings, completed_jobs,
            active_days, is_day_off, source_type, processing_status, earnings_record_id,
            adaptive_preview_json, event_type, settlement_status, counts_toward_earnings,
            prev_repayment_preview, revised_repayment_preview, adjustment_type, adjustment_reason,
            cycle_number, day_in_cycle, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SYNTHETIC_SIMULATION', 'PROCESSED', ?, ?, ?, 'ACCRUED', 1, ?, ?, ?, ?, ?, ?, ?)""",
        (
            ev_id,
            sess_id,
            tick_index,
            dataset_worker_id,
            user_id,
            platform,
            act_date,
            gross,
            inc,
            ded,
            net,
            jobs,
            0 if is_day_off else 1,
            is_day_off,
            ingest_res.get("earnings_id"),
            json.dumps(previews),
            ev_type,
            first_prev.get("previous_amount"),
            first_prev.get("revised_amount"),
            first_prev.get("adjustment_type"),
            first_prev.get("reason"),
            cycle_number,
            day_in_cycle,
            now_iso,
        ),
    )

    # Upsert 7-day cycle summary for this worker
    cyc_totals = conn.execute(
        """SELECT COALESCE(SUM(gross_earnings), 0) AS c_gross,
                  COALESCE(SUM(incentives_amount), 0) AS c_inc,
                  COALESCE(SUM(deductions_amount), 0) AS c_ded,
                  COALESCE(SUM(net_earnings), 0) AS c_net,
                  COALESCE(SUM(completed_jobs), 0) AS c_jobs,
                  MIN(activity_date) AS c_start,
                  MAX(activity_date) AS c_end
           FROM synthetic_simulation_events
           WHERE user_id=? AND simulation_session_id=? AND COALESCE(cycle_number, 1)=? AND counts_toward_earnings=1""",
        (user_id, sess_id, cycle_number),
    ).fetchone()
    l_row = conn.execute(
        """SELECT collection_rate_pct, max_collection_amount, remaining_balance
           FROM loan_applications WHERE user_id=? AND status IN ('APPROVED','DISBURSED','ACTIVE')
           ORDER BY id DESC LIMIT 1""",
        (user_id,),
    ).fetchone()
    c_rate = float((l_row["collection_rate_pct"] if l_row else None) or 10.0)
    c_cap = float((l_row["max_collection_amount"] if l_row else None) or 600.0)
    c_rem = float(l_row["remaining_balance"]) if (l_row and l_row["remaining_balance"] is not None) else c_cap
    c_net = round(float(cyc_totals["c_net"] or 0.0), 2)
    if first_prev and first_prev.get("revised_amount") is not None:
        c_due = round(float(first_prev["revised_amount"]), 2)
    else:
        c_due = round(min(c_cap, c_rem, c_net * (c_rate / 100.0)), 2) if c_net > 0 else 0.0
    c_ability = "HARDSHIP_DEFERRED" if (is_day_off and c_net <= 0) else ("ABLE_TO_PAY" if c_due >= c_cap * 0.6 else "REDUCED_CAPACITY")
    c_status = "COMPLETED" if day_in_cycle >= 7 else "IN_PROGRESS"
    conn.execute(
        """INSERT INTO synthetic_weekly_cycles
           (user_id, simulation_session_id, cycle_number, cycle_start_date, cycle_end_date, days_completed,
            total_gross, total_incentives, total_deductions, total_net, total_jobs,
            applied_rate_pct, max_cap_inr, final_repayment_due, ability_to_pay_status, calculation_reason, status, completed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(user_id, simulation_session_id, cycle_number) DO UPDATE SET
             cycle_end_date=excluded.cycle_end_date,
             days_completed=MAX(synthetic_weekly_cycles.days_completed, excluded.days_completed),
             total_gross=excluded.total_gross,
             total_incentives=excluded.total_incentives,
             total_deductions=excluded.total_deductions,
             total_net=excluded.total_net,
             total_jobs=excluded.total_jobs,
             applied_rate_pct=excluded.applied_rate_pct,
             max_cap_inr=excluded.max_cap_inr,
             final_repayment_due=excluded.final_repayment_due,
             ability_to_pay_status=excluded.ability_to_pay_status,
             calculation_reason=excluded.calculation_reason,
             status=CASE WHEN synthetic_weekly_cycles.status='COMPLETED' THEN 'COMPLETED' ELSE excluded.status END,
             completed_at=COALESCE(synthetic_weekly_cycles.completed_at, excluded.completed_at)""",
        (
            user_id,
            sess_id,
            cycle_number,
            str(cyc_totals["c_start"] or act_date),
            str(cyc_totals["c_end"] or act_date),
            day_in_cycle,
            round(float(cyc_totals["c_gross"] or 0.0), 2),
            round(float(cyc_totals["c_inc"] or 0.0), 2),
            round(float(cyc_totals["c_ded"] or 0.0), 2),
            c_net,
            int(cyc_totals["c_jobs"] or 0),
            c_rate,
            c_cap,
            c_due,
            c_ability,
            first_prev.get("reason") or f"Cycle #{cycle_number} Day {day_in_cycle}/7 ({c_rate:.0f}% capped at ₹{c_cap:,.0f})",
            c_status,
            now_iso if c_status == "COMPLETED" else None,
        ),
    )

    sse_events = _build_nbfc_sse_events(
        conn,
        user_id=user_id,
        event_id=ev_id,
        event_type=ev_type,
        platform=platform,
        net_earnings=net,
        previews=previews,
        timestamp=now_iso,
    )
    return {
        "success": True,
        "duplicate": False,
        "counts_toward_earnings": 1,
        "event_id": ev_id,
        "event_type": ev_type,
        "net_earnings": net,
        "completed_jobs": jobs,
        "is_day_off": is_day_off,
        "simulated_preview": previews,
        "sse_events": sse_events,
    }


def run_simulation_tick(
    db_path: str | Path,
    *,
    csv_path: str | Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Emit individual ride/delivery events (and periodic payout settlements) for mapped demo workers."""
    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    all_sse: list[dict[str, Any]] = []
    try:
        has_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='synthetic_simulation_state'"
        ).fetchone()
        if not has_tbl:
            return {"success": False, "skipped": True, "reason": "Simulation tables not migrated yet."}

        conn.execute("BEGIN IMMEDIATE")
        state = ensure_simulation_state(conn)
        if not force and not int(state["is_running"] or 0):
            conn.commit()
            return {"success": True, "skipped": True, "reason": "Simulation paused.", "state": state}
        if not force and state.get("last_event_at"):
            try:
                last_dt = datetime.strptime(str(state["last_event_at"])[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
                if elapsed < 3.0:
                    conn.commit()
                    return {"success": True, "skipped": True, "reason": "Cooldown active; preventing duplicate tick.", "state": state}
            except ValueError:
                pass

        mappings = ensure_worker_mappings(conn, csv_path=csv_path)
        session_id = str(state["simulation_session_id"])
        tick_idx = int(state["tick_counter"] or 0) + 1
        max_per_worker = max(1, int(state["max_events_per_worker"] or 200))
        ticks_per_day = max(1, int(state.get("ticks_per_day") or 2))
        sim_day_index = (tick_idx - 1) // ticks_per_day
        cycle_number = (sim_day_index // 7) + 1
        day_in_cycle = (sim_day_index % 7) + 1
        sim_date = (date.today() + timedelta(days=sim_day_index)).isoformat()
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        generated: list[dict[str, Any]] = []
        for mp in mappings:
            if int(mp["events_generated"] or 0) >= max_per_worker:
                continue
            uid = int(mp["user_id"])
            ds_id = str(mp["dataset_worker_id"])
            plat = str(mp["platform"])
            ev_type = "RIDE_COMPLETED" if plat in RIDE_PLATFORMS else "DELIVERY_COMPLETED"
            event_id = f"SYN-{session_id}-{ds_id}-T{tick_idx:05d}"

            days_off = max(0, min(2, int(mp["weekly_days_off"] or 1)))
            is_day_off = 1 if (days_off > 0 and day_in_cycle > (7 - days_off)) else 0
            u_var = _deterministic_variation(session_id, ds_id, tick_idx)

            if is_day_off:
                ev_type = "EARNING_ACCRUED"
                gross = 0.0
                incentives = 0.0
                deductions = 0.0
                net = 0.0
                jobs = 0
            else:
                daily_jobs = max(1, int(mp["baseline_daily_jobs"] or 10))
                raw_per_job = float(mp["baseline_daily_gross"] or 450.0) / daily_jobs
                per_job_gross = max(42.0, raw_per_job)
                jobs = 1 if u_var < 0.50 else (2 if u_var < 0.84 else 3)
                factor = 0.80 + (u_var * 0.44)
                base_gross = round(per_job_gross * jobs * factor, 2)
                incentives = round(base_gross * (0.10 if u_var > 0.62 else 0.03), 2)
                gross = round(base_gross + incentives, 2)
                m_gross = max(1.0, float(mp["monthly_gross_income_inr"] or 15000.0))
                m_net = max(0.0, float(mp["monthly_net_income_inr"] or 12000.0))
                ded_ratio = min(0.28, max(0.08, (m_gross - m_net) / m_gross))
                deductions = round(gross * ded_ratio, 2)
                net = round(max(20.0, gross - deductions), 2)

            res = process_synthetic_event(
                conn,
                user_id=uid,
                dataset_worker_id=ds_id,
                platform=plat,
                event_type=ev_type,
                gross_earnings=gross,
                incentives_amount=incentives,
                deductions_amount=deductions,
                net_earnings=net,
                completed_jobs=jobs,
                active_days=0 if is_day_off else 1,
                is_day_off=is_day_off,
                activity_date=sim_date,
                event_id=event_id,
                tick_index=tick_idx,
                cycle_number=cycle_number,
                day_in_cycle=day_in_cycle,
                session_id=session_id,
            )
            if not res.get("duplicate"):
                conn.execute(
                    "UPDATE synthetic_worker_mappings SET events_generated = events_generated + 1 WHERE id=?",
                    (mp["id"],),
                )
                generated.append(
                    {
                        "event_id": event_id,
                        "event_type": ev_type,
                        "user_id": uid,
                        "dataset_worker_id": ds_id,
                        "platform": plat,
                        "net_earnings": net,
                        "completed_jobs": jobs,
                        "is_day_off": is_day_off,
                    }
                )
                all_sse.extend(res.get("sse_events") or [])

            # Periodically settle an earlier ACCRUED ride/delivery without double-counting earnings
            if tick_idx % 3 == 0:
                accrued_row = conn.execute(
                    """SELECT event_id, net_earnings FROM synthetic_simulation_events
                       WHERE user_id=? AND platform=? AND settlement_status='ACCRUED'
                         AND counts_toward_earnings=1 AND net_earnings > 0
                       ORDER BY id ASC LIMIT 1""",
                    (uid, plat),
                ).fetchone()
                if accrued_row:
                    settle_res = process_synthetic_event(
                        conn,
                        user_id=uid,
                        dataset_worker_id=ds_id,
                        platform=plat,
                        event_type="PAYOUT_SETTLED",
                        gross_earnings=float(accrued_row["net_earnings"]),
                        deductions_amount=0.0,
                        net_earnings=float(accrued_row["net_earnings"]),
                        completed_jobs=0,
                        activity_date=sim_date,
                        event_id=f"PAYSET-{accrued_row['event_id']}",
                        parent_event_id=accrued_row["event_id"],
                        tick_index=tick_idx,
                        session_id=session_id,
                    )
                    if not settle_res.get("duplicate"):
                        all_sse.extend(settle_res.get("sse_events") or [])

            # Evaluate NBFC Hardship & Risk Early-Warning Co-Pilot (advisory only)
            try:
                import risk_copilot
                cap_st = (res.get("simulated_preview") or [{}])[0].get("ability_to_pay_status") or "AWAITING_EVENTS"
                risk_evts = risk_copilot.evaluate_worker_risk(
                    conn,
                    user_id=uid,
                    platform=plat,
                    data_provenance="SYNTHETIC_SIMULATION",
                    repayment_capacity=str(cap_st),
                )
                all_sse.extend(risk_evts)
            except Exception:
                pass

        # Run Autonomous 7-Day Weekly Auto-Collection (strictly SIMULATED, only if NBFC enabled)
        try:
            import autonomous_collector
            auto_res = autonomous_collector.run_autonomous_collection_cycle(conn)
            all_sse.extend(auto_res.get("sse_events") or [])
        except Exception:
            pass

        conn.execute(
            """UPDATE synthetic_simulation_state
               SET tick_counter = ?, last_event_at = ?, updated_at = CURRENT_TIMESTAMP
               WHERE id = 1""",
            (tick_idx, now_iso),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    if all_sse and _SSE_CALLBACK:
        try:
            _SSE_CALLBACK(all_sse)
        except Exception:
            pass

    return {
        "success": True,
        "tick_index": tick_idx,
        "session_id": session_id,
        "generated_count": len(generated),
        "events": generated,
        "last_event_at": now_iso,
    }


def set_simulation_running(conn: sqlite3.Connection, running: bool) -> dict[str, Any]:
    ensure_simulation_state(conn)
    conn.execute(
        "UPDATE synthetic_simulation_state SET is_running=?, updated_at=CURRENT_TIMESTAMP WHERE id=1",
        (1 if running else 0,),
    )
    conn.commit()
    return ensure_simulation_state(conn)


def reset_simulation(conn: sqlite3.Connection) -> dict[str, Any]:
    """Safely reset only synthetic simulation events/state; never touch real workers, loans, bank accounts, or payments."""
    ensure_simulation_state(conn)
    if conn.in_transaction:
        conn.commit()
    new_session = f"SIMSES-{date.today().strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM synthetic_simulation_events")
        conn.execute("DELETE FROM synthetic_weekly_cycles")
        conn.execute("DELETE FROM earnings_activity_records WHERE data_source='SYNTHETIC_SIMULATION'")
        conn.execute("UPDATE synthetic_worker_mappings SET events_generated = 0")
        conn.execute(
            """UPDATE synthetic_simulation_state
               SET tick_counter = 0, last_event_at = NULL, simulation_session_id = ?, updated_at = CURRENT_TIMESTAMP
               WHERE id = 1""",
            (new_session,),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return ensure_simulation_state(conn)


def get_worker_synthetic_summary(conn: sqlite3.Connection, user_id: int) -> dict[str, Any]:
    conn.row_factory = sqlite3.Row
    state = ensure_simulation_state(conn)
    mappings = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM synthetic_worker_mappings WHERE user_id=? AND is_active=1 ORDER BY id",
            (user_id,),
        ).fetchall()
    ]
    # Sum ONLY counts_toward_earnings = 1 so PAYOUT_SETTLED never double-counts!
    weekly_row = conn.execute(
        """SELECT COALESCE(SUM(net_earnings), 0) AS weekly_net,
                  COALESCE(SUM(gross_earnings), 0) AS weekly_gross,
                  COALESCE(SUM(incentives_amount), 0) AS weekly_inc,
                  COALESCE(SUM(deductions_amount), 0) AS weekly_ded,
                  COALESCE(SUM(completed_jobs), 0) AS weekly_jobs,
                  COUNT(*) AS weekly_events
           FROM synthetic_simulation_events
           WHERE user_id=? AND counts_toward_earnings=1 AND simulation_session_id=?
             AND COALESCE(cycle_number, 1) = COALESCE((SELECT MAX(cycle_number) FROM synthetic_simulation_events WHERE user_id=? AND simulation_session_id=?), 1)""",
        (user_id, str(state["simulation_session_id"]), user_id, str(state["simulation_session_id"])),
    ).fetchone()
    platform_totals = [
        dict(r)
        for r in conn.execute(
            """SELECT platform,
                      COALESCE(SUM(net_earnings), 0) AS total_net,
                      COALESCE(SUM(gross_earnings), 0) AS total_gross,
                      COALESCE(SUM(incentives_amount), 0) AS total_incentives,
                      COALESCE(SUM(deductions_amount), 0) AS total_deductions,
                      COALESCE(SUM(completed_jobs), 0) AS total_jobs,
                      COUNT(*) AS events_count,
                      MAX(created_at) AS last_event_at
               FROM synthetic_simulation_events
               WHERE user_id=? AND counts_toward_earnings=1
               GROUP BY platform
               ORDER BY total_net DESC""",
            (user_id,),
        ).fetchall()
    ]
    recent_events = [
        dict(r)
        for r in conn.execute(
            """SELECT id, event_id, dataset_worker_id, platform, activity_date, gross_earnings,
                      incentives_amount, deductions_amount, net_earnings, completed_jobs, is_day_off, source_type,
                      processing_status, event_type, parent_event_id, payout_batch_id,
                      settlement_status, counts_toward_earnings, prev_repayment_preview,
                      revised_repayment_preview, adjustment_type, adjustment_reason,
                      cycle_number, day_in_cycle, adaptive_preview_json, created_at
               FROM synthetic_simulation_events
               WHERE user_id=?
               ORDER BY id DESC LIMIT 25""",
            (user_id,),
        ).fetchall()
    ]
    latest_adaptive: list[dict[str, Any]] = []
    for ev in recent_events:
        if ev.get("adaptive_preview_json"):
            try:
                parsed = json.loads(ev["adaptive_preview_json"]) or []
                if parsed:
                    latest_adaptive = parsed
                    break
            except (TypeError, ValueError):
                pass

    latest_date_row = conn.execute(
        "SELECT activity_date FROM synthetic_simulation_events WHERE user_id=? AND counts_toward_earnings=1 ORDER BY id DESC LIMIT 1",
        (user_id,),
    ).fetchone()
    today_date = str(latest_date_row["activity_date"]) if latest_date_row else date.today().isoformat()
    today_row = conn.execute(
        """SELECT COALESCE(SUM(net_earnings), 0) AS today_net,
                  COALESCE(SUM(gross_earnings), 0) AS today_gross,
                  COALESCE(SUM(incentives_amount), 0) AS today_inc,
                  COALESCE(SUM(deductions_amount), 0) AS today_ded,
                  COALESCE(SUM(completed_jobs), 0) AS today_jobs,
                  COUNT(*) AS today_events
           FROM synthetic_simulation_events
           WHERE user_id=? AND counts_toward_earnings=1 AND activity_date=?""",
        (user_id, today_date),
    ).fetchone()
    today_net = round(float(today_row["today_net"] or 0.0), 2) if today_row else 0.0
    today_gross = round(float(today_row["today_gross"] or 0.0), 2) if today_row else 0.0
    today_inc = round(float(today_row["today_inc"] or 0.0), 2) if today_row else 0.0
    today_ded = round(float(today_row["today_ded"] or 0.0), 2) if today_row else 0.0
    today_jobs = int(today_row["today_jobs"] or 0) if today_row else 0
    weekly_net = round(float(weekly_row["weekly_net"] or 0.0), 2) if weekly_row else 0.0
    weekly_gross = round(float(weekly_row["weekly_gross"] or 0.0), 2) if weekly_row else 0.0
    weekly_inc = round(float(weekly_row["weekly_inc"] or 0.0), 2) if weekly_row else 0.0
    weekly_ded = round(float(weekly_row["weekly_ded"] or 0.0), 2) if weekly_row else 0.0
    base_daily = sum(float(m.get("baseline_daily_net") or 0.0) for m in mappings) or 350.0

    loan_row = conn.execute(
        """SELECT id, approved_amount, requested_amount, amount_repaid, remaining_balance,
                  collection_rate_pct, max_collection_amount, current_repayment_amount
           FROM loan_applications
           WHERE user_id=? AND status IN ('APPROVED','DISBURSED','ACTIVE')
           ORDER BY id DESC LIMIT 1""",
        (user_id,),
    ).fetchone()
    rate_pct = float((loan_row["collection_rate_pct"] if loan_row else None) or 10.0)
    max_cap = float((loan_row["max_collection_amount"] if loan_row else None) or 600.0)
    rem_bal = float(loan_row["remaining_balance"]) if (loan_row and loan_row["remaining_balance"] is not None) else max_cap

    if latest_adaptive:
        final_weekly_due = round(float(latest_adaptive[0].get("revised_amount") or 0.0), 2)
    else:
        final_weekly_due = round(min(max_cap, rem_bal, weekly_net * (rate_pct / 100.0)), 2) if weekly_net > 0 else 0.0

    if not recent_events:
        ability_status = "AWAITING_EVENTS"
        ability_note = "Waiting for simulated rides/deliveries to assess daily repayment capacity."
    elif today_net <= 0:
        ability_status = "HARDSHIP_DEFERRED"
        ability_note = "Zero earnings today (day off) — repayment deferred at ₹0 with no penalty."
    elif today_net < (base_daily * 0.65):
        ability_status = "REDUCED_CAPACITY"
        ability_note = f"Lower 1-day earnings (₹{today_net:,.0f} vs ₹{base_daily:,.0f} baseline) — adaptive repayment decreases proportionally."
    else:
        ability_status = "ABLE_TO_PAY"
        ability_note = f"Healthy 1-day earnings (₹{today_net:,.0f}) — able to pay within agreed {rate_pct:.0f}% / ₹{max_cap:,.0f} cap."

    tick_cnt = int(state.get("tick_counter") or 0)
    ticks_per_day = max(1, int(state.get("ticks_per_day") or 2))
    sim_day_idx = (max(1, tick_cnt) - 1) // ticks_per_day if tick_cnt > 0 else 0
    sim_day_no = (sim_day_idx % 7) + 1
    sim_week_no = (sim_day_idx // 7) + 1
    cycle_history = [
        dict(r)
        for r in conn.execute(
            """SELECT * FROM synthetic_weekly_cycles
               WHERE user_id=? AND simulation_session_id=?
               ORDER BY cycle_number DESC LIMIT 8""",
            (user_id, str(state["simulation_session_id"])),
        ).fetchall()
    ]
    latest_payout_row = conn.execute(
        "SELECT settlement_status FROM synthetic_simulation_events WHERE user_id=? ORDER BY id DESC LIMIT 1",
        (user_id,),
    ).fetchone()
    latest_payout_st = str(latest_payout_row["settlement_status"]) if latest_payout_row else "NONE"

    # Build 7-day chart series for the current/latest cycle (shared identically by Worker & NBFC dashboards)
    active_cyc_num = int(cycle_history[0]["cycle_number"]) if cycle_history else sim_week_no
    active_cyc_status = str(cycle_history[0]["status"]) if cycle_history else "IN_PROGRESS"
    daily_rows_chart = conn.execute(
        """SELECT day_in_cycle,
                  MIN(activity_date) AS activity_date,
                  COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN gross_earnings ELSE 0 END), 0) AS gross,
                  COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN incentives_amount ELSE 0 END), 0) AS incentives,
                  COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN deductions_amount ELSE 0 END), 0) AS deductions,
                  COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN net_earnings ELSE 0 END), 0) AS net,
                  COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN completed_jobs ELSE 0 END), 0) AS jobs,
                  MAX(revised_repayment_preview) AS preview_repayment,
                  MAX(adjustment_type) AS ability_to_pay_status
           FROM synthetic_simulation_events
           WHERE user_id=? AND simulation_session_id=? AND cycle_number=?
           GROUP BY day_in_cycle
           ORDER BY day_in_cycle ASC""",
        (user_id, str(state["simulation_session_id"]), active_cyc_num),
    ).fetchall()
    if not daily_rows_chart:
        daily_rows_chart = conn.execute(
            """SELECT ROW_NUMBER() OVER (ORDER BY activity_date ASC) AS day_in_cycle,
                      activity_date,
                      COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN gross_earnings ELSE 0 END), 0) AS gross,
                      COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN incentives_amount ELSE 0 END), 0) AS incentives,
                      COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN deductions_amount ELSE 0 END), 0) AS deductions,
                      COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN net_earnings ELSE 0 END), 0) AS net,
                      COALESCE(SUM(CASE WHEN counts_toward_earnings=1 THEN completed_jobs ELSE 0 END), 0) AS jobs,
                      MAX(revised_repayment_preview) AS preview_repayment,
                      MAX(adjustment_type) AS ability_to_pay_status
               FROM synthetic_simulation_events
               WHERE user_id=?
               GROUP BY activity_date
               ORDER BY activity_date DESC
               LIMIT 7""",
            (user_id,),
        ).fetchall()
        daily_rows_chart = list(reversed(daily_rows_chart))
    daily_chart_series = [
        {
            "day_in_cycle": int(r["day_in_cycle"] or 1),
            "activity_date": str(r["activity_date"] or ""),
            "gross": round(float(r["gross"] or 0.0), 2),
            "incentives": round(float(r["incentives"] or 0.0), 2),
            "deductions": round(float(r["deductions"] or 0.0), 2),
            "net": round(float(r["net"] or 0.0), 2),
            "jobs": int(r["jobs"] or 0),
            "preview_repayment": round(float(r["preview_repayment"] or 0.0), 2),
            "ability_to_pay_status": str(r["ability_to_pay_status"] or "AWAITING_EVENTS"),
        }
        for r in daily_rows_chart
    ]

    auto_collections: list[dict[str, Any]] = []
    has_acj = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='autonomous_collection_jobs'"
    ).fetchone()
    if has_acj:
        auto_collections = [
            dict(r)
            for r in conn.execute(
                """SELECT * FROM autonomous_collection_jobs
                   WHERE user_id=?
                   ORDER BY id DESC LIMIT 10""",
                (user_id,),
            ).fetchall()
        ]

    return {
        "state": state,
        "mappings": mappings,
        "today_date": today_date,
        "today_total_net": today_net,
        "today_gross": today_gross,
        "today_incentives": today_inc,
        "today_deductions": today_ded,
        "today_jobs": today_jobs,
        "today_payout_status": latest_payout_st,
        "weekly_total_net": weekly_net,
        "weekly_gross": weekly_gross,
        "weekly_incentives": weekly_inc,
        "weekly_deductions": weekly_ded,
        "weekly_jobs": int(weekly_row["weekly_jobs"] or 0) if weekly_row else 0,
        "weekly_events_count": int(weekly_row["weekly_events"] or 0) if weekly_row else 0,
        "active_platforms_count": len(mappings),
        "ability_to_pay_status": ability_status,
        "ability_to_pay_note": ability_note,
        "current_repayment_preview": final_weekly_due,
        "final_weekly_repayment": final_weekly_due,
        "active_cycle_number": active_cyc_num,
        "active_cycle_status": active_cyc_status,
        "weekly_rate_pct": rate_pct,
        "weekly_cap_inr": max_cap,
        "sim_day_number": sim_day_no,
        "sim_week_number": sim_week_no,
        "ticks_per_day": ticks_per_day,
        "cycle_history": cycle_history,
        "daily_chart_series": daily_chart_series,
        "autonomous_collections": auto_collections,
        "platform_totals": platform_totals,
        "recent_events": recent_events,
        "latest_adaptive_preview": latest_adaptive,
    }


def get_nbfc_synthetic_summary(conn: sqlite3.Connection, nbfc_institution_id: int) -> dict[str, Any]:
    conn.row_factory = sqlite3.Row
    state = ensure_simulation_state(conn)
    worker_rows = conn.execute(
        """SELECT DISTINCT u.id AS user_id, u.full_name
           FROM users u
           JOIN loan_applications la ON la.user_id = u.id
           WHERE u.role='GIG_WORKER' AND la.nbfc_institution_id = ?
           ORDER BY u.id""",
        (int(nbfc_institution_id),),
    ).fetchall()
    worker_ids = [int(r["user_id"]) for r in worker_rows]
    worker_summaries: list[dict[str, Any]] = []
    platform_totals: list[dict[str, Any]] = []
    recent_events: list[dict[str, Any]] = []

    if worker_ids:
        placeholders = ",".join("?" for _ in worker_ids)
        for wr in worker_rows:
            uid = int(wr["user_id"])
            w_sum = get_worker_synthetic_summary(conn, uid)
            loan_row = conn.execute(
                """SELECT id, status, remaining_balance, current_repayment_amount
                   FROM loan_applications
                   WHERE user_id=? AND nbfc_institution_id=?
                   ORDER BY id DESC LIMIT 1""",
                (uid, int(nbfc_institution_id)),
            ).fetchone()
            worker_summaries.append(
                {
                    "user_id": uid,
                    "worker_id_label": f"SRW{uid:06d}",
                    "worker_name": wr["full_name"],
                    "mappings": w_sum["mappings"],
                    "today_total_net": w_sum["today_total_net"],
                    "today_gross": w_sum["today_gross"],
                    "today_incentives": w_sum["today_incentives"],
                    "today_deductions": w_sum["today_deductions"],
                    "today_jobs": w_sum["today_jobs"],
                    "today_payout_status": w_sum["today_payout_status"],
                    "weekly_total_net": w_sum["weekly_total_net"],
                    "weekly_gross": w_sum["weekly_gross"],
                    "weekly_incentives": w_sum["weekly_incentives"],
                    "weekly_deductions": w_sum["weekly_deductions"],
                    "weekly_jobs": w_sum["weekly_jobs"],
                    "ability_to_pay_status": w_sum["ability_to_pay_status"],
                    "current_repayment_preview": w_sum["current_repayment_preview"],
                    "final_weekly_repayment": w_sum["final_weekly_repayment"],
                    "active_cycle_number": w_sum["active_cycle_number"],
                    "active_cycle_status": w_sum["active_cycle_status"],
                    "sim_day_number": w_sum["sim_day_number"],
                    "sim_week_number": w_sum["sim_week_number"],
                    "cycle_history": w_sum["cycle_history"],
                    "daily_chart_series": w_sum["daily_chart_series"],
                    "autonomous_collections": w_sum["autonomous_collections"],
                    "platform_totals": w_sum["platform_totals"],
                    "latest_adaptive_preview": w_sum["latest_adaptive_preview"],
                    "active_loan": dict(loan_row) if loan_row else None,
                }
            )
        platform_totals = [
            dict(r)
            for r in conn.execute(
                f"""SELECT platform,
                           COALESCE(SUM(net_earnings), 0) AS total_net,
                           COALESCE(SUM(completed_jobs), 0) AS total_jobs,
                           COUNT(*) AS events_count,
                           MAX(created_at) AS last_event_at
                    FROM synthetic_simulation_events
                    WHERE user_id IN ({placeholders}) AND counts_toward_earnings=1
                    GROUP BY platform
                    ORDER BY total_net DESC""",
                worker_ids,
            ).fetchall()
        ]
        recent_events = [
            dict(r)
            for r in conn.execute(
                f"""SELECT sse.*, u.full_name AS worker_name
                    FROM synthetic_simulation_events sse
                    JOIN users u ON u.id = sse.user_id
                    WHERE sse.user_id IN ({placeholders})
                    ORDER BY sse.id DESC LIMIT 40""",
                worker_ids,
            ).fetchall()
        ]

    return {
        "state": state,
        "worker_summaries": worker_summaries,
        "platform_totals": platform_totals,
        "recent_events": recent_events,
    }


def _acquire_leader_lock(db_path: str | Path) -> bool:
    """Acquire an exclusive non-blocking cross-process lock so only one worker runs background ticks."""
    global _SIM_LOCK_HANDLE
    lock_path = Path(db_path).resolve().parent / ".synthetic_sim.lock"
    with _SIM_LOCK_MUTEX:
        if _SIM_LOCK_HANDLE is not None:
            return True
        try:
            fh = open(lock_path, "a+")
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                fh.write("0")
                fh.flush()
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            _SIM_LOCK_HANDLE = fh
            return True
        except OSError:
            try:
                fh.close()
            except Exception:
                pass
            return False


def _release_leader_lock() -> None:
    global _SIM_LOCK_HANDLE
    with _SIM_LOCK_MUTEX:
        if _SIM_LOCK_HANDLE is None:
            return
        try:
            if os.name == "nt":
                import msvcrt
                _SIM_LOCK_HANDLE.seek(0)
                msvcrt.locking(_SIM_LOCK_HANDLE.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(_SIM_LOCK_HANDLE.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            _SIM_LOCK_HANDLE.close()
        except Exception:
            pass
        _SIM_LOCK_HANDLE = None


def _background_loop(db_path: str | Path) -> None:
    if _SIM_STOP_EVENT.wait(2.0):
        return
    while not _SIM_STOP_EVENT.is_set():
        interval = 15
        try:
            if not _acquire_leader_lock(db_path):
                if _SIM_STOP_EVENT.wait(15.0):
                    break
                continue
            conn = sqlite3.connect(db_path, timeout=10)
            conn.row_factory = sqlite3.Row
            state = ensure_simulation_state(conn)
            interval = max(5, min(300, int(state.get("interval_seconds") or 15)))
            is_running = bool(int(state.get("is_running") or 0))
            conn.close()
            if is_running:
                run_simulation_tick(db_path)
            jitter = _deterministic_variation(str(state.get("simulation_session_id") or "SIM"), "LOOP", int(state.get("tick_counter") or 0))
            interval = max(10.0, min(45.0, float(interval) * (0.75 + 0.55 * jitter)))
        except Exception:
            pass
        if _SIM_STOP_EVENT.wait(float(interval)):
            break
    _release_leader_lock()


def start_background_simulator(db_path: str | Path) -> None:
    """Automatically start the background synthetic simulation daemon thread in DEMO mode."""
    global _SIM_THREAD
    if os.getenv("SMARTREPAY_DISABLE_BG_SIM", "").strip() == "1":
        return
    if _SIM_THREAD and _SIM_THREAD.is_alive():
        return
    # Ensure DEMO simulation starts automatically on server boot (Pause remains an optional runtime control)
    if os.getenv("SMARTREPAY_DEMO_SIM_AUTOSTART", "1").strip() != "0":
        try:
            conn = sqlite3.connect(db_path, timeout=10)
            conn.row_factory = sqlite3.Row
            has_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='synthetic_simulation_state'"
            ).fetchone()
            if has_tbl:
                ensure_simulation_state(conn)
                conn.execute("UPDATE synthetic_simulation_state SET is_running=1, updated_at=CURRENT_TIMESTAMP WHERE id=1")
                conn.commit()
            conn.close()
        except Exception:
            pass
    if not _acquire_leader_lock(db_path):
        return
    _SIM_STOP_EVENT.clear()
    _SIM_THREAD = threading.Thread(target=_background_loop, args=(str(db_path),), name="SyntheticEarningsSim", daemon=True)
    _SIM_THREAD.start()


def stop_background_simulator() -> None:
    _SIM_STOP_EVENT.set()
    _release_leader_lock()
