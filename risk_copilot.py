"""NBFC Hardship & Risk Early-Warning Co-Pilot (Advisory Only).

Evaluates synthetic and verified earnings/payout events for early hardship and
risk signals, generates deduplicated advisory alerts for the worker's NBFC
institution, auto-recovers alerts when earnings stabilize, and emits SSE events.

CRITICAL CONSTRAINTS:
- Strictly advisory only.
- Never rejects or approves loans, changes credit scores, changes interest rates,
  modifies progressive loan limits, or triggers payment deductions.
- Enforces NBFC tenant isolation (`nbfc_institution_id`).
- Synthetic-data alerts carry `data_provenance='SYNTHETIC_SIMULATION'` so the UI
  labels them clearly as `SIMULATED DEMO ALERT`.
"""

from __future__ import annotations

from datetime import datetime
import sqlite3
from typing import Any

DEFAULT_ZERO_DAYS_THRESHOLD = 2
DEFAULT_INCOME_DROP_PCT = 40.0
DEFAULT_PAYOUT_FAIL_THRESHOLD = 2
DEFAULT_HARDSHIP_REPEAT_THRESHOLD = 2


def _resolve_worker_institution(conn: sqlite3.Connection, user_id: int) -> int | None:
    row = conn.execute(
        """SELECT nbfc_institution_id
           FROM loan_applications
           WHERE user_id=? AND nbfc_institution_id IS NOT NULL
           ORDER BY CASE WHEN status IN ('APPROVED', 'DISBURSED') THEN 0 ELSE 1 END, id DESC
           LIMIT 1""",
        (int(user_id),),
    ).fetchone()
    if row and row["nbfc_institution_id"]:
        return int(row["nbfc_institution_id"])
    u = conn.execute("SELECT nbfc_institution_id FROM users WHERE id=?", (int(user_id),)).fetchone()
    if u and u["nbfc_institution_id"]:
        return int(u["nbfc_institution_id"])
    inst = conn.execute("SELECT id FROM nbfc_institutions ORDER BY id ASC LIMIT 1").fetchone()
    return int(inst["id"]) if inst else None


def _upsert_alert(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    institution_id: int | None,
    platform: str,
    category: str,
    severity: str,
    reason: str,
    previous_earnings: float,
    current_earnings: float,
    repayment_capacity: str,
    data_provenance: str,
    recommendation: str,
) -> dict[str, Any] | None:
    if not institution_id:
        return None
    existing = conn.execute(
        """SELECT * FROM nbfc_risk_alerts
           WHERE user_id=? AND nbfc_institution_id=? AND alert_category=?
             AND status IN ('OPEN', 'UNDER_REVIEW')
           ORDER BY id DESC LIMIT 1""",
        (int(user_id), int(institution_id), category),
    ).fetchone()

    now_iso = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    if existing:
        if (
            existing["severity"] != severity
            or existing["reason"] != reason
            or round(float(existing["current_earnings"] or 0.0), 2) != round(current_earnings, 2)
        ):
            conn.execute(
                """UPDATE nbfc_risk_alerts
                   SET severity=?, reason=?, previous_earnings=?, current_earnings=?,
                       repayment_capacity=?, advisory_recommendation=?, updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (
                    severity,
                    reason,
                    round(previous_earnings, 2),
                    round(current_earnings, 2),
                    repayment_capacity,
                    recommendation,
                    existing["id"],
                ),
            )
            return {
                "event": "RISK_ALERT_UPDATED",
                "alert_id": int(existing["id"]),
                "user_id": int(user_id),
                "nbfc_institution_id": int(institution_id),
                "alert_category": category,
                "severity": severity,
                "reason": reason,
                "data_provenance": data_provenance,
                "timestamp": now_iso,
            }
        return None

    cur = conn.cursor()
    cur.execute(
        """INSERT INTO nbfc_risk_alerts
           (user_id, nbfc_institution_id, platform, alert_category, severity, reason,
            previous_earnings, current_earnings, repayment_capacity, data_provenance,
            status, advisory_recommendation)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)""",
        (
            int(user_id),
            int(institution_id),
            platform,
            category,
            severity,
            reason,
            round(previous_earnings, 2),
            round(current_earnings, 2),
            repayment_capacity,
            data_provenance,
            recommendation,
        ),
    )
    alert_id = cur.lastrowid
    return {
        "event": "RISK_ALERT_TRIGGERED",
        "alert_id": int(alert_id),
        "user_id": int(user_id),
        "nbfc_institution_id": int(institution_id),
        "alert_category": category,
        "severity": severity,
        "reason": reason,
        "data_provenance": data_provenance,
        "timestamp": now_iso,
    }


def _recover_alert(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    institution_id: int | None,
    category: str,
    recovery_note: str,
) -> dict[str, Any] | None:
    if not institution_id:
        return None
    existing = conn.execute(
        """SELECT * FROM nbfc_risk_alerts
           WHERE user_id=? AND nbfc_institution_id=? AND alert_category=?
             AND status IN ('OPEN', 'UNDER_REVIEW')
           ORDER BY id DESC LIMIT 1""",
        (int(user_id), int(institution_id), category),
    ).fetchone()
    if not existing:
        return None
    conn.execute(
        """UPDATE nbfc_risk_alerts
           SET status='RECOVERED', resolved_reason=?, resolved_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP
           WHERE id=?""",
        (recovery_note, existing["id"]),
    )
    return {
        "event": "RISK_ALERT_RECOVERED",
        "alert_id": int(existing["id"]),
        "user_id": int(user_id),
        "nbfc_institution_id": int(institution_id),
        "alert_category": category,
        "severity": existing["severity"],
        "reason": recovery_note,
        "timestamp": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
    }


def evaluate_worker_risk(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    platform: str = "Multi-Platform",
    data_provenance: str = "SYNTHETIC_SIMULATION",
    repayment_capacity: str = "AWAITING_EVENTS",
    zero_days_threshold: int = DEFAULT_ZERO_DAYS_THRESHOLD,
    income_drop_pct: float = DEFAULT_INCOME_DROP_PCT,
    payout_fail_threshold: int = DEFAULT_PAYOUT_FAIL_THRESHOLD,
    hardship_repeat_threshold: int = DEFAULT_HARDSHIP_REPEAT_THRESHOLD,
) -> list[dict[str, Any]]:
    """Evaluate 5 risk/hardship conditions for a worker and return emitted SSE alert events."""
    conn.row_factory = sqlite3.Row
    inst_id = _resolve_worker_institution(conn, user_id)
    if not inst_id:
        return []

    sse_events: list[dict[str, Any]] = []

    # Load recent synthetic daily totals (ignoring scheduled days off for zero-earning streaks)
    daily_rows = conn.execute(
        """SELECT activity_date,
                  SUM(CASE WHEN counts_toward_earnings=1 THEN net_earnings ELSE 0 END) AS day_net,
                  MAX(CASE WHEN is_day_off=1 THEN 1 ELSE 0 END) AS has_day_off,
                  SUM(CASE WHEN counts_toward_earnings=1 THEN 1 ELSE 0 END) AS active_evt_cnt
           FROM synthetic_simulation_events
           WHERE user_id=?
           GROUP BY activity_date
           ORDER BY activity_date DESC
           LIMIT 14""",
        (int(user_id),),
    ).fetchall()

    # 1. Multiple consecutive zero-earning working days (skip scheduled days off)
    non_off_days = [r for r in daily_rows if int(r["has_day_off"] or 0) == 0]
    consec_zero = 0
    for r in non_off_days:
        if float(r["day_net"] or 0.0) <= 0.0:
            consec_zero += 1
        else:
            break

    latest_net = float(non_off_days[0]["day_net"] or 0.0) if non_off_days else 0.0
    prev_active = [float(r["day_net"] or 0.0) for r in non_off_days[1:] if float(r["day_net"] or 0.0) > 0.0]
    baseline_net = (sum(prev_active) / len(prev_active)) if prev_active else 0.0

    if consec_zero >= zero_days_threshold:
        sev = "HIGH" if consec_zero >= 3 else "MEDIUM"
        ev = _upsert_alert(
            conn,
            user_id=user_id,
            institution_id=inst_id,
            platform=platform,
            category="CONSECUTIVE_ZERO_EARNINGS",
            severity=sev,
            reason=f"{consec_zero} consecutive active working day(s) with ₹0 net earnings (scheduled days off excluded).",
            previous_earnings=baseline_net,
            current_earnings=0.0,
            repayment_capacity=repayment_capacity,
            data_provenance=data_provenance,
            recommendation="Recommend hardship review and pause progressive loan-limit increase pending officer check.",
        )
        if ev:
            sse_events.append(ev)
    elif non_off_days and latest_net > 0.0:
        ev = _recover_alert(
            conn,
            user_id=user_id,
            institution_id=inst_id,
            category="CONSECUTIVE_ZERO_EARNINGS",
            recovery_note=f"Worker resumed positive earnings (₹{latest_net:,.2f}).",
        )
        if ev:
            sse_events.append(ev)

    # 2. Sudden income drop > 40% compared to worker's previous active-day baseline
    if baseline_net > 0.0 and non_off_days and latest_net > 0.0:
        drop_pct = ((baseline_net - latest_net) / baseline_net) * 100.0
        if drop_pct > income_drop_pct:
            sev = "HIGH" if drop_pct >= 65.0 else "MEDIUM"
            ev = _upsert_alert(
                conn,
                user_id=user_id,
                institution_id=inst_id,
                platform=platform,
                category="SUDDEN_INCOME_DROP",
                severity=sev,
                reason=f"Daily net earnings dropped {drop_pct:.1f}% (from baseline ₹{baseline_net:,.2f} to ₹{latest_net:,.2f}).",
                previous_earnings=baseline_net,
                current_earnings=latest_net,
                repayment_capacity=repayment_capacity,
                data_provenance=data_provenance,
                recommendation="Recommend temporary repayment reassessment and pause limit increase review.",
            )
            if ev:
                sse_events.append(ev)
        else:
            ev = _recover_alert(
                conn,
                user_id=user_id,
                institution_id=inst_id,
                category="SUDDEN_INCOME_DROP",
                recovery_note=f"Daily earnings stabilized at ₹{latest_net:,.2f} vs baseline ₹{baseline_net:,.2f}.",
            )
            if ev:
                sse_events.append(ev)

    # 3. Repeated PAYOUT_FAILED events
    fail_row = conn.execute(
        """SELECT COUNT(*) AS cnt
           FROM (
               SELECT id FROM synthetic_simulation_events
               WHERE user_id=? AND event_type='PAYOUT_FAILED'
               ORDER BY id DESC LIMIT 10
           )""",
        (int(user_id),),
    ).fetchone()
    fail_cnt = int(fail_row["cnt"] or 0) if fail_row else 0
    if fail_cnt >= payout_fail_threshold:
        ev = _upsert_alert(
            conn,
            user_id=user_id,
            institution_id=inst_id,
            platform=platform,
            category="REPEATED_PAYOUT_FAILED",
            severity="HIGH",
            reason=f"{fail_cnt} PAYOUT_FAILED settlement reconciliation event(s) detected recently.",
            previous_earnings=baseline_net,
            current_earnings=latest_net,
            repayment_capacity=repayment_capacity,
            data_provenance=data_provenance,
            recommendation="Review repeated payout failures and verify worker payout bank/platform settlement status.",
        )
        if ev:
            sse_events.append(ev)

    # 4. Reduced repayment capacity
    cap_upper = str(repayment_capacity or "").upper()
    if cap_upper == "REDUCED_CAPACITY":
        ev = _upsert_alert(
            conn,
            user_id=user_id,
            institution_id=inst_id,
            platform=platform,
            category="REDUCED_REPAYMENT_CAPACITY",
            severity="MEDIUM",
            reason="Algorithm 3 classified worker capacity as REDUCED_CAPACITY; weekly repayment preview lowered.",
            previous_earnings=baseline_net,
            current_earnings=latest_net,
            repayment_capacity=cap_upper,
            data_provenance=data_provenance,
            recommendation="Recommend temporary repayment reassessment; monitor weekly cycle progress.",
        )
        if ev:
            sse_events.append(ev)
    elif cap_upper == "ABLE_TO_PAY":
        ev = _recover_alert(
            conn,
            user_id=user_id,
            institution_id=inst_id,
            category="REDUCED_REPAYMENT_CAPACITY",
            recovery_note="Repayment capacity returned to ABLE_TO_PAY.",
        )
        if ev:
            sse_events.append(ev)

    # 5. Repeated hardship or deferred repayment situations
    hard_row = conn.execute(
        """SELECT COUNT(*) AS cnt
           FROM (
               SELECT id FROM synthetic_simulation_events
               WHERE user_id=? AND adjustment_type='HARDSHIP_DEFERRED'
               ORDER BY id DESC LIMIT 10
           )""",
        (int(user_id),),
    ).fetchone()
    hard_cnt = int(hard_row["cnt"] or 0) if hard_row else 0
    if hard_cnt >= hardship_repeat_threshold:
        ev = _upsert_alert(
            conn,
            user_id=user_id,
            institution_id=inst_id,
            platform=platform,
            category="REPEATED_HARDSHIP_DEFERRED",
            severity="HIGH",
            reason=f"{hard_cnt} HARDSHIP_DEFERRED events recorded; borrower is experiencing sustained low/zero income.",
            previous_earnings=baseline_net,
            current_earnings=latest_net,
            repayment_capacity=cap_upper or "HARDSHIP_DEFERRED",
            data_provenance=data_provenance,
            recommendation="Recommend hardship review and pause progressive loan-limit increase pending officer review.",
        )
        if ev:
            sse_events.append(ev)
    elif cap_upper == "ABLE_TO_PAY":
        ev = _recover_alert(
            conn,
            user_id=user_id,
            institution_id=inst_id,
            category="REPEATED_HARDSHIP_DEFERRED",
            recovery_note="Worker recovered from hardship deferral to ABLE_TO_PAY.",
        )
        if ev:
            sse_events.append(ev)

    return sse_events


def list_nbfc_risk_alerts(
    conn: sqlite3.Connection,
    *,
    institution_id: int,
    status_filter: str | None = None,
    user_id: int | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Return tenant-isolated risk alerts for an NBFC institution."""
    conn.row_factory = sqlite3.Row
    q = """SELECT a.*, u.full_name AS worker_name, u.phone AS worker_phone, u.primary_platform
           FROM nbfc_risk_alerts a
           JOIN users u ON u.id = a.user_id
           WHERE a.nbfc_institution_id=?"""
    params: list[Any] = [int(institution_id)]
    if status_filter and status_filter.upper() != "ALL":
        q += " AND a.status=?"
        params.append(status_filter.upper())
    if user_id:
        q += " AND a.user_id=?"
        params.append(int(user_id))
    q += """ ORDER BY CASE a.status WHEN 'OPEN' THEN 0 WHEN 'UNDER_REVIEW' THEN 1 WHEN 'RECOVERED' THEN 2 ELSE 3 END,
                      CASE a.severity WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 ELSE 2 END,
                      a.id DESC
             LIMIT ?"""
    params.append(int(limit))
    rows = conn.execute(q, tuple(params)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["worker_code"] = f"SRW{int(r['user_id']):06d}"
        d["is_simulated"] = str(r["data_provenance"] or "").upper() in ("SYNTHETIC_SIMULATION", "SIMULATED_ONLY")
        d["alert_badge"] = "SIMULATED DEMO ALERT" if d["is_simulated"] else "VERIFIED ALERT"
        out.append(d)
    return out


def update_risk_alert_status(
    conn: sqlite3.Connection,
    *,
    alert_id: int,
    institution_id: int,
    officer_user_id: int,
    new_status: str,
    officer_notes: str | None = None,
    resolved_reason: str | None = None,
) -> dict[str, Any]:
    """Allow an NBFC officer (within tenant) to mark UNDER_REVIEW, add notes, or RESOLVE an alert."""
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT * FROM nbfc_risk_alerts WHERE id=? AND nbfc_institution_id=?",
        (int(alert_id), int(institution_id)),
    ).fetchone()
    if not row:
        raise PermissionError("Risk alert not found for your NBFC institution.")

    st = str(new_status or "").strip().upper()
    if st not in ("OPEN", "UNDER_REVIEW", "RESOLVED"):
        raise ValueError("new_status must be OPEN, UNDER_REVIEW, or RESOLVED.")
    if st == "RESOLVED" and not str(resolved_reason or "").strip():
        raise ValueError("A resolution reason is required when resolving an alert.")

    notes = str(officer_notes).strip() if officer_notes is not None else row["officer_notes"]
    res_reason = str(resolved_reason).strip() if resolved_reason is not None else row["resolved_reason"]
    conn.execute(
        """UPDATE nbfc_risk_alerts
           SET status=?, officer_notes=?, resolved_reason=?, reviewed_by_nbfc_id=?,
               resolved_at=CASE WHEN ?='RESOLVED' THEN CURRENT_TIMESTAMP ELSE resolved_at END,
               updated_at=CURRENT_TIMESTAMP
           WHERE id=?""",
        (st, notes, res_reason, int(officer_user_id), st, int(alert_id)),
    )
    updated = conn.execute("SELECT * FROM nbfc_risk_alerts WHERE id=?", (int(alert_id),)).fetchone()
    return dict(updated)

