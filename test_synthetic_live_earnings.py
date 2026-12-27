"""Isolated tests for Automatic Synthetic Live Gig-Worker Earnings Simulation Engine."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import date, timedelta
from http.cookiejar import CookieJar
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
_PY_DEPS = ROOT / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import database
import otp_service
import security_utils
import server
import smartrepay_migrations
import synthetic_earnings_simulator
import test_helpers


class Client:
    def __init__(self, port: int):
        self.base = f"http://127.0.0.1:{port}"
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(CookieJar()),
        )
        self.csrf: str | None = None

    def req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        data = None
        if self.csrf and method == "POST":
            headers["X-CSRF-Token"] = self.csrf
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8", "replace"))


def _setup_worker(conn: sqlite3.Connection, phone: str, partner_id: str, pan: str, name: str) -> int:
    cur = conn.cursor()
    cur.execute(
        "INSERT OR IGNORE INTO platform_companies (company_key, company_name, is_enabled) VALUES ('zomato', 'Zomato', 1)"
    )
    comp_id = cur.execute("SELECT id FROM platform_companies WHERE company_name='Zomato'").fetchone()[0]
    joined_on = (date.today() - timedelta(days=300)).isoformat()
    enc_pan = security_utils.encrypt_pan(pan)
    msk_pan = security_utils.mask_pan(pan)
    hsh_pan = security_utils.hash_pan(pan)
    pw_hash = database.hash_password("TestPass@123")

    cur.execute(
        """INSERT INTO platform_worker_registry
           (company_id, partner_id, worker_name, pan_number, pan_encrypted, pan_masked, pan_hash,
            joined_on, employment_status, total_earnings, working_days_30, active_hours_30,
            avg_monthly_earnings, completed_jobs, average_rating, data_source)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 180000, 24, 192, 22000, 1400, 4.8, 'VERIFIED_TEST')""",
        (comp_id, partner_id, name, msk_pan, enc_pan, msk_pan, hsh_pan, joined_on),
    )
    for offset in range(6, 0, -1):
        m_date = date.today().replace(day=1) - timedelta(days=offset * 28)
        m_key = f"{m_date.year:04d}-{m_date.month:02d}"
        cur.execute(
            """INSERT OR IGNORE INTO platform_monthly_activity
               (platform, partner_id, activity_month, active_days, completed_jobs, net_earnings, data_source)
               VALUES ('Zomato', ?, ?, 24, 180, 22000, 'VERIFIED_TEST')""",
            (partner_id, m_key),
        )
    cur.execute(
        """INSERT INTO users
           (role, phone, password_hash, full_name, pan_number, pan_encrypted, pan_masked, pan_hash,
            partner_id, primary_platform, verified_platform, verified_partner_id,
            is_verified, otp_verified, company_verified, pan_verified, work_verified, verification_status)
           VALUES ('GIG_WORKER', ?, ?, ?, ?, ?, ?, ?, ?, 'Zomato', 'Zomato', ?, 1, 1, 1, 1, 1, 'VERIFIED')""",
        (phone, pw_hash, name, msk_pan, enc_pan, msk_pan, hsh_pan, partner_id, partner_id),
    )
    uid = int(cur.lastrowid)
    cur.execute(
        """INSERT INTO worker_payouts
           (user_id, platform, partner_id, payout_reference, payout_date, gross_amount, deductions_amount, net_amount, verification_status, data_source)
           VALUES (?, 'Zomato', ?, ?, ?, 18000, 1500, 16500, 'VERIFIED', 'TEST_FEED')""",
        (uid, partner_id, f"PAY-{partner_id}-1", (date.today() - timedelta(days=5)).isoformat()),
    )
    return uid


def run_tests() -> None:
    # 1. Test CSV loading across all 6 platforms
    profiles = synthetic_earnings_simulator.load_dataset_profiles()
    for plat in ("Zomato", "Swiggy", "Uber", "Ola", "Rapido", "Blinkit"):
        assert len(profiles[plat]) > 0, f"No CSV profiles loaded for {plat}"
        assert profiles[plat][0]["baseline_daily_net"] > 0

    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_syn_"))
    tmp_db = tmp_dir / "smartrepay_test.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)

    security_utils.verify_pan_keys_configured()
    smartrepay_migrations.run_migrations(tmp_db)

    orig_db = server.DB_PATH
    orig_db_mod = database.DB_PATH
    orig_upload = server.UPLOAD_DIR
    orig_srext_db = server.srext.DB_PATH
    orig_srext_upload = server.srext.UPLOAD_DIR

    server.DB_PATH = str(tmp_db)
    database.DB_PATH = str(tmp_db)
    server.UPLOAD_DIR = tmp_uploads
    server.srext.DB_PATH = tmp_db
    server.srext.UPLOAD_DIR = tmp_uploads
    server.ACTIVE_SESSIONS.clear()
    server.RATE_LIMIT_BUCKETS.clear()
    otp_service.reset_state()
    os.environ["SMARTREPAY_DISABLE_BG_SIM"] = "1"

    app_srv = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    port = app_srv.server_address[1]
    t = threading.Thread(target=app_srv.serve_forever, daemon=True)
    t.start()

    try:
        conn = sqlite3.connect(tmp_db)
        conn.row_factory = sqlite3.Row
        w_phone = "9811223344"
        w_id = _setup_worker(conn, w_phone, "ZMT-SYN-101", "SYNTX9876Q", "Asha Devi")
        nbfc_row = conn.execute("SELECT email, nbfc_institution_id FROM users WHERE role='NBFC_OFFICER' LIMIT 1").fetchone()
        nbfc_email = nbfc_row["email"]
        conn.execute("UPDATE users SET password_hash=? WHERE email=?", (database.hash_password("NbfcTest@123"), nbfc_email))
        # Reset simulation tables on temp DB so test starts from tick 0
        synthetic_earnings_simulator.reset_simulation(conn)
        conn.commit()
        conn.close()

        wc = Client(port)
        nc = Client(port)
        st, r = wc.req("POST", "/api/worker-login", {"phone": w_phone, "password": "TestPass@123"})
        assert st == 200 and r.get("success"), r
        wc.csrf = r["csrf_token"]

        st, r = nc.req("POST", "/api/nbfc-login", {"email": nbfc_email, "password": "NbfcTest@123"})
        assert st == 200 and r.get("success"), r
        nc.csrf = r["csrf_token"]

        # Create, approve, accept, verify bank, authorize mandate, and disburse loan
        _stmt_id, _bank_id = test_helpers.prepare_worker_for_apply(
            wc, holder_name="Asha Devi", account_number="123456784321", ifsc_code="SBIN0001234", bank_name="State Bank of India"
        )
        st, r = wc.req("POST", "/api/apply-loan", {
            "amount": 1500,
            "reason": "Fuel and delivery maintenance",
            "duration_months": 3,
            "repayment_frequency": "WEEKLY",
            "monthly_gross_income_inr": 20000,
        })
        assert st == 201, r
        app_id = int(r["application_id"])

        test_helpers.verify_worker_docs_and_bank_for_approval(nc, app_id=app_id, statement_id=_stmt_id, bank_account_id=_bank_id)
        st, _ = nc.req("POST", "/api/nbfc/decision", {"application_id": app_id, "decision": "APPROVED", "approved_amount": 1500})
        assert st == 200
        st, _ = wc.req("POST", "/api/worker/loan-accept", {"application_id": app_id, "terms_accepted": True})
        assert st == 200
        st, _ = wc.req("POST", "/api/worker/mandate-authorize", {"application_id": app_id, "bank_name": "SBI", "account_last4": "4321"})
        assert st == 200
        st, _ = nc.req("POST", "/api/nbfc/disburse", {"application_id": app_id})
        assert st == 200

        # Record baseline loan balance & credit score
        conn = sqlite3.connect(tmp_db)
        conn.row_factory = sqlite3.Row
        before_loan = dict(conn.execute("SELECT remaining_balance, amount_repaid, ai_credit_score FROM loan_applications WHERE id=?", (app_id,)).fetchone())
        before_tx_cnt = conn.execute("SELECT COUNT(*) FROM repayment_transactions WHERE loan_application_id=?", (app_id,)).fetchone()[0]
        conn.close()

        # 2. Event-driven sequence: RIDE_COMPLETED -> Earnings updated -> Algorithm 3 recalculated -> PAYOUT_SETTLED (no double-count)
        ride_ev_id = "SYN-RIDE-DEMO-001"
        st, ev_res = wc.req("POST", "/api/simulation/emit-event", {
            "event_id": ride_ev_id,
            "event_type": "RIDE_COMPLETED",
            "platform": "Zomato",
            "net_earnings": 120.0,
            "completed_jobs": 2,
        })
        assert st == 200 and ev_res.get("success") and ev_res.get("duplicate") is False, ev_res
        assert ev_res["counts_toward_earnings"] == 1
        assert len(ev_res["simulated_preview"]) >= 1

        # Duplicate event_id must NOT increase earnings twice
        st, dup_res = wc.req("POST", "/api/simulation/emit-event", {
            "event_id": ride_ev_id,
            "event_type": "RIDE_COMPLETED",
            "platform": "Zomato",
            "net_earnings": 120.0,
            "completed_jobs": 2,
        })
        assert st == 200 and dup_res.get("duplicate") is True, dup_res

        st, wsyn_before = wc.req("GET", "/api/worker/synthetic-earnings")
        assert st == 200 and wsyn_before["weekly_total_net"] == 120.0, wsyn_before

        # Payout settlement for the ride must NOT double-count ₹120!
        st, set_res = wc.req("POST", "/api/simulation/emit-event", {
            "event_id": "SYN-PAYSET-DEMO-001",
            "event_type": "PAYOUT_SETTLED",
            "platform": "Zomato",
            "parent_event_id": ride_ev_id,
            "net_earnings": 120.0,
        })
        assert st == 200 and set_res.get("reconciled") is True and set_res["counts_toward_earnings"] == 0, set_res

        # Duplicate PAYOUT_SETTLED for same parent_event_id must be ignored safely
        st, set_dup = wc.req("POST", "/api/simulation/emit-event", {
            "event_id": "SYN-PAYSET-DEMO-002",
            "event_type": "PAYOUT_SETTLED",
            "platform": "Zomato",
            "parent_event_id": ride_ev_id,
            "net_earnings": 120.0,
        })
        assert st == 200 and set_dup.get("duplicate") is True, set_dup

        st, wsyn_after = wc.req("GET", "/api/worker/synthetic-earnings")
        assert st == 200 and wsyn_after["weekly_total_net"] == 120.0, f"Payout double-counted earnings! {wsyn_after}"

        # 2b. Generate 8 automatic background ticks with ticks_per_day=1 (covers full 7-day cycle + day-off hardship + Week 2)
        st, _ = nc.req("POST", "/api/simulation/control", {"action": "CONFIGURE", "ticks_per_day": 1})
        assert st == 200
        saw_day_off = False
        saw_working = False
        for _ in range(8):
            tr = synthetic_earnings_simulator.run_simulation_tick(tmp_db, force=True)
            assert tr["success"] is True and tr["generated_count"] >= 1
            for ev in tr["events"]:
                if ev["user_id"] == w_id:
                    if ev["is_day_off"]:
                        saw_day_off = True
                    else:
                        saw_working = True
        assert saw_day_off and saw_working, "Expected both working-day and day-off synthetic ticks"

        # 3. Verify loan remaining_balance, amount_repaid, ai_credit_score, and repayment_transactions were NOT mutated by synthetic earnings
        conn = sqlite3.connect(tmp_db)
        conn.row_factory = sqlite3.Row
        after_loan = dict(conn.execute("SELECT remaining_balance, amount_repaid, ai_credit_score FROM loan_applications WHERE id=?", (app_id,)).fetchone())
        after_tx_cnt = conn.execute("SELECT COUNT(*) FROM repayment_transactions WHERE loan_application_id=?", (app_id,)).fetchone()[0]
        syn_rows = conn.execute("SELECT * FROM synthetic_simulation_events WHERE user_id=? AND counts_toward_earnings=1", (w_id,)).fetchall()
        ear_rows = conn.execute("SELECT data_source, verification_status FROM earnings_activity_records WHERE user_id=? AND data_source='SYNTHETIC_SIMULATION'", (w_id,)).fetchall()
        conn.close()

        assert after_loan["remaining_balance"] == before_loan["remaining_balance"], "Synthetic earnings must NOT reduce remaining_balance!"
        assert after_loan["amount_repaid"] == before_loan["amount_repaid"], "Synthetic earnings must NOT mutate amount_repaid!"
        assert after_loan["ai_credit_score"] == before_loan["ai_credit_score"], "Synthetic earnings must NOT inflate credit score!"
        assert after_tx_cnt == before_tx_cnt, "Synthetic earnings must NOT create payment transactions!"
        assert len(syn_rows) == 9
        assert len(ear_rows) == 9 and all(r["verification_status"] == "SIMULATED_ONLY" for r in ear_rows)

        # 4. Duplicate prevention: rolling back tick_counter and re-running must NOT duplicate existing event_id
        conn = sqlite3.connect(tmp_db)
        conn.execute("UPDATE synthetic_simulation_state SET tick_counter = 0 WHERE id = 1")
        conn.commit()
        conn.close()
        dup_tick = synthetic_earnings_simulator.run_simulation_tick(tmp_db, force=True)
        assert dup_tick["generated_count"] == 0, f"Duplicate event_id should be skipped: {dup_tick}"

        # 5. Worker, NBFC Dashboard, and NBFC Worker Profile match identically
        st, wsyn = wc.req("GET", "/api/worker/synthetic-earnings")
        assert st == 200 and wsyn["weekly_events_count"] >= 1 and wsyn["weekly_total_net"] > 0
        assert len(wsyn["cycle_history"]) >= 2, wsyn["cycle_history"]
        assert len(wsyn["platform_totals"]) >= 1
        assert len(wsyn["latest_adaptive_preview"]) >= 1

        st, nsyn = nc.req("GET", "/api/nbfc/synthetic-earnings")
        assert st == 200 and len(nsyn["worker_summaries"]) >= 1
        w_nbfc_sum = next(x for x in nsyn["worker_summaries"] if int(x["user_id"]) == w_id)
        assert w_nbfc_sum["weekly_total_net"] == wsyn["weekly_total_net"]
        assert w_nbfc_sum["today_total_net"] == wsyn["today_total_net"]
        assert w_nbfc_sum["final_weekly_repayment"] == wsyn["final_weekly_repayment"]
        assert w_nbfc_sum["ability_to_pay_status"] == wsyn["ability_to_pay_status"]

        st, app_detail = nc.req("GET", f"/api/nbfc/application?id={app_id}")
        assert st == 200 and app_detail.get("synthetic_simulation") is not None
        assert app_detail["synthetic_simulation"]["weekly_total_net"] == wsyn["weekly_total_net"]

        # 5b. 7-day cycle completion & Week 2 transition using ticks_per_day=1
        st, cfg_r = nc.req("POST", "/api/simulation/control", {"action": "RESET"})
        assert st == 200
        st, cfg_r = nc.req("POST", "/api/simulation/control", {"action": "CONFIGURE", "ticks_per_day": 1})
        assert st == 200 and int(cfg_r["state"]["ticks_per_day"]) == 1
        for _ in range(8):
            tr = synthetic_earnings_simulator.run_simulation_tick(tmp_db, force=True)
            assert tr["success"] is True
        st, wsyn_cyc = wc.req("GET", "/api/worker/synthetic-earnings")
        assert st == 200 and len(wsyn_cyc["cycle_history"]) >= 2, wsyn_cyc["cycle_history"]
        c1 = next(c for c in wsyn_cyc["cycle_history"] if int(c["cycle_number"]) == 1)
        c2 = next(c for c in wsyn_cyc["cycle_history"] if int(c["cycle_number"]) == 2)
        assert c1["status"] == "COMPLETED" and int(c1["days_completed"]) == 7
        assert c2["status"] == "IN_PROGRESS" and int(c2["days_completed"]) == 1

        # 6. Simulation controls (PAUSE -> START -> RESET preserves real loan/worker/bank/mandate records)
        st, r = wc.req("POST", "/api/simulation/control", {"action": "PAUSE"})
        assert st == 200 and int(r["state"]["is_running"]) == 0
        st, r = wc.req("POST", "/api/simulation/control", {"action": "START"})
        assert st == 200 and int(r["state"]["is_running"]) == 1
        st, r = nc.req("POST", "/api/simulation/control", {"action": "RESET"})
        assert st == 200 and int(r["state"]["tick_counter"]) == 0

        conn = sqlite3.connect(tmp_db)
        assert conn.execute("SELECT COUNT(*) FROM loan_applications WHERE id=?", (app_id,)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM worker_bank_accounts WHERE user_id=?", (w_id,)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM repayment_mandates WHERE loan_application_id=?", (app_id,)).fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM synthetic_simulation_events").fetchone()[0] == 0
        conn.close()

        # 7. Automatic startup test: even if previously paused, start_background_simulator() auto-starts DEMO simulation without manual Start click
        st, r = wc.req("POST", "/api/simulation/control", {"action": "PAUSE"})
        assert st == 200 and int(r["state"]["is_running"]) == 0
        os.environ.pop("SMARTREPAY_DISABLE_BG_SIM", None)
        synthetic_earnings_simulator.stop_background_simulator()
        synthetic_earnings_simulator.start_background_simulator(tmp_db)
        try:
            # Wait up to 5 seconds for automatic initial tick
            auto_ok = False
            for _ in range(15):
                time.sleep(0.4)
                st, wsyn_auto = wc.req("GET", "/api/worker/synthetic-earnings")
                if st == 200 and int(wsyn_auto["state"]["is_running"]) == 1 and wsyn_auto["weekly_events_count"] >= 1:
                    auto_ok = True
                    break
            assert auto_ok, "Background simulator did not auto-start and emit an event automatically!"
        finally:
            synthetic_earnings_simulator.stop_background_simulator()

        print("ALL SYNTHETIC LIVE EARNINGS SIMULATION TESTS PASSED!")
    finally:
        os.environ.pop("SMARTREPAY_DISABLE_BG_SIM", None)
        app_srv.shutdown()
        app_srv.server_close()
        server.DB_PATH = orig_db
        database.DB_PATH = orig_db_mod
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()
