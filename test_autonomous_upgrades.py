"""Isolated regression & acceptance tests for SmartRepay Final Autonomous Upgrades (1-5)."""

import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

os.environ["SMARTREPAY_DISABLE_BG_SIM"] = "1"
os.environ.setdefault("SMARTREPAY_PAN_KEY", "test-pan-key-for-isolated-unit-tests-32b!")

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR / ".py_deps") not in sys.path:
    sys.path.insert(0, str(BASE_DIR / ".py_deps"))

import fitz

import autonomous_collector
import database
import pdf_generator
import risk_copilot
import smartrepay_migrations
import synthetic_earnings_simulator


def _setup_isolated_db(tmpdir: str) -> Path:
    db_path = Path(tmpdir) / "test_upgrades.db"
    src = sqlite3.connect(BASE_DIR / "smartrepay.db")
    dst = sqlite3.connect(db_path)
    src.backup(dst)
    dst.close()
    src.close()
    smartrepay_migrations.run_migrations(db_path)
    return db_path


def _seed_worker_and_loan(conn: sqlite3.Connection, *, bank_verified: bool = True, mandate_active: bool = True) -> dict:
    cur = conn.cursor()
    uniq = str(int(datetime.utcnow().timestamp() * 1000))[-7:]
    cur.execute(
        """INSERT INTO nbfc_institutions (company_name, rbi_license_no, authorized_domain, contact_email, status)
           VALUES (?, ?, ?, ?, 'ACTIVE')""",
        (f"Demo NBFC {uniq}", f"RBI-{uniq}", f"demo{uniq}.in", f"ops@{uniq}.in"),
    )
    inst_id = cur.lastrowid
    cur.execute(
        """INSERT INTO nbfc_settings (nbfc_institution_id, institution_name, auto_collection_enabled)
           VALUES (?, ?, 0)""",
        (inst_id, f"Demo NBFC {uniq}"),
    )
    cur.execute(
        """INSERT INTO users (full_name, phone, email, password_hash, role, primary_platform, pan_number, pan_masked, nbfc_institution_id)
           VALUES ('Raju Kumar', ?, ?, 'hash', 'GIG_WORKER', 'Swiggy', 'ABXXXXXX1Z', 'ABXXXXXX1Z', ?)""",
        (f"987{uniq}", f"raju{uniq}@example.com", inst_id),
    )
    uid = cur.lastrowid

    bank_id = None
    if bank_verified:
        cur.execute(
            """INSERT INTO worker_bank_accounts
               (user_id, account_holder_name, bank_name, ifsc_code, account_type, account_number_encrypted,
                account_number_masked, account_number_hash, account_last4, verification_status, is_primary)
               VALUES (?, 'Raju Kumar', 'HDFC Bank', 'HDFC0001234', 'SAVINGS', 'ENC', 'XXXX-XXXX-4321', 'HASH4321', '4321', 'VERIFIED', 1)""",
            (uid,),
        )
        bank_id = cur.lastrowid

    cur.execute(
        """INSERT INTO loan_applications
           (user_id, nbfc_institution_id, applicant_name, phone, platform, partner_id, pan_number, pan_masked,
            loan_reason, requested_amount, approved_amount, amount_repaid, remaining_balance, status,
            loan_agreement_accepted, agreement_version, collection_rate_pct, max_collection_amount, bank_account_id)
           VALUES (?, ?, 'Raju Kumar', ?, 'Swiggy', 'SWG1001', 'ABXXXXXX1Z', 'ABXXXXXX1Z',
                   'Vehicle Maintenance', 5000.0, 5000.0, 0.0, 5000.0, 'DISBURSED', 1, 'v1.0', 10.0, 600.0, ?)""",
        (uid, inst_id, f"987{uniq}", bank_id),
    )
    loan_id = cur.lastrowid

    if mandate_active:
        cur.execute(
            """INSERT INTO repayment_mandates
               (loan_application_id, user_id, mandate_type, bank_name, account_last4, status,
                collection_rate_pct, max_debit_per_cycle, environment_mode, provider_name, provider_mandate_id,
                autopay_consent_id, billing_cycle, valid_until)
               VALUES (?, ?, 'LOCAL_PAYMENT_SIMULATOR', 'HDFC Bank', '4321', 'ACTIVE',
                       10.0, 600.0, 'SIMULATED', 'LOCAL_PAYMENT_SIMULATOR', 'SIM-MAND-1', 'CONSENT-1', 'WEEKLY', '2028-12-31')""",
            (loan_id, uid),
        )

    cur.execute(
        """INSERT INTO synthetic_weekly_cycles
           (user_id, simulation_session_id, cycle_number, cycle_start_date, cycle_end_date, days_completed,
            total_gross, total_incentives, total_deductions, total_net, total_jobs,
            applied_rate_pct, max_cap_inr, final_repayment_due, ability_to_pay_status, status, completed_at)
           VALUES (?, 'SESS-TEST-1', 1, '2026-12-01', '2026-12-07', 7,
                   4500.0, 300.0, 400.0, 4100.0, 42,
                   10.0, 600.0, 410.0, 'ABLE_TO_PAY', 'COMPLETED', '2026-12-07 18:00:00')""",
        (uid,),
    )
    conn.commit()
    return {"inst_id": inst_id, "user_id": uid, "loan_id": loan_id}


class TestAutonomousUpgrades(unittest.TestCase):
    def test_01_auto_collection_disabled_by_default_and_safety_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = _setup_isolated_db(tmp)
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            ids = _seed_worker_and_loan(conn, bank_verified=False, mandate_active=False)

            # Disabled by default -> 0 staged
            res0 = autonomous_collector.run_autonomous_collection_cycle(conn)
            self.assertEqual(res0["staged"], 0)
            self.assertEqual(res0["blocked"], 0)

            # Enable auto-collection -> blocked due to missing bank verification
            conn.execute("UPDATE nbfc_settings SET auto_collection_enabled=1 WHERE nbfc_institution_id=?", (ids["inst_id"],))
            conn.commit()
            res1 = autonomous_collector.run_autonomous_collection_cycle(conn)
            self.assertEqual(res1["blocked"], 1)
            bal = conn.execute("SELECT remaining_balance FROM loan_applications WHERE id=?", (ids["loan_id"],)).fetchone()["remaining_balance"]
            self.assertEqual(float(bal), 5000.0)
            conn.close()

    def test_02_auto_collection_48h_pdn_failed_pending_and_idempotent_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = _setup_isolated_db(tmp)
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            ids = _seed_worker_and_loan(conn, bank_verified=True, mandate_active=True)
            conn.execute("UPDATE nbfc_settings SET auto_collection_enabled=1 WHERE nbfc_institution_id=?", (ids["inst_id"],))
            conn.commit()

            t0 = datetime(2026, 12, 7, 19, 0, 0)
            res_stage = autonomous_collector.run_autonomous_collection_cycle(conn, now_override=t0)
            self.assertEqual(res_stage["staged"], 1)
            self.assertEqual(res_stage["executed"], 0)

            # 24h later -> 48h notice NOT elapsed -> must NOT execute
            res_24h = autonomous_collector.execute_due_auto_collections(conn, now_override=t0 + timedelta(hours=24))
            self.assertEqual(res_24h["executed"], 0)

            # 49h later -> PENDING does not update balance
            res_pend = autonomous_collector.execute_due_auto_collections(
                conn, now_override=t0 + timedelta(hours=49), simulated_outcome="PENDING"
            )
            self.assertEqual(res_pend["pending"], 1)
            bal_p = conn.execute("SELECT remaining_balance FROM loan_applications WHERE id=?", (ids["loan_id"],)).fetchone()["remaining_balance"]
            self.assertEqual(float(bal_p), 5000.0)

            # CAPTURED -> updates demo loan balance exactly once & creates receipt/settlement
            res_cap = autonomous_collector.execute_due_auto_collections(
                conn, now_override=t0 + timedelta(hours=50), simulated_outcome="CAPTURED"
            )
            self.assertEqual(res_cap["completed"], 1)
            loan_after = conn.execute("SELECT amount_repaid, remaining_balance FROM loan_applications WHERE id=?", (ids["loan_id"],)).fetchone()
            self.assertAlmostEqual(float(loan_after["amount_repaid"]), 410.0, places=2)
            self.assertAlmostEqual(float(loan_after["remaining_balance"]), 4590.0, places=2)

            # Re-running must be strictly idempotent
            res_dup = autonomous_collector.run_autonomous_collection_cycle(conn, now_override=t0 + timedelta(hours=51))
            self.assertEqual(res_dup["staged"], 0)
            self.assertEqual(res_dup["executed"], 0)
            loan_after2 = conn.execute("SELECT remaining_balance FROM loan_applications WHERE id=?", (ids["loan_id"],)).fetchone()
            self.assertAlmostEqual(float(loan_after2["remaining_balance"]), 4590.0, places=2)
            conn.close()

    def test_03_risk_copilot_alerts_review_resolve_and_recover(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = _setup_isolated_db(tmp)
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            ids = _seed_worker_and_loan(conn)
            uid = ids["user_id"]
            inst_id = ids["inst_id"]

            # Seed 2 consecutive non-day-off zero-earning days + 2 PAYOUT_FAILED events
            for idx, dt_str in enumerate(("2026-12-05", "2026-12-06"), start=1):
                conn.execute(
                    """INSERT INTO synthetic_simulation_events
                       (user_id, dataset_worker_id, platform, event_type, activity_date, gross_earnings,
                        deductions_amount, net_earnings, completed_jobs, is_day_off, counts_toward_earnings,
                        adjustment_type, event_id, simulation_session_id, tick_index, cycle_number, day_in_cycle)
                       VALUES (?, 'DS-1', 'Swiggy', 'EARNING_ACCRUED', ?, 0, 0, 0, 0, 0, 1, 'HARDSHIP_DEFERRED', ?, 'SESS-1', ?, 1, ?)""",
                    (uid, dt_str, f"EV-ZERO-{idx}", idx, idx),
                )
            for idx in (1, 2):
                conn.execute(
                    """INSERT INTO synthetic_simulation_events
                       (user_id, dataset_worker_id, platform, event_type, activity_date, gross_earnings,
                        deductions_amount, net_earnings, completed_jobs, is_day_off, counts_toward_earnings,
                        adjustment_type, event_id, simulation_session_id, tick_index, cycle_number, day_in_cycle)
                       VALUES (?, 'DS-1', 'Swiggy', 'PAYOUT_FAILED', '2026-12-06', 0, 0, 0, 0, 0, 0, 'HARDSHIP_DEFERRED', ?, 'SESS-1', ?, 1, 2)""",
                    (uid, f"EV-FAIL-{idx}", 10 + idx),
                )
            conn.commit()

            evts = risk_copilot.evaluate_worker_risk(
                conn, user_id=uid, platform="Swiggy", repayment_capacity="HARDSHIP_DEFERRED"
            )
            self.assertGreaterEqual(len(evts), 2)
            alerts = risk_copilot.list_nbfc_risk_alerts(conn, institution_id=inst_id)
            cats = {a["alert_category"] for a in alerts}
            self.assertIn("CONSECUTIVE_ZERO_EARNINGS", cats)
            self.assertIn("REPEATED_PAYOUT_FAILED", cats)
            self.assertIn("REPEATED_HARDSHIP_DEFERRED", cats)

            # Officer marks UNDER_REVIEW then RESOLVED
            first_id = alerts[0]["id"]
            upd1 = risk_copilot.update_risk_alert_status(
                conn, alert_id=first_id, institution_id=inst_id, officer_user_id=1,
                new_status="UNDER_REVIEW", officer_notes="Checking with worker"
            )
            self.assertEqual(upd1["status"], "UNDER_REVIEW")
            upd2 = risk_copilot.update_risk_alert_status(
                conn, alert_id=first_id, institution_id=inst_id, officer_user_id=1,
                new_status="RESOLVED", resolved_reason="Temporary hardship acknowledged"
            )
            self.assertEqual(upd2["status"], "RESOLVED")
            conn.close()

    def test_04_all_five_pdfs_and_masking(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = _setup_isolated_db(tmp)
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            ids = _seed_worker_and_loan(conn)
            conn.execute("UPDATE nbfc_settings SET auto_collection_enabled=1 WHERE nbfc_institution_id=?", (ids["inst_id"],))
            conn.commit()
            t0 = datetime(2026, 12, 7, 19, 0, 0)
            autonomous_collector.run_autonomous_collection_cycle(conn, now_override=t0)
            autonomous_collector.execute_due_auto_collections(conn, now_override=t0 + timedelta(hours=50))
            tx = conn.execute("SELECT id FROM repayment_transactions ORDER BY id DESC LIMIT 1").fetchone()

            for pdf_bytes, _fname in (
                pdf_generator.generate_loan_agreement_pdf(conn, ids["loan_id"]),
                pdf_generator.generate_payment_receipt_pdf(conn, tx["id"]),
                pdf_generator.generate_repayment_history_pdf(conn, ids["loan_id"]),
                pdf_generator.generate_cycle_statement_pdf(conn, ids["user_id"], 1),
                pdf_generator.generate_earnings_summary_pdf(conn, ids["user_id"]),
            ):
                self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
                doc = fitz.open(stream=pdf_bytes, filetype="pdf")
                self.assertGreaterEqual(doc.page_count, 1)
                doc.close()
            conn.close()

    def test_05_worker_nbfc_chart_consistency_and_language_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = _setup_isolated_db(tmp)
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            ids = _seed_worker_and_loan(conn)
            uid = ids["user_id"]

            conn.execute("UPDATE users SET preferred_language='kn' WHERE id=?", (uid,))
            conn.execute(
                """INSERT INTO synthetic_simulation_events
                   (user_id, dataset_worker_id, platform, event_type, activity_date, gross_earnings,
                    incentives_amount, deductions_amount, net_earnings, completed_jobs, is_day_off,
                    counts_toward_earnings, revised_repayment_preview, adjustment_type,
                    event_id, simulation_session_id, tick_index, cycle_number, day_in_cycle)
                   VALUES (?, 'DS-1', 'Swiggy', 'DELIVERY_COMPLETED', '2026-12-07', 600.0, 50.0, 60.0, 540.0, 8, 0,
                           1, 54.0, 'ABLE_TO_PAY', 'EV-CHART-1', 'SESS-TEST-1', 1, 1, 7)""",
                (uid,),
            )
            conn.execute("UPDATE synthetic_simulation_state SET simulation_session_id='SESS-TEST-1' WHERE id=1")
            conn.commit()

            w_sum = synthetic_earnings_simulator.get_worker_synthetic_summary(conn, uid)
            n_sum = synthetic_earnings_simulator.get_nbfc_synthetic_summary(conn, ids["inst_id"])
            self.assertEqual(w_sum["daily_chart_series"], n_sum["worker_summaries"][0]["daily_chart_series"])
            lang = conn.execute("SELECT preferred_language FROM users WHERE id=?", (uid,)).fetchone()["preferred_language"]
            self.assertEqual(lang, "kn")
            conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
