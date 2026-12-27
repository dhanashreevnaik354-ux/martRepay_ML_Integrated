"""Isolated Stage 3 multi-NBFC endpoint & SSE tenant isolation verification tests."""
from __future__ import annotations

import base64
import http.client
import json
import os
import secrets
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
_PY_DEPS = ROOT / ".py_deps"
if _PY_DEPS.is_dir() and str(_PY_DEPS) not in sys.path:
    sys.path.insert(0, str(_PY_DEPS))

import fitz
import database
import otp_service
import provision_nbfc_officer
import security_utils
import server
import smartrepay_migrations


def make_pdf_b64(lines: list[str]) -> str:
    doc = fitz.open()
    page = doc.new_page()
    y = 72
    for line in lines:
        page.insert_text((72, y), line, fontsize=11)
        y += 20
    raw = doc.tobytes()
    doc.close()
    return base64.b64encode(raw).decode("ascii")


class Client:
    def __init__(self, port: int):
        self.port = port
        self.cookie: str | None = None
        self.bearer: str | None = None
        self.csrf: str | None = None

    def req(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict | bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs: dict[str, str] = {}
        data = None
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.bearer:
            hdrs["Authorization"] = f"Bearer {self.bearer}"
        if self.csrf:
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookie = resp.getheader("Set-Cookie")
        if set_cookie and "smartrepay_session=" in set_cookie:
            val = set_cookie.split("smartrepay_session=", 1)[1].split(";", 1)[0]
            self.cookie = f"smartrepay_session={val}" if val else None
        ctype = resp.getheader("Content-Type") or ""
        conn.close()
        parsed = json.loads(raw.decode("utf-8")) if "application/json" in ctype else raw
        return resp.status, parsed


def register_and_verify_worker(port: int, phone: str, platform: str, partner_id: str, pan: str, password: str) -> tuple[Client, int]:
    cli = Client(port)
    st, r = cli.req("POST", "/api/worker-register", {
        "phone": phone,
        "platform": platform,
        "partner_id": partner_id,
        "password": password,
    })
    assert st == 201, f"Register failed: {r}"
    uid = int(r["user_id"])
    st, l = cli.req("POST", "/api/worker-login", {"phone": phone, "password": password})
    assert st == 200
    cli.bearer = l["session_token"]
    cli.csrf = l["csrf_token"]

    st, _ = cli.req("POST", "/api/worker/send-verification-otp", {})
    assert st == 200
    code = otp_service.get_test_otp(purpose="verify", phone=phone, user_id=uid)
    st, vo = cli.req("POST", "/api/worker/verify-otp", {"otp": code})
    assert st == 200
    st, vc = cli.req("POST", "/api/verify-worker-company", {
        "platform": platform,
        "partner_id": partner_id,
        "pan": pan,
        "consent_given": True,
    })
    assert st == 200, f"Company verify failed: {vc}"
    return cli, uid


def read_sse_events_thread(port: int, bearer: str, out_list: list[dict], stop_flag: threading.Event, ready_ev: threading.Event) -> None:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
    conn.request("GET", "/api/nbfc/notifications/stream", headers={"Authorization": f"Bearer {bearer}"})
    resp = conn.getresponse()
    ready_ev.set()
    while not stop_flag.is_set():
        try:
            line_b = resp.fp.readline()
        except TimeoutError:
            continue
        except Exception:
            break
        if not line_b:
            break
        line = line_b.decode("utf-8", "replace").strip()
        if line.startswith("data: "):
            try:
                out_list.append(json.loads(line[6:]))
            except Exception:
                pass
    conn.close()


def run_tests() -> None:
    if not (
        (os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY") or os.environ.get("SMARTREPAY_PAN_ENCRYPTION_KEY_FILE"))
        and (os.environ.get("SMARTREPAY_PAN_HMAC_KEY") or os.environ.get("SMARTREPAY_PAN_HMAC_KEY_FILE"))
    ):
        os.environ["SMARTREPAY_PAN_ENCRYPTION_KEY"] = secrets.token_hex(32)
        os.environ["SMARTREPAY_PAN_HMAC_KEY"] = secrets.token_hex(32)

    tmp_dir = Path(tempfile.mkdtemp(prefix="smartrepay_stage3_iso_"))
    tmp_db = tmp_dir / "smartrepay_stage3.db"
    tmp_uploads = tmp_dir / "uploads" / "earnings"
    tmp_uploads.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "smartrepay.db", tmp_db)
    smartrepay_migrations.run_migrations(tmp_db)

    orig_db = server.DB_PATH
    orig_upload = server.UPLOAD_DIR
    orig_srext_db = server.srext.DB_PATH
    orig_srext_upload = server.srext.UPLOAD_DIR
    server.DB_PATH = str(tmp_db)
    server.UPLOAD_DIR = tmp_uploads
    server.srext.DB_PATH = tmp_db
    server.srext.UPLOAD_DIR = tmp_uploads
    server.ACTIVE_SESSIONS.clear()
    server.RATE_LIMIT_BUCKETS.clear()
    server.NBFC_SUBSCRIBERS.clear()
    otp_service.reset_state()
    otp_service.set_clock(None)

    conn = sqlite3.connect(tmp_db)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(
        """INSERT INTO nbfc_institutions
           (id, company_name, rbi_license_no, authorized_domain, contact_email, status)
           VALUES (2, 'Beta Capital Finance', 'RBI-BETA-2026', 'betacapital.test', 'desk@betacapital.test', 'ACTIVE_VERIFIED')"""
    )
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE email = 'officer@smartrepay.demo'",
        (database.hash_password_secure("AlphaOfficer@2026"),),
    )
    # Ensure temp DB has no pre-existing live demo worker claiming test partner IDs
    conn.execute("UPDATE loan_applications SET partner_id='TEMP-CLOSED', status='CLOSED', remaining_balance=0, nbfc_institution_id=NULL WHERE id > 5 AND partner_id IN ('OLA-DEMO-4001', 'RAP-DEMO-5001')")
    conn.execute("UPDATE users SET verified_partner_id=NULL, partner_id=NULL, pan_hash=NULL, pan_encrypted=NULL, pan_masked=NULL, pan_verified=0, work_verified=0, company_verified=0 WHERE verified_partner_id IN ('OLA-DEMO-4001', 'RAP-DEMO-5001') OR partner_id IN ('OLA-DEMO-4001', 'RAP-DEMO-5001')")
    # Grab eligible partner PANs (OLA-DEMO-4001 for W1, RAP-DEMO-5001 for W2, ZOM-BLR-84920 for cross-tenant probe)
    ola1_enc = conn.execute("SELECT pan_encrypted FROM platform_worker_registry WHERE partner_id='OLA-DEMO-4001'").fetchone()[0]
    rap1_enc = conn.execute("SELECT pan_encrypted FROM platform_worker_registry WHERE partner_id='RAP-DEMO-5001'").fetchone()[0]
    zom1_enc = conn.execute("SELECT pan_encrypted FROM platform_worker_registry WHERE partner_id='ZOM-BLR-84920'").fetchone()[0]
    ola1_pan = security_utils.decrypt_pan(ola1_enc)
    rap1_pan = security_utils.decrypt_pan(rap1_enc)
    zom1_pan = security_utils.decrypt_pan(zom1_enc)
    # Seed gig_telemetry row for RAP-DEMO-5001 in temp DB so positive & cross-tenant /api/verify-partner can be tested symmetrically
    conn.execute(
        """INSERT INTO gig_telemetry
           (platform, partner_id, registered_pan, pan_encrypted, pan_masked, pan_hash, rider_name, active_months, total_completed_trips, customer_rating, avg_weekly_payout, completion_rate, salary_months_verified)
           VALUES ('Rapido', 'RAP-DEMO-5001', ?, ?, ?, ?, 'Rapido Test Rider', 12, 900, 4.8, 3750.0, 97.0, 6)""",
        (
            security_utils.mask_pan(rap1_pan),
            security_utils.encrypt_pan(rap1_pan),
            security_utils.mask_pan(rap1_pan),
            security_utils.hash_pan(rap1_pan),
        ),
    )
    conn.commit()
    conn.close()
    provision_nbfc_officer.provision_officer(
        tmp_db, "officer@betacapital.test", "Beta Underwriter", "BetaOfficer@2026", institution_id=2
    )

    httpd = server.SmartRepayHTTPServer(("127.0.0.1", 0), server.SmartRepayAPIHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        off1 = Client(port)
        st, d1 = off1.req("POST", "/api/nbfc-login", {"email": "officer@smartrepay.demo", "password": "AlphaOfficer@2026"})
        assert st == 200
        off1.bearer, off1.csrf = d1["session_token"], d1["csrf_token"]

        off2 = Client(port)
        st, d2 = off2.req("POST", "/api/nbfc-login", {"email": "officer@betacapital.test", "password": "BetaOfficer@2026"})
        assert st == 200
        off2.bearer, off2.csrf = d2["session_token"], d2["csrf_token"]

        # 1. Start concurrent SSE listeners BEFORE creating tenant events
        sse_ev1: list[dict] = []
        sse_ev2: list[dict] = []
        stop_sse = threading.Event()
        ready1 = threading.Event()
        ready2 = threading.Event()
        th1 = threading.Thread(target=read_sse_events_thread, args=(port, off1.bearer, sse_ev1, stop_sse, ready1), daemon=True)
        th2 = threading.Thread(target=read_sse_events_thread, args=(port, off2.bearer, sse_ev2, stop_sse, ready2), daemon=True)
        th1.start(); th2.start()
        ready1.wait(timeout=3); ready2.wait(timeout=3)
        time.sleep(0.15)

        # 2. Check clean Tenant 2 empty baseline before any Tenant 2 borrowers exist
        st, a2_empty = off2.req("GET", "/api/nbfc/applications")
        assert st == 200 and a2_empty["applications"] == []
        st, leg2_empty = off2.req("GET", "/api/applications")
        assert st == 200 and leg2_empty["applications"] == []
        st, w2_empty = off2.req("GET", "/api/nbfc/workers")
        assert st == 200 and w2_empty["workers"] == []
        st, docs2_empty = off2.req("GET", "/api/nbfc/documents")
        assert st == 200 and docs2_empty["documents"] == []
        st, em2_empty = off2.req("GET", "/api/nbfc/earnings-monitoring")
        assert st == 200 and em2_empty["records"] == [] and em2_empty["worker_trends"] == []
        st, ar2_empty = off2.req("GET", "/api/nbfc/adaptive-repayments")
        assert st == 200 and ar2_empty["adjustments"] == [] and ar2_empty["upcoming_schedules"] == [] and ar2_empty["transactions"] == []
        st, pc2_empty = off2.req("GET", "/api/nbfc/platform-connections")
        assert st == 200 and pc2_empty["connections"] == []
        st, port2_empty = off2.req("GET", "/api/nbfc/portfolio")
        assert st == 200 and port2_empty["applications"] == {} and port2_empty["outstanding_balance"] == 0 and port2_empty["unread_notifications"] == 0
        st, an2_empty = off2.req("GET", "/api/nbfc/analytics")
        assert st == 200 and an2_empty["by_status"] == [] and an2_empty["repayment_summary"]["total_sanctioned"] == 0

        # 3. Settings isolation between Tenant 1 and Tenant 2
        st, s2_set = off2.req("POST", "/api/nbfc/settings", {
            "affordability_cap_pct": 35.0,
            "default_collection_rate_pct": 12.0,
            "default_max_cycle_cap": 900.0,
            "min_tenure_months": 4,
            "max_loan_amount": 30000.0,
        })
        assert st == 200
        st, s1_get = off1.req("GET", "/api/nbfc/settings")
        st2, s2_get = off2.req("GET", "/api/nbfc/settings")
        assert st == 200 and s1_get["settings"]["affordability_cap_pct"] == 25.0
        assert st2 == 200 and s2_get["settings"]["affordability_cap_pct"] == 35.0
        assert s2_get["institution"]["id"] == 2 and s2_get["institution"]["company_name"] == "Beta Capital Finance"

        # 4. Register Worker 1 (Tenant 1) & Worker 2 (Tenant 2) + connect platforms + apply
        w1, uid1 = register_and_verify_worker(port, "9011223344", "Ola", "OLA-DEMO-4001", ola1_pan, "W1Pass@2026")
        w2, uid2 = register_and_verify_worker(port, "9011223355", "Rapido", "RAP-DEMO-5001", rap1_pan, "W2Pass@2026")
        assert w1.req("POST", "/api/worker/platforms/connect", {"platform": "Ola", "partner_id": "OLA-DEMO-4001", "consent_given": True})[0] == 201
        assert w2.req("POST", "/api/worker/platforms/connect", {"platform": "Rapido", "partner_id": "RAP-DEMO-5001", "consent_given": True})[0] == 201

        import test_helpers
        _s1, _b1 = test_helpers.prepare_worker_for_apply(w1, platform="Ola", partner_id="OLA-DEMO-4001", holder_name="Worker One", account_number="111122221111", ifsc_code="SBIN0001111", bank_name="SBI")
        _s2, _b2 = test_helpers.prepare_worker_for_apply(w2, platform="Rapido", partner_id="RAP-DEMO-5001", holder_name="Worker Two", account_number="222233332222", ifsc_code="HDFC0002222", bank_name="HDFC Bank")

        st, la1 = w1.req("POST", "/api/apply-loan", {"reason": "W1 T1 Bike", "amount": 2000, "duration_months": 4, "nbfc_institution_id": 1})
        assert st == 201
        app_t1 = int(la1["application_id"])

        st, la2 = w2.req("POST", "/api/apply-loan", {"reason": "W2 T2 Auto", "amount": 2000, "duration_months": 4, "nbfc_institution_id": 2})
        assert st == 201
        app_t2 = int(la2["application_id"])

        # Worker 1 uploads PDF tied to app_t1; Worker 2 uploads PDF tied to app_t2
        pdf1 = make_pdf_b64(["Partner: Worker1", "Platform: Ola", f"Partner ID: OLA-DEMO-4001", "Payout Reference: OLA-T1-001", "Payout Date: 2026-12-01", "Gross Earnings: 9000", "Deductions: 500", "Net Payout: 8500"])
        pdf2 = make_pdf_b64(["Partner: Worker2", "Platform: Rapido", f"Partner ID: RAP-DEMO-5001", "Payout Reference: RAP-T2-001", "Payout Date: 2026-12-01", "Gross Earnings: 11000", "Deductions: 500", "Net Payout: 10500"])
        st, up1 = w1.req("POST", "/api/worker/earnings/upload", {"file_name": "t1_slip.pdf", "file_base64": pdf1, "consent_given": True, "loan_application_id": app_t1})
        assert st == 201
        stmt_t1 = int(up1["statement_id"])
        st, up2 = w2.req("POST", "/api/worker/earnings/upload", {"file_name": "t2_slip.pdf", "file_base64": pdf2, "consent_given": True, "loan_application_id": app_t2})
        assert st == 201
        stmt_t2 = int(up2["statement_id"])

        # Worker 1 & Worker 2 submit self-reported earnings (PENDING_REVIEW)
        st, e1_sub = w1.req("POST", "/api/earnings/update", {"platform": "Ola", "net_earnings": 4200, "activity_date": "2026-12-01", "event_key": "T1-EARN-1"})
        assert st == 201
        earn_t1 = int(e1_sub["earnings_id"])
        st, e2_sub = w2.req("POST", "/api/earnings/update", {"platform": "Rapido", "net_earnings": 5200, "activity_date": "2026-12-01", "event_key": "T2-EARN-1"})
        assert st == 201
        earn_t2 = int(e2_sub["earnings_id"])

        time.sleep(0.25)
        stop_sse.set()

        # Verify strict SSE & DB notification isolation
        assert all(ev.get("nbfc_institution_id") == 1 for ev in sse_ev1) and len(sse_ev1) >= 2, f"sse_ev1={sse_ev1}"
        assert all(ev.get("nbfc_institution_id") == 2 for ev in sse_ev2) and len(sse_ev2) >= 2, f"sse_ev2={sse_ev2}"
        assert all(ev.get("loan_application_id") != app_t2 for ev in sse_ev1)
        assert all(ev.get("loan_application_id") != app_t1 for ev in sse_ev2)

        st, n1 = off1.req("GET", "/api/nbfc/notifications")
        st2, n2 = off2.req("GET", "/api/nbfc/notifications")
        assert st == 200 and st2 == 200
        assert all(row["nbfc_institution_id"] == 1 for row in n1["notifications"])
        assert all(row["nbfc_institution_id"] == 2 for row in n2["notifications"])
        t1_notif_id = n1["notifications"][0]["id"]
        assert off2.req("POST", "/api/nbfc/notifications/read", {"notification_id": t1_notif_id})[0] == 404

        # 5. Approve + Accept + Mandate + Bank Verify + Disburse for BOTH loans cleanly in their own tenants
        test_helpers.verify_worker_docs_and_bank_for_approval(off1, app_id=app_t1, statement_id=_s1, bank_account_id=_b1)
        test_helpers.verify_worker_docs_and_bank_for_approval(off2, app_id=app_t2, statement_id=_s2, bank_account_id=_b2)
        assert off1.req("POST", "/api/nbfc/decision", {"application_id": app_t1, "decision": "APPROVED", "approved_amount": 2000, "tenure_months": 4})[0] == 200
        assert off2.req("POST", "/api/nbfc/decision", {"application_id": app_t2, "decision": "APPROVED", "approved_amount": 2000, "tenure_months": 4})[0] == 200
        assert w1.req("POST", "/api/worker/loan-accept", {"application_id": app_t1, "terms_accepted": True})[0] == 200
        assert w2.req("POST", "/api/worker/loan-accept", {"application_id": app_t2, "terms_accepted": True})[0] == 200
        assert w1.req("POST", "/api/worker/mandate-authorize", {"application_id": app_t1, "bank_name": "SBI", "account_last4": "1111"})[0] == 200
        assert w2.req("POST", "/api/worker/mandate-authorize", {"application_id": app_t2, "bank_name": "HDFC", "account_last4": "2222"})[0] == 200
        assert off1.req("POST", "/api/nbfc/disburse", {"application_id": app_t1})[0] == 200
        assert off2.req("POST", "/api/nbfc/disburse", {"application_id": app_t2})[0] == 200

        # 6. Cross-Tenant READ IDOR Checks (off2 MUST NEVER see Tenant 1's loans, workers, statements, earnings, repayments, connections, or partner)
        assert off2.req("GET", f"/api/nbfc/application?id={app_t1}")[0] == 404
        assert off1.req("GET", f"/api/nbfc/application?id={app_t2}")[0] == 404
        assert off2.req("GET", f"/api/nbfc/statement-file?id={stmt_t1}")[0] == 404
        assert off1.req("GET", f"/api/nbfc/statement-file?id={stmt_t2}")[0] == 404
        assert off2.req("GET", "/api/nbfc/statement-file?id=1")[0] == 404

        st, t2_apps = off2.req("GET", "/api/nbfc/applications")
        assert [a["id"] for a in t2_apps["applications"]] == [app_t2]
        st, t2_leg = off2.req("GET", "/api/applications")
        assert [a["id"] for a in t2_leg["applications"]] == [app_t2]
        st, t2_workers = off2.req("GET", "/api/nbfc/workers")
        assert [w["id"] for w in t2_workers["workers"]] == [uid2]
        st, t2_docs = off2.req("GET", "/api/nbfc/documents")
        assert {d["id"] for d in t2_docs["documents"]} == {_s2, stmt_t2}
        st, t2_em = off2.req("GET", "/api/nbfc/earnings-monitoring")
        assert {r["user_id"] for r in t2_em["records"]} == {uid2}
        assert all("raw_payload_json" not in r for r in t2_em["records"])
        assert [wt["user_id"] for wt in t2_em["worker_trends"]] == [uid2]
        st, t2_pc = off2.req("GET", "/api/nbfc/platform-connections")
        assert [c["user_id"] for c in t2_pc["connections"]] == [uid2]

        st, lh2_other = off2.req("GET", "/api/loan-history?phone=9011223344")
        assert st == 200 and lh2_other["history"] == []
        st, lh2_own = off2.req("GET", "/api/loan-history?phone=9011223355")
        assert st == 200 and [h["id"] for h in lh2_own["history"]] == [app_t2]

        # 7. Cross-Tenant WRITE IDOR Checks (all fail 404/403 and leave Tenant 1 unchanged)
        assert off2.req("POST", "/api/nbfc/decision", {"application_id": app_t1, "decision": "REJECTED", "note": "Cross-tenant attack"})[0] == 404
        assert off2.req("POST", "/api/reject-loan", {"application_id": app_t1, "note": "Legacy cross-tenant"})[0] == 404
        assert off2.req("POST", "/api/approve-loan", {"application_id": 3, "approved_amount": 1000, "tenure_months": 4})[0] == 404
        assert off2.req("POST", "/api/nbfc/disburse", {"application_id": app_t1})[0] == 404
        assert off2.req("POST", "/api/nbfc/review-document", {"statement_id": stmt_t1, "decision": "REJECTED", "review_reason": "Tamper"})[0] == 404
        assert off2.req("POST", "/api/nbfc/verify-earnings", {"earnings_id": earn_t1, "decision": "VERIFIED"})[0] == 404
        assert off2.req("POST", "/api/earnings/update", {"user_id": uid1, "net_earnings": 100, "event_key": "CROSS-INJECT"})[0] == 404
        assert off2.req("POST", "/api/platform/simulate-earnings", {"user_id": uid1, "scenario": "income_drop"})[0] == 404
        assert off2.req("POST", "/api/repayment/simulate-collection", {"loan_application_id": app_t1, "simulate_outcome": "SIMULATED_COLLECTED"})[0] == 404
        assert off2.req("POST", "/api/verify-partner", {"partner_id": "ZOM-BLR-84920", "pan": zom1_pan})[0] == 403
        assert off1.req("POST", "/api/verify-partner", {"partner_id": "RAP-DEMO-5001", "pan": rap1_pan})[0] == 403
        assert off2.req("POST", "/api/verify-partner", {"partner_id": "RAP-DEMO-5001", "pan": rap1_pan})[0] == 200

        # 8. Dual-Lender Worker Isolation (same worker closes Loan 1 at NBFC 1, opens Loan 3 at NBFC 2)
        assert off1.req("POST", "/api/nbfc/review-document", {"statement_id": stmt_t1, "decision": "VERIFIED", "review_reason": "T1 Private Review Note"})[0] == 200
        # Pay off Tenant 1 loan completely so Worker 1 has no active loan blocking a Tenant 2 application
        c = sqlite3.connect(tmp_db)
        c.execute("UPDATE loan_applications SET remaining_balance = 0, status = 'CLOSED' WHERE id = ?", (app_t1,))
        c.commit()
        c.close()

        st, la_shared = w1.req("POST", "/api/apply-loan", {"reason": "W1 T2 Second Loan", "amount": 2000, "duration_months": 4, "nbfc_institution_id": 2})
        assert st == 201
        app_shared_t2 = int(la_shared["application_id"])
        pdf_shared_t2 = make_pdf_b64(["Partner: Worker1", "Platform: Ola", "Partner ID: OLA-DEMO-4001", "Payout Reference: OLA-T2-SHARED", "Payout Date: 2026-12-02", "Gross Earnings: 7000", "Deductions: 200", "Net Payout: 6800"])
        st, up_s = w1.req("POST", "/api/worker/earnings/upload", {"file_name": "t2_shared.pdf", "file_base64": pdf_shared_t2, "consent_given": True, "loan_application_id": app_shared_t2})
        assert st == 201
        stmt_shared_t2 = int(up_s["statement_id"])

        # Even though Worker 1 has loans at both NBFC 1 and NBFC 2:
        # NBFC 2 cannot read/download Tenant 1's stmt_t1 or Tenant 1's loan history/reviews for Worker 1
        assert off2.req("GET", f"/api/nbfc/statement-file?id={stmt_t1}")[0] == 404
        assert off2.req("POST", "/api/nbfc/review-document", {"statement_id": stmt_t1, "decision": "REJECTED", "review_reason": "Overwrite attempt"})[0] == 404
        st, det_shared = off2.req("GET", f"/api/nbfc/application?id={app_shared_t2}")
        assert st == 200
        assert all(s["id"] != stmt_t1 for s in det_shared["earnings_statements"])
        assert all(dr["statement_id"] != stmt_t1 for dr in det_shared["document_review_history"])
        assert [h["id"] for h in det_shared["loan_history"]] == [app_shared_t2]
        assert "T1 Private Review Note" not in json.dumps(det_shared)

        # NBFC 1 cannot read/download Tenant 2's stmt_shared_t2 or app_shared_t2
        assert off1.req("GET", f"/api/nbfc/application?id={app_shared_t2}")[0] == 404
        assert off1.req("GET", f"/api/nbfc/statement-file?id={stmt_shared_t2}")[0] == 404
        st, det_t1 = off1.req("GET", f"/api/nbfc/application?id={app_t1}")
        assert st == 200 and [h["id"] for h in det_t1["loan_history"]] == [app_t1]
        assert all(s["id"] != stmt_shared_t2 for s in det_t1["earnings_statements"])

        # Trigger NBFC 2 verified earnings update on Worker 1 -> Tenant 2 loan app_shared_t2 stays scoped (approve & disburse first to check schedule version invariance on Tenant 1)
        assert off2.req("POST", "/api/nbfc/decision", {"application_id": app_shared_t2, "decision": "APPROVED", "approved_amount": 2000, "tenure_months": 4})[0] == 200
        assert w1.req("POST", "/api/worker/loan-accept", {"application_id": app_shared_t2, "terms_accepted": True})[0] == 200
        assert w1.req("POST", "/api/worker/mandate-authorize", {"application_id": app_shared_t2, "bank_name": "ICICI", "account_last4": "3333"})[0] == 200
        assert off2.req("POST", "/api/nbfc/disburse", {"application_id": app_shared_t2})[0] == 200

        c = sqlite3.connect(tmp_db)
        pre_t1_ver = c.execute("SELECT schedule_version FROM loan_applications WHERE id=?", (app_t1,)).fetchone()[0]
        c.close()
        st, upd2 = off2.req("POST", "/api/earnings/update", {"user_id": uid1, "net_earnings": 1200, "activity_date": "2026-12-03", "event_key": "DUAL-W1-T2"})
        assert st == 201 and all(adj["loan_application_id"] == app_shared_t2 for adj in upd2["adjustments"])
        c = sqlite3.connect(tmp_db)
        post_t1_ver = c.execute("SELECT schedule_version FROM loan_applications WHERE id=?", (app_t1,)).fetchone()[0]
        assert post_t1_ver == pre_t1_ver
        c.close()

        # 9. Worker boundaries & anti-oracle
        assert w1.req("GET", "/api/nbfc/applications")[0] == 401
        assert w1.req("GET", "/api/applications")[0] == 401
        assert w1.req("POST", "/api/approve-loan", {"application_id": app_t2})[0] == 401
        assert w1.req("POST", "/api/verify-partner", {"partner_id": "RAP-DEMO-5001", "pan": rap1_pan})[0] == 403
        assert w1.req("POST", "/api/verify-partner", {"partner_id": "NON-EXISTENT-ID", "pan": rap1_pan})[0] == 403
        assert w2.req("POST", "/api/verify-partner", {"partner_id": "RAP-DEMO-5001", "pan": rap1_pan})[0] == 200
        assert off1.req("POST", "/api/verify-partner", {"partner_id": "ZOM-BLR-84920", "pan": zom1_pan})[0] == 200
        assert w1.req("POST", "/api/repayment/simulate-collection", {"loan_application_id": app_t2})[0] == 403

        print("ALL STAGE 3 MULTI-NBFC TENANT ISOLATION TESTS PASSED!")
    finally:
        httpd.shutdown()
        httpd.server_close()
        server.ACTIVE_SESSIONS.clear()
        server.RATE_LIMIT_BUCKETS.clear()
        server.NBFC_SUBSCRIBERS.clear()
        server.DB_PATH = orig_db
        server.UPLOAD_DIR = orig_upload
        server.srext.DB_PATH = orig_srext_db
        server.srext.UPLOAD_DIR = orig_srext_upload
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    run_tests()
