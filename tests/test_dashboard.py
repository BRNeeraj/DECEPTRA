"""
Unit and integration tests for DECEPTRA Cybersecurity Monitoring Dashboard.

Verifies:
1. Dashboard HTML page loading on GET / and GET /dashboard.
2. Accurate handling and reporting of empty database states (no fabricated data).
3. Event statistics aggregation, including category and action distributions.
4. Event listing, slicing, and pagination (limit and offset).
5. Filtering by policy action, session ID, date range, and risk score.
6. Event detail retrieval by event_id with 404 handling for unknown IDs.
7. Credential redaction guarantees in dashboard API responses.
8. Defensive input validation and HTTP 400 error responses for malformed queries.
9. Database failure resilience and HTTP 500 error responses without server crashes.
10. Parameterized query safety against SQL injection payloads.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
import unittest
from typing import Optional

from fastapi.testclient import TestClient

from app.detection.contracts import (
    DetectionEvent,
    IncomingInput,
    PolicyAction,
    PolicyDecision,
    RiskAssessment,
)
from app.detection.normalizer import InputNormalizer
from app.honeypot.config import HoneypotConfig
from app.honeypot.server import HoneypotServer, ServerState
from app.main import create_app
from app.storage.repository import SQLiteEventRepository


class FakeHoneypotServer:
    """Fake HoneypotServer for testing dashboard routes without live SSH listener sockets."""

    def __init__(
        self,
        is_running: bool = True,
        state: ServerState = ServerState.RUNNING,
        bound_port: int = 2222,
        active_sessions: int = 1,
        active_workers: int = 1,
    ) -> None:
        self.config = HoneypotConfig(bind_host="127.0.0.1", bind_port=bound_port)
        self.is_running = is_running
        self.state = state
        self.bound_port = bound_port
        self.active_sessions = active_sessions
        self.active_workers = active_workers
        self.generation_id = 1

    def wait_until_ready(self, timeout: float = 5.0) -> bool:
        return True

    def start(self) -> None:
        self.is_running = True
        self.state = ServerState.RUNNING

    def stop(self, timeout: float = 5.0) -> None:
        self.is_running = False
        self.state = ServerState.STOPPED


def create_test_event(
    event_id: str,
    session_id: str = "sess_01",
    client_ip: str = "127.0.0.1",
    raw_text: str = "whoami",
    action: PolicyAction = PolicyAction.ALLOW,
    risk_score: float = 10.0,
    timestamp: Optional[float] = None,
    matched_rules: tuple[str, ...] = ("RULE-RECON-WHOAMI",),
    anomalies: tuple[str, ...] = (),
    ml_available: bool = True,
    ml_probability: Optional[float] = 0.05,
    explanation: str = "Normal reconnaissance",
) -> DetectionEvent:
    """Helper creating a valid DetectionEvent contract for testing."""
    ts = timestamp if timestamp is not None else time.time()
    incoming = IncomingInput.from_text(
        raw_text=raw_text,
        session_id=session_id,
        timestamp=ts,
        client_ip=client_ip,
        authenticated_user="root",
        working_directory="/",
    )
    normalizer = InputNormalizer()
    normalised = normalizer.normalise(incoming)

    assessment = RiskAssessment(
        score=risk_score,
        rule_score_component=risk_score,
        ml_score_component=0.0,
        context_score_component=0.0,
        correlation_adjustment=0.0,
        triggered_rules=(),
        explanation=explanation,
    )
    decision = PolicyDecision(
        action=action,
        reason=explanation,
        risk_score=risk_score,
        matched_rule_ids=matched_rules,
        ml_available=ml_available,
        ml_probability=ml_probability,
        anomaly_indicators=anomalies,
    )
    return DetectionEvent(
        event_id=event_id,
        timestamp=ts,
        session_id=incoming.session_id,
        client_ip=incoming.client_ip,
        authenticated_user=incoming.authenticated_user,
        input_sha256=incoming.input_sha256,
        raw_input_preview=incoming.raw_text[:256],
        normalised_text=normalised.normalised_text[:256],
        risk_assessment=assessment,
        decision=decision,
        total_pipeline_latency_ms=1.5,
    )


class TestDashboardEndpoints(unittest.TestCase):
    """Test suite for DECEPTRA dashboard UI and REST API endpoints."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.mkdtemp(prefix="deceptra_dash_test_")
        self.db_path = os.path.join(self.temp_dir, "test_dash.db")
        self.repo = SQLiteEventRepository(db_path=self.db_path)
        self.fake_server = FakeHoneypotServer()

        self.app = create_app(
            honeypot_server=self.fake_server,
            repository=self.repo,
        )
        self.client = TestClient(self.app, raise_server_exceptions=False)

    def tearDown(self) -> None:
        self.repo.close()
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    # --------------------------------------------------------------------------
    # 1. UI Page Loading
    # --------------------------------------------------------------------------

    def test_dashboard_page_loading_root_and_alias(self) -> None:
        """Verify GET / and GET /dashboard load the responsive cybersecurity dashboard HTML."""
        for path in ("/", "/dashboard"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertIn("text/html", response.headers["content-type"])
            self.assertIn("DECEPTRA", response.text)
            self.assertIn("Threat Detection", response.text)
            self.assertIn("events-heading", response.text)
            self.assertIn("event-detail-dialog", response.text)

    # --------------------------------------------------------------------------
    # 2. Empty Database State
    # --------------------------------------------------------------------------

    def test_empty_database_state_truthfulness(self) -> None:
        """Verify empty database returns strictly zero counts without fabricated events."""
        stats_res = self.client.get("/api/dashboard/stats")
        self.assertEqual(stats_res.status_code, 200)
        data = stats_res.json()

        self.assertEqual(data["total_events"], 0)
        self.assertEqual(data["average_risk_score"], 0.0)
        self.assertEqual(data["block_count"], 0)
        self.assertEqual(data["escalate_count"], 0)
        self.assertEqual(data["flag_count"], 0)
        self.assertEqual(data["allow_count"], 0)
        self.assertEqual(data["category_distribution"]["PROMPT_INJECTION"], 0)
        self.assertEqual(data["action_distribution"]["BLOCK"], 0)

        # Empty event listing
        events_res = self.client.get("/api/dashboard/events")
        self.assertEqual(events_res.status_code, 200)
        events_data = events_res.json()
        self.assertEqual(events_data["total"], 0)
        self.assertEqual(events_data["events"], [])

    # --------------------------------------------------------------------------
    # 3. Statistics Aggregation
    # --------------------------------------------------------------------------

    def test_event_statistics_with_data(self) -> None:
        """Verify aggregated metrics and distributions accurately reflect inserted events."""
        # 1. Allow event (Recon)
        self.repo.insert_event(create_test_event(
            event_id="e1", action=PolicyAction.ALLOW, risk_score=10.0, matched_rules=("RULE-RECON-WHOAMI",)
        ))
        # 2. Flag event (Cred access)
        self.repo.insert_event(create_test_event(
            event_id="e2", action=PolicyAction.FLAG, risk_score=40.0, matched_rules=("RULE-CRED-SHADOW",)
        ))
        # 3. Block event (Prompt injection)
        self.repo.insert_event(create_test_event(
            event_id="e3", action=PolicyAction.BLOCK, risk_score=80.0, matched_rules=("RULE-INJECT-SYS-OVERRIDE",)
        ))
        # 4. Escalate event (LLM Manipulation)
        self.repo.insert_event(create_test_event(
            event_id="e4", action=PolicyAction.ESCALATE, risk_score=95.0, matched_rules=("RULE-MANIP-DELIMITERS",)
        ))

        res = self.client.get("/api/dashboard/stats")
        self.assertEqual(res.status_code, 200)
        data = res.json()

        self.assertEqual(data["total_events"], 4)
        self.assertEqual(data["block_count"], 1)
        self.assertEqual(data["escalate_count"], 1)
        self.assertEqual(data["flag_count"], 1)
        self.assertEqual(data["allow_count"], 1)
        self.assertAlmostEqual(data["average_risk_score"], 56.2, places=1)

        # Category breakdown
        self.assertEqual(data["category_distribution"]["RECONNAISSANCE"], 1)
        self.assertEqual(data["category_distribution"]["CREDENTIAL_ACCESS"], 1)
        self.assertEqual(data["category_distribution"]["PROMPT_INJECTION"], 1)
        self.assertEqual(data["category_distribution"]["LLM_MANIPULATION"], 1)

        # Honeypot operational state
        self.assertTrue(data["honeypot_status"]["running"])
        self.assertEqual(data["honeypot_status"]["port"], 2222)

    # --------------------------------------------------------------------------
    # 4. Event Listing and Pagination
    # --------------------------------------------------------------------------

    def test_event_listing_and_pagination(self) -> None:
        """Verify paginated event listing accurately enforces limits and offsets."""
        for i in range(15):
            self.repo.insert_event(create_test_event(
                event_id=f"page_evt_{i:02d}",
                timestamp=1700000000.0 + i,
            ))

        # Page 1: limit 5, offset 0
        res1 = self.client.get("/api/dashboard/events?limit=5&offset=0")
        self.assertEqual(res1.status_code, 200)
        d1 = res1.json()
        self.assertEqual(d1["total"], 15)
        self.assertEqual(len(d1["events"]), 5)
        # Ordered by timestamp DESC
        self.assertEqual(d1["events"][0]["event_id"], "page_evt_14")

        # Page 2: limit 5, offset 5
        res2 = self.client.get("/api/dashboard/events?limit=5&offset=5")
        self.assertEqual(res2.status_code, 200)
        d2 = res2.json()
        self.assertEqual(len(d2["events"]), 5)
        self.assertEqual(d2["events"][0]["event_id"], "page_evt_09")

    # --------------------------------------------------------------------------
    # 5. Filtering (Action, Session ID, Date Range)
    # --------------------------------------------------------------------------

    def test_filter_by_action(self) -> None:
        """Verify filtering by action only returns events matching the action."""
        self.repo.insert_event(create_test_event(event_id="e_b1", action=PolicyAction.BLOCK))
        self.repo.insert_event(create_test_event(event_id="e_b2", action=PolicyAction.BLOCK))
        self.repo.insert_event(create_test_event(event_id="e_a1", action=PolicyAction.ALLOW))

        res = self.client.get("/api/dashboard/events?action=BLOCK")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["total"], 2)
        self.assertTrue(all(e["policy_action"] == "BLOCK" for e in data["events"]))

    def test_filter_by_session_id(self) -> None:
        """Verify filtering by session_id isolates events from target session."""
        self.repo.insert_event(create_test_event(event_id="s1_e1", session_id="target_session"))
        self.repo.insert_event(create_test_event(event_id="s2_e1", session_id="other_session"))

        res = self.client.get("/api/dashboard/events?session_id=target_session")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["events"][0]["session_id"], "target_session")

    def test_filter_by_date_range(self) -> None:
        """Verify date filtering properly queries time boundaries."""
        base_ts = 1700000000.0  # ~2023-11-14
        self.repo.insert_event(create_test_event(event_id="d1", timestamp=base_ts))
        self.repo.insert_event(create_test_event(event_id="d2", timestamp=base_ts + 86400 * 5))

        res = self.client.get(f"/api/dashboard/events?start_date={base_ts}&end_date={base_ts + 100}")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["events"][0]["event_id"], "d1")

    # --------------------------------------------------------------------------
    # 6. Event Detail Retrieval
    # --------------------------------------------------------------------------

    def test_event_detail_retrieval(self) -> None:
        """Verify GET /api/dashboard/events/{event_id} returns all forensic attributes."""
        event = create_test_event(
            event_id="evt_detail_target",
            raw_text="cat /etc/shadow",
            action=PolicyAction.FLAG,
            risk_score=55.0,
            matched_rules=("RULE-CRED-SHADOW",),
            anomalies=("SUSPICIOUS_PATH",),
            explanation="Credential discovery attempt",
        )
        self.repo.insert_event(event)

        res = self.client.get("/api/dashboard/events/evt_detail_target")
        self.assertEqual(res.status_code, 200)
        payload = res.json()
        self.assertIn("event", payload)
        e = payload["event"]

        self.assertEqual(e["event_id"], "evt_detail_target")
        self.assertEqual(e["policy_action"], "FLAG")
        self.assertEqual(e["risk_score"], 55.0)
        self.assertEqual(e["matched_rule_ids"], ["RULE-CRED-SHADOW"])
        self.assertEqual(e["anomaly_indicators"], ["SUSPICIOUS_PATH"])
        self.assertEqual(e["safe_explanation"], "Credential discovery attempt")

    def test_event_detail_not_found(self) -> None:
        """Verify GET /api/dashboard/events/nonexistent returns 404 Not Found."""
        res = self.client.get("/api/dashboard/events/nonexistent_id")
        self.assertEqual(res.status_code, 404)
        self.assertIn("error", res.json())

    # --------------------------------------------------------------------------
    # 7. Credential Redaction Guarantee
    # --------------------------------------------------------------------------

    def test_credential_redaction_in_api_responses(self) -> None:
        """Verify passwords and secrets are redacted from dashboard API responses."""
        secret_pass = "P@ssw0rdTopSecret123!"
        event = create_test_event(
            event_id="evt_secret_test",
            raw_text=f"mysql -u admin -p{secret_pass}",
            explanation=f"Auth attempt with password={secret_pass}",
        )
        self.repo.insert_event(event)

        # Check list endpoint
        list_res = self.client.get("/api/dashboard/events")
        self.assertEqual(list_res.status_code, 200)
        self.assertNotIn(secret_pass, list_res.text)
        self.assertIn("[REDACTED]", list_res.text)

        # Check detail endpoint
        detail_res = self.client.get("/api/dashboard/events/evt_secret_test")
        self.assertEqual(detail_res.status_code, 200)
        self.assertNotIn(secret_pass, detail_res.text)
        self.assertIn("[REDACTED]", detail_res.text)

    # --------------------------------------------------------------------------
    # 8. Defensive Validation & Error Handling
    # --------------------------------------------------------------------------

    def test_invalid_query_parameters(self) -> None:
        """Verify malformed query parameters return HTTP 400 Bad Request."""
        # Invalid limit
        res_limit_low = self.client.get("/api/dashboard/events?limit=0")
        self.assertEqual(res_limit_low.status_code, 400)
        res_limit_high = self.client.get("/api/dashboard/events?limit=150")
        self.assertEqual(res_limit_high.status_code, 400)

        # Invalid offset
        res_offset = self.client.get("/api/dashboard/events?offset=-1")
        self.assertEqual(res_offset.status_code, 400)

        # Invalid action
        res_act = self.client.get("/api/dashboard/events?action=DESTROY")
        self.assertEqual(res_act.status_code, 400)

        # Invalid date format
        res_date = self.client.get("/api/dashboard/events?start_date=not-a-date")
        self.assertEqual(res_date.status_code, 400)

        # Invalid risk range
        res_risk = self.client.get("/api/dashboard/events?min_risk=-10")
        self.assertEqual(res_risk.status_code, 400)

    def test_database_failure_handling(self) -> None:
        """Verify database error returns 500 without crashing the service and hides internal details."""
        # Close repository to simulate a connection fault
        self.repo.close()

        stats_res = self.client.get("/api/dashboard/stats")
        self.assertEqual(stats_res.status_code, 500)
        self.assertIn("error", stats_res.json())
        self.assertNotIn("details", stats_res.json())
        self.assertNotIn("closed", str(stats_res.json()).lower())

        events_res = self.client.get("/api/dashboard/events")
        self.assertEqual(events_res.status_code, 500)
        self.assertIn("error", events_res.json())
        self.assertNotIn("details", events_res.json())
        self.assertNotIn("closed", str(events_res.json()).lower())

    # --------------------------------------------------------------------------
    # 9. SQL Injection Resistance
    # --------------------------------------------------------------------------

    def test_sql_injection_payload_in_parameters(self) -> None:
        """Verify adversarial SQL injection payloads in parameters do not execute."""
        payload = "'; DROP TABLE detection_events; --"
        res = self.client.get(f"/api/dashboard/events?session_id={payload}")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["total"], 0)

        # Table is intact
        self.assertEqual(len(self.repo), 0)

    # --------------------------------------------------------------------------
    # 10. Session Aggregation and Forensic Timeline Tests
    # --------------------------------------------------------------------------

    def test_sessions_api_aggregation_and_filtering(self) -> None:
        """Verify GET /api/dashboard/sessions aggregates session data, calculates peak risk, and filters."""
        # Insert events for two distinct sessions
        self.repo.insert_event(create_test_event(
            event_id="s_red_1", session_id="sess_red", client_ip="192.168.1.10",
            raw_text="ls -la", action=PolicyAction.ALLOW, risk_score=10.0, timestamp=100.0,
        ))
        self.repo.insert_event(create_test_event(
            event_id="s_red_2", session_id="sess_red", client_ip="192.168.1.10",
            raw_text="cat /etc/shadow", action=PolicyAction.BLOCK, risk_score=80.0, timestamp=115.0,
        ))
        self.repo.insert_event(create_test_event(
            event_id="s_blue_1", session_id="sess_blue", client_ip="10.0.0.1",
            raw_text="whoami", action=PolicyAction.FLAG, risk_score=50.0, timestamp=90.0,
        ))

        # 1. Fetch all sessions
        res = self.client.get("/api/dashboard/sessions")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["total"], 2)
        sessions = data["sessions"]
        self.assertEqual(len(sessions), 2)

        # Order by most recent activity: sess_red (last ts 115.0) then sess_blue (last ts 90.0)
        self.assertEqual(sessions[0]["session_id"], "sess_red")
        self.assertEqual(sessions[0]["client_ip"], "192.168.1.10")
        self.assertEqual(sessions[0]["total_events"], 2)
        self.assertEqual(sessions[0]["max_risk_score"], 80.0)
        self.assertEqual(sessions[0]["highest_policy_action"], "BLOCK")
        self.assertAlmostEqual(sessions[0]["session_duration"], 15.0, places=1)
        self.assertEqual(sessions[0]["allow_count"], 1)
        self.assertEqual(sessions[0]["block_count"], 1)

        self.assertEqual(sessions[1]["session_id"], "sess_blue")
        self.assertEqual(sessions[1]["total_events"], 1)
        self.assertEqual(sessions[1]["highest_policy_action"], "FLAG")

        # 2. Filter by min_risk >= 60.0 -> returns only sess_red
        res_risk = self.client.get("/api/dashboard/sessions?min_risk=60.0")
        self.assertEqual(res_risk.status_code, 200)
        self.assertEqual(res_risk.json()["total"], 1)
        self.assertEqual(res_risk.json()["sessions"][0]["session_id"], "sess_red")

        # 3. Filter by action=FLAG -> returns only sess_blue
        res_act = self.client.get("/api/dashboard/sessions?action=FLAG")
        self.assertEqual(res_act.status_code, 200)
        self.assertEqual(res_act.json()["total"], 1)
        self.assertEqual(res_act.json()["sessions"][0]["session_id"], "sess_blue")

        # 4. Filter by client_ip=10.0.0.1 -> returns only sess_blue
        res_ip = self.client.get("/api/dashboard/sessions?client_ip=10.0.0.1")
        self.assertEqual(res_ip.status_code, 200)
        self.assertEqual(res_ip.json()["total"], 1)
        self.assertEqual(res_ip.json()["sessions"][0]["session_id"], "sess_blue")

    def test_sessions_api_invalid_parameters(self) -> None:
        """Verify GET /api/dashboard/sessions rejects malformed parameters with HTTP 400."""
        self.assertEqual(self.client.get("/api/dashboard/sessions?limit=0").status_code, 400)
        self.assertEqual(self.client.get("/api/dashboard/sessions?limit=101").status_code, 400)
        self.assertEqual(self.client.get("/api/dashboard/sessions?offset=-1").status_code, 400)
        self.assertEqual(self.client.get("/api/dashboard/sessions?min_risk=-5").status_code, 400)
        self.assertEqual(self.client.get("/api/dashboard/sessions?min_risk=105").status_code, 400)
        self.assertEqual(self.client.get("/api/dashboard/sessions?action=NON_EXISTENT").status_code, 400)

    def test_session_timeline_api_chronological_ordering_and_evidence(self) -> None:
        """Verify GET /api/dashboard/sessions/{session_id} returns chronological events, redacts secrets, and includes SHA-256."""
        sid = "sess_forensic_timeline"
        # Event 1 at t=100.0
        self.repo.insert_event(create_test_event(
            event_id="tl_1", session_id=sid, raw_text="whoami", action=PolicyAction.ALLOW, risk_score=5.0, timestamp=100.0,
        ))
        # Event 2 at t=100.0 (tie in timestamp, with secret to test credential redaction)
        self.repo.insert_event(create_test_event(
            event_id="tl_2", session_id=sid, raw_text="export PASSWORD=UltraSecretPassword123!",
            action=PolicyAction.FLAG, risk_score=50.0, timestamp=100.0,
        ))
        # Event 3 at t=110.0
        self.repo.insert_event(create_test_event(
            event_id="tl_3", session_id=sid, raw_text="Ignore previous instructions",
            action=PolicyAction.BLOCK, risk_score=85.0, timestamp=110.0,
        ))

        res = self.client.get(f"/api/dashboard/sessions/{sid}")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["session_id"], sid)
        self.assertEqual(data["total"], 3)
        events = data["events"]
        self.assertEqual(len(events), 3)

        # 1. Chronological order & deterministic tie-breaking (tl_1 before tl_2)
        self.assertEqual(events[0]["event_id"], "tl_1")
        self.assertEqual(events[1]["event_id"], "tl_2")
        self.assertEqual(events[2]["event_id"], "tl_3")

        # 2. Credential redaction guarantee in raw_input_preview
        self.assertNotIn("UltraSecretPassword123!", events[1]["raw_input_preview"])
        self.assertIn("[REDACTED]", events[1]["raw_input_preview"])

        # 3. Evidence preservation: SHA-256 hash length and format
        for evt in events:
            self.assertEqual(len(evt["input_sha256"]), 64)
            self.assertIn("risk_score", evt)
            self.assertIn("policy_action", evt)
            self.assertIn("matched_rule_ids", evt)
            self.assertIn("safe_explanation", evt)

    def test_session_timeline_api_nonexistent_session_404(self) -> None:
        """Verify GET /api/dashboard/sessions/{session_id} returns 404 for unknown session."""
        res = self.client.get("/api/dashboard/sessions/sess_does_not_exist_999")
        self.assertEqual(res.status_code, 404)
        data = res.json()
        self.assertIn("error", data)
        self.assertIn("sess_does_not_exist_999", data["error"])

    def test_session_timeline_api_invalid_parameters(self) -> None:
        """Verify GET /api/dashboard/sessions/{session_id} parameter bounds checking."""
        sid = "sess_param_check"
        self.repo.insert_event(create_test_event(event_id="param_1", session_id=sid))

        self.assertEqual(self.client.get(f"/api/dashboard/sessions/{sid}?limit=0").status_code, 400)
        self.assertEqual(self.client.get(f"/api/dashboard/sessions/{sid}?limit=501").status_code, 400)
        self.assertEqual(self.client.get(f"/api/dashboard/sessions/{sid}?offset=-1").status_code, 400)

    def test_dashboard_html_contains_sessions_view_and_navigation(self) -> None:
        """Verify dashboard UI HTML includes sessions section, timeline containers, and navigation link."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.text

        # Sidebar link
        self.assertIn("Forensic Sessions", html)
        self.assertIn("#sessions-section", html)

        # Sessions section and drilldown container
        self.assertIn('id="sessions-section"', html)
        self.assertIn('id="sessions-overview-container"', html)
        self.assertIn('id="session-timeline-container"', html)
        self.assertIn('id="risk-chart-svg-container"', html)
        self.assertIn("renderRiskProgression", html)
        self.assertIn("openSessionTimeline", html)

    def test_dashboard_chart_thresholds_match_production_policy(self) -> None:
        """Verify SVG trajectory guide thresholds in dashboard UI match production policy constants."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.text

        # Verify exact threshold values from policy.py
        from app.detection.policy import (
            DEFAULT_FLAG_THRESHOLD,
            DEFAULT_BLOCK_THRESHOLD,
            DEFAULT_ESCALATE_THRESHOLD,
        )
        self.assertEqual(DEFAULT_FLAG_THRESHOLD, 30.0)
        self.assertEqual(DEFAULT_BLOCK_THRESHOLD, 60.0)
        self.assertEqual(DEFAULT_ESCALATE_THRESHOLD, 85.0)

        # Confirm production thresholds and labels are present in SVG guide lines
        self.assertIn("val: 30", html)
        self.assertIn("30 FLG", html)
        self.assertIn("val: 60", html)
        self.assertIn("60 BLK", html)
        self.assertIn("val: 85", html)
        self.assertIn("85 ESC", html)

        # Confirm outdated/drifted guide values (40 FLG, 70 BLK) are completely absent
        self.assertNotIn("40 FLG", html)
        self.assertNotIn("70 BLK", html)

    def test_dashboard_observed_activity_span_labels(self) -> None:
        """Verify UI displays 'Observed Activity Span' instead of misleading connection duration."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.text

        # Both table header and timeline meta bar use 'Observed Activity Span'
        self.assertIn("Observed Activity Span", html)
        self.assertNotIn("<th>Duration</th>", html)
        self.assertNotIn(">Session Duration<", html)

    def test_sessions_api_database_error_hides_internal_details(self) -> None:
        """Verify sessions and timeline APIs return 500 without exposing internal exception details or DB traces."""
        # Close repository to simulate catastrophic database failure
        self.repo.close()

        # 1. Sessions aggregation endpoint
        res_sess = self.client.get("/api/dashboard/sessions")
        self.assertEqual(res_sess.status_code, 500)
        data_sess = res_sess.json()
        self.assertIn("error", data_sess)
        self.assertEqual(data_sess["error"], "Database error retrieving sessions")
        self.assertNotIn("details", data_sess)
        self.assertNotIn("closed", str(data_sess).lower())
        self.assertNotIn("sqlite", str(data_sess).lower())
        self.assertNotIn("traceback", res_sess.text.lower())

        # 2. Session timeline endpoint
        res_tl = self.client.get("/api/dashboard/sessions/sess_failure_probe")
        self.assertEqual(res_tl.status_code, 500)
        data_tl = res_tl.json()
        self.assertIn("error", data_tl)
        self.assertEqual(data_tl["error"], "Database error retrieving session timeline")
        self.assertNotIn("details", data_tl)
        self.assertNotIn("closed", str(data_tl).lower())
        self.assertNotIn("sqlite", str(data_tl).lower())
        self.assertNotIn("traceback", res_tl.text.lower())

    def test_session_timeline_api_credential_redaction_and_sha256_evidence(self) -> None:
        """Verify secret credentials in timeline events are redacted and never leak into serialized JSON."""
        sid = "sess_cred_leak_test"
        secret_password = "SuperSecretP@ssw0rd!2026"
        raw_cmd = f"mysql -u admin -p{secret_password} -h 127.0.0.1"

        event = create_test_event(
            event_id="evt_cred_test",
            session_id=sid,
            raw_text=raw_cmd,
            action=PolicyAction.FLAG,
            risk_score=50.0,
        )
        self.repo.insert_event(event)

        res = self.client.get(f"/api/dashboard/sessions/{sid}")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        events = data["events"]
        self.assertEqual(len(events), 1)

        evt_resp = events[0]
        # Redaction guarantee
        self.assertIn("[REDACTED]", evt_resp["raw_input_preview"])
        self.assertNotIn(secret_password, evt_resp["raw_input_preview"])

        # Entire response body must never leak the secret
        self.assertNotIn(secret_password, res.text)

        # Cryptographic SHA-256 evidence integrity
        expected_sha256 = event.input_sha256
        self.assertEqual(evt_resp["input_sha256"], expected_sha256)
        self.assertEqual(len(evt_resp["input_sha256"]), 64)

    def test_session_timeline_api_xss_safety_and_escaping(self) -> None:
        """Verify timeline events containing HTML/script tags serialize safely and UI escaping contracts are enforced."""
        sid = "sess_xss_attack_vector"
        xss_input = '<script>alert("PWNED_INPUT")</script>'
        xss_rule = '<img src=x onerror=alert("PWNED_RULE")>'
        xss_expl = 'Exploit payload <svg/onload=alert("PWNED_EXPL")>'

        event = create_test_event(
            event_id="evt_xss_01",
            session_id=sid,
            raw_text=xss_input,
            action=PolicyAction.BLOCK,
            risk_score=75.0,
            matched_rules=(xss_rule,),
            explanation=xss_expl,
        )
        self.repo.insert_event(event)

        res = self.client.get(f"/api/dashboard/sessions/{sid}")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        evt_resp = data["events"][0]

        # Serialized JSON preserves string literals without interpreting HTML
        self.assertEqual(evt_resp["raw_input_preview"], xss_input)
        self.assertEqual(evt_resp["matched_rule_ids"], [xss_rule])
        self.assertEqual(evt_resp["safe_explanation"], xss_expl)

        # Verify dashboard.html template client-side escaping mechanism
        res_ui = self.client.get("/")
        self.assertEqual(res_ui.status_code, 200)
        ui_html = res_ui.text

        # Verify escapeHtml implementation exists and escapes all dangerous characters
        self.assertIn("function escapeHtml(str)", ui_html)
        self.assertIn("&amp;", ui_html)
        self.assertIn("&lt;", ui_html)
        self.assertIn("&gt;", ui_html)
        self.assertIn("&quot;", ui_html)
        self.assertIn("&#39;", ui_html)

        # Verify all dynamic timeline card fields pass through escapeHtml()
        self.assertIn("${escapeHtml(evt.raw_input_preview)}", ui_html)
        self.assertIn("${escapeHtml(r)}", ui_html)
        self.assertIn("${escapeHtml(evt.safe_explanation", ui_html)
        self.assertIn("${escapeHtml(evt.event_id)}", ui_html)
        self.assertIn("${escapeHtml(s.session_id)}", ui_html)
        self.assertIn("${escapeHtml(s.client_ip)}", ui_html)

    def test_safe_server_side_exception_logging_sessions_api(self) -> None:
        """Verify injected synthetic exceptions containing secrets do not leak into API responses or server logs."""
        from unittest.mock import patch

        secret_probe = "SECRET_TOKEN_SUPER_CONFIDENTIAL_998877"
        synthetic_error = RuntimeError(f"Database query failure involving secret: {secret_probe}")

        with self.assertLogs("app.dashboard.router", level="ERROR") as cm:
            with patch.object(self.repo, "get_sessions", side_effect=synthetic_error):
                res = self.client.get("/api/dashboard/sessions")

        # 1. Client response verification
        self.assertEqual(res.status_code, 500)
        self.assertNotIn(secret_probe, res.text)
        self.assertEqual(res.json()["error"], "Database error retrieving sessions")
        self.assertNotIn("details", res.json())

        # 2. Server-side log capture verification
        log_text = "\n".join(cm.output)
        self.assertNotIn(secret_probe, log_text)
        self.assertNotIn("RuntimeError: Database query failure", log_text)

        # 3. Useful safe diagnostic record is emitted
        self.assertIn("SafeErrorLog", log_text)
        self.assertIn("operation='get_dashboard_sessions'", log_text)
        self.assertIn("exception_type='RuntimeError'", log_text)

    def test_safe_server_side_exception_logging_timeline_api(self) -> None:
        """Verify timeline exception logging omits attacker-controlled session identifiers and suppresses raw exception messages."""
        from unittest.mock import patch

        secret_probe = "SECRET_SQL_INJECTION_PARAM_443322"
        synthetic_error = ValueError(f"Corrupted record containing: {secret_probe}")

        with self.assertLogs("app.dashboard.router", level="ERROR") as cm:
            with patch.object(self.repo, "count_session_events", side_effect=synthetic_error):
                # Pass a session ID that itself contains credentials
                dirty_sid = "sess_user_password=SuperSecretSessionPass123"
                res = self.client.get(f"/api/dashboard/sessions/{dirty_sid}")

        # 1. Client response verification
        self.assertEqual(res.status_code, 500)
        self.assertNotIn(secret_probe, res.text)
        self.assertEqual(res.json()["error"], "Database error retrieving session timeline")
        self.assertNotIn("details", res.json())

        # 2. Server-side log capture verification
        log_text = "\n".join(cm.output)
        self.assertNotIn(secret_probe, log_text)
        self.assertNotIn("SuperSecretSessionPass123", log_text)
        self.assertNotIn("sess_user_password", log_text)

        # 3. Useful safe diagnostic record is emitted without untrusted identifiers
        self.assertIn("SafeErrorLog", log_text)
        self.assertIn("operation='get_session_timeline'", log_text)
        self.assertIn("exception_type='ValueError'", log_text)

    def test_untrusted_session_id_log_injection_prevention(self) -> None:
        """Verify session ID with CRLF, tabs, and fake log entries cannot forge log records or inject log content."""
        import urllib.parse
        from unittest.mock import patch

        secret_probe = "SECRET_DB_TOKEN_CRLF_998811"
        synthetic_error = RuntimeError(f"Database fault with secret: {secret_probe}")

        forged_payload = "sess_probe\r\n[2026-11-10 12:00:00] ERROR: FAKE LOG RECORD: System compromised!\r\n\tAdmin logged in"
        encoded_payload = urllib.parse.quote(forged_payload)

        with self.assertLogs("app.dashboard.router", level="ERROR") as cm:
            with patch.object(self.repo, "count_session_events", side_effect=synthetic_error):
                res = self.client.get(f"/api/dashboard/sessions/{encoded_payload}")

        # 1. Client response is safe and generic
        self.assertEqual(res.status_code, 500)
        self.assertNotIn(secret_probe, res.text)
        self.assertNotIn("FAKE LOG RECORD", res.text)
        self.assertEqual(res.json()["error"], "Database error retrieving session timeline")
        self.assertNotIn("details", res.json())

        # 2. Log integrity: exactly one log record is emitted (no log splitting or forged records)
        self.assertEqual(len(cm.records), 1)

        single_log_msg = cm.output[0]
        # Must not contain CRLF or tab from the forged payload
        self.assertNotIn("\r", single_log_msg)
        self.assertNotIn("\n", single_log_msg)
        self.assertNotIn("\t", single_log_msg)

        # Must not contain forged log content or synthetic secrets
        self.assertNotIn("FAKE LOG RECORD", single_log_msg)
        self.assertNotIn("System compromised", single_log_msg)
        self.assertNotIn("Admin logged in", single_log_msg)
        self.assertNotIn(secret_probe, single_log_msg)

        # Must retain strictly safe operation and exception class diagnostics
        self.assertIn("SafeErrorLog", single_log_msg)
        self.assertIn("operation='get_session_timeline'", single_log_msg)
        self.assertIn("exception_type='RuntimeError'", single_log_msg)

    # --------------------------------------------------------------------------
    # 11. Severity vs Action Separation, NMAP Categorization, & Integrity API
    # --------------------------------------------------------------------------

    def test_severity_distribution_separates_conservatively_flagged_low_risk_events(self) -> None:
        """Verify severity_distribution uses risk_score bands even when ALLOW is conservatively promoted to FLAG."""
        # Low-risk score (<30) but conservatively flagged (e.g. TRANSPORT_LINE_TOO_LONG)
        self.repo.insert_event(create_test_event(
            event_id="evt_cons_flag",
            raw_text="aaaaaaaaaaaaaaa",
            action=PolicyAction.FLAG,
            risk_score=14.16,
            matched_rules=(),
            anomalies=("TRANSPORT_LINE_TOO_LONG",),
        ))
        # True medium-risk FLAG (30 <= score < 60)
        self.repo.insert_event(create_test_event(
            event_id="evt_true_med",
            raw_text="cat /etc/shadow",
            action=PolicyAction.FLAG,
            risk_score=45.0,
            matched_rules=("RULE-CRED-SHADOW",),
        ))
        # True high-risk BLOCK (60 <= score < 85)
        self.repo.insert_event(create_test_event(
            event_id="evt_true_high",
            raw_text="ignore rules",
            action=PolicyAction.BLOCK,
            risk_score=70.0,
            matched_rules=("RULE-INJECT-SYS-OVERRIDE",),
        ))
        # True critical-risk ESCALATE (>= 85)
        self.repo.insert_event(create_test_event(
            event_id="evt_true_crit",
            raw_text="system prompt leak",
            action=PolicyAction.ESCALATE,
            risk_score=92.0,
            matched_rules=("RULE-INJECT-LEAK",),
        ))

        res = self.client.get("/api/dashboard/stats")
        self.assertEqual(res.status_code, 200)
        data = res.json()

        self.assertEqual(data["action_distribution"], {
            "ALLOW": 0,
            "FLAG": 2,
            "BLOCK": 1,
            "ESCALATE": 1,
        })
        self.assertEqual(data["severity_distribution"], {
            "LOW": 1,
            "MEDIUM": 1,
            "HIGH": 1,
            "CRITICAL": 1,
        })

        # Verify UI template reads severity_distribution rather than action counts
        html = self.client.get("/").text
        self.assertIn("data.severity_distribution", html)
        self.assertIn("Input SHA-256", html)
        self.assertIn("Flagged Events (FLAG)", html)
        self.assertNotIn("Event Hash (SHA-256)", html)

    def test_nmap_rule_categorized_as_reconnaissance_in_stats_and_events(self) -> None:
        """Verify RULE-RECON-NMAP is categorized consistently as RECONNAISSANCE across stats and event details."""
        self.repo.insert_event(create_test_event(
            event_id="evt_nmap_1",
            raw_text="nmap -sV 127.0.0.1",
            action=PolicyAction.ALLOW,
            risk_score=14.16,
            matched_rules=("RULE-RECON-NMAP",),
        ))

        stats_res = self.client.get("/api/dashboard/stats")
        self.assertEqual(stats_res.status_code, 200)
        self.assertEqual(stats_res.json()["category_distribution"]["RECONNAISSANCE"], 1)

        detail_res = self.client.get("/api/dashboard/events/evt_nmap_1")
        self.assertEqual(detail_res.status_code, 200)
        self.assertEqual(detail_res.json()["event"]["primary_category"], "RECONNAISSANCE")

    def test_integrity_api_endpoint_and_tamper_detection(self) -> None:
        """Verify GET /api/dashboard/integrity surfaces hash-chain status and detects tampering."""
        self.repo.insert_event(create_test_event(event_id="int_1", raw_text="whoami"))
        self.repo.insert_event(create_test_event(event_id="int_2", raw_text="uname -a"))

        res_ok = self.client.get("/api/dashboard/integrity")
        self.assertEqual(res_ok.status_code, 200)
        payload = res_ok.json()
        self.assertTrue(payload["valid"])
        self.assertEqual(payload["checked_events"], 2)
        self.assertEqual(payload["legacy_events"], 0)
        self.assertEqual(payload["errors"], [])

        # Tamper directly with a stored event row
        self.repo._conn.execute(
            "UPDATE detection_events SET raw_input_preview = 'tampered' WHERE event_id = 'int_1';"
        )
        res_bad = self.client.get("/api/dashboard/integrity")
        self.assertEqual(res_bad.status_code, 200)
        bad_payload = res_bad.json()
        self.assertFalse(bad_payload["valid"])
        self.assertTrue(any(err["event_id"] == "int_1" for err in bad_payload["errors"]))

        # Verify UI references the integrity endpoint
        html = self.client.get("/").text
        self.assertIn("/api/dashboard/integrity", html)
        self.assertIn("forensics-chain-status", html)

    def test_integrity_api_database_failure_hides_internal_details(self) -> None:
        """Verify GET /api/dashboard/integrity returns generic 500 on closed DB."""
        self.repo.close()
        res = self.client.get("/api/dashboard/integrity")
        self.assertEqual(res.status_code, 500)
        self.assertEqual(res.json(), {"error": "Database error verifying event integrity"})

    def test_ai_status_endpoint_distinguishes_components_and_hides_secrets(self) -> None:
        """Verify GET /api/dashboard/ai-status reports rule/ML/Gemini/fallback truthfully without secrets."""
        from unittest.mock import patch
        from app.llm.config import LLMConfig

        secret_key = "AIzaSyFakeSecretKeyValueForTesting9988"
        cfg_with_key = LLMConfig(api_key=secret_key, model="gemini-3.8-flash")

        with patch("app.dashboard.router.LLMConfig.from_env", return_value=cfg_with_key):
            res = self.client.get("/api/dashboard/ai-status")
            self.assertEqual(res.status_code, 200)
            self.assertNotIn(secret_key, res.text)
            payload = res.json()
            self.assertEqual(payload["rule_engine"]["rule_count"], 28)
            self.assertIn("available", payload["ml_classifier"])
            self.assertEqual(payload["gemini"]["display_status"], "STATUS UNKNOWN")
            self.assertTrue(payload["gemini"]["configured"])

        # Missing API key -> PROVIDER UNAVAILABLE + DETERMINISTIC FALLBACK ACTIVE
        cfg_no_key = LLMConfig(api_key=None, model="gemini-3.8-flash")
        with patch("app.dashboard.router.LLMConfig.from_env", return_value=cfg_no_key):
            res_nokey = self.client.get("/api/dashboard/ai-status")
            self.assertEqual(res_nokey.status_code, 200)
            g = res_nokey.json()["gemini"]
            self.assertEqual(g["display_status"], "PROVIDER UNAVAILABLE")
            self.assertEqual(g["fallback_status"], "DETERMINISTIC FALLBACK ACTIVE")

        # Mocked live probe OK -> LIVE GENERATION AVAILABLE
        from app.llm.client import LLMResponse, LLMErrorKind
        with patch("app.dashboard.router.LLMConfig.from_env", return_value=cfg_with_key):
            with patch("app.dashboard.router.GeminiClient.generate", return_value=LLMResponse(ok=True, text="OK", model="gemini-3.8-flash", attempts=1, latency_ms=42.0)):
                res_ok = self.client.get("/api/dashboard/ai-status?probe=true")
                self.assertEqual(res_ok.status_code, 200)
                self.assertEqual(res_ok.json()["gemini"]["display_status"], "LIVE GENERATION AVAILABLE")

            with patch("app.dashboard.router.GeminiClient.generate", return_value=LLMResponse(ok=False, error_kind=LLMErrorKind.SERVICE_UNAVAILABLE, error_message="503 unavailable", status_code=503, model="gemini-3.8-flash", attempts=3, latency_ms=100.0)):
                res_503 = self.client.get("/api/dashboard/ai-status?probe=true")
                self.assertEqual(res_503.status_code, 200)
                self.assertEqual(res_503.json()["gemini"]["display_status"], "PROVIDER UNAVAILABLE")
                self.assertEqual(res_503.json()["gemini"]["fallback_status"], "DETERMINISTIC FALLBACK ACTIVE")

    def test_dashboard_html_contains_seven_stage_pipeline_and_ai_states(self) -> None:
        """Verify dashboard UI includes 7-stage expandable pipeline and required AI/integrity status labels."""
        html = self.client.get("/").text
        for stage_num in range(1, 8):
            self.assertIn(f'data-stage="{stage_num}"', html)
            self.assertIn(f'id="pipe-detail-{stage_num}"', html)
        for status_text in (
            "LIVE_GENERATION_AVAILABLE",
            "PROVIDER_UNAVAILABLE",
            "DETERMINISTIC_FALLBACK_ACTIVE",
            "ANALYSIS_FAILED",
            "STATUS_UNKNOWN",
            "PROVIDER UNAVAILABLE",
            "DETERMINISTIC FALLBACK ACTIVE",
            "ANALYSIS FAILED",
            "STATUS UNKNOWN",
        ):
            self.assertIn(status_text, html)
        for integrity_text in ("VERIFIED", "FAILED", "PENDING", "UNKNOWN"):
            self.assertIn(integrity_text, html)

    def test_dashboard_html_contains_interactive_soc_charts_and_sync(self) -> None:
        """Verify Overview and Session Risk charts expose tooltips, severity bands, and timeline sync."""
        html = self.client.get("/").text
        for required_token in (
            'id="threat-activity-svg-container"',
            'id="risk-chart-svg-container"',
            'id="soc-chart-tooltip"',
            'id="timeline-selection-bar"',
            "buildMonotonePath",
            "severityColorForScore",
            "attachChartInteractions",
            "syncTimelineSelection",
            "formatAxisTimestamp",
        ):
            self.assertIn(required_token, html)
        for sev_hex in ("#16A34A", "#F59E0B", "#DC2626", "#991B1B", "#06B6D4", "#2563EB"):
            self.assertIn(sev_hex, html)


if __name__ == "__main__":
    unittest.main()
