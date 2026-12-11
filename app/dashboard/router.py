"""
FastAPI routing endpoints for the DECEPTRA Cybersecurity Monitoring Dashboard.

Exposes:
- GET / and GET /dashboard: Serves the dark-themed cybersecurity dashboard UI.
- GET /api/dashboard/stats: Returns aggregated KPI metrics and taxonomy distributions.
- GET /api/dashboard/events: Returns paginated detection event logs with filters.
- GET /api/dashboard/events/{event_id}: Returns forensic details for a specific event.
- GET /api/dashboard/sessions: Returns aggregated SSH session summaries.
- GET /api/dashboard/sessions/{session_id}: Returns chronological forensic timeline for a session.
- GET /api/dashboard/integrity: Returns SQLite SHA-256 hash-chain integrity verification status.

Guarantees:
- Read-only endpoints.
- Parameterized SQLite queries with strict bounds checking.
- Defense-in-depth credential redaction on all payloads.
- Graceful handling of database errors without crashing the service.
"""

from __future__ import annotations

import asyncio
import datetime
import logging
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse

from app.detection.classifier.model import OfflineLogisticRegressionClassifier
from app.detection.contracts import PolicyAction, redact_credentials
from app.detection.rules.definitions import ALL_RULES
from app.honeypot.server import HoneypotServer, ServerState
from app.llm.client import GeminiClient, LLMErrorKind
from app.llm.config import LLMConfig
from app.storage.repository import SQLiteEventRepository, get_default_repository

logger = logging.getLogger(__name__)

dashboard_router = APIRouter(tags=["Monitoring Dashboard"])

# Cache the dashboard HTML template in memory, invalidating automatically if modified on disk
_TEMPLATE_PATH = Path(__file__).parent / "templates" / "dashboard.html"
_CACHED_HTML: Optional[str] = None
_CACHED_MTIME_NS: Optional[int] = None


def get_dashboard_html() -> str:
    """Read dashboard HTML template from disk or memory cache."""
    global _CACHED_HTML, _CACHED_MTIME_NS
    if not _TEMPLATE_PATH.exists():
        raise FileNotFoundError(f"Dashboard template not found at {_TEMPLATE_PATH}")
    mtime_ns = _TEMPLATE_PATH.stat().st_mtime_ns
    if _CACHED_HTML is None or _CACHED_MTIME_NS != mtime_ns:
        _CACHED_HTML = _TEMPLATE_PATH.read_text(encoding="utf-8")
        _CACHED_MTIME_NS = mtime_ns
    return _CACHED_HTML


def get_repository(request: Request) -> SQLiteEventRepository:
    """Retrieve SQLite repository instance from app.state or fallback to default."""
    repo = getattr(request.app.state, "repository", None)
    if repo is not None and isinstance(repo, SQLiteEventRepository):
        return repo
    return get_default_repository()


def _log_safe_exception(operation: str, exc: Exception) -> None:
    """
    Log safe diagnostic telemetry without exposing raw exception text, SQL queries,
    system paths, or attacker-controlled content.

    Captures strictly:
    - Fixed operation/endpoint name.
    - Exception class name.
    """
    exc_type = type(exc).__name__
    logger.error(
        "SafeErrorLog: operation='%s' exception_type='%s'",
        operation,
        exc_type,
    )


# --------------------------------------------------------------------------
# UI Endpoints
# --------------------------------------------------------------------------

@dashboard_router.get("/", response_class=HTMLResponse, summary="Threat Monitoring Dashboard")
@dashboard_router.get("/dashboard", response_class=HTMLResponse, summary="Threat Monitoring Dashboard")
async def get_dashboard() -> HTMLResponse:
    """Render the responsive dark-themed DECEPTRA cybersecurity monitoring dashboard."""
    try:
        content = get_dashboard_html()
        return HTMLResponse(
            content=content,
            status_code=200,
            headers={"Cache-Control": "no-store, max-age=0"},
        )
    except Exception as exc:
        _log_safe_exception("render_dashboard_template", exc)
        return HTMLResponse(
            content="<h1>500 Internal Server Error</h1><p>Failed to load monitoring dashboard template.</p>",
            status_code=500,
        )


# --------------------------------------------------------------------------
# Dashboard Telemetry & Stats API
# --------------------------------------------------------------------------

@dashboard_router.get("/api/dashboard/stats", summary="Aggregated Security Metrics")
async def get_dashboard_stats(request: Request) -> JSONResponse:
    """
    Return aggregated threat telemetry computed directly from SQLite detection events.

    Returns actual database truth without fabricating attacks, metrics, or distributions.
    """
    repo = get_repository(request)
    try:
        stats = repo.get_stats()
        total_events = int(stats.get("total_events", 0))
        critical_count = repo.count_events(min_risk_score=85.0)
        ge_60_count = repo.count_events(min_risk_score=60.0)
        ge_30_count = repo.count_events(min_risk_score=30.0)
        stats["severity_distribution"] = {
            "LOW": max(0, total_events - ge_30_count),
            "MEDIUM": max(0, ge_30_count - ge_60_count),
            "HIGH": max(0, ge_60_count - critical_count),
            "CRITICAL": critical_count,
        }
    except Exception as exc:
        _log_safe_exception("get_dashboard_stats", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Database error retrieving statistics"},
        )

    # Attach live honeypot server operational state
    server: Optional[HoneypotServer] = getattr(request.app.state, "honeypot_server", None)
    honeypot_info = {
        "running": server.is_running if server else False,
        "state": (
            server.state.value if isinstance(getattr(server, "state", None), ServerState)
            else str(getattr(server, "state", "UNKNOWN"))
        ) if server else "STOPPED",
        "port": server.bound_port if server else None,
        "active_sessions": server.active_sessions if server else 0,
        "active_workers": server.active_workers if server else 0,
    }
    stats["honeypot_status"] = honeypot_info

    return JSONResponse(content=stats, status_code=200)


# --------------------------------------------------------------------------
# Event Listing & Pagination API
# --------------------------------------------------------------------------

def parse_date_param(val: Optional[str]) -> Optional[float]:
    """Parse an ISO date string or numeric timestamp into epoch seconds."""
    if not val or not val.strip():
        return None
    cleaned = val.strip()

    # Try numeric timestamp
    try:
        return float(cleaned)
    except ValueError:
        pass

    # Try ISO date / datetime
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.datetime.strptime(cleaned, fmt)
            return dt.timestamp()
        except ValueError:
            continue

    raise ValueError(f"Unable to parse date string: {cleaned!r}. Expected YYYY-MM-DD or ISO timestamp.")


@dashboard_router.get("/api/dashboard/events", summary="List Detection Events")
async def get_dashboard_events(
    request: Request,
    limit: int = Query(default=25, description="Number of events to retrieve (1 to 100)"),
    offset: int = Query(default=0, description="Offset for pagination (>= 0)"),
    action: Optional[str] = Query(default=None, description="Filter by action: ALLOW, FLAG, BLOCK, ESCALATE"),
    session_id: Optional[str] = Query(default=None, description="Filter by SSH session ID"),
    client_ip: Optional[str] = Query(default=None, description="Filter by client IP"),
    start_date: Optional[str] = Query(default=None, description="Filter start date (YYYY-MM-DD or timestamp)"),
    end_date: Optional[str] = Query(default=None, description="Filter end date (YYYY-MM-DD or timestamp)"),
    min_risk: Optional[float] = Query(default=None, description="Minimum risk score (0.0 to 100.0)"),
    max_risk: Optional[float] = Query(default=None, description="Maximum risk score (0.0 to 100.0)"),
) -> JSONResponse:
    """
    Retrieve paginated detection event logs supporting filtering by action, session, date, and risk.
    """
    # Parameter validation
    if limit < 1 or limit > 100:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"limit must be between 1 and 100, got {limit}"},
        )
    if offset < 0:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"offset must be non-negative, got {offset}"},
        )

    act_enum: Optional[PolicyAction] = None
    if action is not None and action.strip():
        action_clean = action.strip().upper()
        try:
            act_enum = PolicyAction(action_clean)
        except ValueError:
            valid_actions = [a.value for a in PolicyAction]
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": f"Invalid action: {action!r}. Must be one of {valid_actions}"},
            )

    start_ts: Optional[float] = None
    end_ts: Optional[float] = None
    try:
        if start_date:
            start_ts = parse_date_param(start_date)
        if end_date:
            end_ts = parse_date_param(end_date)
            # If date string was provided without time, extend to end of day
            if end_date.strip().count("-") == 2 and "T" not in end_date and ":" not in end_date:
                end_ts += 86399.999
    except ValueError as val_err:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": str(val_err)},
        )

    if min_risk is not None and not (0.0 <= min_risk <= 100.0):
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"min_risk must be between 0.0 and 100.0, got {min_risk}"},
        )
    if max_risk is not None and not (0.0 <= max_risk <= 100.0):
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"max_risk must be between 0.0 and 100.0, got {max_risk}"},
        )

    repo = get_repository(request)
    try:
        events = repo.find_events(
            session_id=session_id.strip() if session_id else None,
            action=act_enum,
            client_ip=client_ip.strip() if client_ip else None,
            start_time=start_ts,
            end_time=end_ts,
            min_risk_score=min_risk,
            max_risk_score=max_risk,
            limit=limit,
            offset=offset,
            order_by="timestamp",
            descending=True,
        )
        total = repo.count_events(
            session_id=session_id.strip() if session_id else None,
            action=act_enum,
            client_ip=client_ip.strip() if client_ip else None,
            start_time=start_ts,
            end_time=end_ts,
            min_risk_score=min_risk,
            max_risk_score=max_risk,
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "total": total,
                "limit": limit,
                "offset": offset,
                "events": [e.to_dict() for e in events],
            },
        )
    except Exception as exc:
        _log_safe_exception("query_detection_events", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Database error querying events"},
        )


# --------------------------------------------------------------------------
# Event Detail API
# --------------------------------------------------------------------------

@dashboard_router.get("/api/dashboard/events/{event_id}", summary="Get Event Forensic Details")
async def get_dashboard_event_detail(event_id: str, request: Request) -> JSONResponse:
    """Retrieve full forensic evidence and explainability details for a single detection event."""
    if not event_id or not event_id.strip():
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": "event_id parameter must be a non-empty string"},
        )

    repo = get_repository(request)
    try:
        event = repo.get_by_event_id(event_id.strip())
        if event is None:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": f"Event '{event_id}' not found"},
            )
        return JSONResponse(status_code=status.HTTP_200_OK, content={"event": event.to_dict()})
    except Exception as exc:
        _log_safe_exception("get_event_detail", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Database error retrieving event"},
        )


# --------------------------------------------------------------------------
# Session Aggregation & Forensic Timeline APIs
# --------------------------------------------------------------------------

@dashboard_router.get("/api/dashboard/sessions", summary="List Aggregated Sessions")
async def get_dashboard_sessions(
    request: Request,
    limit: int = Query(default=25, description="Number of sessions to retrieve (1 to 100)"),
    offset: int = Query(default=0, description="Offset for pagination (>= 0)"),
    client_ip: Optional[str] = Query(default=None, description="Filter by client IP"),
    min_risk: Optional[float] = Query(default=None, description="Filter by minimum peak risk score (0.0 to 100.0)"),
    action: Optional[str] = Query(default=None, description="Filter by highest action: ALLOW, FLAG, BLOCK, ESCALATE"),
) -> JSONResponse:
    """
    Retrieve aggregated session summaries grouped by SSH session ID.
    Provides session duration, command counts, peak risk, and action distributions.
    """
    if limit < 1 or limit > 100:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"limit must be between 1 and 100, got {limit}"},
        )
    if offset < 0:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"offset must be non-negative, got {offset}"},
        )
    if min_risk is not None and not (0.0 <= min_risk <= 100.0):
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"min_risk must be between 0.0 and 100.0, got {min_risk}"},
        )

    act_enum: Optional[PolicyAction] = None
    if action is not None and action.strip():
        action_clean = action.strip().upper()
        try:
            act_enum = PolicyAction(action_clean)
        except ValueError:
            valid_actions = [a.value for a in PolicyAction]
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": f"Invalid action: {action!r}. Must be one of {valid_actions}"},
            )

    repo = get_repository(request)
    try:
        sessions = repo.get_sessions(
            limit=limit,
            offset=offset,
            client_ip=client_ip.strip() if client_ip else None,
            min_risk=min_risk,
            action=act_enum,
        )
        total = repo.count_sessions(
            client_ip=client_ip.strip() if client_ip else None,
            min_risk=min_risk,
            action=act_enum,
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "total": total,
                "limit": limit,
                "offset": offset,
                "sessions": list(sessions),
            },
        )
    except Exception as exc:
        _log_safe_exception("get_dashboard_sessions", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Database error retrieving sessions"},
        )


@dashboard_router.get("/api/dashboard/sessions/{session_id}", summary="Get Session Forensic Timeline")
async def get_dashboard_session_timeline(
    session_id: str,
    request: Request,
    limit: int = Query(default=100, description="Number of events to retrieve (1 to 500)"),
    offset: int = Query(default=0, description="Offset for pagination (>= 0)"),
) -> JSONResponse:
    """
    Retrieve chronological forensic activity timeline for a specific SSH session.
    Orders events strictly chronologically with deterministic tie-breaking.
    """
    if not session_id or not session_id.strip():
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": "session_id parameter must be a non-empty string"},
        )
    if limit < 1 or limit > 500:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"limit must be between 1 and 500, got {limit}"},
        )
    if offset < 0:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"offset must be non-negative, got {offset}"},
        )

    clean_session_id = session_id.strip()
    repo = get_repository(request)
    try:
        total = repo.count_session_events(clean_session_id)
        if total == 0:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": f"Session '{clean_session_id}' not found"},
            )

        events = repo.get_session_timeline(clean_session_id, limit=limit, offset=offset)
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "session_id": clean_session_id,
                "total": total,
                "limit": limit,
                "offset": offset,
                "events": [e.to_dict() for e in events],
            },
        )
    except Exception as exc:
        _log_safe_exception("get_session_timeline", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Database error retrieving session timeline"},
        )


# --------------------------------------------------------------------------
# Cryptographic Hash-Chain Integrity API
# --------------------------------------------------------------------------

@dashboard_router.get("/api/dashboard/integrity", summary="Verify Event Hash-Chain Integrity")
async def get_dashboard_integrity(request: Request) -> JSONResponse:
    """Verify SQLite SHA-256 event hashes and insertion-order hash-chain linkage."""
    repo = get_repository(request)
    try:
        result = repo.verify_integrity()
        return JSONResponse(status_code=status.HTTP_200_OK, content=result)
    except Exception as exc:
        _log_safe_exception("verify_event_integrity", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Database error verifying event integrity"},
        )


# --------------------------------------------------------------------------
# AI / ML / Gemini Provider Status API (Read-Only, Secret-Safe)
# --------------------------------------------------------------------------

_AI_STATUS_LOCK = threading.Lock()
_CACHED_ML_INFO: Optional[Dict[str, Any]] = None
_CACHED_GEMINI_PROBE: Optional[Dict[str, Any]] = None


def _get_ml_classifier_status() -> Dict[str, Any]:
    """Return cached offline ML classifier availability and artifact metadata."""
    global _CACHED_ML_INFO
    with _AI_STATUS_LOCK:
        if _CACHED_ML_INFO is not None:
            return dict(_CACHED_ML_INFO)

    try:
        clf = OfflineLogisticRegressionClassifier()
        info = {
            "available": bool(clf.is_available),
            "model_id": str(getattr(clf, "model_id", "deceptra-tfidf-lr")),
            "model_version": str(getattr(clf, "model_version", "1.0.0")),
            "engine_type": "Offline TF-IDF + Logistic Regression",
        }
    except Exception:
        info = {
            "available": False,
            "model_id": "deceptra-tfidf-lr",
            "model_version": "unavailable",
            "engine_type": "Offline TF-IDF + Logistic Regression",
        }

    with _AI_STATUS_LOCK:
        _CACHED_ML_INFO = info
        return dict(info)


def _run_gemini_probe(llm_config: LLMConfig) -> Dict[str, Any]:
    """Execute a bounded minimal connectivity check against the Gemini Interactions API."""
    client = GeminiClient(config=llm_config)
    result = client.generate(
        prompt="Reply with OK",
        system_instruction="Reply with OK.",
    )
    checked_at = time.time()

    if result.ok and result.text.strip():
        return {
            "configured": True,
            "model": llm_config.model,
            "status_key": "LIVE_GENERATION_AVAILABLE",
            "display_status": "LIVE GENERATION AVAILABLE",
            "fallback_status": "DETERMINISTIC FALLBACK STANDBY",
            "http_status": 200,
            "error_kind": None,
            "attempts": int(result.attempts),
            "latency_ms": round(float(result.latency_ms), 1),
            "last_checked_at": checked_at,
            "safe_reason": (
                f"Gemini Interactions API responded in {result.latency_ms:.0f} ms "
                f"({result.attempts} attempt(s))."
            ),
        }

    err_kind = result.error_kind.value if result.error_kind else "unknown"
    raw_msg = llm_config.redact_secret(result.error_message or "")
    safe_msg = redact_credentials(raw_msg)[:220]

    if result.error_kind in (
        LLMErrorKind.SERVICE_UNAVAILABLE,
        LLMErrorKind.RATE_LIMITED,
        LLMErrorKind.TIMEOUT,
        LLMErrorKind.MISSING_API_KEY,
    ):
        status_key = "PROVIDER_UNAVAILABLE"
        display_status = "PROVIDER UNAVAILABLE"
    else:
        status_key = "ANALYSIS_FAILED"
        display_status = "ANALYSIS FAILED"

    http_note = f" (HTTP {result.status_code})" if result.status_code else ""
    fallback_note = safe_msg or f"Gemini {err_kind}{http_note}; deterministic ShellEmulator fallback active."

    return {
        "configured": llm_config.has_api_key,
        "model": llm_config.model,
        "status_key": status_key,
        "display_status": display_status,
        "fallback_status": "DETERMINISTIC FALLBACK ACTIVE",
        "http_status": result.status_code,
        "error_kind": err_kind,
        "attempts": int(result.attempts),
        "latency_ms": round(float(result.latency_ms), 1),
        "last_checked_at": checked_at,
        "safe_reason": fallback_note,
    }


@dashboard_router.get("/api/dashboard/ai-status", summary="AI, ML, Rule Engine & Gemini Provider Status")
async def get_dashboard_ai_status(
    probe: bool = Query(default=False, description="Run bounded live Gemini connectivity check"),
) -> JSONResponse:
    """
    Report truthful status of DECEPTRA's distinct detection and generation components:
    - Rule-based detection engine (28 deterministic rules)
    - Offline ML classifier (scikit-learn TF-IDF + Logistic Regression)
    - Gemini LLM provider connectivity (never exposes API keys)
    - Deterministic ShellEmulator fallback status
    """
    try:
        llm_config = LLMConfig.from_env(load_dotenv_file=True)
        ml_info = _get_ml_classifier_status()
        rule_info = {
            "available": True,
            "rule_count": len(ALL_RULES),
            "categories": [
                "PROMPT_INJECTION",
                "LLM_MANIPULATION",
                "CREDENTIAL_ACCESS",
                "RECONNAISSANCE",
                "BENIGN_SHELL",
            ],
        }

        if probe:
            if not llm_config.has_api_key:
                gemini_info = {
                    "configured": False,
                    "model": llm_config.model,
                    "status_key": "PROVIDER_UNAVAILABLE",
                    "display_status": "PROVIDER UNAVAILABLE",
                    "fallback_status": "DETERMINISTIC FALLBACK ACTIVE",
                    "http_status": None,
                    "error_kind": LLMErrorKind.MISSING_API_KEY.value,
                    "attempts": 0,
                    "latency_ms": None,
                    "last_checked_at": time.time(),
                    "safe_reason": "Gemini API key not configured; deterministic ShellEmulator fallback active.",
                }
            else:
                gemini_info = await asyncio.to_thread(_run_gemini_probe, llm_config)
            with _AI_STATUS_LOCK:
                global _CACHED_GEMINI_PROBE
                _CACHED_GEMINI_PROBE = dict(gemini_info)
        else:
            with _AI_STATUS_LOCK:
                cached = dict(_CACHED_GEMINI_PROBE) if _CACHED_GEMINI_PROBE is not None else None
            if (
                cached is not None
                and cached.get("configured") == llm_config.has_api_key
                and cached.get("model") == llm_config.model
            ):
                gemini_info = cached
            elif not llm_config.has_api_key:
                gemini_info = {
                    "configured": False,
                    "model": llm_config.model,
                    "status_key": "PROVIDER_UNAVAILABLE",
                    "display_status": "PROVIDER UNAVAILABLE",
                    "fallback_status": "DETERMINISTIC FALLBACK ACTIVE",
                    "http_status": None,
                    "error_kind": LLMErrorKind.MISSING_API_KEY.value,
                    "attempts": 0,
                    "latency_ms": None,
                    "last_checked_at": None,
                    "safe_reason": "Gemini API key not configured; deterministic ShellEmulator fallback active.",
                }
            else:
                gemini_info = {
                    "configured": True,
                    "model": llm_config.model,
                    "status_key": "STATUS_UNKNOWN",
                    "display_status": "STATUS UNKNOWN",
                    "fallback_status": "DETERMINISTIC FALLBACK ACTIVE",
                    "http_status": None,
                    "error_kind": None,
                    "attempts": 0,
                    "latency_ms": None,
                    "last_checked_at": None,
                    "safe_reason": (
                        "API key configured; live endpoint not yet verified. "
                        "Use 'Check Gemini Connectivity' to probe provider availability."
                    ),
                }

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "rule_engine": rule_info,
                "ml_classifier": ml_info,
                "gemini": gemini_info,
                "fallback": {
                    "engine": "ShellEmulator (In-Memory VFS)",
                    "status": gemini_info["fallback_status"],
                    "policy_gating": "FLAG-only adaptive LLM; ALLOW uses ShellEmulator; BLOCK/ESCALATE bypass both.",
                },
            },
        )
    except Exception as exc:
        _log_safe_exception("get_dashboard_ai_status", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Unable to retrieve AI component status"},
        )
