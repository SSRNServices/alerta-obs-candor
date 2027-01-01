from __future__ import annotations

import hmac
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status

from alerta_client import AlertaClient, AlertaClientError
from bridge import normalize_webhook_payload
from config import Config
from incidents import IncidentRepository, PostgresIncidentRepository, create_incidents_router
from poller import PollerRunner, build_bridge, configure_logging

logger = logging.getLogger(__name__)


def _verify_secret(
    config: Config,
    x_webhook_secret: str | None,
    authorization: str | None,
) -> None:
    if not config.webhook_secret:
        return
    candidate = (x_webhook_secret or "").strip()
    if not candidate and authorization:
        parts = authorization.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() in {"bearer", "key", "token"}:
            candidate = parts[1].strip()
    if not candidate or not hmac.compare_digest(candidate, config.webhook_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing webhook secret",
        )


def create_app(
    config: Config | None = None,
    *,
    runner: PollerRunner | None = None,
    alerta_client: AlertaClient | None = None,
    incident_repo: IncidentRepository | None = None,
    start_poller: bool | None = None,
) -> FastAPI:
    cfg = config or Config.from_env()
    configure_logging(cfg.log_level)

    runtime_issues = cfg.validate_for_runtime()
    if runtime_issues:
        for issue in runtime_issues:
            logger.warning("Runtime config warning: %s", issue)

    should_start_poller = cfg.enable_poller if start_poller is None else start_poller
    alerta = alerta_client or AlertaClient(
        api_url=cfg.alerta_api_url,
        api_key=cfg.alerta_api_key,
        timeout=cfg.http_timeout_seconds,
        max_retries=cfg.http_max_retries,
        backoff_factor=cfg.http_backoff_factor,
        preserve_incident_attributes=cfg.preserve_incident_attributes,
        default_tags=cfg.alerta_default_tags,
    )
    repo = incident_repo
    if repo is None and cfg.incidents_database_url:
        repo = PostgresIncidentRepository(cfg.incidents_database_url)

    poller_runner = runner
    if poller_runner is None and should_start_poller and not runtime_issues:
        poller_runner = PollerRunner(build_bridge(cfg), cfg.poll_interval_seconds)

    incidents_state = {"ready": False}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if repo is not None:
            try:
                repo.init_schema()
                incidents_state["ready"] = True
            except Exception as exc:
                logger.error("Failed to initialize incident PostgreSQL schema on startup: %s", exc)
        if poller_runner is not None and should_start_poller:
            poller_runner.start()
        yield
        if poller_runner is not None and should_start_poller:
            poller_runner.stop()
        if repo is not None:
            repo.close()

    app = FastAPI(
        title="Observium -> Alerta Sync & Alerting Bridge",
        version="1.1.0",
        lifespan=lifespan,
    )
    app.state.config = cfg
    app.state.poller = poller_runner
    app.state.alerta = alerta
    app.state.incident_repo = repo

    app.include_router(
        create_incidents_router(
            repo,
            alerta,
            auth_required=cfg.incidents_auth_required,
        )
    )

    def require_webhook_auth(
        x_webhook_secret: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> None:
        _verify_secret(cfg, x_webhook_secret, authorization)

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        poller_info = poller_runner.snapshot() if poller_runner else {"running": False}
        return {
            "status": "ok",
            "service": "candor-obs-alerta-bridge",
            "poller_enabled": should_start_poller,
            "poller_running": poller_info.get("running", False),
            "incidents_db_configured": repo is not None,
            "incidents_db_ready": incidents_state["ready"],
            "config_issues": runtime_issues,
        }

    @app.get("/status")
    def get_status() -> dict[str, Any]:
        return {
            "service": "candor-obs-alerta-bridge",
            "observium_url": cfg.normalized_observium_url(),
            "alerta_api_url": cfg.normalized_alerta_api_url(),
            "environment": cfg.alerta_environment,
            "alert_service": cfg.alerta_service,
            "monitor_ports": cfg.monitor_ports,
            "monitor_utilization": cfg.monitor_utilization,
            "monitor_health": cfg.monitor_health,
            "monitor_eventlog": cfg.monitor_eventlog,
            "monitor_alerts": cfg.monitor_alerts,
            "incidents_db_configured": repo is not None,
            "incidents_db_ready": incidents_state["ready"],
            "preserve_incident_attributes": cfg.preserve_incident_attributes,
            "thresholds": {
                "util_warning_pct": cfg.util_warning_pct,
                "util_major_pct": cfg.util_major_pct,
                "util_critical_pct": cfg.util_critical_pct,
                "cpu_warning_pct": cfg.cpu_warning_pct,
                "cpu_critical_pct": cfg.cpu_critical_pct,
                "mem_warning_pct": cfg.mem_warning_pct,
                "mem_critical_pct": cfg.mem_critical_pct,
            },
            "heartbeat_origin": cfg.heartbeat_origin,
            "heartbeat_timeout": cfg.heartbeat_timeout,
            "poller": poller_runner.snapshot() if poller_runner else None,
            "config_issues": runtime_issues,
        }

    @app.post("/webhook/observium", dependencies=[Depends(require_webhook_auth)])
    async def webhook_observium(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid JSON payload: {exc}",
            ) from exc

        if not isinstance(body, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Webhook payload must be a JSON object",
            )

        normalized = normalize_webhook_payload(body, cfg)
        try:
            alerta_resp = alerta.send_alert(normalized)
        except AlertaClientError as exc:
            logger.error("Failed forwarding webhook alert to Alerta: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to forward alert to Alerta: {exc}",
            ) from exc

        return {
            "status": "forwarded",
            "normalized_alert": normalized,
            "alerta_response": alerta_resp,
        }

    @app.post("/sync", dependencies=[Depends(require_webhook_auth)])
    def trigger_sync() -> dict[str, Any]:
        if poller_runner is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Poller is not initialized (check config or ENABLE_POLLER)",
            )
        result = poller_runner.run_once()
        return {
            "success": result.success,
            "is_bootstrap": result.is_bootstrap,
            "devices_checked": result.devices_checked,
            "devices_down": result.devices_down,
            "reboots_detected": result.reboots_detected,
            "ports_checked": result.ports_checked,
            "util_checked": result.util_checked,
            "processors_checked": result.processors_checked,
            "mempools_checked": result.mempools_checked,
            "sensors_checked": result.sensors_checked,
            "eventlog_checked": result.eventlog_checked,
            "alerts_sent": result.alerts_sent,
            "recoveries_sent": result.recoveries_sent,
            "locations_cleaned": result.locations_cleaned,
            "heartbeat_sent": result.heartbeat_sent,
            "errors": result.errors,
            "timestamp": result.timestamp,
        }

    return app


def get_app() -> FastAPI:
    return create_app()