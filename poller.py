from __future__ import annotations

import logging
import signal
import sys
import threading
from dataclasses import asdict
from typing import Any

from alerta_client import AlertaClient
from bridge import ObserviumAlertaBridge, SyncCycleResult
from config import Config
from observium_client import ObserviumClient, ObserviumDBReader
from state import StateStore

logger = logging.getLogger(__name__)


def build_bridge(config: Config) -> ObserviumAlertaBridge:
    observium = ObserviumClient(
        base_url=config.observium_url,
        username=config.observium_user,
        password=config.observium_pass,
        verify_ssl=config.observium_verify_ssl,
        timeout=config.http_timeout_seconds,
        max_retries=config.http_max_retries,
        backoff_factor=config.http_backoff_factor,
        device_cache_ttl_seconds=config.device_location_cache_ttl_seconds,
    )
    alerta = AlertaClient(
        api_url=config.alerta_api_url,
        api_key=config.alerta_api_key,
        timeout=config.http_timeout_seconds,
        max_retries=config.http_max_retries,
        backoff_factor=config.http_backoff_factor,
        preserve_incident_attributes=config.preserve_incident_attributes,
        default_tags=config.alerta_default_tags,
    )
    state_store = StateStore(config.state_file)
    db_reader: ObserviumDBReader | None = None
    if config.observium_db_enabled:
        db_reader = ObserviumDBReader(
            host=config.observium_db_host,
            port=config.observium_db_port,
            user=config.observium_db_user,
            password=config.observium_db_pass,
            database=config.observium_db_name,
        )
    return ObserviumAlertaBridge(
        config=config,
        observium=observium,
        alerta=alerta,
        state_store=state_store,
        db_reader=db_reader,
    )


class PollerRunner:
    """Thread-safe polling loop controller with graceful stop and telemetry."""

    def __init__(self, bridge: ObserviumAlertaBridge, interval_seconds: int) -> None:
        self.bridge = bridge
        self.interval_seconds = interval_seconds
        self._stop_event = threading.Event()
        self._cycle_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stats_lock = threading.Lock()
        self._cycles_total = 0
        self._cycles_failed = 0
        self._last_result: SyncCycleResult | None = None

    def run_once(self) -> SyncCycleResult:
        with self._cycle_lock:
            result = self.bridge.run_cycle()
        with self._stats_lock:
            self._cycles_total += 1
            if not result.success:
                self._cycles_failed += 1
            self._last_result = result
        return result

    def _loop(self) -> None:
        logger.info(
            "Starting Observium -> Alerta poller loop (interval=%ds, observium=%s)",
            self.interval_seconds,
            self.bridge.config.normalized_observium_url(),
        )
        while not self._stop_event.is_set():
            try:
                res = self.run_once()
                logger.info(
                    "Poll cycle complete: ok=%s bootstrap=%s devices=%d down=%d alerts=%d recoveries=%d locations_cleaned=%d heartbeat=%s errors=%d",
                    res.success,
                    res.is_bootstrap,
                    res.devices_checked,
                    res.devices_down,
                    res.alerts_sent,
                    res.recoveries_sent,
                    res.locations_cleaned,
                    res.heartbeat_sent,
                    len(res.errors),
                )
            except Exception:
                logger.exception("Unexpected error during poll cycle; continuing loop.")
                with self._stats_lock:
                    self._cycles_total += 1
                    self._cycles_failed += 1
            self._stop_event.wait(self.interval_seconds)
        logger.info("Poller loop stopped cleanly.")

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="observium-poller", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def snapshot(self) -> dict[str, Any]:
        with self._stats_lock:
            return {
                "running": self.is_running(),
                "interval_seconds": self.interval_seconds,
                "cycles_total": self._cycles_total,
                "cycles_failed": self._cycles_failed,
                "last_result": asdict(self._last_result) if self._last_result else None,
            }


def configure_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
        stream=sys.stdout,
    )


def main() -> int:
    config = Config.from_env()
    configure_logging(config.log_level)

    issues = config.validate_for_runtime()
    if issues:
        for issue in issues:
            logger.error("Config error: %s", issue)
        return 1

    bridge = build_bridge(config)
    runner = PollerRunner(bridge, config.poll_interval_seconds)

    def _handle_signal(signum: int, _frame: Any) -> None:
        logger.info("Received signal %d; shutting down poller.", signum)
        runner.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    runner.start()
    while runner.is_running():
        runner._stop_event.wait(1.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
