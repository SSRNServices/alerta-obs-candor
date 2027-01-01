from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "y", "on"}:
        return True
    if lowered in {"0", "false", "no", "n", "off"}:
        return False
    raise ValueError(f"Invalid boolean value: {value!r}")


def _parse_int(value: str | None, default: int, minimum: int | None = None) -> int:
    if value is None or value.strip() == "":
        return default
    parsed = int(value.strip())
    if minimum is not None and parsed < minimum:
        raise ValueError(f"Value {parsed} must be >= {minimum}")
    return parsed


def _parse_float(value: str | None, default: float, minimum: float | None = None) -> float:
    if value is None or value.strip() == "":
        return default
    parsed = float(value.strip())
    if minimum is not None and parsed < minimum:
        raise ValueError(f"Value {parsed} must be >= {minimum}")
    return parsed


def _parse_csv(value: str | None, default: list[str]) -> list[str]:
    if value is None or value.strip() == "":
        return list(default)
    items = [item.strip() for item in value.split(",")]
    return [item for item in items if item]


def _compile_regex(value: str | None, name: str) -> re.Pattern[str] | None:
    if value is None or value.strip() == "":
        return None
    try:
        return re.compile(value.strip(), re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"Invalid regex for {name}: {exc}") from exc


def load_dotenv_file(path: str | Path = ".env") -> None:
    """Lightweight .env loader (does not overwrite already-set environment variables)."""
    env_path = Path(path)
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key and key not in os.environ:
            os.environ[key] = val


DEFAULT_CRITICAL_PORT_REGEX = r"(uplink|bgp|peering|olt|core|10g)"
DEFAULT_EVENTLOG_FILTER_REGEX = (
    r"(bgp|ospf|stp|topology|reboot|restart|reload|fan|psu|power|temp|critical|error|fail|auth|config)"
)
DEFAULT_EVENTLOG_IGNORE_REGEX = r"(inventory:|poller:|discovery:|unchanged\.)"


@dataclass(frozen=True)
class Config:
    # Observium API / CE web views
    observium_url: str = "https://obs.ssrnservices.in"
    observium_user: str = "admin"
    observium_pass: str = ""
    observium_verify_ssl: bool = True

    # Optional read-only MariaDB access (for alert_table / eventlog fallback on Observium CE)
    observium_db_enabled: bool = False
    observium_db_host: str = "candor-observium-db"
    observium_db_port: int = 3306
    observium_db_user: str = ""
    observium_db_pass: str = ""
    observium_db_name: str = "observium"
    observium_db_eventlog_lookback_minutes: int = 10

    # Alerta destination
    alerta_api_url: str = "http://alerta-obs-api:8080/api"
    alerta_api_key: str = ""
    alerta_environment: str = "Production"
    alerta_service: list[str] = field(default_factory=lambda: ["Observium"])
    alerta_default_tags: list[str] = field(default_factory=list)
    alerta_alert_timeout: int | None = None

    # Polling & monitoring scope
    poll_interval_seconds: int = 30
    device_location_cache_ttl_seconds: int = 300
    enable_location_cleanup: bool = True
    location_cleanup_interval_seconds: int = 300
    enable_poller: bool = True
    skip_disabled_devices: bool = True
    skip_ignored_devices: bool = False
    send_initial_recovery: bool = False

    # Ports & links
    monitor_ports: bool = True
    ignore_shutdown_ports: bool = True
    port_include_regex: str | None = None
    port_ignore_regex: str | None = None
    critical_port_regex: str | None = DEFAULT_CRITICAL_PORT_REGEX

    # Interface bandwidth utilization thresholds (%)
    monitor_utilization: bool = True
    util_warning_pct: float = 70.0
    util_major_pct: float = 80.0
    util_critical_pct: float = 90.0
    util_hysteresis_pct: float = 5.0

    # Device health: CPU, memory & sensors
    monitor_health: bool = True
    cpu_warning_pct: float = 80.0
    cpu_critical_pct: float = 90.0
    mem_warning_pct: float = 85.0
    mem_critical_pct: float = 90.0
    health_hysteresis_pct: float = 5.0
    sensor_temp_warning_c: float = 65.0
    sensor_temp_critical_c: float = 75.0

    # Observium alert_table & eventlog
    monitor_alerts: bool = False
    monitor_eventlog: bool = False
    eventlog_filter_regex: str | None = DEFAULT_EVENTLOG_FILTER_REGEX
    eventlog_ignore_regex: str | None = DEFAULT_EVENTLOG_IGNORE_REGEX

    # State persistence
    state_file: str = "/data/state.json"

    # Heartbeat
    heartbeat_origin: str = "obs-alerta-bridge"
    heartbeat_timeout: int = 180

    # HTTP resilience
    http_timeout_seconds: float = 15.0
    http_max_retries: int = 3
    http_backoff_factor: float = 1.0

    # Inbound webhook server
    listen_host: str = "0.0.0.0"
    listen_port: int = 8095
    webhook_secret: str = ""

    # Incident management (PostgreSQL-backed inside alerta_obs DB)
    incidents_database_url: str = ""
    incidents_auth_required: bool = True
    preserve_incident_attributes: bool = True

    # Logging
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        if self.poll_interval_seconds < 1:
            raise ValueError("POLL_INTERVAL_SECONDS must be >= 1")
        if self.heartbeat_timeout < 1:
            raise ValueError("HEARTBEAT_TIMEOUT must be >= 1")
        if self.http_max_retries < 0:
            raise ValueError("HTTP_MAX_RETRIES must be >= 0")
        if not self.alerta_service:
            raise ValueError("ALERTA_SERVICE must contain at least one service name")
        if not (0 < self.util_warning_pct <= self.util_major_pct <= self.util_critical_pct <= 100):
            raise ValueError("Utilization thresholds must satisfy 0 < WARNING <= MAJOR <= CRITICAL <= 100")
        if not (0 < self.cpu_warning_pct <= self.cpu_critical_pct <= 100):
            raise ValueError("CPU thresholds must satisfy 0 < WARNING <= CRITICAL <= 100")
        if not (0 < self.mem_warning_pct <= self.mem_critical_pct <= 100):
            raise ValueError("Memory thresholds must satisfy 0 < WARNING <= CRITICAL <= 100")

    @property
    def compiled_port_include(self) -> re.Pattern[str] | None:
        return _compile_regex(self.port_include_regex, "PORT_INCLUDE_REGEX")

    @property
    def compiled_port_ignore(self) -> re.Pattern[str] | None:
        return _compile_regex(self.port_ignore_regex, "PORT_IGNORE_REGEX")

    @property
    def compiled_critical_port(self) -> re.Pattern[str] | None:
        return _compile_regex(self.critical_port_regex, "CRITICAL_PORT_REGEX")

    @property
    def compiled_eventlog_filter(self) -> re.Pattern[str] | None:
        return _compile_regex(self.eventlog_filter_regex, "EVENTLOG_FILTER_REGEX")

    @property
    def compiled_eventlog_ignore(self) -> re.Pattern[str] | None:
        return _compile_regex(self.eventlog_ignore_regex, "EVENTLOG_IGNORE_REGEX")

    def normalized_observium_url(self) -> str:
        return self.observium_url.rstrip("/")

    def normalized_alerta_api_url(self) -> str:
        return self.alerta_api_url.rstrip("/")

    def device_url(self, device_id: str | int) -> str:
        return f"{self.normalized_observium_url()}/device/device={device_id}/"

    def validate_for_runtime(self) -> list[str]:
        """Return a list of missing/invalid required settings for live operation."""
        issues: list[str] = []
        if not self.observium_url:
            issues.append("OBSERVIUM_URL is empty")
        if not self.observium_user:
            issues.append("OBSERVIUM_USER is empty")
        if not self.observium_pass:
            issues.append("OBSERVIUM_PASS is empty")
        if not self.alerta_api_url:
            issues.append("ALERTA_API_URL is empty")
        if not self.alerta_api_key:
            issues.append("ALERTA_API_KEY is empty")
        if self.observium_db_enabled:
            if not self.observium_db_user:
                issues.append("OBSERVIUM_DB_USER is empty while OBSERVIUM_DB_ENABLED=true")
            if not self.observium_db_pass:
                issues.append("OBSERVIUM_DB_PASS is empty while OBSERVIUM_DB_ENABLED=true")
        return issues

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, load_dotenv: bool = True) -> "Config":
        if env is None:
            if load_dotenv:
                load_dotenv_file()
            source: Mapping[str, str] = os.environ
        else:
            source = env

        timeout_raw = source.get("ALERTA_ALERT_TIMEOUT", "").strip()
        alerta_alert_timeout = int(timeout_raw) if timeout_raw else None

        port_include = source.get("PORT_INCLUDE_REGEX", "").strip() or None
        port_ignore = source.get("PORT_IGNORE_REGEX", "").strip() or None
        critical_port = source.get("CRITICAL_PORT_REGEX", DEFAULT_CRITICAL_PORT_REGEX).strip() or None
        eventlog_filter = source.get("EVENTLOG_FILTER_REGEX", DEFAULT_EVENTLOG_FILTER_REGEX).strip() or None
        eventlog_ignore = source.get("EVENTLOG_IGNORE_REGEX", DEFAULT_EVENTLOG_IGNORE_REGEX).strip() or None

        cfg = cls(
            observium_url=source.get("OBSERVIUM_URL", "https://obs.ssrnservices.in").strip().rstrip("/"),
            observium_user=source.get("OBSERVIUM_USER", "admin").strip(),
            observium_pass=source.get("OBSERVIUM_PASS", ""),
            observium_verify_ssl=_parse_bool(source.get("OBSERVIUM_VERIFY_SSL"), True),
            observium_db_enabled=_parse_bool(source.get("OBSERVIUM_DB_ENABLED"), False),
            observium_db_host=source.get("OBSERVIUM_DB_HOST", "candor-observium-db").strip(),
            observium_db_port=_parse_int(source.get("OBSERVIUM_DB_PORT"), 3306, minimum=1),
            observium_db_user=source.get("OBSERVIUM_DB_USER", "").strip(),
            observium_db_pass=source.get("OBSERVIUM_DB_PASS", ""),
            observium_db_name=source.get("OBSERVIUM_DB_NAME", "observium").strip(),
            observium_db_eventlog_lookback_minutes=_parse_int(
                source.get("OBSERVIUM_DB_EVENTLOG_LOOKBACK_MINUTES"), 10, minimum=1
            ),
            alerta_api_url=source.get("ALERTA_API_URL", "http://alerta-obs-api:8080/api").strip().rstrip("/"),
            alerta_api_key=source.get("ALERTA_API_KEY", "").strip(),
            alerta_environment=source.get("ALERTA_ENVIRONMENT", "Production").strip(),
            alerta_service=_parse_csv(source.get("ALERTA_SERVICE"), ["Observium"]),
            alerta_default_tags=_parse_csv(source.get("ALERTA_DEFAULT_TAGS"), []),
            alerta_alert_timeout=alerta_alert_timeout,
            poll_interval_seconds=_parse_int(source.get("POLL_INTERVAL_SECONDS"), 30, minimum=1),
            device_location_cache_ttl_seconds=_parse_int(
                source.get("DEVICE_LOCATION_CACHE_TTL_SECONDS"), 300, minimum=0
            ),
            enable_location_cleanup=_parse_bool(source.get("ENABLE_LOCATION_CLEANUP"), True),
            location_cleanup_interval_seconds=_parse_int(
                source.get("LOCATION_CLEANUP_INTERVAL_SECONDS"), 300, minimum=0
            ),
            enable_poller=_parse_bool(source.get("ENABLE_POLLER"), True),
            skip_disabled_devices=_parse_bool(source.get("SKIP_DISABLED_DEVICES"), True),
            skip_ignored_devices=_parse_bool(source.get("SKIP_IGNORED_DEVICES"), False),
            send_initial_recovery=_parse_bool(source.get("SEND_INITIAL_RECOVERY"), False),
            monitor_ports=_parse_bool(source.get("MONITOR_PORTS"), True),
            ignore_shutdown_ports=_parse_bool(source.get("IGNORE_SHUTDOWN_PORTS"), True),
            port_include_regex=port_include,
            port_ignore_regex=port_ignore,
            critical_port_regex=critical_port,
            monitor_utilization=_parse_bool(source.get("MONITOR_UTILIZATION"), True),
            util_warning_pct=_parse_float(source.get("UTIL_WARNING_PCT"), 70.0, minimum=1.0),
            util_major_pct=_parse_float(source.get("UTIL_MAJOR_PCT"), 80.0, minimum=1.0),
            util_critical_pct=_parse_float(source.get("UTIL_CRITICAL_PCT"), 90.0, minimum=1.0),
            util_hysteresis_pct=_parse_float(source.get("UTIL_HYSTERESIS_PCT"), 5.0, minimum=0.0),
            monitor_health=_parse_bool(source.get("MONITOR_HEALTH"), True),
            cpu_warning_pct=_parse_float(source.get("CPU_WARNING_PCT"), 80.0, minimum=1.0),
            cpu_critical_pct=_parse_float(source.get("CPU_CRITICAL_PCT"), 90.0, minimum=1.0),
            mem_warning_pct=_parse_float(source.get("MEM_WARNING_PCT"), 85.0, minimum=1.0),
            mem_critical_pct=_parse_float(source.get("MEM_CRITICAL_PCT"), 90.0, minimum=1.0),
            health_hysteresis_pct=_parse_float(source.get("HEALTH_HYSTERESIS_PCT"), 5.0, minimum=0.0),
            sensor_temp_warning_c=_parse_float(source.get("SENSOR_TEMP_WARNING_C"), 65.0),
            sensor_temp_critical_c=_parse_float(source.get("SENSOR_TEMP_CRITICAL_C"), 75.0),
            monitor_alerts=_parse_bool(source.get("MONITOR_ALERTS"), False),
            monitor_eventlog=_parse_bool(source.get("MONITOR_EVENTLOG"), False),
            eventlog_filter_regex=eventlog_filter,
            eventlog_ignore_regex=eventlog_ignore,
            state_file=source.get("STATE_FILE", "/data/state.json").strip(),
            heartbeat_origin=source.get("HEARTBEAT_ORIGIN", "obs-alerta-bridge").strip(),
            heartbeat_timeout=_parse_int(source.get("HEARTBEAT_TIMEOUT"), 180, minimum=1),
            http_timeout_seconds=_parse_float(source.get("HTTP_TIMEOUT_SECONDS"), 15.0, minimum=0.1),
            http_max_retries=_parse_int(source.get("HTTP_MAX_RETRIES"), 3, minimum=0),
            http_backoff_factor=_parse_float(source.get("HTTP_BACKOFF_FACTOR"), 1.0, minimum=0.0),
            listen_host=source.get("LISTEN_HOST", "0.0.0.0").strip(),
            listen_port=_parse_int(source.get("LISTEN_PORT"), 8095, minimum=1),
            webhook_secret=source.get("WEBHOOK_SECRET", "").strip(),
            incidents_database_url=source.get("INCIDENTS_DATABASE_URL", "").strip(),
            incidents_auth_required=_parse_bool(source.get("INCIDENTS_AUTH_REQUIRED"), True),
            preserve_incident_attributes=_parse_bool(source.get("PRESERVE_INCIDENT_ATTRIBUTES"), True),
            log_level=source.get("LOG_LEVEL", "INFO").strip().upper(),
        )
        # Validate regexes eagerly so startup fails loudly on bad patterns
        _ = cfg.compiled_port_include
        _ = cfg.compiled_port_ignore
        _ = cfg.compiled_critical_port
        _ = cfg.compiled_eventlog_filter
        _ = cfg.compiled_eventlog_ignore
        return cfg
