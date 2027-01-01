from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from alerta_client import AlertaClient, AlertaClientError, compute_location_tag_changes
from config import Config
from observium_client import (
    ObserviumAPIUnsupportedError,
    ObserviumClient,
    ObserviumClientError,
    ObserviumDBReader,
    clean_location,
    compute_breach_direction,
    is_invalid_location_tag,
    parse_sensor_limits,
    parse_uptime_seconds,
)
from state import StateStore

logger = logging.getLogger(__name__)

_UP_PORT_STATES = {"up"}
_ADMIN_DOWN_STATES = {"down", "shutdown", "admin down", "administratively down", "disabled"}
_PORT_SHUTDOWN_CLOSE_TEXT = "Port administratively shut down (ignored)"


def _port_admin_status(port: dict[str, Any]) -> str:
    raw = port.get("admin_status")
    if raw in (None, ""):
        raw = port.get("ifAdminStatus")
    text = _clean_str(raw).lower()
    if text in _ADMIN_DOWN_STATES:
        return "down"
    return text


def _port_oper_status(port: dict[str, Any]) -> str:
    raw = port.get("oper_status")
    if raw in (None, ""):
        raw = port.get("ifOperStatus")
    return _clean_str(raw).lower()
_DEFAULT_UPLINK_KEYWORD_RE = re.compile(
    r"(uplink|trunk|sfp|ten-?gig|10ge|xgig|10g|bgp|peer|olt|core|wan|isp|pop)",
    re.IGNORECASE,
)
_ALERT_SEVERITY_MAP = {
    "critical": "critical",
    "crit": "critical",
    "down": "critical",
    "fail": "critical",
    "failed": "critical",
    "alert": "major",
    "major": "major",
    "error": "major",
    "warn": "warning",
    "warning": "warning",
    "minor": "minor",
    "info": "informational",
    "informational": "informational",
    "notice": "informational",
    "ok": "normal",
    "up": "normal",
    "recover": "normal",
    "recovered": "normal",
    "recovery": "normal",
    "normal": "normal",
    "clear": "normal",
    "cleared": "normal",
    "resolved": "normal",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_device_status(raw: Any) -> int:
    if isinstance(raw, bool):
        return 1 if raw else 0
    if isinstance(raw, (int, float)):
        return 1 if int(raw) == 1 else 0
    text = str(raw or "").strip().lower()
    if text in {"1", "up", "ok", "true", "online"}:
        return 1
    return 0


def _is_truthy_flag(raw: Any) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return int(raw) != 0
    return str(raw or "").strip().lower() in {"1", "true", "yes", "on"}


def _clean_str(raw: Any) -> str:
    if raw is None:
        return ""
    return str(raw).strip()


def _upper_name(raw: Any) -> str:
    """Standardize device names to ALL CAPS across existing and future devices."""
    return _clean_str(raw).upper()


def _format_uptime(uptime_raw: Any) -> str:
    text = _clean_str(uptime_raw)
    if not text:
        return ""
    try:
        seconds = int(float(text))
    except ValueError:
        return text
    if seconds < 0:
        return text
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


def build_tags(location: Any, default_tags: list[str] | None = None) -> list[str]:
    """Build deduplicated Alerta tags including valid Observium location."""
    tags: list[str] = []
    seen: set[str] = set()

    for tag in default_tags or []:
        cleaned = _clean_str(tag)
        if cleaned and cleaned.lower() not in seen:
            tags.append(cleaned)
            seen.add(cleaned.lower())

    loc = clean_location(location)
    if loc and loc.lower() not in seen:
        tags.append(loc)
        seen.add(loc.lower())

    return tags


def _index_devices_by_hostname(devices_by_id: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    by_host: dict[str, dict[str, Any]] = {}
    for device in devices_by_id.values():
        for field_name in ("hostname", "sysName"):
            name = _clean_str(device.get(field_name)).lower()
            if name:
                by_host[name] = device
    return by_host


def _lookup_device(
    devices_by_id: dict[str, dict[str, Any]],
    devices_by_hostname: dict[str, dict[str, Any]],
    device_id: str,
    hostname: Any = None,
) -> dict[str, Any] | None:
    if device_id and device_id in devices_by_id:
        return devices_by_id[device_id]
    host_key = _clean_str(hostname).lower()
    if host_key:
        return devices_by_hostname.get(host_key)
    return None


def _status_type_label(status_type: str) -> str:
    cleaned = _clean_str(status_type)
    if not cleaned:
        return "SNMP"
    return cleaned.upper()


def _base_device_attributes(device: dict[str, Any], config: Config, *, source_poller: str = "observium") -> dict[str, Any]:
    device_id = _clean_str(device.get("device_id"))
    attrs: dict[str, Any] = {
        "sourcePoller": source_poller,
        "deviceId": device_id,
        "hardware": _clean_str(device.get("hardware")),
        "os": _clean_str(device.get("os")),
        "observiumUrl": config.device_url(device_id) if device_id else config.normalized_observium_url(),
    }
    hostname = _upper_name(device.get("hostname"))
    sys_name = _upper_name(device.get("sysName"))
    version = _clean_str(device.get("version"))
    location = clean_location(device.get("location"))
    if hostname:
        attrs["hostname"] = hostname
    if sys_name:
        attrs["sysName"] = sys_name
    if version:
        attrs["version"] = version
    if location:
        attrs["location"] = location
    return attrs


_PRESERVE_UPPER_TOKENS = {
    "POP", "DC", "OLT", "BGP", "OSPF", "VLAN", "LCO", "ISP", "WAN", "LAN",
    "L2", "L3", "SFP", "FTTH", "NOC", "MPLS", "GPON", "EPON", "PON", "PPPOE",
    "1G", "10G", "25G", "40G", "80G", "100G",
}
_TRUNK_TO_RE = re.compile(r"^TRUNK[-_\s]+TO[-_\s]+", re.IGNORECASE)
_VLAN_PREFIX_RE = re.compile(r"^VLAN[-_\s]+(\d+)[-_\s]+(.+)$", re.IGNORECASE)
_PORT_TOKEN_RE = re.compile(r"^P\d+$", re.IGNORECASE)
_SPEED_TOKEN_RE = re.compile(r"^\d+G(?:bps)?$", re.IGNORECASE)


def _smart_title_token(token: str) -> str:
    upper = token.upper()
    if upper in _PRESERVE_UPPER_TOKENS or _PORT_TOKEN_RE.match(token) or _SPEED_TOKEN_RE.match(token):
        return upper
    if any(ch.isdigit() for ch in token) and "/" in token:
        return token
    if any(ch.isdigit() for ch in token) and "." in token:
        return token
    return token.capitalize()


def format_port_endpoint(if_alias: str, if_speed: str = "") -> str:
    """Format Observium port ifAlias into a clean ALL-CAPS Excitel-style Value string."""
    alias = _clean_str(if_alias)
    if not alias:
        speed = _clean_str(if_speed)
        if speed and speed.lower() not in {"0bps", "0"}:
            return f"Local: Switch ({speed} Ethernet)"
        return "Local: Switch (Ethernet)"

    if _TRUNK_TO_RE.match(alias):
        body = _TRUNK_TO_RE.sub("", alias).strip()
        raw_tokens = [tok.upper() for tok in re.split(r"[-_\s]+", body) if tok]
        if len(raw_tokens) >= 2 and _PORT_TOKEN_RE.match(raw_tokens[-1]):
            port_tok = raw_tokens.pop()
            return f"TO {' '.join(raw_tokens)} ({port_tok})"
        return f"TO {' '.join(raw_tokens)}"

    vlan_match = _VLAN_PREFIX_RE.match(alias)
    if vlan_match:
        vlan_id = vlan_match.group(1)
        circuit = vlan_match.group(2).strip().strip("-_").upper()
        return f"VLAN-{vlan_id}: {circuit}"

    raw_tokens = [tok.upper() for tok in re.split(r"[-_\s]+", alias) if tok]
    return f"TO {' '.join(raw_tokens)}"


def format_port_description_and_value(
    if_alias: str,
    if_speed: str = "",
    *,
    is_up: bool = False,
) -> tuple[str, str]:
    """Return standardized (description/text, value) matching the Excitel Alerta layout."""
    upper = _clean_str(if_alias).upper()
    if "TRUNK" in upper:
        description = "Switch Trunk Port UP" if is_up else "Switch Trunk Port DOWN"
    elif any(kw in upper for kw in ("UPLINK", "CORE", "POP")):
        description = "Switch Uplink Port UP" if is_up else "Switch Uplink Port DOWN"
    elif "PON" in upper:
        description = "PON up" if is_up else "PON down"
    else:
        description = "Port up" if is_up else "Port down"

    value = format_port_endpoint(if_alias, if_speed)
    return description, value


def _build_device_alert_payload(
    device: dict[str, Any],
    *,
    status: int,
    config: Config,
    previous_record: dict[str, Any] | None = None,
    is_bootstrap: bool = False,
) -> dict[str, Any]:
    device_id = _clean_str(device.get("device_id"))
    hostname = _upper_name(device.get("hostname")) or _upper_name(device.get("sysName")) or f"DEVICE-{device_id}"
    ip_address = _clean_str(device.get("ip") or device.get("ip_address") or device.get("ipv4"))
    status_type = _clean_str(device.get("status_type")) or "snmp"
    hardware = _clean_str(device.get("hardware"))
    location = clean_location(device.get("location"))
    uptime_str = _format_uptime(device.get("uptime"))
    last_polled = _clean_str(device.get("last_polled")) or _clean_str(device.get("last_poll"))

    is_olt = "OLT" in hostname
    device_label = "OLT" if is_olt else "Device"
    host_display = f"{hostname} ({ip_address})" if ip_address else hostname
    hw_suffix = f" | {hardware}" if hardware else ""

    if status == 0:
        severity = "critical"
        text = f"{device_label} DOWN"
        value = f"{host_display} is DOWN{hw_suffix}"
    else:
        severity = "normal"
        text = f"{device_label} UP"
        value = f"{host_display} is UP{hw_suffix}"

    attributes = _base_device_attributes(device, config)
    attributes["hostname"] = hostname
    if ip_address:
        attributes["ipAddress"] = ip_address
    if status_type:
        attributes["statusType"] = status_type
    if uptime_str:
        attributes["uptime"] = uptime_str
    if last_polled:
        attributes["lastPolled"] = last_polled
    if is_bootstrap:
        attributes["detectedOnBootstrap"] = "true"

    payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": hostname,
        "event": "Device status",
        "severity": severity,
        "value": value,
        "text": text,
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attributes,
    }
    if config.alerta_alert_timeout:
        payload["timeout"] = config.alerta_alert_timeout
    return payload


def _build_reboot_alert_payload(
    device: dict[str, Any],
    *,
    config: Config,
    previous_uptime: str,
    current_uptime: str,
) -> dict[str, Any]:
    device_id = _clean_str(device.get("device_id"))
    hostname = _upper_name(device.get("hostname")) or f"DEVICE-{device_id}"
    location = clean_location(device.get("location"))
    new_uptime = _format_uptime(current_uptime) or current_uptime
    old_uptime = _format_uptime(previous_uptime) or previous_uptime

    attributes = _base_device_attributes(device, config)
    attributes["previousUptime"] = old_uptime
    attributes["currentUptime"] = new_uptime

    payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": f"{hostname}:uptime",
        "event": "DeviceReboot",
        "severity": "warning",
        "value": new_uptime,
        "text": f"Device {hostname} rebooted (uptime reset to {new_uptime}, previously {old_uptime})",
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attributes,
    }
    if config.alerta_alert_timeout:
        payload["timeout"] = config.alerta_alert_timeout
    return payload


def _port_display_name(port: dict[str, Any]) -> str:
    return (
        _clean_str(port.get("ifName"))
        or _clean_str(port.get("ifDescr"))
        or f"port-{_clean_str(port.get('port_id'))}"
    )


def _port_matches_filters(
    port: dict[str, Any],
    include_re: re.Pattern[str] | None,
    ignore_re: re.Pattern[str] | None,
) -> bool:
    if_name = _clean_str(port.get("ifName"))
    if_descr = _clean_str(port.get("ifDescr"))
    if_alias = _clean_str(port.get("ifAlias"))
    candidates = " | ".join(part for part in (if_name, if_descr, if_alias) if part)

    if ignore_re and ignore_re.search(candidates):
        return False
    if include_re:
        return bool(include_re.search(candidates))
    # Smart default when PORT_INCLUDE_REGEX is unset:
    # monitor any admin-up port that has a description (ifAlias) or matches uplink/trunk keywords.
    if if_alias:
        return True
    return bool(_DEFAULT_UPLINK_KEYWORD_RE.search(candidates))


def _is_critical_port(port: dict[str, Any], critical_re: re.Pattern[str] | None) -> bool:
    if not critical_re:
        return False
    target = " | ".join(
        part for part in (_clean_str(port.get("ifAlias")), _clean_str(port.get("ifName"))) if part
    )
    return bool(critical_re.search(target))


def _build_port_alert_payload(
    port: dict[str, Any],
    device: dict[str, Any],
    *,
    is_up: bool,
    config: Config,
    severity_override: str | None = None,
    reason: str | None = None,
    text_override: str | None = None,
) -> dict[str, Any]:
    device_id = _clean_str(device.get("device_id") or port.get("device_id"))
    port_id = _clean_str(port.get("port_id"))
    hostname = _upper_name(device.get("hostname")) or _upper_name(port.get("hostname")) or f"DEVICE-{device_id}"
    if_name = _port_display_name(port)
    if_alias = _clean_str(port.get("ifAlias"))
    if_speed = _clean_str(port.get("ifSpeed"))
    location = clean_location(device.get("location"))

    text, value = format_port_description_and_value(if_alias, if_speed, is_up=is_up)
    if text_override:
        text = text_override
    if is_up:
        severity = "normal"
        raw_text = f"Port {if_name} ({if_alias}) cleared: {reason}" if reason else f"Port {if_name} ({if_alias}) is UP on {hostname}"
    else:
        severity = severity_override or "major"
        raw_text = f"Port {if_name} ({if_alias}) is DOWN on {hostname}" if if_alias else f"Port {if_name} is DOWN on {hostname}"

    port_url = (
        f"{config.normalized_observium_url()}/device/device={device_id}/tab=port/port={port_id}/"
        if device_id and port_id
        else config.normalized_observium_url()
    )

    attrs = _base_device_attributes(device, config)
    attrs.update(
        {
            "hostname": hostname,
            "portId": port_id,
            "ifName": if_name,
            "ifAlias": if_alias,
            "rawText": raw_text,
            "ifSpeed": if_speed,
            "observiumUrl": port_url,
        }
    )

    payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": hostname,
        "event": if_name,
        "severity": severity,
        "value": value,
        "text": text,
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attrs,
    }
    if config.alerta_alert_timeout:
        payload["timeout"] = config.alerta_alert_timeout
    return payload


def _evaluate_tiered_severity(
    value: float,
    *,
    previous_severity: str | None,
    warning_threshold: float,
    major_threshold: float | None,
    critical_threshold: float,
    hysteresis: float,
) -> str:
    """Evaluate threshold severity with hysteresis to prevent alert flapping."""
    if value >= critical_threshold:
        return "critical"
    if major_threshold is not None and value >= major_threshold:
        return "major"
    if value >= warning_threshold:
        return "warning"
    if previous_severity and previous_severity != "normal":
        if value >= max(0.0, warning_threshold - hysteresis):
            return previous_severity
    return "normal"


def _build_utilization_alert_payload(
    port: dict[str, Any],
    device: dict[str, Any],
    *,
    severity: str,
    config: Config,
) -> dict[str, Any]:
    device_id = _clean_str(device.get("device_id") or port.get("device_id"))
    port_id = _clean_str(port.get("port_id"))
    hostname = _upper_name(device.get("hostname")) or _upper_name(port.get("hostname")) or f"DEVICE-{device_id}"
    if_name = _port_display_name(port)
    if_alias = _clean_str(port.get("ifAlias"))
    if_speed = _clean_str(port.get("ifSpeed")) or "unknown speed"
    in_rate = _clean_str(port.get("in_rate")) or "0bps"
    out_rate = _clean_str(port.get("out_rate")) or "0bps"
    in_pct = float(port.get("in_util_pct") or 0.0)
    out_pct = float(port.get("out_util_pct") or 0.0)
    location = clean_location(device.get("location"))

    in_pct_str = f"{in_pct:.0f}" if in_pct.is_integer() else f"{in_pct:.1f}"
    out_pct_str = f"{out_pct:.0f}" if out_pct.is_integer() else f"{out_pct:.1f}"
    clean_endpoint = format_port_endpoint(if_alias, if_speed)
    value = f"In: {in_pct_str}% ({in_rate}) / Out: {out_pct_str}% ({out_rate}) | {clean_endpoint}"
    text = "Interface Utilization Normal" if severity == "normal" else "High Interface Utilization"

    port_url = (
        f"{config.normalized_observium_url()}/device/device={device_id}/tab=port/port={port_id}/"
        if device_id and port_id
        else config.normalized_observium_url()
    )
    attrs = _base_device_attributes(device, config)
    attrs.update(
        {
            "hostname": hostname,
            "portId": port_id,
            "ifName": if_name,
            "ifAlias": if_alias,
            "rawText": f"High bandwidth utilization on {hostname} {if_name} ({if_alias}): In {in_rate} ({in_pct_str}%), Out {out_rate} ({out_pct_str}%) of {if_speed}",
            "ifSpeed": if_speed,
            "inRate": in_rate,
            "outRate": out_rate,
            "inUtilPct": in_pct,
            "outUtilPct": out_pct,
            "observiumUrl": port_url,
        }
    )

    payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": hostname,
        "event": if_name,
        "severity": severity,
        "value": value,
        "text": text,
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attrs,
    }
    if config.alerta_alert_timeout:
        payload["timeout"] = config.alerta_alert_timeout
    return payload


def _build_health_pct_alert_payload(
    device: dict[str, Any],
    *,
    event: str,
    metric_label: str,
    entity_id: str,
    descr: str,
    usage_pct: float,
    severity: str,
    config: Config,
    metric_tab: str,
) -> dict[str, Any]:
    device_id = _clean_str(device.get("device_id"))
    hostname = _upper_name(device.get("hostname")) or f"DEVICE-{device_id}"
    location = clean_location(device.get("location"))
    pct_str = f"{usage_pct:.0f}%" if usage_pct.is_integer() else f"{usage_pct:.1f}%"
    safe_descr = descr or entity_id

    if severity == "normal":
        text = f"{metric_label} utilization returned to normal on {hostname} ({safe_descr}): {pct_str}"
    else:
        text = f"High {metric_label} utilization on {hostname} ({safe_descr}): {pct_str}"

    attrs = _base_device_attributes(device, config)
    attrs.update(
        {
            "metricId": entity_id,
            "metricDescr": safe_descr,
            "usagePct": usage_pct,
            "observiumUrl": f"{config.normalized_observium_url()}/device/device={device_id}/tab=health/metric={metric_tab}/",
        }
    )

    payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": f"{hostname}:{metric_tab}:{entity_id}",
        "event": event,
        "severity": severity,
        "value": pct_str,
        "text": text,
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attrs,
    }
    if config.alerta_alert_timeout:
        payload["timeout"] = config.alerta_alert_timeout
    return payload


_GENERIC_SENSOR_VALUES = {"", "alert", "ok", "normal", "warning", "warn", "critical", "error", "unknown"}


def _sensor_value_fields(sensor: dict[str, Any]) -> tuple[str, str, str, str, float | None]:
    """Return (current_value, limit_low, limit_high, breach_direction, value_num)."""
    sensor_class = _clean_str(sensor.get("sensor_class")).lower()
    default_unit = "dBm" if sensor_class == "dbm" else _clean_str(sensor.get("unit"))
    raw_current = _clean_str(sensor.get("current_value"))
    if not raw_current:
        raw_fallback = _clean_str(sensor.get("value_raw"))
        if raw_fallback.lower() not in _GENERIC_SENSOR_VALUES:
            raw_current = raw_fallback

    value_num_raw = sensor.get("value_num")
    value_num: float | None = None
    if value_num_raw is not None:
        try:
            value_num = float(value_num_raw)
        except (TypeError, ValueError):
            value_num = None

    limit_low = _clean_str(sensor.get("limit_low"))
    limit_high = _clean_str(sensor.get("limit_high"))
    limit_low_num = sensor.get("limit_low_num")
    limit_high_num = sensor.get("limit_high_num")
    if (not limit_low and not limit_high) and _clean_str(sensor.get("limits")):
        limit_low, limit_low_num, limit_high, limit_high_num = parse_sensor_limits(
            _clean_str(sensor.get("limits")), default_unit=default_unit
        )

    breach = _clean_str(sensor.get("breach_direction")) or compute_breach_direction(
        value_num,
        float(limit_low_num) if limit_low_num is not None else None,
        float(limit_high_num) if limit_high_num is not None else None,
    )
    return raw_current, limit_low, limit_high, breach, value_num


def _build_sensor_alert_payload(
    sensor: dict[str, Any],
    device: dict[str, Any],
    *,
    severity: str,
    config: Config,
) -> dict[str, Any]:
    device_id = _clean_str(device.get("device_id") or sensor.get("device_id"))
    hostname = _upper_name(device.get("hostname")) or _upper_name(sensor.get("hostname")) or f"DEVICE-{device_id}"
    location = clean_location(device.get("location"))
    sensor_id = _clean_str(sensor.get("sensor_id"))
    sensor_class = _clean_str(sensor.get("sensor_class")) or "sensor"
    descr = _clean_str(sensor.get("descr")) or f"sensor-{sensor_id}"

    current_value, limit_low, limit_high, breach, _ = _sensor_value_fields(sensor)
    sensor_url = f"{config.normalized_observium_url()}/device/device={device_id}/tab=health/metric={sensor_class}/"
    sensor_detail_url = f"{sensor_url}id={sensor_id}/" if sensor_id else sensor_url

    if severity == "normal":
        value = current_value or "OK"
        text = (
            f"{descr} — Normal ({current_value})"
            if current_value
            else f"Sensor {descr} ({sensor_class}) returned to normal on {hostname}"
        )
    else:
        if current_value and breach == "High" and limit_high:
            value = f"{current_value} (High > {limit_high})"
        elif current_value and breach == "Low" and limit_low:
            value = f"{current_value} (Low < {limit_low})"
        elif current_value and limit_low and limit_high:
            value = f"{current_value} (Limits: {limit_low} to {limit_high})"
        elif current_value:
            value = current_value
        else:
            value = "alert"

        descr_lower = descr.lower()
        if "rx power" in descr_lower:
            breach_label = f"{breach} Rx Power" if breach else "Rx Power Alert"
        elif "tx power" in descr_lower:
            breach_label = f"{breach} Tx Power" if breach else "Tx Power Alert"
        elif breach:
            metric_name = "dBm" if sensor_class == "dbm" else sensor_class.capitalize()
            breach_label = f"{breach} {metric_name}"
        else:
            breach_label = "Threshold Alert"

        text = f"{descr} — {breach_label} ({current_value})" if current_value else f"{descr} — {breach_label}"

    attrs = _base_device_attributes(device, config)
    attrs.update(
        {
            "sensorId": sensor_id,
            "sensorClass": sensor_class,
            "sensorDescr": descr,
            "limits": _clean_str(sensor.get("limits")),
            "observiumUrl": sensor_detail_url,
            "observiumSensorUrl": sensor_url,
        }
    )
    if current_value:
        attrs["sensorValue"] = current_value
    if limit_low:
        attrs["sensorLimitLow"] = limit_low
    if limit_high:
        attrs["sensorLimitHigh"] = limit_high
    if breach:
        attrs["breachDirection"] = breach

    payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": f"{hostname}:sensor:{sensor_id}",
        "event": "SensorAlert",
        "severity": severity,
        "value": value,
        "text": text,
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attrs,
    }
    if config.alerta_alert_timeout:
        payload["timeout"] = config.alerta_alert_timeout
    return payload


def _build_eventlog_alert_payload(
    entry: dict[str, Any],
    device: dict[str, Any] | None,
    *,
    config: Config,
) -> dict[str, Any]:
    device_id = _clean_str(entry.get("device_id") or (device or {}).get("device_id"))
    hostname = (
        _upper_name((device or {}).get("hostname"))
        or _upper_name(entry.get("hostname"))
        or f"DEVICE-{device_id}"
    )
    location = clean_location((device or {}).get("location")) or clean_location(entry.get("location"))
    event_id = _clean_str(entry.get("event_id"))
    entity_type = _clean_str(entry.get("entity_type")) or "device"
    message = _clean_str(entry.get("message"))
    raw_sev = _clean_str(entry.get("severity")).lower()
    severity = _ALERT_SEVERITY_MAP.get(raw_sev, "warning")
    if severity == "normal":
        severity = "informational"

    attrs = _base_device_attributes(device or {"device_id": device_id}, config, source_poller="observium-eventlog")
    if location:
        attrs["location"] = location
    attrs.update(
        {
            "eventId": event_id,
            "entityType": entity_type,
            "observiumTimestamp": _clean_str(entry.get("timestamp")),
            "observiumUrl": f"{config.normalized_observium_url()}/device/device={device_id}/tab=logs/section=eventlog/",
        }
    )

    payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": f"{hostname}:eventlog:{event_id}",
        "event": "ObserviumEvent",
        "severity": severity,
        "value": entity_type.upper(),
        "text": f"[{entry.get('timestamp', '')}] {message}".strip(),
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attrs,
    }
    if config.alerta_alert_timeout:
        payload["timeout"] = config.alerta_alert_timeout
    return payload


def _build_observium_alert_payload(
    entry: dict[str, Any],
    device: dict[str, Any] | None,
    *,
    is_recovery: bool,
    config: Config,
    source_tag: str = "observium-alert",
) -> dict[str, Any]:
    device_id = _clean_str(entry.get("device_id") or (device or {}).get("device_id"))
    alert_id = _clean_str(entry.get("alert_table_id") or entry.get("id"))
    hostname = (
        _upper_name((device or {}).get("hostname"))
        or _upper_name(entry.get("hostname"))
        or f"DEVICE-{device_id}"
    )
    location = clean_location((device or {}).get("location")) or clean_location(entry.get("location"))
    hardware = _clean_str((device or {}).get("hardware") or entry.get("hardware"))
    os_name = _clean_str((device or {}).get("os") or entry.get("os"))
    entity_type = _clean_str(entry.get("entity_type")) or "alert"
    entity_id = _clean_str(entry.get("entity_id")) or alert_id
    raw_msg = _clean_str(entry.get("last_message") or entry.get("alert_message") or entry.get("message"))
    raw_sev = _clean_str(entry.get("severity") or entry.get("alert_severity")).lower()

    if is_recovery:
        severity = "normal"
        value = "OK"
        text = raw_msg or f"Observium alert {alert_id} cleared on {hostname}"
    else:
        severity = _ALERT_SEVERITY_MAP.get(raw_sev, "major")
        value = "ALERT"
        text = raw_msg or f"Observium alert {alert_id} active on {hostname} ({entity_type}:{entity_id})"

    attributes: dict[str, Any] = {
        "sourcePoller": source_tag,
        "deviceId": device_id,
        "alertTableId": alert_id,
        "hardware": hardware,
        "os": os_name,
        "observiumUrl": config.device_url(device_id) if device_id else config.normalized_observium_url(),
    }
    if location:
        attributes["location"] = location

    payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": f"{hostname}:{entity_type}:{entity_id}",
        "event": _clean_str(entry.get("alert_name")) or "ObserviumAlert",
        "severity": severity,
        "value": value,
        "text": text,
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attributes,
    }
    if config.alerta_alert_timeout:
        payload["timeout"] = config.alerta_alert_timeout
    return payload


def _pick_first(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
        upper = key.upper()
        if upper in data and data[upper] not in (None, ""):
            return data[upper]
        lower = key.lower()
        if lower in data and data[lower] not in (None, ""):
            return data[lower]
    return None


def normalize_webhook_payload(payload: dict[str, Any], config: Config) -> dict[str, Any]:
    """Normalize an inbound Observium webhook JSON payload into Alerta's alert schema."""
    device_obj = payload.get("device") if isinstance(payload.get("device"), dict) else {}
    alert_obj = payload.get("alert") if isinstance(payload.get("alert"), dict) else {}
    merged = {**device_obj, **alert_obj, **payload}

    device_id = _clean_str(_pick_first(merged, "device_id", "DEVICE_ID", "deviceId"))
    hostname = _upper_name(
        _pick_first(merged, "hostname", "DEVICE_HOSTNAME", "sysName", "host", "origin", "DEVICE_SYSNAME")
    )
    if not hostname:
        hostname = f"DEVICE-{device_id}" if device_id else "OBSERVIUM-UNKNOWN"

    location = clean_location(_pick_first(merged, "location", "DEVICE_LOCATION"))
    hardware = _clean_str(_pick_first(merged, "hardware", "DEVICE_HARDWARE"))
    os_name = _clean_str(_pick_first(merged, "os", "DEVICE_OS"))
    entity_name = _clean_str(
        _pick_first(merged, "entity_name", "ENTITY_NAME", "resource", "interface", "port_name")
    )
    entity_type = _clean_str(_pick_first(merged, "entity_type", "ENTITY_TYPE"))

    raw_state = _clean_str(
        _pick_first(merged, "alert_state", "ALERT_STATE", "state", "status", "severity", "ALERT_SEVERITY")
    ).lower()
    raw_severity = _clean_str(_pick_first(merged, "severity", "ALERT_SEVERITY")).lower()

    if raw_state in {"0", "ok", "up", "recover", "recovered", "recovery", "clear", "cleared", "resolved", "normal"}:
        severity = "normal"
        value = "UP" if raw_state in {"up", "ok"} else "RECOVERED"
    elif raw_severity in _ALERT_SEVERITY_MAP:
        severity = _ALERT_SEVERITY_MAP[raw_severity]
        value = raw_state.upper() if raw_state else severity.upper()
    elif raw_state in _ALERT_SEVERITY_MAP:
        severity = _ALERT_SEVERITY_MAP[raw_state]
        value = raw_state.upper()
    elif raw_state == "1":
        severity = "critical"
        value = "ALERT"
    else:
        severity = "major"
        value = raw_state.upper() if raw_state else "ALERT"

    event = _clean_str(
        _pick_first(merged, "event", "alert_name", "ALERT_NAME", "check", "rule")
    )
    if not event:
        if entity_type.lower() == "port":
            event = "InterfaceStatus"
        elif entity_type.lower() == "device" or "status" in payload:
            event = "DeviceStatus"
        else:
            event = "ObserviumWebhookAlert"

    resource = entity_name if entity_name else f"{hostname}:device-status"
    if ":" not in resource:
        resource = f"{hostname}:{resource}"

    title = _clean_str(_pick_first(merged, "title", "TITLE", "ALERT_TITLE"))
    message = _clean_str(
        _pick_first(merged, "message", "ALERT_MESSAGE", "text", "description", "last_message")
    )
    text = message or title or f"{event} on {hostname} ({value})"
    if title and message and title not in message:
        text = f"{title}: {message}"

    attributes: dict[str, Any] = {
        "sourcePoller": "observium-webhook",
        "deviceId": device_id,
        "hardware": hardware,
        "os": os_name,
        "observiumUrl": (
            _clean_str(_pick_first(merged, "url", "ALERT_URL", "DEVICE_URL"))
            or (config.device_url(device_id) if device_id else config.normalized_observium_url())
        ),
    }
    if entity_type:
        attributes["entityType"] = entity_type
    if location:
        attributes["location"] = location
    timestamp = _pick_first(merged, "timestamp", "ALERT_UNIXTIME", "time")
    if timestamp is not None:
        attributes["observiumTimestamp"] = str(timestamp)

    alerta_payload: dict[str, Any] = {
        "environment": config.alerta_environment,
        "service": list(config.alerta_service),
        "origin": hostname,
        "resource": resource,
        "event": event,
        "severity": severity,
        "value": value,
        "text": text,
        "tags": build_tags(location, config.alerta_default_tags),
        "attributes": attributes,
    }
    if config.alerta_alert_timeout:
        alerta_payload["timeout"] = config.alerta_alert_timeout
    return alerta_payload


@dataclass
class SyncCycleResult:
    success: bool = False
    is_bootstrap: bool = False
    devices_checked: int = 0
    devices_down: int = 0
    reboots_detected: int = 0
    ports_checked: int = 0
    util_checked: int = 0
    processors_checked: int = 0
    mempools_checked: int = 0
    sensors_checked: int = 0
    eventlog_checked: int = 0
    alerts_sent: int = 0
    recoveries_sent: int = 0
    locations_cleaned: int = 0
    heartbeat_sent: bool = False
    errors: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=utc_now_iso)


class ObserviumAlertaBridge:
    """Multi-metric sync & deduplication engine for Observium CE -> Alerta."""

    def __init__(
        self,
        config: Config,
        observium: ObserviumClient,
        alerta: AlertaClient,
        state_store: StateStore,
        db_reader: ObserviumDBReader | None = None,
    ) -> None:
        self.config = config
        self.observium = observium
        self.alerta = alerta
        self.state_store = state_store
        self.db_reader = db_reader
        self._alerts_api_unsupported_logged = False
        self._location_cleanup_done_on_startup = False
        self._last_location_cleanup_at: float | None = None

    def run_cycle(self) -> SyncCycleResult:
        now = utc_now_iso()
        state = self.state_store.load()
        is_bootstrap = not bool(state.get("initialized", False))
        result = SyncCycleResult(is_bootstrap=is_bootstrap, timestamp=now)
        state["last_poll_at"] = now

        try:
            devices = self.observium.fetch_devices()
        except ObserviumClientError as exc:
            logger.error("Failed to fetch devices from Observium: %s", exc)
            result.errors.append(str(exc))
            self.state_store.save(state)
            return result

        devices_by_id: dict[str, dict[str, Any]] = {}
        up_devices_by_id: dict[str, dict[str, Any]] = {}
        device_state: dict[str, Any] = state.setdefault("devices", {})

        # Collect all known valid locations (from previous state + current Observium devices)
        known_locations: set[str] = set()
        for prev_loc in state.get("known_locations", []) if isinstance(state.get("known_locations"), list) else []:
            cleaned_prev = clean_location(prev_loc)
            if cleaned_prev:
                known_locations.add(cleaned_prev)
        for prev_dev in device_state.values():
            if isinstance(prev_dev, dict):
                cleaned_prev = clean_location(prev_dev.get("location"))
                if cleaned_prev:
                    known_locations.add(cleaned_prev)
        for device in devices:
            if "location" in device:
                device["location"] = clean_location(device.get("location"))
            cleaned_cur = clean_location(device.get("location"))
            if cleaned_cur:
                known_locations.add(cleaned_cur)

        state["known_locations"] = sorted(known_locations)
        self.alerta.known_locations = known_locations
        self.alerta.default_tags = list(self.config.alerta_default_tags)

        for device in devices:
            device_id = _clean_str(device.get("device_id"))
            if not device_id:
                logger.warning("Skipping Observium device record without device_id: %r", device)
                continue

            if self.config.skip_disabled_devices and _is_truthy_flag(device.get("disabled")):
                continue
            if self.config.skip_ignored_devices and _is_truthy_flag(device.get("ignore")):
                continue

            devices_by_id[device_id] = device
            result.devices_checked += 1

            status = _parse_device_status(device.get("status"))
            if status == 0:
                result.devices_down += 1
            else:
                up_devices_by_id[device_id] = device

            hostname = _upper_name(device.get("hostname")) or _upper_name(device.get("sysName")) or f"DEVICE-{device_id}"
            status_type = _clean_str(device.get("status_type")) or "snmp"
            uptime_raw = _clean_str(device.get("uptime"))
            uptime_seconds = parse_uptime_seconds(uptime_raw) if status == 1 else None
            prev = device_state.get(device_id)

            new_record: dict[str, Any] = {
                "device_id": device_id,
                "hostname": hostname,
                "sysName": _upper_name(device.get("sysName")),
                "status": status,
                "status_type": status_type,
                "location": clean_location(device.get("location")),
                "hardware": _clean_str(device.get("hardware")),
                "os": _clean_str(device.get("os")),
                "version": _clean_str(device.get("version")),
                "uptime": uptime_raw,
                "uptime_seconds": uptime_seconds,
                "last_seen_at": now,
                "last_changed_at": prev.get("last_changed_at", now) if isinstance(prev, dict) else now,
                "last_up_at": prev.get("last_up_at") if isinstance(prev, dict) else None,
                "last_down_at": prev.get("last_down_at") if isinstance(prev, dict) else None,
            }
            if status == 1:
                new_record["last_up_at"] = now
            else:
                new_record["last_down_at"] = now

            should_alert = False
            alert_is_bootstrap = False

            if prev is None or not isinstance(prev, dict):
                alert_is_bootstrap = True
                if status == 0:
                    should_alert = True
                elif status == 1 and self.config.send_initial_recovery:
                    should_alert = True
            else:
                prev_status = _parse_device_status(prev.get("status"))
                if prev_status != status:
                    should_alert = True
                    new_record["last_changed_at"] = now
                    new_record["last_down_at"] = now if status == 0 else prev.get("last_down_at")
                    new_record["last_up_at"] = now if status == 1 else prev.get("last_up_at")

            if should_alert:
                payload = _build_device_alert_payload(
                    device,
                    status=status,
                    config=self.config,
                    previous_record=prev if isinstance(prev, dict) else None,
                    is_bootstrap=alert_is_bootstrap,
                )
                try:
                    self.alerta.send_alert(payload)
                    if status == 0:
                        result.alerts_sent += 1
                        logger.warning("Sent CRITICAL DeviceStatus alert for %s (%s)", hostname, payload["value"])
                    else:
                        result.recoveries_sent += 1
                        logger.info("Sent NORMAL DeviceStatus recovery for %s", hostname)
                    device_state[device_id] = new_record
                except AlertaClientError as exc:
                    err = f"Failed to send DeviceStatus alert for {hostname}: {exc}"
                    logger.error(err)
                    result.errors.append(err)
                    continue
            else:
                # Unexpected reboot detection (uptime drop while remaining UP)
                if (
                    isinstance(prev, dict)
                    and status == 1
                    and _parse_device_status(prev.get("status")) == 1
                    and uptime_seconds is not None
                ):
                    prev_uptime_sec = prev.get("uptime_seconds")
                    if prev_uptime_sec is None:
                        prev_uptime_sec = parse_uptime_seconds(prev.get("uptime"))
                    if prev_uptime_sec is not None and uptime_seconds < int(prev_uptime_sec):
                        reboot_payload = _build_reboot_alert_payload(
                            device,
                            config=self.config,
                            previous_uptime=str(prev.get("uptime") or prev_uptime_sec),
                            current_uptime=uptime_raw or str(uptime_seconds),
                        )
                        try:
                            self.alerta.send_alert(reboot_payload)
                            result.reboots_detected += 1
                            result.alerts_sent += 1
                            logger.warning("Sent WARNING DeviceReboot alert for %s", hostname)
                        except AlertaClientError as exc:
                            err = f"Failed to send DeviceReboot alert for {hostname}: {exc}"
                            logger.error(err)
                            result.errors.append(err)
                device_state[device_id] = new_record

        # Ports & interface utilization (include all non-disabled devices so cached down trunks like ghitorni-dlf:Gi0/21 appear)
        port_admin_by_device_iface: dict[tuple[str, str], str] = {}
        if self.config.monitor_ports or self.config.monitor_utilization:
            port_admin_by_device_iface = self._sync_ports_and_utilization(devices_by_id, state, now, result)

        # Device health: CPU, memory pools, hardware sensors
        if self.config.monitor_health:
            self._sync_health(
                up_devices_by_id,
                state,
                now,
                result,
                port_admin_by_device_iface=port_admin_by_device_iface,
            )

        # Optional Observium alert_table sync (REST API or read-only DB)
        if self.config.monitor_alerts:
            self._sync_alerts(devices_by_id, state, now, result)

        # Optional Observium eventlog scraper
        if self.config.monitor_eventlog:
            self._sync_eventlog(devices_by_id, state, now, is_bootstrap, result)

        # Startup + periodic cleanup sync: strip 'Beijing China' and stale/mismatched location tags
        if self._should_run_location_cleanup():
            result.locations_cleaned = self.sync_alert_locations(
                devices_by_id,
                known_locations=known_locations,
            )

        if not result.errors or result.devices_checked > 0:
            state["initialized"] = True

        if not result.errors:
            state["last_success_at"] = now
            result.success = True
            try:
                self.alerta.send_heartbeat(
                    origin=self.config.heartbeat_origin,
                    timeout=self.config.heartbeat_timeout,
                    tags=list(self.config.alerta_default_tags),
                    attributes={
                        "sourcePoller": "observium",
                        "devicesChecked": result.devices_checked,
                        "devicesDown": result.devices_down,
                        "portsChecked": result.ports_checked,
                        "utilChecked": result.util_checked,
                        "processorsChecked": result.processors_checked,
                        "mempoolsChecked": result.mempools_checked,
                        "sensorsChecked": result.sensors_checked,
                    },
                )
                result.heartbeat_sent = True
            except AlertaClientError as exc:
                err = f"Failed to send Alerta heartbeat: {exc}"
                logger.error(err)
                result.errors.append(err)
                result.success = False

        self.state_store.save(state)
        return result

    def _should_run_location_cleanup(self) -> bool:
        if not self.config.enable_location_cleanup:
            return False
        if not self._location_cleanup_done_on_startup:
            return True
        interval = self.config.location_cleanup_interval_seconds
        if interval <= 0:
            return False
        if self._last_location_cleanup_at is None:
            return True
        return (time.monotonic() - self._last_location_cleanup_at) >= interval

    def sync_alert_locations(
        self,
        devices_by_id: dict[str, dict[str, Any]],
        *,
        known_locations: set[str] | None = None,
    ) -> int:
        """Scan open/ack alerts in Alerta and ensure each has at most 1 current Observium location tag."""
        self._location_cleanup_done_on_startup = True
        self._last_location_cleanup_at = time.monotonic()

        all_known: set[str] = set(known_locations or set())
        for dev in devices_by_id.values():
            loc = clean_location(dev.get("location"))
            if loc:
                all_known.add(loc)

        devices_by_hostname = _index_devices_by_hostname(devices_by_id)
        cleaned_count = 0
        page_size = 500
        seen_ids: set[str] = set()

        for page in range(1, 21):
            params: list[tuple[str, str]] = [
                ("status", "open"),
                ("status", "ack"),
                ("page", str(page)),
                ("page-size", str(page_size)),
            ]
            try:
                batch = self.alerta.find_alerts(params=params)
            except Exception as exc:
                logger.warning("Location cleanup sync failed reading Alerta alerts (page %d): %s", page, exc)
                break

            if not isinstance(batch, list) or not batch:
                break

            for alert in batch:
                if not isinstance(alert, dict):
                    continue
                alert_id = _clean_str(alert.get("id"))
                if not alert_id or alert_id in seen_ids:
                    continue
                seen_ids.add(alert_id)

                attrs = alert.get("attributes") if isinstance(alert.get("attributes"), dict) else {}
                device_id = _clean_str(attrs.get("deviceId"))
                origin = _clean_str(alert.get("origin"))
                resource = _clean_str(alert.get("resource"))
                resource_host = resource.split(":", 1)[0].strip() if resource else ""
                attr_host = _clean_str(attrs.get("hostname"))

                device = (
                    _lookup_device(devices_by_id, devices_by_hostname, device_id, attr_host or origin)
                    or _lookup_device(devices_by_id, devices_by_hostname, "", resource_host)
                )
                match_device = device is not None
                target_location = clean_location(device.get("location")) if device is not None else ""

                tags_to_remove, tags_to_add, attr_updates = compute_location_tag_changes(
                    alert,
                    target_location,
                    known_locations=all_known,
                    default_tags=self.config.alerta_default_tags,
                    match_device=match_device,
                )

                customer_raw = _clean_str(alert.get("customer"))
                if customer_raw and is_invalid_location_tag(customer_raw):
                    logger.warning(
                        "Alert %s (%s) has invalid customer=%r; Alerta API does not expose PUT /alert/<id>/customer to clear it.",
                        alert_id,
                        resource or origin,
                        customer_raw,
                    )

                changed = False
                if tags_to_remove:
                    try:
                        self.alerta.untag_alert(alert_id, tags_to_remove)
                        changed = True
                    except Exception as exc:
                        logger.warning("Cleanup failed untagging %s from alert %s: %s", tags_to_remove, alert_id, exc)
                if tags_to_add:
                    try:
                        self.alerta.tag_alert(alert_id, tags_to_add)
                        changed = True
                    except Exception as exc:
                        logger.warning("Cleanup failed tagging %s onto alert %s: %s", tags_to_add, alert_id, exc)
                if attr_updates:
                    try:
                        self.alerta.update_alert_attributes(alert_id, attr_updates)
                        changed = True
                    except Exception as exc:
                        logger.warning("Cleanup failed updating attributes %s on alert %s: %s", attr_updates, alert_id, exc)

                if changed:
                    cleaned_count += 1
                    logger.info(
                        "Synced location on alert %s (%s): removed=%s added=%s attrs=%s",
                        alert_id,
                        resource or origin,
                        tags_to_remove,
                        tags_to_add,
                        attr_updates,
                    )

            if len(batch) < page_size:
                break

        return cleaned_count

    def _sync_ports_and_utilization(
        self,
        up_devices_by_id: dict[str, dict[str, Any]],
        state: dict[str, Any],
        now: str,
        result: SyncCycleResult,
    ) -> dict[tuple[str, str], str]:
        port_admin_by_device_iface: dict[tuple[str, str], str] = {}
        try:
            ports = self.observium.fetch_ports()
        except ObserviumClientError as exc:
            err = f"Failed to fetch ports from Observium: {exc}"
            logger.error(err)
            result.errors.append(err)
            return port_admin_by_device_iface

        include_re = self.config.compiled_port_include
        ignore_re = self.config.compiled_port_ignore
        critical_re = self.config.compiled_critical_port
        port_state: dict[str, Any] = state.setdefault("ports", {})
        util_state: dict[str, Any] = state.setdefault("utilization", {})

        up_devices_by_hostname = _index_devices_by_hostname(up_devices_by_id)

        for port in ports:
            device_id = _clean_str(port.get("device_id"))
            port_id = _clean_str(port.get("port_id"))
            if not port_id or (not device_id and not _clean_str(port.get("hostname"))):
                continue
            device = _lookup_device(up_devices_by_id, up_devices_by_hostname, device_id, port.get("hostname"))
            if device is None:
                continue
            device_id = _clean_str(device.get("device_id")) or device_id
            if_name = _port_display_name(port)
            admin_status = _port_admin_status(port)
            if if_name and admin_status:
                port_admin_by_device_iface[(device_id, if_name.lower())] = admin_status
            if not _port_matches_filters(port, include_re, ignore_re):
                continue

            key = f"{device_id}:{port_id}"
            oper_status = _port_oper_status(port)
            hostname = _upper_name(device.get("hostname")) or f"DEVICE-{device_id}"

            # Skip administratively shut down ports by default (auto-close prior open alerts if any)
            if self.config.ignore_shutdown_ports and admin_status and admin_status not in _UP_PORT_STATES:
                prev_port = port_state.get(key)
                if isinstance(prev_port, dict) and prev_port.get("is_up") is False:
                    payload = _build_port_alert_payload(
                        port,
                        device,
                        is_up=True,
                        config=self.config,
                        reason=f"administratively {admin_status}",
                        text_override=_PORT_SHUTDOWN_CLOSE_TEXT,
                    )
                    try:
                        self.alerta.send_alert(payload)
                        result.recoveries_sent += 1
                        port_state.pop(key, None)
                    except AlertaClientError as exc:
                        err = f"Failed to clear InterfaceStatus alert for {key}: {exc}"
                        logger.error(err)
                        result.errors.append(err)
                prev_util = util_state.get(key)
                if isinstance(prev_util, dict) and prev_util.get("severity") not in (None, "normal"):
                    util_payload = _build_utilization_alert_payload(
                        port, device, severity="normal", config=self.config
                    )
                    try:
                        self.alerta.send_alert(util_payload)
                        result.recoveries_sent += 1
                        util_state.pop(key, None)
                    except AlertaClientError as exc:
                        err = f"Failed to clear InterfaceUtilization alert for {key}: {exc}"
                        logger.error(err)
                        result.errors.append(err)
                continue

            # 1) Port up/down status
            is_up = oper_status in _UP_PORT_STATES
            if self.config.monitor_ports:
                result.ports_checked += 1
                prev_port = port_state.get(key)
                new_rec = {
                    "device_id": device_id,
                    "port_id": port_id,
                    "hostname": hostname,
                    "ifName": if_name,
                    "ifOperStatus": oper_status,
                    "ifAdminStatus": admin_status,
                    "is_up": is_up,
                    "last_seen_at": now,
                }
                should_alert = False
                if prev_port is None or not isinstance(prev_port, dict):
                    if not is_up:
                        should_alert = True
                elif bool(prev_port.get("is_up", True)) != is_up:
                    should_alert = True

                if should_alert:
                    sev = "critical" if (not is_up and _is_critical_port(port, critical_re)) else "major"
                    payload = _build_port_alert_payload(
                        port,
                        device,
                        is_up=is_up,
                        config=self.config,
                        severity_override=sev,
                    )
                    try:
                        self.alerta.send_alert(payload)
                        if is_up:
                            result.recoveries_sent += 1
                            logger.info("Sent NORMAL InterfaceStatus recovery for %s:%s", hostname, if_name)
                        else:
                            result.alerts_sent += 1
                            logger.warning(
                                "Sent %s InterfaceStatus alert for %s:%s", sev.upper(), hostname, if_name
                            )
                        port_state[key] = new_rec
                    except AlertaClientError as exc:
                        err = f"Failed to send InterfaceStatus alert for {hostname}:{if_name}: {exc}"
                        logger.error(err)
                        result.errors.append(err)
                else:
                    port_state[key] = new_rec

            # 2) Interface bandwidth utilization (only while port is UP)
            if self.config.monitor_utilization and is_up:
                result.util_checked += 1
                in_pct = float(port.get("in_util_pct") or 0.0)
                out_pct = float(port.get("out_util_pct") or 0.0)
                peak_pct = max(in_pct, out_pct)
                prev_util = util_state.get(key)
                prev_sev = prev_util.get("severity") if isinstance(prev_util, dict) else None

                new_sev = _evaluate_tiered_severity(
                    peak_pct,
                    previous_severity=prev_sev,
                    warning_threshold=self.config.util_warning_pct,
                    major_threshold=self.config.util_major_pct,
                    critical_threshold=self.config.util_critical_pct,
                    hysteresis=self.config.util_hysteresis_pct,
                )
                new_util_rec = {
                    "device_id": device_id,
                    "port_id": port_id,
                    "hostname": hostname,
                    "ifName": if_name,
                    "severity": new_sev,
                    "in_util_pct": in_pct,
                    "out_util_pct": out_pct,
                    "last_seen_at": now,
                }
                should_emit = (
                    (prev_sev is None and new_sev != "normal")
                    or (prev_sev is not None and prev_sev != new_sev)
                )
                if should_emit:
                    payload = _build_utilization_alert_payload(
                        port, device, severity=new_sev, config=self.config
                    )
                    try:
                        self.alerta.send_alert(payload)
                        if new_sev == "normal":
                            result.recoveries_sent += 1
                            logger.info("Sent NORMAL InterfaceUtilization recovery for %s:%s", hostname, if_name)
                        else:
                            result.alerts_sent += 1
                            logger.warning(
                                "Sent %s InterfaceUtilization alert for %s:%s (%s)",
                                new_sev.upper(),
                                hostname,
                                if_name,
                                payload["value"],
                            )
                        util_state[key] = new_util_rec
                    except AlertaClientError as exc:
                        err = f"Failed to send InterfaceUtilization alert for {hostname}:{if_name}: {exc}"
                        logger.error(err)
                        result.errors.append(err)
                else:
                    util_state[key] = new_util_rec

        return port_admin_by_device_iface

    def _sync_health(
        self,
        up_devices_by_id: dict[str, dict[str, Any]],
        state: dict[str, Any],
        now: str,
        result: SyncCycleResult,
        *,
        port_admin_by_device_iface: dict[tuple[str, str], str] | None = None,
    ) -> None:
        try:
            health = self.observium.fetch_health()
        except ObserviumClientError as exc:
            err = f"Failed to fetch device health from Observium: {exc}"
            logger.error(err)
            result.errors.append(err)
            return

        up_devices_by_hostname = _index_devices_by_hostname(up_devices_by_id)

        # Processors (CPU)
        proc_state: dict[str, Any] = state.setdefault("processors", {})
        for proc in health.get("processors", []):
            device_id = _clean_str(proc.get("device_id"))
            proc_id = _clean_str(proc.get("processor_id"))
            device = _lookup_device(up_devices_by_id, up_devices_by_hostname, device_id, proc.get("hostname"))
            if not device or not proc_id:
                continue
            device_id = _clean_str(device.get("device_id")) or device_id
            result.processors_checked += 1
            key = f"{device_id}:{proc_id}"
            usage_pct = float(proc.get("usage_pct") or 0.0)
            prev = proc_state.get(key)
            prev_sev = prev.get("severity") if isinstance(prev, dict) else None
            new_sev = _evaluate_tiered_severity(
                usage_pct,
                previous_severity=prev_sev,
                warning_threshold=self.config.cpu_warning_pct,
                major_threshold=None,
                critical_threshold=self.config.cpu_critical_pct,
                hysteresis=self.config.health_hysteresis_pct,
            )
            should_emit = (prev_sev is None and new_sev != "normal") or (prev_sev is not None and prev_sev != new_sev)
            rec = {"device_id": device_id, "processor_id": proc_id, "severity": new_sev, "usage_pct": usage_pct, "last_seen_at": now}
            if should_emit:
                payload = _build_health_pct_alert_payload(
                    device,
                    event="ProcessorUsage",
                    metric_label="CPU",
                    entity_id=proc_id,
                    descr=_clean_str(proc.get("descr")),
                    usage_pct=usage_pct,
                    severity=new_sev,
                    config=self.config,
                    metric_tab="processor",
                )
                try:
                    self.alerta.send_alert(payload)
                    if new_sev == "normal":
                        result.recoveries_sent += 1
                    else:
                        result.alerts_sent += 1
                    proc_state[key] = rec
                except AlertaClientError as exc:
                    err = f"Failed to send ProcessorUsage alert for {key}: {exc}"
                    logger.error(err)
                    result.errors.append(err)
            else:
                proc_state[key] = rec

        # Memory pools
        mem_state: dict[str, Any] = state.setdefault("mempools", {})
        for mem in health.get("mempools", []):
            device_id = _clean_str(mem.get("device_id"))
            mem_id = _clean_str(mem.get("mempool_id"))
            device = _lookup_device(up_devices_by_id, up_devices_by_hostname, device_id, mem.get("hostname"))
            if not device or not mem_id:
                continue
            device_id = _clean_str(device.get("device_id")) or device_id
            result.mempools_checked += 1
            key = f"{device_id}:{mem_id}"
            usage_pct = float(mem.get("usage_pct") or 0.0)
            prev = mem_state.get(key)
            prev_sev = prev.get("severity") if isinstance(prev, dict) else None
            new_sev = _evaluate_tiered_severity(
                usage_pct,
                previous_severity=prev_sev,
                warning_threshold=self.config.mem_warning_pct,
                major_threshold=None,
                critical_threshold=self.config.mem_critical_pct,
                hysteresis=self.config.health_hysteresis_pct,
            )
            should_emit = (prev_sev is None and new_sev != "normal") or (prev_sev is not None and prev_sev != new_sev)
            rec = {"device_id": device_id, "mempool_id": mem_id, "severity": new_sev, "usage_pct": usage_pct, "last_seen_at": now}
            if should_emit:
                payload = _build_health_pct_alert_payload(
                    device,
                    event="MemoryUsage",
                    metric_label="Memory",
                    entity_id=mem_id,
                    descr=_clean_str(mem.get("descr")),
                    usage_pct=usage_pct,
                    severity=new_sev,
                    config=self.config,
                    metric_tab="mempool",
                )
                try:
                    self.alerta.send_alert(payload)
                    if new_sev == "normal":
                        result.recoveries_sent += 1
                    else:
                        result.alerts_sent += 1
                    mem_state[key] = rec
                except AlertaClientError as exc:
                    err = f"Failed to send MemoryUsage alert for {key}: {exc}"
                    logger.error(err)
                    result.errors.append(err)
            else:
                mem_state[key] = rec

        # Hardware sensors (temperature, power, optical DOM, etc.)
        sensor_state: dict[str, Any] = state.setdefault("sensors", {})
        for sensor in health.get("sensors", []):
            device_id = _clean_str(sensor.get("device_id"))
            sensor_id = _clean_str(sensor.get("sensor_id"))
            device = _lookup_device(up_devices_by_id, up_devices_by_hostname, device_id, sensor.get("hostname"))
            if not device or not sensor_id:
                continue
            device_id = _clean_str(device.get("device_id")) or device_id
            sensor_class = _clean_str(sensor.get("sensor_class")).lower()
            raw_state = _clean_str(sensor.get("state")).lower()
            # Skip non-fault 'age' sensors (e.g., "Configuration Running Last Changed") unless flagged
            if sensor_class == "age" and raw_state == "ok":
                continue

            result.sensors_checked += 1
            key = f"{device_id}:{sensor_id}"
            prev = sensor_state.get(key)
            prev_sev = prev.get("severity") if isinstance(prev, dict) else None

            # Safety guard: suppress optical/port sensor alerts while the matching switch port is administratively shut
            if self.config.ignore_shutdown_ports and port_admin_by_device_iface:
                descr_tokens = _clean_str(sensor.get("descr")).split()
                iface_token = descr_tokens[0].lower() if descr_tokens else ""
                if iface_token and port_admin_by_device_iface.get((device_id, iface_token)) == "down":
                    if prev_sev not in (None, "normal"):
                        close_payload = _build_sensor_alert_payload(sensor, device, severity="normal", config=self.config)
                        close_payload["text"] = f"{_clean_str(sensor.get('descr')) or sensor_id} — Port administratively shut down (ignored)"
                        try:
                            self.alerta.send_alert(close_payload)
                            result.recoveries_sent += 1
                            sensor_state.pop(key, None)
                        except AlertaClientError as exc:
                            err = f"Failed to clear SensorAlert for shut port {key}: {exc}"
                            logger.error(err)
                            result.errors.append(err)
                    continue

            if raw_state == "critical":
                new_sev = "critical"
            elif raw_state == "warning":
                new_sev = "major"
            elif sensor_class == "temperature" and sensor.get("value_num") is not None:
                val = float(sensor["value_num"])
                # Ignore clearly non-reading 'ok' strings; only compare numeric temperature
                new_sev = _evaluate_tiered_severity(
                    val,
                    previous_severity=prev_sev,
                    warning_threshold=self.config.sensor_temp_warning_c,
                    major_threshold=self.config.sensor_temp_warning_c,
                    critical_threshold=self.config.sensor_temp_critical_c,
                    hysteresis=3.0,
                )
            else:
                new_sev = "normal"

            current_value, _, _, _, curr_value_num = _sensor_value_fields(sensor)
            prev_value_str = _clean_str(prev.get("value")) if isinstance(prev, dict) else ""
            prev_value_raw = _clean_str(prev.get("value_raw")) if isinstance(prev, dict) else ""
            prev_value_num = prev.get("value_num") if isinstance(prev, dict) else None

            reading_changed = False
            if new_sev != "normal" and prev_sev == new_sev:
                if current_value and (
                    prev_value_str.lower() in _GENERIC_SENSOR_VALUES
                    or prev_value_raw.lower() in _GENERIC_SENSOR_VALUES
                ):
                    reading_changed = True
                elif prev_value_num is not None and curr_value_num is not None:
                    try:
                        if abs(curr_value_num - float(prev_value_num)) >= 0.5:
                            reading_changed = True
                    except (TypeError, ValueError):
                        pass

            should_emit = (
                (prev_sev is None and new_sev != "normal")
                or (prev_sev is not None and prev_sev != new_sev)
                or reading_changed
            )
            rec: dict[str, Any] = {
                "device_id": device_id,
                "sensor_id": sensor_id,
                "sensor_class": sensor_class,
                "severity": new_sev,
                "value_raw": current_value or _clean_str(sensor.get("value_raw")),
                "value_num": curr_value_num,
                "value": prev_value_str,
                "last_seen_at": now,
            }
            if should_emit:
                payload = _build_sensor_alert_payload(sensor, device, severity=new_sev, config=self.config)
                rec["value"] = payload["value"]
                try:
                    self.alerta.send_alert(payload)
                    if new_sev == "normal":
                        result.recoveries_sent += 1
                    else:
                        result.alerts_sent += 1
                    sensor_state[key] = rec
                except AlertaClientError as exc:
                    err = f"Failed to send SensorAlert for {key}: {exc}"
                    logger.error(err)
                    result.errors.append(err)
            else:
                sensor_state[key] = rec

    def _sync_eventlog(
        self,
        devices_by_id: dict[str, dict[str, Any]],
        state: dict[str, Any],
        now: str,
        is_bootstrap: bool,
        result: SyncCycleResult,
    ) -> None:
        try:
            entries = self.observium.fetch_eventlog()
        except ObserviumClientError as exc:
            err = f"Failed to fetch eventlog from Observium: {exc}"
            logger.error(err)
            result.errors.append(err)
            return

        filter_re = self.config.compiled_eventlog_filter
        ignore_re = self.config.compiled_eventlog_ignore
        event_state: dict[str, Any] = state.setdefault("eventlog", {})

        # On first run with empty eventlog state, seed existing entries silently to avoid history flood
        seed_only = is_bootstrap or len(event_state) == 0

        devices_by_hostname = _index_devices_by_hostname(devices_by_id)

        for entry in entries:
            event_id = _clean_str(entry.get("event_id"))
            if not event_id:
                continue
            result.eventlog_checked += 1
            if event_id in event_state:
                continue

            msg = _clean_str(entry.get("message"))
            if ignore_re and ignore_re.search(msg):
                event_state[event_id] = {"seen_at": now, "forwarded": False}
                continue
            if filter_re and not filter_re.search(msg):
                event_state[event_id] = {"seen_at": now, "forwarded": False}
                continue

            if seed_only:
                event_state[event_id] = {"seen_at": now, "forwarded": False}
                continue

            device = _lookup_device(
                devices_by_id,
                devices_by_hostname,
                _clean_str(entry.get("device_id")),
                entry.get("hostname"),
            )
            payload = _build_eventlog_alert_payload(entry, device, config=self.config)
            try:
                self.alerta.send_alert(payload)
                result.alerts_sent += 1
                event_state[event_id] = {"seen_at": now, "forwarded": True}
            except AlertaClientError as exc:
                err = f"Failed to forward Observium eventlog {event_id}: {exc}"
                logger.error(err)
                result.errors.append(err)

        # Keep eventlog dedup cache bounded
        if len(event_state) > 1000:
            oldest_keys = sorted(event_state.keys(), key=lambda k: str(event_state[k].get("seen_at", "")))[: len(event_state) - 1000]
            for k in oldest_keys:
                event_state.pop(k, None)

    def _sync_alerts(
        self,
        devices_by_id: dict[str, dict[str, Any]],
        state: dict[str, Any],
        now: str,
        result: SyncCycleResult,
    ) -> None:
        raw_alerts: list[dict[str, Any]] | None = None
        source_tag = "observium-alert"

        if self.config.observium_db_enabled and self.db_reader is not None:
            try:
                raw_alerts = self.db_reader.fetch_active_alert_table()
                source_tag = "observium-db"
            except ObserviumClientError as exc:
                err = f"Failed to read alert_table from MariaDB: {exc}"
                logger.error(err)
                result.errors.append(err)
                return
        else:
            try:
                raw_alerts = self.observium.fetch_alerts()
            except ObserviumAPIUnsupportedError as exc:
                if not self._alerts_api_unsupported_logged:
                    logger.warning(
                        "Observium /api/v0/alerts not available on this edition (%s). "
                        "Disable MONITOR_ALERTS or enable OBSERVIUM_DB_ENABLED.",
                        exc,
                    )
                    self._alerts_api_unsupported_logged = True
                return
            except ObserviumClientError as exc:
                err = f"Failed to fetch alerts from Observium: {exc}"
                logger.error(err)
                result.errors.append(err)
                return

        if raw_alerts is None:
            return

        alert_state: dict[str, Any] = state.setdefault("alerts", {})
        devices_by_hostname = _index_devices_by_hostname(devices_by_id)
        active_ids: set[str] = set()

        for entry in raw_alerts:
            alert_id = _clean_str(entry.get("alert_table_id") or entry.get("id"))
            if not alert_id:
                continue
            if "alert_ok" in entry and _parse_device_status(entry.get("alert_ok")) == 1:
                continue

            active_ids.add(alert_id)
            if alert_id in alert_state:
                alert_state[alert_id]["last_seen_at"] = now
                continue

            device_id = _clean_str(entry.get("device_id"))
            device = _lookup_device(devices_by_id, devices_by_hostname, device_id, entry.get("hostname"))
            payload = _build_observium_alert_payload(
                entry,
                device,
                is_recovery=False,
                config=self.config,
                source_tag=source_tag,
            )
            try:
                self.alerta.send_alert(payload)
                result.alerts_sent += 1
                alert_state[alert_id] = {
                    "alert_table_id": alert_id,
                    "device_id": device_id,
                    "hostname": payload["origin"],
                    "resource": payload["resource"],
                    "event": payload["event"],
                    "location": clean_location((device or {}).get("location")) or clean_location(entry.get("location")),
                    "last_seen_at": now,
                }
            except AlertaClientError as exc:
                err = f"Failed to send Observium alert {alert_id}: {exc}"
                logger.error(err)
                result.errors.append(err)

        for stale_id in list(alert_state.keys()):
            if stale_id in active_ids:
                continue
            prev = alert_state[stale_id]
            device = _lookup_device(
                devices_by_id,
                devices_by_hostname,
                _clean_str(prev.get("device_id")),
                prev.get("hostname"),
            )
            payload = _build_observium_alert_payload(
                {
                    "alert_table_id": stale_id,
                    "device_id": prev.get("device_id"),
                    "hostname": prev.get("hostname"),
                    "location": prev.get("location"),
                    "alert_name": prev.get("event"),
                },
                device,
                is_recovery=True,
                config=self.config,
                source_tag=source_tag,
            )
            payload["resource"] = prev.get("resource") or payload["resource"]
            try:
                self.alerta.send_alert(payload)
                result.recoveries_sent += 1
                alert_state.pop(stale_id, None)
            except AlertaClientError as exc:
                err = f"Failed to send recovery for Observium alert {stale_id}: {exc}"
                logger.error(err)
                result.errors.append(err)
