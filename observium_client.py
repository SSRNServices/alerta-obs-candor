from __future__ import annotations

import hashlib
import html
import logging
import re
import time
from typing import Any, Callable

import requests
import urllib3

logger = logging.getLogger(__name__)

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class ObserviumClientError(RuntimeError):
    """Raised when an Observium API call fails permanently or exhausts retries."""


class ObserviumAPIUnsupportedError(ObserviumClientError):
    """Raised when an optional Observium CE endpoint is unavailable (403/404)."""


def _request_with_retry(
    session: requests.Session,
    method: str,
    url: str,
    *,
    timeout: float,
    max_retries: int,
    backoff_factor: float,
    sleep_fn: Callable[[float], None] = time.sleep,
    **kwargs: Any,
) -> requests.Response:
    attempt = 0
    last_error: Exception | None = None

    while attempt <= max_retries:
        try:
            resp = session.request(method, url, timeout=timeout, **kwargs)
        except (requests.ConnectionError, requests.Timeout, requests.exceptions.ChunkedEncodingError) as exc:
            last_error = exc
            if attempt >= max_retries:
                break
            delay = backoff_factor * (2 ** attempt)
            logger.warning(
                "Transient error calling %s %s (attempt %d/%d): %s; retrying in %.2fs",
                method,
                url,
                attempt + 1,
                max_retries + 1,
                exc,
                delay,
            )
            if delay > 0:
                sleep_fn(delay)
            attempt += 1
            continue

        if resp.status_code in RETRYABLE_STATUS_CODES and attempt < max_retries:
            delay = backoff_factor * (2 ** attempt)
            logger.warning(
                "Retryable HTTP %d from %s %s (attempt %d/%d); retrying in %.2fs",
                resp.status_code,
                method,
                url,
                attempt + 1,
                max_retries + 1,
                delay,
            )
            if delay > 0:
                sleep_fn(delay)
            attempt += 1
            continue

        return resp

    raise ObserviumClientError(f"Request to {method} {url} failed after {max_retries + 1} attempts: {last_error}")


UNKNOWN_LOCATION_VALUES = {
    "",
    "unknown",
    "none",
    "n/a",
    "na",
    "null",
    "unset",
    "-",
    "beijing china",
    "beijing, china",
    "beijing",
}


def _upper_hostname(raw: Any) -> str:
    """Standardize device hostnames and sysNames to stripped ALL CAPS."""
    if raw is None:
        return ""
    return str(raw).strip().upper()


def clean_location(raw: Any) -> str:
    """Return a trimmed Observium location string, ignoring empty/placeholder/invalid defaults."""
    if raw is None:
        return ""
    loc = " ".join(str(raw).strip().split())
    if not loc or loc.lower() in UNKNOWN_LOCATION_VALUES:
        return ""
    return loc


def is_invalid_location_tag(raw: Any) -> bool:
    """Return True if a tag matches a known invalid/default Observium location placeholder."""
    if raw is None:
        return False
    norm = " ".join(str(raw).strip().lower().split())
    return bool(norm) and norm in UNKNOWN_LOCATION_VALUES


_ADMIN_DOWN_VALUES = {"down", "shutdown", "admin down", "administratively down", "disabled"}
_ADMIN_DOWN_LABEL_RE = re.compile(r"^(?:shutdown|admin\s*down|administratively\s*down|disabled)$", re.IGNORECASE)
_PAGENO_LINK_RE = re.compile(r'href="(ports/[^"]*pageno=(\d+)[^"]*)"', re.IGNORECASE)


def _normalize_admin_status(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text in _ADMIN_DOWN_VALUES:
        return "down"
    if text in {"up", "enabled", "ok"}:
        return "up"
    return text


def _normalize_oper_status(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text in {"down", "lowerlayerdown", "notpresent", "dormant", "error"}:
        return "down"
    if text in {"up", "ok"}:
        return "up"
    return text


def _normalize_record_names(item: dict[str, Any], *, is_port: bool = False) -> dict[str, Any]:
    if item.get("hostname") not in (None, ""):
        item["hostname"] = _upper_hostname(item["hostname"])
    if item.get("sysName") not in (None, ""):
        item["sysName"] = _upper_hostname(item["sysName"])
    if "location" in item:
        item["location"] = clean_location(item.get("location"))
    if is_port:
        admin_raw = item.get("admin_status") if item.get("admin_status") not in (None, "") else item.get("ifAdminStatus")
        oper_raw = item.get("oper_status") if item.get("oper_status") not in (None, "") else item.get("ifOperStatus")
        if admin_raw not in (None, ""):
            admin_norm = _normalize_admin_status(admin_raw)
            item["admin_status"] = admin_norm
            item["ifAdminStatus"] = admin_norm
        if oper_raw not in (None, ""):
            oper_norm = _normalize_oper_status(oper_raw)
            item["oper_status"] = oper_norm
            item["ifOperStatus"] = oper_norm
    return item


def _extract_collection(payload: Any, key: str) -> list[dict[str, Any]]:
    """Normalize Observium REST responses where records may be a dict keyed by id or a list."""
    if not isinstance(payload, dict):
        raise ObserviumClientError(f"Unexpected Observium JSON root type: {type(payload).__name__}")

    status = str(payload.get("status", "ok")).lower()
    if status not in {"ok", "success", "200", ""}:
        message = payload.get("message") or payload.get("error") or status
        raise ObserviumClientError(f"Observium API returned error status: {message}")

    raw = payload.get(key)
    if raw is None:
        return []
    is_port = key == "ports"
    if isinstance(raw, list):
        return [_normalize_record_names(dict(item), is_port=is_port) for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        items: list[dict[str, Any]] = []
        for map_key, value in raw.items():
            if not isinstance(value, dict):
                continue
            item = dict(value)
            id_field = {
                "devices": "device_id",
                "ports": "port_id",
                "alerts": "alert_table_id",
            }.get(key)
            if id_field and item.get(id_field) in (None, ""):
                item[id_field] = str(map_key)
            items.append(_normalize_record_names(item, is_port=is_port))
        return items
    raise ObserviumClientError(f"Unexpected Observium '{key}' type: {type(raw).__name__}")


_TR_RE = re.compile(r"<tr([^>]*)>(.*?)</tr>", re.DOTALL | re.IGNORECASE)
_DEVICE_ROW_RE = re.compile(
    r'<tr([^>]*?)onclick="openLink\(\'device/device=(\d+)/\'\)"[^>]*>(.*?)</tr>',
    re.DOTALL | re.IGNORECASE,
)
_TD_RE = re.compile(r"<td[^>]*>(.*?)</td>", re.DOTALL | re.IGNORECASE)
_TD_SPLIT_RE = re.compile(r"<td[^>]*>(.*?)(?=</td>|<td\b|\Z)", re.DOTALL | re.IGNORECASE)
_CLASS_RE = re.compile(r'class="([^"]*)"', re.IGNORECASE)
_DEVICE_LINK_RE = re.compile(r'data-eid="(\d+)"[^>]*data-etype="device"[^>]*>([^<]+)</a>', re.IGNORECASE)
_DEVICE_LINK_ALT_RE = re.compile(r'href="device/device=(\d+)/[^"]*"[^>]*>([^<]+)</a>', re.IGNORECASE)
_DEVICE_NAME_ONLY_RE = re.compile(r'data-etype="device"[^>]*>([^<]+)</a>', re.IGNORECASE)
_PORT_LINK_RE = re.compile(r'href="device/device=(\d+)/tab=port/port=(\d+)/"[^>]*>([^<]+)</a>', re.IGNORECASE)
_ENTITY_LINK_RE = re.compile(
    r'data-eid="(\d+)"[^>]*data-etype="(processor|mempool|sensor)"[^>]*>([^<]+)</a>',
    re.IGNORECASE,
)
_SENSOR_METRIC_RE = re.compile(r"/metric=([a-z0-9_-]+)/", re.IGNORECASE)
_OS_ICON_RE = re.compile(r"/images/os/([a-z0-9._-]+)\.(?:svg|png|gif)", re.IGNORECASE)
_DOWN_STATUS_RE = re.compile(r"Down\s*\(([^)]+)\)\s*(.*)", re.IGNORECASE)
_TAG_RE = re.compile(r"<(?!br\b)[^>]+>", re.IGNORECASE)
_BR_RE = re.compile(r"<br\s*/?>", re.IGNORECASE)
_LOC_BREAK_RE = re.compile(r"<(?:br\s*/?|/?(?:small|div|p)\b[^>]*)>", re.IGNORECASE)
_TOOLTIP_RE = re.compile(r'data-tooltip="[^"]*"', re.IGNORECASE)
_BAR_WIDTH_RE = re.compile(r'<div[^>]*class="bar"[^>]*style="[^"]*width:\s*([0-9]+(?:\.[0-9]+)?)\s*%', re.IGNORECASE)
_RATE_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*([kmgte]?bps)", re.IGNORECASE)
_PCT_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*%")
_UPTIME_PART_RE = re.compile(r"(\d+)\s*([ywdhms])", re.IGNORECASE)
_NUM_UNIT_RE = re.compile(r"(-?\d+(?:\.\d+)?)\s*(°C|degC|dBm|mA|kW|kV|mV|V|A|W|C|RPM|Hz|%)?", re.IGNORECASE)
_GENERIC_SENSOR_STATE_WORDS = {"alert", "ok", "normal", "warning", "warn", "critical", "error", "unknown", "down", "up"}
_SENSOR_CLASS_NAMES = {
    "dbm", "temperature", "voltage", "current", "power", "load", "age",
    "frequency", "fanspeed", "humidity", "pressure", "airflow", "runtime",
    "waterflow", "count", "distance", "snr", "attenuation", "chromatic_dispersion",
    "delay", "state", "status", "signal", "quality", "volume", "capacity",
}
_LIMIT_LOW_HIGH_RE = re.compile(
    r"low\s*[:=]\s*(-?\d+(?:\.\d+)?)\s*([a-zA-Z°%]+)?.*?high\s*[:=]\s*(-?\d+(?:\.\d+)?)\s*([a-zA-Z°%]+)?",
    re.IGNORECASE,
)
_LIMIT_LOW_ONLY_RE = re.compile(r"low\s*[:=]\s*(-?\d+(?:\.\d+)?)\s*([a-zA-Z°%]+)?", re.IGNORECASE)
_LIMIT_HIGH_ONLY_RE = re.compile(r"high\s*[:=]\s*(-?\d+(?:\.\d+)?)\s*([a-zA-Z°%]+)?", re.IGNORECASE)
_LIMIT_OBS_DASH_RE = re.compile(
    r"^\s*([^\s(]+)(?:\s*\(([^)]*)\))?\s*-\s*(?:\(([^)]*)\)\s*)?([^\s)]+)\s*$"
)
_SENSOR_ID_FALLBACK_RE = re.compile(r"(?:id|sensor)=(\d+)", re.IGNORECASE)

_UNIT_MULTIPLIERS = {
    "bps": 1.0,
    "kbps": 1e3,
    "mbps": 1e6,
    "gbps": 1e9,
    "tbps": 1e12,
    "ebps": 1e15,
}
_UPTIME_SECONDS = {
    "y": 365 * 86400,
    "w": 7 * 86400,
    "d": 86400,
    "h": 3600,
    "m": 60,
    "s": 1,
}


def _cell_lines(raw_html: str) -> list[str]:
    """Split an HTML table cell on <br> tags and strip markup into clean text lines."""
    normalized = _BR_RE.sub("\n", raw_html)
    without_tags = _TAG_RE.sub("", normalized)
    unescaped = html.unescape(without_tags)
    return [" ".join(line.split()) for line in unescaped.splitlines() if line.strip()]


def _strip_tags(raw_html: str) -> str:
    cleaned = _TOOLTIP_RE.sub("", raw_html)
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", cleaned)).split())


def _format_sensor_reading(value_num: float | None, unit: str, fallback_raw: str = "") -> str:
    """Format a numeric sensor reading with clean unit spacing (2 decimals for dBm)."""
    if value_num is None:
        return fallback_raw.strip()
    if unit.lower() == "dbm":
        return f"{value_num:.2f} dBm"
    if fallback_raw.strip():
        return fallback_raw.strip()
    if unit:
        return f"{value_num:g}{unit}"
    return f"{value_num:g}"


def _parse_limit_token(token: str, default_unit: str = "") -> tuple[str, float | None]:
    text = (token or "").strip()
    if not text or text in {"∞", "&infin;", "-", "n/a", "N/A", "inf", "-inf"}:
        return "", None
    match = _NUM_UNIT_RE.search(text)
    if not match:
        return "", None
    try:
        num = float(match.group(1))
    except ValueError:
        return "", None
    unit = match.group(2) or default_unit
    return _format_sensor_reading(num, unit, text), num


def parse_sensor_limits(limits_raw: str, default_unit: str = "") -> tuple[str, float | None, str, float | None]:
    """Parse Observium CE sensor limit strings into (low_str, low_num, high_str, high_num)."""
    text = html.unescape(limits_raw or "").strip()
    if not text:
        return "", None, "", None

    lh = _LIMIT_LOW_HIGH_RE.search(text)
    if lh:
        low_unit = lh.group(2) or default_unit
        high_unit = lh.group(4) or low_unit or default_unit
        low_num = float(lh.group(1))
        high_num = float(lh.group(3))
        low_str = _format_sensor_reading(low_num, low_unit, f"{lh.group(1)}{low_unit}")
        high_str = _format_sensor_reading(high_num, high_unit, f"{lh.group(3)}{high_unit}")
        return low_str, low_num, high_str, high_num

    dash = _LIMIT_OBS_DASH_RE.match(text)
    if dash:
        low_str, low_num = _parse_limit_token(dash.group(1), default_unit)
        high_str, high_num = _parse_limit_token(dash.group(4), default_unit)
        return low_str, low_num, high_str, high_num

    low_str, low_num = "", None
    high_str, high_num = "", None
    lo = _LIMIT_LOW_ONLY_RE.search(text)
    if lo:
        unit = lo.group(2) or default_unit
        low_num = float(lo.group(1))
        low_str = _format_sensor_reading(low_num, unit, f"{lo.group(1)}{unit}")
    hi = _LIMIT_HIGH_ONLY_RE.search(text)
    if hi:
        unit = hi.group(2) or default_unit
        high_num = float(hi.group(1))
        high_str = _format_sensor_reading(high_num, unit, f"{hi.group(1)}{unit}")
    return low_str, low_num, high_str, high_num


def compute_breach_direction(
    value_num: float | None,
    limit_low_num: float | None,
    limit_high_num: float | None,
) -> str:
    """Return 'High', 'Low', or '' based on sensor value vs. threshold limits."""
    if value_num is None:
        return ""
    if limit_high_num is not None and value_num > limit_high_num:
        return "High"
    if limit_low_num is not None and value_num < limit_low_num:
        return "Low"
    return ""


def parse_rate_to_bps(raw: str) -> float:
    """Convert Observium formatted bitrate string (e.g. '35.5Mbps') to bits per second."""
    match = _RATE_RE.search(raw or "")
    if not match:
        return 0.0
    value = float(match.group(1))
    unit = match.group(2).lower()
    return value * _UNIT_MULTIPLIERS.get(unit, 1.0)


def parse_pct(raw: str) -> float | None:
    match = _PCT_RE.search(raw or "")
    if not match:
        return None
    return float(match.group(1))


def parse_uptime_seconds(raw: Any) -> int | None:
    """Parse integer seconds or Observium duration string ('1y 99d 7h 33m 2s')."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if text.isdigit():
        return int(text)
    parts = _UPTIME_PART_RE.findall(text)
    if not parts:
        return None
    return sum(int(qty) * _UPTIME_SECONDS[unit.lower()] for qty, unit in parts)


def _extract_device_link(raw_html: str) -> tuple[str, str]:
    m = _DEVICE_LINK_RE.search(raw_html)
    if m:
        return m.group(1), html.unescape(m.group(2)).strip()
    m2 = _DEVICE_LINK_ALT_RE.search(raw_html)
    if m2:
        return m2.group(1), html.unescape(m2.group(2)).strip()
    return "", ""


def _extract_percbar_used_pct(raw_html: str) -> float | None:
    """Extract used % from Observium percbar (first .bar div width is used %)."""
    cleaned = _TOOLTIP_RE.sub("", raw_html)
    m = _BAR_WIDTH_RE.search(cleaned)
    if m:
        return float(m.group(1))
    return parse_pct(_strip_tags(cleaned))


def _extract_row_location(row_td: str) -> str:
    """Extract location strictly from secondary line(s) within a single device table cell."""
    normalized = _LOC_BREAK_RE.sub("\n", row_td)
    without_tags = _TAG_RE.sub("", normalized)
    unescaped = html.unescape(without_tags)
    lines = [" ".join(line.split()) for line in unescaped.splitlines() if line.strip()]
    if len(lines) < 2:
        return ""
    return clean_location(lines[1])


def parse_devices_html(page_html: str) -> list[dict[str, Any]]:
    """Parse Observium CE /devices/format=detail/ HTML table into device dicts."""
    devices: list[dict[str, Any]] = []
    for match in _DEVICE_ROW_RE.finditer(page_html):
        attrs, device_id, inner = match.group(1), match.group(2), match.group(3)
        cls_match = _CLASS_RE.search(attrs)
        row_classes = set(cls_match.group(1).lower().split() if cls_match else [])

        is_disabled = "disabled" in row_classes
        is_ignored = "ignore" in row_classes or "ignored" in row_classes
        is_down = bool(row_classes & {"error", "down"})

        name_match = _DEVICE_NAME_ONLY_RE.search(inner)
        tds = _TD_RE.findall(inner)

        hostname = _upper_hostname(html.unescape(name_match.group(1))) if name_match else f"DEVICE-{device_id}"
        location = ""
        if len(tds) > 2:
            row_td = tds[2]
            location = _extract_row_location(row_td)

        os_icon_match = _OS_ICON_RE.search(tds[1]) if len(tds) > 1 else None
        os_name = os_icon_match.group(1).lower() if os_icon_match else ""
        version = ""
        hardware = ""
        if len(tds) > 4:
            c4_lines = _cell_lines(tds[4])
            if c4_lines:
                version = c4_lines[0]
            if len(c4_lines) > 1:
                hardware = c4_lines[1]

        status_type = "snmp"
        uptime = ""
        last_polled = ""
        sys_name = hostname
        if len(tds) > 5:
            c5_lines = _cell_lines(tds[5])
            if c5_lines:
                uptime_line = c5_lines[0]
                down_match = _DOWN_STATUS_RE.match(uptime_line)
                if down_match:
                    is_down = True
                    status_type = down_match.group(1).strip().lower()
                    downtime_dur = down_match.group(2).strip()
                    last_polled = f"down for {downtime_dur}" if downtime_dur else ""
                else:
                    uptime = uptime_line
            if len(c5_lines) > 1:
                sys_name = _upper_hostname(c5_lines[1])

        devices.append(
            {
                "device_id": str(device_id),
                "hostname": hostname,
                "sysName": sys_name,
                "status": "0" if is_down else "1",
                "status_type": status_type,
                "location": location,
                "hardware": hardware,
                "os": os_name,
                "version": version,
                "uptime": uptime,
                "last_polled": last_polled,
                "disabled": "1" if is_disabled else "0",
                "ignore": "1" if is_ignored else "0",
            }
        )

    return devices


def parse_ports_html(
    page_html: str,
    *,
    default_device_id: str = "",
    default_hostname: str = "",
) -> list[dict[str, Any]]:
    """Parse Observium CE /ports/format=list_basic/ (or single-device tab=ports) HTML."""
    ports: list[dict[str, Any]] = []
    for tr_match in _TR_RE.finditer(page_html):
        attrs, inner = tr_match.group(1), tr_match.group(2)
        port_match = _PORT_LINK_RE.search(inner)
        if not port_match:
            continue

        device_id = port_match.group(1) or default_device_id
        port_id = port_match.group(2)
        if_name = html.unescape(port_match.group(3)).strip()

        cls_match = _CLASS_RE.search(attrs)
        row_classes = set(cls_match.group(1).lower().split() if cls_match else [])

        tds = _TD_RE.findall(inner)
        # Check explicit short status badges (outside ifAlias/description) for shutdown/admin-down
        has_shutdown_badge = False
        for idx, td in enumerate(tds):
            if 'data-etype="port"' in td or 'data-etype="device"' in td:
                continue
            for line in _cell_lines(td):
                if _ADMIN_DOWN_LABEL_RE.match(line):
                    has_shutdown_badge = True
                    break
            if has_shutdown_badge:
                break

        if row_classes & {"disabled", "ignore", "ignored", "shutdown"} or has_shutdown_badge:
            admin_status = "down"
            oper_status = "down"
        elif row_classes & {"error", "down", "warning"}:
            admin_status = "up"
            oper_status = "down"
        else:
            admin_status = "up"
            oper_status = "up"

        hostname = _upper_hostname(default_hostname)
        if len(tds) > 2:
            _, parsed_host = _extract_device_link(tds[2])
            if parsed_host:
                hostname = _upper_hostname(parsed_host)

        if_alias = ""
        in_rate = "0bps"
        out_rate = "0bps"
        in_util_pct = 0.0
        out_util_pct = 0.0
        if_speed = ""

        # Bulk /ports/format=list_basic/ layout: td[3]=port+alias, td[4]=rates, td[5]=util%, td[7]=speed
        if len(tds) >= 8 and _PORT_LINK_RE.search(tds[3]):
            p_lines = _cell_lines(tds[3])
            if len(p_lines) > 1:
                if_alias = p_lines[1]
            r_lines = _cell_lines(tds[4])
            if len(r_lines) >= 1:
                in_rate = r_lines[0]
            if len(r_lines) >= 2:
                out_rate = r_lines[1]
            u_lines = _cell_lines(tds[5])
            if len(u_lines) >= 1:
                in_util_pct = parse_pct(u_lines[0]) or 0.0
            if len(u_lines) >= 2:
                out_util_pct = parse_pct(u_lines[1]) or 0.0
            s_lines = _cell_lines(tds[7])
            if s_lines:
                if_speed = s_lines[0]
        elif len(tds) >= 3:
            # Single-device /device/device=X/tab=ports/ fallback layout
            p_lines = _cell_lines(tds[2])
            if len(p_lines) > 1:
                if_alias = p_lines[1]
            for td in tds[3:]:
                lines = _cell_lines(td)
                joined = " ".join(lines)
                if not if_speed and re.search(r"\b\d+(?:\.\d+)?[GMK]bps\b", joined) and "pps" not in joined.lower():
                    if len(lines) >= 1 and "%" not in lines[0]:
                        # Skip rate cell (has arrow icons); speed cell usually has MTU line or single Gbps
                        if "icon-circle-arrow" not in td and re.fullmatch(r"\d+(?:\.\d+)?[GMK]?bps", lines[0], re.I):
                            if_speed = lines[0]
                if "icon-circle-arrow" in td:
                    if "%" in joined and len(lines) >= 2:
                        in_util_pct = parse_pct(lines[0]) or 0.0
                        out_util_pct = parse_pct(lines[1]) or 0.0
                    elif "bps" in joined.lower() and len(lines) >= 2:
                        in_rate = lines[0]
                        out_rate = lines[1]

        ports.append(
            {
                "port_id": str(port_id),
                "device_id": str(device_id),
                "hostname": hostname,
                "ifName": if_name,
                "ifDescr": if_name,
                "ifAlias": if_alias,
                "ifAdminStatus": admin_status,
                "ifOperStatus": oper_status,
                "admin_status": admin_status,
                "oper_status": oper_status,
                "ifSpeed": if_speed,
                "in_rate": in_rate,
                "out_rate": out_rate,
                "in_bps": parse_rate_to_bps(in_rate),
                "out_bps": parse_rate_to_bps(out_rate),
                "in_util_pct": in_util_pct,
                "out_util_pct": out_util_pct,
            }
        )

    return ports


def parse_processors_html(page_html: str) -> list[dict[str, Any]]:
    """Parse Observium CE /health/metric=processor/ HTML table."""
    processors: list[dict[str, Any]] = []
    for tr_match in _TR_RE.finditer(page_html):
        inner = tr_match.group(2)
        if 'data-etype="processor"' not in inner:
            continue
        ent_match = _ENTITY_LINK_RE.search(inner)
        if not ent_match or ent_match.group(2).lower() != "processor":
            continue

        tds = _TD_RE.findall(inner)
        device_id, hostname = _extract_device_link(tds[1]) if len(tds) > 1 else ("", "")
        proc_id = ent_match.group(1)
        descr = html.unescape(ent_match.group(3)).strip()

        usage_pct: float | None = None
        for td in tds[3:]:
            if "percbar" in td or "%" in td:
                usage_pct = _extract_percbar_used_pct(td)
                if usage_pct is not None:
                    break

        if not device_id or usage_pct is None:
            continue

        processors.append(
            {
                "processor_id": str(proc_id),
                "device_id": str(device_id),
                "hostname": _upper_hostname(hostname),
                "descr": descr,
                "usage_pct": usage_pct,
            }
        )
    return processors


def parse_mempools_html(page_html: str) -> list[dict[str, Any]]:
    """Parse Observium CE /health/metric=mempool/ HTML table."""
    mempools: list[dict[str, Any]] = []
    for tr_match in _TR_RE.finditer(page_html):
        inner = tr_match.group(2)
        if 'data-etype="mempool"' not in inner:
            continue
        ent_match = _ENTITY_LINK_RE.search(inner)
        if not ent_match or ent_match.group(2).lower() != "mempool":
            continue

        tds = _TD_RE.findall(inner)
        device_id, hostname = _extract_device_link(tds[1]) if len(tds) > 1 else ("", "")
        mempool_id = ent_match.group(1)
        descr = html.unescape(ent_match.group(3)).strip()

        usage_pct: float | None = None
        if len(tds) > 5:
            usage_pct = parse_pct(_strip_tags(tds[5]))
        if usage_pct is None and len(tds) > 4:
            usage_pct = _extract_percbar_used_pct(tds[4])

        if not device_id or usage_pct is None:
            continue

        mempools.append(
            {
                "mempool_id": str(mempool_id),
                "device_id": str(device_id),
                "hostname": _upper_hostname(hostname),
                "descr": descr,
                "usage_pct": usage_pct,
            }
        )
    return mempools


def parse_sensors_html(
    page_html: str,
    *,
    default_sensor_class: str = "",
    default_device_id: str = "",
    default_hostname: str = "",
) -> list[dict[str, Any]]:
    """Parse Observium CE /health/metric=sensors/, /health/metric=dbm/, or device health HTML tables."""
    sensors: list[dict[str, Any]] = []
    for tr_match in _TR_RE.finditer(page_html):
        attrs, inner = tr_match.group(1), tr_match.group(2)
        if 'data-etype="sensor"' not in inner:
            continue
        ent_match = _ENTITY_LINK_RE.search(inner)
        if not ent_match or ent_match.group(2).lower() != "sensor":
            continue

        cls_match = _CLASS_RE.search(attrs)
        row_classes = set(cls_match.group(1).lower().split() if cls_match else [])
        # Observium CE omits the closing </td> on the final Value column before </tr>
        tds = _TD_SPLIT_RE.findall(inner)
        if not tds:
            continue

        device_id, hostname = "", ""
        if len(tds) > 1:
            device_id, hostname = _extract_device_link(tds[1])
        if not device_id:
            device_id = str(default_device_id or "")
        if not hostname:
            hostname = default_hostname
        sensor_id = ent_match.group(1) or ""
        if not sensor_id:
            m_sid = _SENSOR_ID_FALLBACK_RE.search(inner)
            if m_sid:
                sensor_id = m_sid.group(1)
        descr = html.unescape(ent_match.group(3)).strip()

        m_metric = _SENSOR_METRIC_RE.search(inner)
        url_class = m_metric.group(1).lower() if m_metric else ""

        # Identify column layout dynamically across combined /health/metric=sensors/,
        # metric-specific /health/metric=dbm/, and single-device tab=health/metric=dbm/ views.
        sensor_class = url_class or default_sensor_class.lower()
        limits = ""
        event_text = ""
        value_cell_text = ""

        # Strip marker cell and locate description index by finding data-etype="sensor"
        descr_idx = -1
        for i, td in enumerate(tds):
            if 'data-etype="sensor"' in td:
                descr_idx = i
                break

        if descr_idx >= 0:
            after = tds[descr_idx + 1 :]
            # Skip MIB/OID label-group cell present on single-device health pages
            if after and "label-group" in after[0]:
                after = after[1:]
            # Combined /health/metric=sensors/ includes a class badge column right after descr
            if after:
                cand_cls = _strip_tags(after[0]).lower()
                if cand_cls in _SENSOR_CLASS_NAMES:
                    sensor_class = cand_cls
                    after = after[1:]
            if after:
                limits = _strip_tags(after[0])
            # Trailing cells: [..., history, last_changed, event, value] or [..., event, value]
            if len(after) >= 3:
                event_text = _strip_tags(after[-2]).lower()
                value_cell_text = _strip_tags(after[-1])
            elif len(after) >= 2:
                value_cell_text = _strip_tags(after[-1])

        if value_cell_text.lower() in _GENERIC_SENSOR_STATE_WORDS:
            if not event_text:
                event_text = value_cell_text.lower()
            value_cell_text = ""

        value_num: float | None = None
        unit = "dBm" if sensor_class == "dbm" else ""
        if value_cell_text:
            num_match = _NUM_UNIT_RE.search(value_cell_text)
            if num_match:
                try:
                    value_num = float(num_match.group(1))
                    if num_match.group(2):
                        unit = num_match.group(2)
                except ValueError:
                    value_num = None

        current_value = _format_sensor_reading(value_num, unit, value_cell_text) if value_cell_text else ""
        limit_low, limit_low_num, limit_high, limit_high_num = parse_sensor_limits(limits, default_unit=unit)
        breach_direction = compute_breach_direction(value_num, limit_low_num, limit_high_num)

        if row_classes & {"error", "down", "alert", "critical"} or event_text in {"alert", "critical", "error", "down"}:
            state = "critical"
        elif row_classes & {"warning", "warn"} or event_text in {"warning", "warn"}:
            state = "warning"
        else:
            state = "ok"

        if not device_id or not sensor_id:
            continue

        sensors.append(
            {
                "sensor_id": str(sensor_id),
                "device_id": str(device_id),
                "hostname": _upper_hostname(hostname),
                "sensor_class": sensor_class,
                "descr": descr,
                "limits": limits,
                "limit_low": limit_low,
                "limit_low_num": limit_low_num,
                "limit_high": limit_high,
                "limit_high_num": limit_high_num,
                "current_value": current_value,
                "value_raw": current_value or event_text or state,
                "value_num": value_num,
                "unit": unit,
                "breach_direction": breach_direction,
                "state": state,
            }
        )
    return sensors


def parse_eventlog_html(page_html: str) -> list[dict[str, Any]]:
    """Parse Observium CE /eventlog/ HTML table."""
    events: list[dict[str, Any]] = []
    for tr_match in _TR_RE.finditer(page_html):
        attrs, inner = tr_match.group(1), tr_match.group(2)
        tds = _TD_RE.findall(inner)
        if len(tds) < 5:
            continue
        timestamp = _strip_tags(tds[1])
        if not re.match(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}", timestamp):
            continue

        device_id, hostname = _extract_device_link(tds[2])
        if not hostname:
            continue

        entity_type = _strip_tags(tds[3])
        message = _strip_tags(tds[4])
        cls_match = _CLASS_RE.search(attrs)
        row_classes = set(cls_match.group(1).lower().split() if cls_match else [])

        if row_classes & {"error", "down", "critical"}:
            severity = "critical"
        elif "warning" in row_classes:
            severity = "warning"
        elif "information" in row_classes:
            severity = "informational"
        else:
            severity = "normal"

        digest = hashlib.sha1(f"{timestamp}|{device_id}|{entity_type}|{message}".encode("utf-8")).hexdigest()[:16]
        events.append(
            {
                "event_id": digest,
                "timestamp": timestamp,
                "device_id": str(device_id),
                "hostname": _upper_hostname(hostname),
                "entity_type": entity_type,
                "message": message,
                "severity": severity,
            }
        )
    return events


class ObserviumClient:
    """HTTP client for Observium CE (REST API /api/v0/* with authenticated CE web view fallback)."""

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        *,
        verify_ssl: bool = True,
        timeout: float = 15.0,
        max_retries: int = 3,
        backoff_factor: float = 1.0,
        device_cache_ttl_seconds: float = 300.0,
        session: requests.Session | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.device_cache_ttl_seconds = max(0.0, float(device_cache_ttl_seconds))
        self.sleep_fn = sleep_fn
        self._monotonic_fn = monotonic_fn
        self._use_html_devices = False
        self._use_html_ports = False
        self._device_cache: dict[str, dict[str, Any]] = {}
        self._device_by_hostname: dict[str, dict[str, Any]] = {}
        self._device_cache_updated_at: float | None = None
        self._sensor_cache: dict[str, dict[str, Any]] = {}
        self.session = session or requests.Session()
        self.session.auth = (username, password)
        self.session.headers.setdefault("Accept", "application/json")
        self.session.headers.setdefault("User-Agent", "candor-obs-alerta-bridge/2.0")
        self.session.verify = verify_ssl

        if not verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _get(self, path: str, *, allow_unsupported: bool = False, params: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        resp = _request_with_retry(
            self.session,
            "GET",
            url,
            timeout=self.timeout,
            max_retries=self.max_retries,
            backoff_factor=self.backoff_factor,
            sleep_fn=self.sleep_fn,
            params=params,
        )
        if allow_unsupported and resp.status_code in {403, 404, 405, 501}:
            raise ObserviumAPIUnsupportedError(f"Observium endpoint {path} returned HTTP {resp.status_code}")
        if resp.status_code >= 400:
            raise ObserviumClientError(
                f"Observium GET {path} failed with HTTP {resp.status_code}: {resp.text[:300]}"
            )
        try:
            return resp.json()
        except ValueError as exc:
            ct = (resp.headers.get("Content-Type") or "").lower()
            if "text/html" in ct or resp.text.lstrip().startswith(("<!DOCTYPE", "<html")):
                raise ObserviumAPIUnsupportedError(
                    f"Observium GET {path} returned HTML instead of JSON (likely Observium CE without /api/v0)"
                ) from exc
            raise ObserviumClientError(f"Observium GET {path} returned invalid JSON: {exc}") from exc

    def _get_html(self, path: str) -> str:
        url = f"{self.base_url}{path}"
        resp = _request_with_retry(
            self.session,
            "GET",
            url,
            timeout=self.timeout,
            max_retries=self.max_retries,
            backoff_factor=self.backoff_factor,
            sleep_fn=self.sleep_fn,
            headers={"Accept": "text/html,application/xhtml+xml"},
        )
        if resp.status_code >= 400:
            raise ObserviumClientError(
                f"Observium GET {path} failed with HTTP {resp.status_code}: {resp.text[:300]}"
            )
        if 'name="password"' in resp.text.lower():
            raise ObserviumClientError(
                f"Observium returned a login page for {path}; check OBSERVIUM_USER and OBSERVIUM_PASS."
            )
        return resp.text

    def _fetch_devices_via_html(self) -> list[dict[str, Any]]:
        body = self._get_html("/devices/format=detail/")
        devices = parse_devices_html(body)
        if not devices:
            raise ObserviumClientError(
                "Observium /devices/format=detail/ HTML contained no parseable device rows."
            )
        return devices

    def is_device_cache_stale(self) -> bool:
        """Return True if the device metadata/location cache is empty or past its TTL."""
        if not self._device_cache or self._device_cache_updated_at is None:
            return True
        if self.device_cache_ttl_seconds <= 0:
            return True
        return (self._monotonic_fn() - self._device_cache_updated_at) >= self.device_cache_ttl_seconds

    def get_known_locations(self) -> set[str]:
        """Return all valid sanitized location names currently present in the device cache."""
        locations: set[str] = set()
        for dev in self._device_cache.values():
            loc = clean_location(dev.get("location"))
            if loc:
                locations.add(loc)
        return locations

    def get_cached_device(self, device_id: str | int) -> dict[str, Any] | None:
        return self._device_cache.get(str(device_id))

    def get_cached_device_by_hostname(self, hostname: str) -> dict[str, Any] | None:
        key = str(hostname or "").strip().lower()
        if not key:
            return None
        return self._device_by_hostname.get(key)

    def get_device_location(
        self,
        *,
        device_id: str | int | None = None,
        hostname: str | None = None,
        refresh_if_stale: bool = False,
    ) -> str:
        if refresh_if_stale and self.is_device_cache_stale():
            try:
                self.fetch_devices()
            except ObserviumClientError as exc:
                logger.warning("Failed refreshing stale Observium device cache: %s", exc)
        device: dict[str, Any] | None = None
        if device_id not in (None, ""):
            device = self.get_cached_device(device_id)  # type: ignore[arg-type]
        if device is None and hostname:
            device = self.get_cached_device_by_hostname(hostname)
        if device is None:
            return ""
        return clean_location(device.get("location"))

    def _update_device_cache(self, devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for d in devices:
            if "location" in d:
                d["location"] = clean_location(d.get("location"))
        self._device_cache = {
            str(d["device_id"]): d for d in devices if d.get("device_id") not in (None, "")
        }
        by_host: dict[str, dict[str, Any]] = {}
        for d in devices:
            for field in ("hostname", "sysName"):
                name = str(d.get(field) or "").strip().lower()
                if name:
                    by_host[name] = d
        self._device_by_hostname = by_host
        self._device_cache_updated_at = self._monotonic_fn()
        return devices

    def fetch_devices(self) -> list[dict[str, Any]]:
        if self._use_html_devices:
            return self._update_device_cache(self._fetch_devices_via_html())
        try:
            payload = self._get("/api/v0/devices")
            return self._update_device_cache(_extract_collection(payload, "devices"))
        except ObserviumAPIUnsupportedError as exc:
            logger.info(
                "%s; switching to authenticated Observium CE web view (/devices/format=detail/).",
                exc,
            )
            self._use_html_devices = True
            return self._update_device_cache(self._fetch_devices_via_html())

    def fetch_ports_html(self) -> list[dict[str, Any]]:
        first_body = self._get_html("/ports/format=list_basic/pagesize=1000/")
        all_ports: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def _merge(page_html: str) -> None:
            for p in parse_ports_html(page_html):
                key = (str(p.get("device_id") or ""), str(p.get("port_id") or ""))
                if key not in seen:
                    seen.add(key)
                    all_ports.append(p)

        _merge(first_body)

        # Follow pagination links if more than 1000 ports exist (capped for safety)
        page_urls: dict[int, str] = {}
        for href, pno in _PAGENO_LINK_RE.findall(first_body):
            try:
                page_num = int(pno)
            except ValueError:
                continue
            if page_num > 1 and page_num not in page_urls and "sort_order" not in href:
                page_urls[page_num] = "/" + href.lstrip("/")
        for page_num in sorted(page_urls)[:20]:
            _merge(self._get_html(page_urls[page_num]))
        return all_ports

    def fetch_device_ports(self, device: dict[str, Any]) -> list[dict[str, Any]]:
        device_id = str(device.get("device_id") or "")
        hostname = str(device.get("hostname") or "")
        body = self._get_html(f"/device/device={device_id}/tab=ports/")
        return parse_ports_html(body, default_device_id=device_id, default_hostname=hostname)

    def fetch_ports(self, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        if self._use_html_ports:
            return self.fetch_ports_html()
        try:
            payload = self._get("/api/v0/ports", params=params)
            return _extract_collection(payload, "ports")
        except ObserviumAPIUnsupportedError as exc:
            logger.info(
                "%s; switching to authenticated Observium CE web view (/ports/format=list_basic/pagesize=500/).",
                exc,
            )
            self._use_html_ports = True
            return self.fetch_ports_html()

    def fetch_processors_html(self) -> list[dict[str, Any]]:
        body = self._get_html("/health/metric=processor/pagesize=500/")
        return parse_processors_html(body)

    def fetch_mempools_html(self) -> list[dict[str, Any]]:
        body = self._get_html("/health/metric=mempool/pagesize=500/")
        return parse_mempools_html(body)

    def fetch_dbm_sensors_html(self) -> list[dict[str, Any]]:
        body = self._get_html("/health/metric=dbm/pagesize=500/")
        return parse_sensors_html(body, default_sensor_class="dbm")

    def fetch_device_sensors_html(
        self,
        device_id: str | int,
        *,
        metric: str = "dbm",
        hostname: str = "",
    ) -> list[dict[str, Any]]:
        path = (
            f"/device/device={device_id}/tab=health/metric={metric}/"
            if metric
            else f"/device/device={device_id}/tab=health/"
        )
        body = self._get_html(path)
        return parse_sensors_html(
            body,
            default_sensor_class=metric,
            default_device_id=str(device_id),
            default_hostname=hostname,
        )

    def fetch_sensors_html(self) -> list[dict[str, Any]]:
        body = self._get_html("/health/metric=sensors/pagesize=500/")
        sensors = parse_sensors_html(body)
        by_id: dict[str, dict[str, Any]] = {str(s["sensor_id"]): s for s in sensors}
        try:
            dbm_sensors = self.fetch_dbm_sensors_html()
        except ObserviumClientError as exc:
            logger.debug("Optional /health/metric=dbm/ fetch failed: %s", exc)
            dbm_sensors = []
        for dbm in dbm_sensors:
            sid = str(dbm["sensor_id"])
            existing = by_id.get(sid)
            if existing is None:
                by_id[sid] = dbm
            elif not existing.get("current_value") and dbm.get("current_value"):
                by_id[sid] = dbm
            elif not existing.get("limit_low") and dbm.get("limit_low"):
                existing["limit_low"] = dbm["limit_low"]
                existing["limit_low_num"] = dbm["limit_low_num"]
                existing["limit_high"] = dbm["limit_high"]
                existing["limit_high_num"] = dbm["limit_high_num"]
                existing["breach_direction"] = dbm["breach_direction"]
        self._sensor_cache = by_id
        return list(by_id.values())

    def lookup_sensor(
        self,
        sensor_id: str | int,
        *,
        device_id: str | int | None = None,
        sensor_class: str = "dbm",
        hostname: str = "",
    ) -> dict[str, Any] | None:
        sid = str(sensor_id)
        cached = self._sensor_cache.get(sid)
        if cached and cached.get("current_value"):
            return cached
        if device_id not in (None, ""):
            for metric in (sensor_class or "dbm", ""):
                try:
                    items = self.fetch_device_sensors_html(device_id, metric=metric, hostname=hostname)
                except ObserviumClientError as exc:
                    logger.debug("Fallback device health fetch failed for device=%s metric=%s: %s", device_id, metric, exc)
                    continue
                for item in items:
                    self._sensor_cache[str(item["sensor_id"])] = item
                hit = self._sensor_cache.get(sid)
                if hit and hit.get("current_value"):
                    return hit
        return cached

    def fetch_health(self) -> dict[str, list[dict[str, Any]]]:
        """Fetch CPU, memory pool, and hardware sensor metrics across all devices."""
        return {
            "processors": self.fetch_processors_html(),
            "mempools": self.fetch_mempools_html(),
            "sensors": self.fetch_sensors_html(),
        }

    def fetch_device_health(self, device: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
        device_id = str(device.get("device_id") or "")
        all_health = self.fetch_health()
        return {
            key: [item for item in items if str(item.get("device_id")) == device_id]
            for key, items in all_health.items()
        }

    def fetch_eventlog(self) -> list[dict[str, Any]]:
        body = self._get_html("/eventlog/")
        return parse_eventlog_html(body)

    def fetch_alerts(self) -> list[dict[str, Any]]:
        payload = self._get("/api/v0/alerts", allow_unsupported=True)
        return _extract_collection(payload, "alerts")


class ObserviumDBReader:
    """Optional read-only MariaDB reader for Observium alert_table & eventlog."""

    def __init__(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
        database: str = "observium",
        connect_timeout: int = 10,
    ) -> None:
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.database = database
        self.connect_timeout = connect_timeout

    def _connect(self) -> Any:
        try:
            import pymysql  # type: ignore[import-not-found]
            import pymysql.cursors  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ObserviumClientError(
                "PyMySQL is required for OBSERVIUM_DB_ENABLED=true. Install PyMySQL."
            ) from exc

        return pymysql.connect(
            host=self.host,
            port=self.port,
            user=self.user,
            password=self.password,
            database=self.database,
            connect_timeout=self.connect_timeout,
            read_timeout=self.connect_timeout,
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=True,
        )

    def fetch_active_alert_table(self) -> list[dict[str, Any]]:
        """Read failing alert_table entries joined with device metadata (read-only)."""
        query = """
            SELECT
                at.alert_table_id,
                at.alert_test_id,
                at.device_id,
                at.entity_type,
                at.entity_id,
                at.alert_ok,
                at.alert_status,
                at.last_message,
                at.last_changed,
                at.last_checked,
                d.hostname,
                d.location,
                d.hardware,
                d.os
            FROM alert_table AS at
            INNER JOIN devices AS d ON d.device_id = at.device_id
            WHERE at.alert_ok = 0
        """
        conn = self._connect()
        try:
            with conn.cursor() as cursor:
                cursor.execute(query)
                rows = list(cursor.fetchall())
                for row in rows:
                    if isinstance(row, dict) and "location" in row:
                        row["location"] = clean_location(row.get("location"))
                return rows
        finally:
            conn.close()

    def fetch_recent_critical_eventlog(self, lookback_minutes: int = 10) -> list[dict[str, Any]]:
        """Read recent high-severity eventlog entries (read-only)."""
        query = """
            SELECT
                e.event_id,
                e.device_id,
                e.timestamp,
                e.message,
                e.type,
                e.severity,
                d.hostname,
                d.location,
                d.hardware,
                d.os
            FROM eventlog AS e
            INNER JOIN devices AS d ON d.device_id = e.device_id
            WHERE e.timestamp >= DATE_SUB(NOW(), INTERVAL %s MINUTE)
              AND e.severity <= 4
            ORDER BY e.event_id ASC
        """
        conn = self._connect()
        try:
            with conn.cursor() as cursor:
                cursor.execute(query, (int(lookback_minutes),))
                rows = list(cursor.fetchall())
                for row in rows:
                    if isinstance(row, dict) and "location" in row:
                        row["location"] = clean_location(row.get("location"))
                return rows
        finally:
            conn.close()
