from __future__ import annotations

import logging
import time
from typing import Any, Callable, Iterable
from urllib.parse import quote

import requests

from observium_client import clean_location, is_invalid_location_tag

logger = logging.getLogger(__name__)

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
PRESERVED_INCIDENT_ATTRIBUTES = ("incident", "incidentTitle", "incidentOwner", "incidentExternalId")
_ACTIVE_ALERT_STATUSES = ("open", "ack", "shelved", "assign")
DEFAULT_KNOWN_LOCATION_NAMES = frozenset(
    {
        "south delhi",
        "west delhi",
        "north delhi",
        "east delhi",
        "delhi ncr",
    }
)


def compute_location_tag_changes(
    existing_alert: dict[str, Any],
    target_location: str,
    *,
    known_locations: Iterable[str] | None = None,
    default_tags: Iterable[str] | None = None,
    match_device: bool = True,
) -> tuple[list[str], list[str], dict[str, Any]]:
    """Return (tags_to_remove, tags_to_add, attr_updates) to enforce at most 1 current location tag."""
    target = clean_location(target_location)
    target_norm = target.lower()

    existing_tags_raw = existing_alert.get("tags")
    existing_tags = [str(t).strip() for t in existing_tags_raw if str(t).strip()] if isinstance(existing_tags_raw, list) else []
    existing_attrs = existing_alert.get("attributes") if isinstance(existing_alert.get("attributes"), dict) else {}
    existing_attr_loc_raw = str(existing_attrs.get("location") or "").strip()

    protected_lower = {
        " ".join(str(t).strip().lower().split())
        for t in (default_tags or [])
        if str(t).strip()
    }
    known_lower: set[str] = set(DEFAULT_KNOWN_LOCATION_NAMES)
    for loc in known_locations or []:
        cleaned = clean_location(loc)
        if cleaned:
            known_lower.add(cleaned.lower())
    if existing_attr_loc_raw:
        known_lower.add(" ".join(existing_attr_loc_raw.lower().split()))

    tags_to_remove: list[str] = []
    seen_remove: set[str] = set()
    has_target_tag = False

    for tag in existing_tags:
        tag_norm = " ".join(tag.lower().split())
        if target_norm and tag_norm == target_norm:
            has_target_tag = True
            continue
        if is_invalid_location_tag(tag):
            if tag not in seen_remove:
                tags_to_remove.append(tag)
                seen_remove.add(tag)
            continue
        if match_device and tag_norm not in protected_lower and tag_norm in known_lower:
            if tag not in seen_remove:
                tags_to_remove.append(tag)
                seen_remove.add(tag)

    tags_to_add: list[str] = []
    if match_device and target and not has_target_tag:
        tags_to_add.append(target)

    attr_updates: dict[str, Any] = {}
    if match_device:
        if target and existing_attr_loc_raw != target:
            attr_updates["location"] = target
        elif not target and existing_attr_loc_raw:
            attr_updates["location"] = None
    elif existing_attr_loc_raw and is_invalid_location_tag(existing_attr_loc_raw):
        attr_updates["location"] = None

    return tags_to_remove, tags_to_add, attr_updates


class AlertaClientError(RuntimeError):
    """Raised when an Alerta API call fails permanently or exhausts retries."""


class AlertaClient:
    """HTTP client for Alerta API with retry/backoff and incident attribute preservation."""

    def __init__(
        self,
        api_url: str,
        api_key: str,
        *,
        timeout: float = 15.0,
        max_retries: int = 3,
        backoff_factor: float = 1.0,
        preserve_incident_attributes: bool = True,
        default_tags: Iterable[str] | None = None,
        known_locations: Iterable[str] | None = None,
        session: requests.Session | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.preserve_incident_attributes = preserve_incident_attributes
        self.default_tags: list[str] = [str(t).strip() for t in (default_tags or []) if str(t).strip()]
        self.known_locations: set[str] = {
            cleaned
            for loc in (known_locations or [])
            if (cleaned := clean_location(loc))
        }
        self.sleep_fn = sleep_fn
        self.session = session or requests.Session()
        self.session.headers.setdefault("Content-Type", "application/json")
        self.session.headers.setdefault("Accept", "application/json")
        self.session.headers.setdefault("User-Agent", "candor-obs-alerta-bridge/1.0")
        if api_key:
            self.session.headers["Authorization"] = f"Key {api_key}"

    def _build_headers(self, auth_header: str | None = None) -> dict[str, str] | None:
        if not auth_header:
            return None
        return {"Authorization": auth_header}

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | list[tuple[str, str]] | None = None,
        auth_header: str | None = None,
        max_retries: int | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        url = f"{self.api_url}{path}"
        verb = method.upper()
        headers = self._build_headers(auth_header)
        retries = self.max_retries if max_retries is None else max_retries
        req_timeout = self.timeout if timeout is None else timeout
        attempt = 0
        last_error: Exception | None = None

        while attempt <= retries:
            try:
                if verb == "POST" and json_body is not None and params is None and headers is None:
                    # Keep positional/kw call signature friendly to existing unit tests mocking session.post
                    resp = self.session.post(url, json=json_body, timeout=req_timeout)
                else:
                    kwargs: dict[str, Any] = {"timeout": req_timeout}
                    if json_body is not None:
                        kwargs["json"] = json_body
                    if params is not None:
                        kwargs["params"] = params
                    if headers is not None:
                        kwargs["headers"] = headers
                    resp = self.session.request(verb, url, **kwargs)
            except (requests.ConnectionError, requests.Timeout, requests.exceptions.ChunkedEncodingError) as exc:
                last_error = exc
                if attempt >= retries:
                    break
                delay = self.backoff_factor * (2 ** attempt)
                logger.warning(
                    "Transient error calling Alerta %s %s (attempt %d/%d): %s; retrying in %.2fs",
                    verb,
                    path,
                    attempt + 1,
                    retries + 1,
                    exc,
                    delay,
                )
                if delay > 0:
                    self.sleep_fn(delay)
                attempt += 1
                continue

            if resp.status_code in RETRYABLE_STATUS_CODES and attempt < retries:
                delay = self.backoff_factor * (2 ** attempt)
                logger.warning(
                    "Retryable HTTP %d from Alerta %s %s (attempt %d/%d); retrying in %.2fs",
                    resp.status_code,
                    verb,
                    path,
                    attempt + 1,
                    retries + 1,
                    delay,
                )
                if delay > 0:
                    self.sleep_fn(delay)
                attempt += 1
                continue

            if resp.status_code >= 400:
                raise AlertaClientError(
                    f"Alerta {verb} {path} failed with HTTP {resp.status_code}: {resp.text[:300]}"
                )
            try:
                return resp.json()
            except ValueError:
                return {"status": "ok", "http_status": resp.status_code}

        raise AlertaClientError(f"Alerta {verb} {path} failed after {retries + 1} attempts: {last_error}")

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", path, json_body=payload)

    def _merge_existing_incident_attributes(
        self,
        payload: dict[str, Any],
        existing: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Preserve existing attributes.incident* on duplicate/repeat/recovery updates."""
        if not self.preserve_incident_attributes or not existing:
            return payload

        incoming_attrs = payload.get("attributes")
        if isinstance(incoming_attrs, dict) and str(incoming_attrs.get("incident") or "").strip():
            return payload

        existing_attrs = existing.get("attributes")
        if not isinstance(existing_attrs, dict):
            return payload

        preserved: dict[str, Any] = {}
        incident_id = str(existing_attrs.get("incident") or "").strip()
        if not incident_id:
            return payload

        for key in PRESERVED_INCIDENT_ATTRIBUTES:
            val = existing_attrs.get(key)
            if val not in (None, "") and (not isinstance(incoming_attrs, dict) or incoming_attrs.get(key) in (None, "")):
                preserved[key] = val

        if not preserved:
            return payload

        merged_payload = dict(payload)
        merged_attrs = dict(incoming_attrs) if isinstance(incoming_attrs, dict) else {}
        merged_attrs.update(preserved)
        merged_payload["attributes"] = merged_attrs
        logger.debug(
            "Preserving incident %s on alert update for %s / %s / %s",
            incident_id,
            payload.get("environment"),
            payload.get("resource"),
            payload.get("event"),
        )
        return merged_payload

    def _sanitize_payload_tags(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Strip any invalid/placeholder location tags (e.g. 'Beijing China') before sending."""
        raw_tags = payload.get("tags")
        if not isinstance(raw_tags, list):
            return payload
        cleaned = [str(t).strip() for t in raw_tags if str(t).strip() and not is_invalid_location_tag(t)]
        if len(cleaned) == len(raw_tags):
            return payload
        updated = dict(payload)
        updated["tags"] = cleaned
        return updated

    def _sync_existing_location_before_send(
        self,
        existing: dict[str, Any] | None,
        payload: dict[str, Any],
    ) -> None:
        """Remove stale/invalid location tags and clear stale attributes.location before Alerta merges tags."""
        if not existing:
            return
        alert_id = str(existing.get("id") or "").strip()
        if not alert_id:
            return
        incoming_attrs = payload.get("attributes") if isinstance(payload.get("attributes"), dict) else {}
        target_location = clean_location(incoming_attrs.get("location"))
        tags_to_remove, _tags_to_add, attr_updates = compute_location_tag_changes(
            existing,
            target_location,
            known_locations=self.known_locations,
            default_tags=self.default_tags,
            match_device=True,
        )
        if tags_to_remove:
            try:
                self.untag_alert(alert_id, tags_to_remove)
                logger.info(
                    "Removed stale location tag(s) %s from alert %s (%s/%s)",
                    tags_to_remove,
                    alert_id,
                    payload.get("resource"),
                    payload.get("event"),
                )
            except Exception as exc:
                logger.warning("Failed removing stale tags %s from alert %s: %s", tags_to_remove, alert_id, exc)
        if "location" in attr_updates and attr_updates["location"] is None:
            try:
                self.update_alert_attributes(alert_id, {"location": None})
            except Exception as exc:
                logger.warning("Failed clearing stale location attribute on alert %s: %s", alert_id, exc)

    def find_active_alert_by_key(
        self,
        environment: str,
        resource: str,
        event: str,
    ) -> dict[str, Any] | None:
        """Look up an active (open/ack/shelved/assign) alert matching environment/resource/event."""
        params: list[tuple[str, str]] = [
            ("environment", environment),
            ("resource", resource),
            ("event", event),
            ("page-size", "5"),
        ]
        for st in _ACTIVE_ALERT_STATUSES:
            params.append(("status", st))

        try:
            data = self._request("GET", "/alerts", params=params, max_retries=0, timeout=min(self.timeout, 5.0))
        except Exception as exc:
            logger.debug(
                "Skipping incident-attribute lookup for %s/%s/%s: %s",
                environment,
                resource,
                event,
                exc,
            )
            return None

        alerts = data.get("alerts") if isinstance(data, dict) else None
        if not isinstance(alerts, list) or not alerts:
            return None

        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            attrs = alert.get("attributes")
            if isinstance(attrs, dict) and str(attrs.get("incident") or "").strip():
                return alert
        return alerts[0] if isinstance(alerts[0], dict) else None

    def send_alert(self, payload: dict[str, Any]) -> dict[str, Any]:
        outbound = self._sanitize_payload_tags(payload)
        env = str(outbound.get("environment") or "").strip()
        resource = str(outbound.get("resource") or "").strip()
        event = str(outbound.get("event") or "").strip()
        existing: dict[str, Any] | None = None
        if env and resource and event:
            existing = self.find_active_alert_by_key(env, resource, event)
        outbound = self._merge_existing_incident_attributes(outbound, existing)
        self._sync_existing_location_before_send(existing, outbound)
        return self._post("/alert", outbound)

    def send_heartbeat(
        self,
        origin: str,
        timeout: int,
        *,
        tags: list[str] | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "origin": origin,
            "timeout": timeout,
        }
        if tags:
            payload["tags"] = tags
        if attributes:
            payload["attributes"] = attributes
        return self._post("/heartbeat", payload)

    def get_alert(self, alert_id: str, *, auth_header: str | None = None) -> dict[str, Any]:
        encoded = quote(alert_id, safe="")
        data = self._request("GET", f"/alert/{encoded}", auth_header=auth_header)
        if isinstance(data, dict) and isinstance(data.get("alert"), dict):
            return data["alert"]
        return data

    def find_alerts(
        self,
        *,
        params: dict[str, Any] | list[tuple[str, str]] | None = None,
        auth_header: str | None = None,
    ) -> list[dict[str, Any]]:
        data = self._request("GET", "/alerts", params=params, auth_header=auth_header)
        alerts = data.get("alerts") if isinstance(data, dict) else None
        return [a for a in alerts if isinstance(a, dict)] if isinstance(alerts, list) else []

    def update_alert_attributes(
        self,
        alert_id: str,
        attributes: dict[str, Any],
        *,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        encoded = quote(alert_id, safe="")
        return self._request(
            "PUT",
            f"/alert/{encoded}/attributes",
            json_body={"attributes": attributes},
            auth_header=auth_header,
        )

    def tag_alert(
        self,
        alert_id: str,
        tags: list[str],
        *,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        cleaned = [str(t).strip() for t in tags if str(t).strip()]
        if not cleaned:
            return {"status": "ok"}
        encoded = quote(alert_id, safe="")
        return self._request(
            "PUT",
            f"/alert/{encoded}/tag",
            json_body={"tags": cleaned},
            auth_header=auth_header,
        )

    def untag_alert(
        self,
        alert_id: str,
        tags: list[str],
        *,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        cleaned = [str(t).strip() for t in tags if str(t).strip()]
        if not cleaned:
            return {"status": "ok"}
        encoded = quote(alert_id, safe="")
        return self._request(
            "PUT",
            f"/alert/{encoded}/untag",
            json_body={"tags": cleaned},
            auth_header=auth_header,
        )

    def perform_alert_action(
        self,
        alert_id: str,
        action: str,
        *,
        text: str | None = None,
        timeout: int | None = None,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        encoded = quote(alert_id, safe="")
        body: dict[str, Any] = {"action": action}
        if text is not None:
            body["text"] = text
        if timeout is not None:
            body["timeout"] = timeout
        return self._request(
            "PUT",
            f"/alert/{encoded}/action",
            json_body=body,
            auth_header=auth_header,
        )

    def add_alert_note(
        self,
        alert_id: str,
        text: str,
        *,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        encoded = quote(alert_id, safe="")
        body = {"text": text}
        try:
            return self._request(
                "PUT",
                f"/alert/{encoded}/note",
                json_body=body,
                auth_header=auth_header,
                max_retries=1,
            )
        except AlertaClientError as exc:
            if "HTTP 405" in str(exc):
                return self._request(
                    "POST",
                    f"/alert/{encoded}/note",
                    json_body=body,
                    auth_header=auth_header,
                    max_retries=1,
                )
            raise

    def verify_auth(self, auth_header: str) -> tuple[bool, str]:
        """Validate a caller's Authorization header against Alerta and return (ok, identity)."""
        if not auth_header or not auth_header.strip():
            return False, ""
        token_header = auth_header.strip()
        try:
            info = self._request(
                "GET",
                "/userinfo",
                auth_header=token_header,
                max_retries=0,
                timeout=min(self.timeout, 5.0),
            )
            identity = (
                str(info.get("email") or info.get("preferred_username") or info.get("name") or info.get("sub") or "")
                if isinstance(info, dict)
                else ""
            )
            return True, identity or "operator"
        except AlertaClientError as exc:
            # API keys (Authorization: Key ...) may fail /userinfo on some Alerta builds; verify via /alerts
            if "HTTP 401" in str(exc) or "HTTP 403" in str(exc) or "HTTP 404" in str(exc):
                try:
                    self._request(
                        "GET",
                        "/alerts",
                        params={"page-size": "1"},
                        auth_header=token_header,
                        max_retries=0,
                        timeout=min(self.timeout, 5.0),
                    )
                    label = "api-key" if token_header.lower().startswith("key ") else "operator"
                    return True, label
                except AlertaClientError:
                    return False, ""
            return False, ""
