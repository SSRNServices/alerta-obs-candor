from __future__ import annotations

import logging
import time
from typing import Any, Callable

import requests

logger = logging.getLogger(__name__)

RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


class AlertaClientError(RuntimeError):
    """Raised when an Alerta API call fails permanently or exhausts retries."""


class AlertaClient:
    """HTTP client for Alerta (/api/alert and /api/heartbeat) with retry/backoff."""

    def __init__(
        self,
        api_url: str,
        api_key: str,
        *,
        timeout: float = 15.0,
        max_retries: int = 3,
        backoff_factor: float = 1.0,
        session: requests.Session | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.sleep_fn = sleep_fn
        self.session = session or requests.Session()
        self.session.headers.setdefault("Content-Type", "application/json")
        self.session.headers.setdefault("Accept", "application/json")
        self.session.headers.setdefault("User-Agent", "candor-obs-alerta-bridge/1.0")
        if api_key:
            self.session.headers["Authorization"] = f"Key {api_key}"

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.api_url}{path}"
        attempt = 0
        last_error: Exception | None = None

        while attempt <= self.max_retries:
            try:
                resp = self.session.post(url, json=payload, timeout=self.timeout)
            except (requests.ConnectionError, requests.Timeout, requests.exceptions.ChunkedEncodingError) as exc:
                last_error = exc
                if attempt >= self.max_retries:
                    break
                delay = self.backoff_factor * (2 ** attempt)
                logger.warning(
                    "Transient error posting to Alerta %s (attempt %d/%d): %s; retrying in %.2fs",
                    path,
                    attempt + 1,
                    self.max_retries + 1,
                    exc,
                    delay,
                )
                if delay > 0:
                    self.sleep_fn(delay)
                attempt += 1
                continue

            if resp.status_code in RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                delay = self.backoff_factor * (2 ** attempt)
                logger.warning(
                    "Retryable HTTP %d from Alerta %s (attempt %d/%d); retrying in %.2fs",
                    resp.status_code,
                    path,
                    attempt + 1,
                    self.max_retries + 1,
                    delay,
                )
                if delay > 0:
                    self.sleep_fn(delay)
                attempt += 1
                continue

            if resp.status_code >= 400:
                raise AlertaClientError(
                    f"Alerta POST {path} failed with HTTP {resp.status_code}: {resp.text[:300]}"
                )
            try:
                return resp.json()
            except ValueError:
                return {"status": "ok", "http_status": resp.status_code}

        raise AlertaClientError(f"Alerta POST {path} failed after {self.max_retries + 1} attempts: {last_error}")

    def send_alert(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._post("/alert", payload)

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
