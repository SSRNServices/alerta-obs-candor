from __future__ import annotations

import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

STATE_SCHEMA_VERSION = 2

_STATE_SECTIONS = (
    "devices",
    "ports",
    "utilization",
    "processors",
    "mempools",
    "sensors",
    "alerts",
    "eventlog",
)


def default_state() -> dict[str, Any]:
    data: dict[str, Any] = {
        "version": STATE_SCHEMA_VERSION,
        "initialized": False,
        "last_poll_at": None,
        "last_success_at": None,
    }
    for section in _STATE_SECTIONS:
        data[section] = {}
    return data


class StateStore:
    """Persistent JSON state store with atomic writes to survive restarts cleanly."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            logger.info("State file %s does not exist yet; starting initial bootstrap.", self.path)
            return default_state()
        try:
            raw = self.path.read_text(encoding="utf-8")
            if not raw.strip():
                logger.warning("State file %s is empty; starting fresh state.", self.path)
                return default_state()
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            logger.error("Failed to read state file %s (%s); starting fresh state.", self.path, exc)
            return default_state()

        if not isinstance(data, dict):
            logger.warning("State file %s had unexpected root type; resetting.", self.path)
            return default_state()

        merged = default_state()
        merged.update(data)
        merged["version"] = STATE_SCHEMA_VERSION
        for section in _STATE_SECTIONS:
            if not isinstance(merged.get(section), dict):
                merged[section] = {}
        return merged

    def save(self, state: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(state, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
                tmp_file.write(payload)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())
            os.replace(tmp_name, self.path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
