from __future__ import annotations

import json
import logging
import re
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Protocol

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel, Field

from alerta_client import AlertaClient, AlertaClientError

logger = logging.getLogger(__name__)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SHORT_ID_RE = re.compile(r"^[0-9a-f]{4,16}$")

VALID_ACTIONS = {"ack", "unack", "shelve", "unshelve", "close", "open"}
ACTION_TO_STATUS = {
    "ack": "ack",
    "unack": "open",
    "shelve": "shelved",
    "unshelve": "open",
    "close": "closed",
    "open": "open",
}
VALID_STATUSES = {"open", "ack", "shelved", "closed"}
ACTIVE_STATUSES = {"open", "ack", "shelved"}
SEVERITY_RANK = {
    "security": 0,
    "critical": 1,
    "major": 2,
    "minor": 3,
    "warning": 4,
    "indeterminate": 5,
    "informational": 6,
    "normal": 7,
    "ok": 7,
    "cleared": 7,
    "debug": 8,
    "trace": 9,
    "unknown": 10,
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | str | None) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, str):
        return dt
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _parse_dt(val: datetime | str | None) -> datetime | None:
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    text = str(val).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def generate_incident_uuid() -> str:
    return str(uuid.uuid4())


def short_incident_id(incident_id: str) -> str:
    return str(incident_id or "").replace("-", "")[:8].lower()


def _normalize_tags(raw: list[str] | str | None) -> list[str]:
    if raw is None:
        return []
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        clean = str(item or "").strip()
        if clean and clean.lower() not in seen:
            out.append(clean)
            seen.add(clean.lower())
    return out


def pick_highest_severity(alerts: list[dict[str, Any]]) -> str:
    if not alerts:
        return "indeterminate"
    active = [a for a in alerts if str(a.get("status") or "").lower() not in {"closed", "expired"}]
    pool = active if active else alerts
    best = "indeterminate"
    best_rank = 999
    for alert in pool:
        sev = str(alert.get("severity") or "").strip().lower()
        rank = SEVERITY_RANK.get(sev, 99)
        if rank < best_rank:
            best_rank = rank
            best = sev or "indeterminate"
    return best


def derive_incident_status(alerts: list[dict[str, Any]], fallback: str = "open") -> str:
    if not alerts:
        return fallback if fallback in VALID_STATUSES else "open"
    statuses = {str(a.get("status") or "open").strip().lower() for a in alerts}
    if statuses.issubset({"closed", "expired"}):
        return "closed"
    active = statuses - {"closed", "expired"}
    if "open" in active or "assign" in active:
        return "open"
    if "ack" in active:
        return "ack"
    if "shelved" in active:
        return "shelved"
    return fallback if fallback in VALID_STATUSES else "open"


def pick_last_receive_time(alerts: list[dict[str, Any]], fallback: datetime | None = None) -> datetime:
    latest: datetime | None = None
    for a in alerts:
        dt = _parse_dt(a.get("lastReceiveTime") or a.get("last_receive_time") or a.get("receiveTime") or a.get("receive_time") or a.get("addedAt"))
        if dt and (latest is None or dt > latest):
            latest = dt
    return latest or fallback or utc_now()


def _default_incident_title(alerts: list[dict[str, Any]], incident_id: str) -> str:
    if not alerts:
        return f"Incident {short_incident_id(incident_id)}"
    primary = alerts[0]
    resource = str(primary.get("resource") or "").strip()
    event = str(primary.get("event") or "").strip()
    text = str(primary.get("text") or "").strip()
    if resource and event:
        return f"{resource} — {event}"
    return resource or event or text[:80] or f"Incident {short_incident_id(incident_id)}"


def _incident_attr_payload(
    incident_id: str,
    title: str,
    assignee: str = "",
    external_id: str = "",
) -> dict[str, Any]:
    return {
        "incident": incident_id,
        "incidentTitle": title,
        "incidentOwner": assignee if assignee else None,
        "incidentExternalId": external_id if external_id else None,
    }


def _latest_note_from_history(notes: list[dict[str, Any]], history: list[dict[str, Any]]) -> dict[str, Any] | None:
    if notes:
        return notes[-1]
    for entry in reversed(history):
        if str(entry.get("action") or "").lower() == "note" and str(entry.get("text") or "").strip():
            return entry
    return None


def _extract_location(alert: dict[str, Any]) -> str:
    loc = str(alert.get("location") or "").strip()
    if loc:
        return loc
    attrs = alert.get("attributes")
    if isinstance(attrs, dict) and attrs.get("location"):
        return str(attrs["location"]).strip()
    tags = alert.get("tags")
    if isinstance(tags, list) and tags:
        return str(tags[0]).strip()
    return ""


# --- Pydantic Request Models ---


class AlertRef(BaseModel):
    id: str = Field(..., min_length=1)
    resource: str = ""
    event: str = ""
    environment: str = ""
    service: list[str] = Field(default_factory=list)
    severity: str = ""
    status: str = ""
    text: str = ""
    value: str = ""
    customer: str = ""
    location: str = ""
    tags: list[str] = Field(default_factory=list)
    duplicateCount: int = 0
    receiveTime: str | None = None
    lastReceiveTime: str | None = None


class CreateIncidentRequest(BaseModel):
    id: str | None = None
    title: str = ""
    assignee: str = ""
    owner: str = ""
    external_id: str = ""
    externalId: str = ""
    tags: list[str] | str = Field(default_factory=list)
    syncTags: bool = False
    note: str = ""
    ackAll: bool = False
    propagateNote: bool = True
    alerts: list[AlertRef] = Field(default_factory=list)


class UpdateIncidentRequest(BaseModel):
    title: str | None = None
    assignee: str | None = None
    owner: str | None = None
    external_id: str | None = None
    externalId: str | None = None
    tags: list[str] | str | None = None
    syncTags: bool = False
    status: str | None = None


class AddAlertsRequest(BaseModel):
    alerts: list[AlertRef] = Field(..., min_length=1)
    note: str = ""
    ackAll: bool = False
    syncTags: bool = False
    propagateNote: bool = True


class IncidentActionRequest(BaseModel):
    action: str
    text: str = ""
    timeout: int | None = None


class AddNoteRequest(BaseModel):
    text: str = Field(..., min_length=1)
    propagateToAlerts: bool = True


# --- Repository Protocol ---


class IncidentRepository(Protocol):
    def init_schema(self) -> None: ...
    def close(self) -> None: ...
    def resolve_id(self, id_or_prefix: str) -> str | None: ...
    def list_incidents(
        self,
        *,
        statuses: list[str] | None = None,
        owner: str = "",
        tag: str = "",
        query: str = "",
        limit: int = 200,
    ) -> list[dict[str, Any]]: ...
    def list_owners(self) -> list[str]: ...
    def list_tags(self) -> list[str]: ...
    def get_incident(self, incident_id: str) -> dict[str, Any] | None: ...
    def get_history(self, incident_id: str) -> list[dict[str, Any]] | None: ...
    def incident_exists(self, incident_id: str) -> bool: ...
    def create_incident(
        self,
        *,
        incident_id: str,
        title: str,
        status: str,
        severity: str,
        assignee: str,
        external_id: str,
        tags: list[str],
        created_by: str,
        alerts: list[dict[str, Any]],
        initial_note: str = "",
        last_receive_time: datetime | None = None,
    ) -> dict[str, Any]: ...
    def update_incident(
        self,
        incident_id: str,
        *,
        title: str | None = None,
        assignee: str | None = None,
        external_id: str | None = None,
        tags: list[str] | None = None,
        status: str | None = None,
        severity: str | None = None,
        last_receive_time: datetime | None = None,
        history_entry: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None: ...
    def add_alerts(
        self,
        incident_id: str,
        alerts: list[dict[str, Any]],
        *,
        added_by: str,
    ) -> list[str]: ...
    def remove_alert(self, incident_id: str, alert_id: str, *, user: str) -> bool: ...
    def update_alert_snapshots(
        self,
        incident_id: str,
        snapshots: dict[str, dict[str, Any]],
        *,
        sync_status: bool = True,
    ) -> None: ...
    def add_note(self, incident_id: str, *, text: str, user: str) -> dict[str, Any]: ...
    def add_history(
        self,
        incident_id: str,
        *,
        action: str,
        user: str,
        text: str,
    ) -> dict[str, Any]: ...
    def delete_incident(self, incident_id: str) -> list[str] | None: ...


# --- In-Memory Repository (Unit Tests) ---


class InMemoryIncidentRepository:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._incidents: dict[str, dict[str, Any]] = {}
        self._alerts: dict[str, dict[str, dict[str, Any]]] = {}
        self._history: dict[str, list[dict[str, Any]]] = {}
        self._hist_seq = 1

    def init_schema(self) -> None:
        return None

    def close(self) -> None:
        return None

    def resolve_id(self, id_or_prefix: str) -> str | None:
        key = id_or_prefix.strip().lower()
        with self._lock:
            if key in self._incidents:
                return key
            if SHORT_ID_RE.match(key):
                matches = [iid for iid in self._incidents if iid.startswith(key)]
                if len(matches) == 1:
                    return matches[0]
            return None

    def _serialize_alert(self, a: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(a["id"]),
            "resource": str(a.get("resource") or ""),
            "event": str(a.get("event") or ""),
            "environment": str(a.get("environment") or ""),
            "service": list(a.get("service") or []),
            "severity": str(a.get("severity") or "indeterminate"),
            "status": str(a.get("status") or "open"),
            "text": str(a.get("text") or ""),
            "value": str(a.get("value") or ""),
            "customer": str(a.get("customer") or ""),
            "location": str(a.get("location") or ""),
            "tags": list(a.get("tags") or []),
            "duplicateCount": int(a.get("duplicateCount") or 0),
            "receiveTime": _iso(a.get("receiveTime")),
            "lastReceiveTime": _iso(a.get("lastReceiveTime")),
            "addedBy": str(a.get("addedBy") or ""),
            "addedAt": _iso(a.get("addedAt")),
        }

    def _serialize_summary(self, inc: dict[str, Any]) -> dict[str, Any]:
        iid = inc["id"]
        alerts = list(self._alerts.get(iid, {}).values())
        hist = list(self._history.get(iid, []))
        notes = list(inc["notes"])
        latest_note = _latest_note_from_history(notes, hist)
        return {
            "id": iid,
            "shortId": short_incident_id(iid),
            "title": inc["title"],
            "status": inc["status"],
            "severity": inc["severity"],
            "assignee": inc["assignee"],
            "owner": inc["assignee"],
            "external_id": inc["external_id"],
            "externalId": inc["external_id"],
            "tags": list(inc["tags"]),
            "notes": notes,
            "latestNote": latest_note,
            "createdBy": inc["created_by"],
            "created_at": _iso(inc["created_at"]),
            "createdAt": _iso(inc["created_at"]),
            "updated_at": _iso(inc["updated_at"]),
            "updatedAt": _iso(inc["updated_at"]),
            "last_receive_time": _iso(inc["last_receive_time"]),
            "lastReceiveTime": _iso(inc["last_receive_time"]),
            "closed_at": _iso(inc["closed_at"]),
            "closedAt": _iso(inc["closed_at"]),
            "alertCount": len(alerts),
            "noteCount": len(notes),
            "historyCount": len(hist),
        }

    def _record_history_unlocked(self, inc: dict[str, Any], *, action: str, user: str, text: str, when: datetime) -> dict[str, Any]:
        entry = {
            "id": self._hist_seq,
            "incidentId": inc["id"],
            "action": action,
            "user": user,
            "text": text,
            "timestamp": _iso(when),
            "createdAt": _iso(when),
        }
        self._hist_seq += 1
        self._history.setdefault(inc["id"], []).append(entry)
        inc["history"].append(entry)
        if action == "note":
            inc["notes"].append(entry)
        inc["updated_at"] = when
        return dict(entry)

    def list_incidents(
        self,
        *,
        statuses: list[str] | None = None,
        owner: str = "",
        tag: str = "",
        query: str = "",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        owner_q = owner.strip().lower()
        tag_q = tag.strip().lower()
        q = query.strip().lower()
        with self._lock:
            out: list[dict[str, Any]] = []
            for inc in self._incidents.values():
                if statuses and inc["status"] not in statuses:
                    continue
                if owner_q and inc["assignee"].lower() != owner_q:
                    continue
                if tag_q and not any(t.lower() == tag_q for t in inc["tags"]):
                    continue
                if q:
                    alerts = self._alerts.get(inc["id"], {}).values()
                    hay = " ".join(
                        [
                            inc["id"],
                            short_incident_id(inc["id"]),
                            inc["title"],
                            inc["assignee"],
                            inc["external_id"],
                            " ".join(inc["tags"]),
                            " ".join(n.get("text", "") for n in inc["notes"]),
                            " ".join(f"{a.get('resource', '')} {a.get('event', '')}" for a in alerts),
                        ]
                    ).lower()
                    if q not in hay:
                        continue
                out.append(self._serialize_summary(inc))
            out.sort(key=lambda r: r.get("lastReceiveTime") or r.get("updatedAt") or "", reverse=True)
            return out[:limit]

    def list_owners(self) -> list[str]:
        with self._lock:
            owners = sorted({inc["assignee"].strip() for inc in self._incidents.values() if inc["assignee"].strip()}, key=str.lower)
            return owners

    def list_tags(self) -> list[str]:
        with self._lock:
            tags = {t.strip() for inc in self._incidents.values() for t in inc["tags"] if t and t.strip()}
            return sorted(tags, key=str.lower)

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            inc = self._incidents.get(incident_id)
            if not inc:
                return None
            out = self._serialize_summary(inc)
            alerts = [self._serialize_alert(a) for a in self._alerts.get(incident_id, {}).values()]
            alerts.sort(key=lambda a: (SEVERITY_RANK.get(str(a.get("severity") or "").lower(), 99), str(a.get("addedAt") or "")))
            out["alerts"] = alerts
            out["history"] = [dict(h) for h in self._history.get(incident_id, [])]
            return out

    def get_history(self, incident_id: str) -> list[dict[str, Any]] | None:
        with self._lock:
            if incident_id not in self._incidents:
                return None
            return [dict(h) for h in self._history.get(incident_id, [])]

    def incident_exists(self, incident_id: str) -> bool:
        with self._lock:
            return incident_id in self._incidents

    def create_incident(
        self,
        *,
        incident_id: str,
        title: str,
        status: str,
        severity: str,
        assignee: str,
        external_id: str,
        tags: list[str],
        created_by: str,
        alerts: list[dict[str, Any]],
        initial_note: str = "",
        last_receive_time: datetime | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        lrt = last_receive_time or pick_last_receive_time(alerts, now)
        with self._lock:
            inc: dict[str, Any] = {
                "id": incident_id,
                "title": title,
                "status": status,
                "severity": severity,
                "assignee": assignee,
                "external_id": external_id,
                "tags": list(tags),
                "notes": [],
                "history": [],
                "created_by": created_by,
                "created_at": now,
                "updated_at": now,
                "last_receive_time": lrt,
                "closed_at": now if status == "closed" else None,
            }
            self._incidents[incident_id] = inc
            amap = self._alerts.setdefault(incident_id, {})
            for a in alerts:
                aid = str(a["id"])
                for oid, omap in self._alerts.items():
                    if oid != incident_id:
                        omap.pop(aid, None)
                rec = self._serialize_alert({**a, "addedBy": created_by, "addedAt": now})
                amap[aid] = rec
            self._record_history_unlocked(
                inc,
                action="created",
                user=created_by,
                text=f"Created incident {short_incident_id(incident_id)} with {len(alerts)} alert(s).",
                when=now,
            )
            if initial_note.strip():
                self._record_history_unlocked(inc, action="note", user=created_by, text=initial_note.strip(), when=now)
        return self.get_incident(incident_id) or {}

    def update_incident(
        self,
        incident_id: str,
        *,
        title: str | None = None,
        assignee: str | None = None,
        external_id: str | None = None,
        tags: list[str] | None = None,
        status: str | None = None,
        severity: str | None = None,
        last_receive_time: datetime | None = None,
        history_entry: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        now = utc_now()
        with self._lock:
            inc = self._incidents.get(incident_id)
            if not inc:
                return None
            if title is not None:
                inc["title"] = title
            if assignee is not None:
                inc["assignee"] = assignee
            if external_id is not None:
                inc["external_id"] = external_id
            if tags is not None:
                inc["tags"] = list(tags)
            if status is not None:
                inc["status"] = status
                inc["closed_at"] = now if status == "closed" else None
            if severity is not None:
                inc["severity"] = severity
            if last_receive_time is not None:
                inc["last_receive_time"] = last_receive_time
            inc["updated_at"] = now
            if history_entry:
                self._record_history_unlocked(
                    inc,
                    action=str(history_entry.get("action") or "updated"),
                    user=str(history_entry.get("user") or "operator"),
                    text=str(history_entry.get("text") or ""),
                    when=now,
                )
        return self.get_incident(incident_id)

    def add_alerts(self, incident_id: str, alerts: list[dict[str, Any]], *, added_by: str) -> list[str]:
        now = utc_now()
        prev_ids: set[str] = set()
        with self._lock:
            inc = self._incidents.get(incident_id)
            if not inc:
                return []
            amap = self._alerts.setdefault(incident_id, {})
            for a in alerts:
                aid = str(a["id"])
                for oid, omap in self._alerts.items():
                    if oid != incident_id and aid in omap:
                        omap.pop(aid, None)
                        prev_ids.add(oid)
                amap[aid] = self._serialize_alert({**a, "addedBy": added_by, "addedAt": now})
            all_alerts = list(amap.values())
            inc["severity"] = pick_highest_severity(all_alerts)
            inc["last_receive_time"] = pick_last_receive_time(all_alerts, inc["last_receive_time"])
            inc["updated_at"] = now
            self._record_history_unlocked(
                inc,
                action="alert_linked",
                user=added_by,
                text=f"Linked {len(alerts)} alert(s) to incident.",
                when=now,
            )
        return sorted(prev_ids)

    def remove_alert(self, incident_id: str, alert_id: str, *, user: str) -> bool:
        now = utc_now()
        with self._lock:
            amap = self._alerts.get(incident_id)
            inc = self._incidents.get(incident_id)
            if not amap or not inc or alert_id not in amap:
                return False
            removed = amap.pop(alert_id)
            all_alerts = list(amap.values())
            inc["severity"] = pick_highest_severity(all_alerts) if all_alerts else "indeterminate"
            self._record_history_unlocked(
                inc,
                action="alert_unlinked",
                user=user,
                text=f"Unlinked alert {removed.get('resource') or alert_id[:8]} ({removed.get('event') or ''}).".replace(" ()", ""),
                when=now,
            )
            return True

    def update_alert_snapshots(
        self,
        incident_id: str,
        snapshots: dict[str, dict[str, Any]],
        *,
        sync_status: bool = True,
    ) -> None:
        if not snapshots:
            return
        with self._lock:
            amap = self._alerts.get(incident_id)
            inc = self._incidents.get(incident_id)
            if not amap or not inc:
                return
            for aid, snap in snapshots.items():
                if aid not in amap:
                    continue
                for field in ("resource", "event", "environment", "severity", "status", "text", "value", "customer", "location"):
                    if snap.get(field) not in (None, ""):
                        amap[aid][field] = str(snap[field])
                if snap.get("service") is not None:
                    amap[aid]["service"] = list(snap["service"])
                if snap.get("tags") is not None:
                    amap[aid]["tags"] = list(snap["tags"])
                if snap.get("duplicateCount") is not None:
                    amap[aid]["duplicateCount"] = int(snap["duplicateCount"])
                if snap.get("receiveTime"):
                    amap[aid]["receiveTime"] = _iso(snap["receiveTime"])
                if snap.get("lastReceiveTime"):
                    amap[aid]["lastReceiveTime"] = _iso(snap["lastReceiveTime"])
            all_alerts = list(amap.values())
            inc["severity"] = pick_highest_severity(all_alerts)
            inc["last_receive_time"] = pick_last_receive_time(all_alerts, inc["last_receive_time"])
            if sync_status:
                inc["status"] = derive_incident_status(all_alerts, inc["status"])
                if inc["status"] == "closed" and inc["closed_at"] is None:
                    inc["closed_at"] = utc_now()
                elif inc["status"] != "closed":
                    inc["closed_at"] = None

    def add_note(self, incident_id: str, *, text: str, user: str) -> dict[str, Any]:
        with self._lock:
            inc = self._incidents[incident_id]
            return self._record_history_unlocked(inc, action="note", user=user, text=text, when=utc_now())

    def add_history(self, incident_id: str, *, action: str, user: str, text: str) -> dict[str, Any]:
        with self._lock:
            inc = self._incidents[incident_id]
            return self._record_history_unlocked(inc, action=action, user=user, text=text, when=utc_now())

    def delete_incident(self, incident_id: str) -> list[str] | None:
        with self._lock:
            if incident_id not in self._incidents:
                return None
            ids = list(self._alerts.get(incident_id, {}).keys())
            self._incidents.pop(incident_id, None)
            self._alerts.pop(incident_id, None)
            self._history.pop(incident_id, None)
            return ids


# --- PostgreSQL Repository ---


class PostgresIncidentRepository:
    """PostgreSQL-backed Excitel-style incident tables inside alerta_obs."""

    _SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS incidents (
        id UUID PRIMARY KEY,
        title TEXT NOT NULL,
        status VARCHAR(32) NOT NULL DEFAULT 'open',
        severity VARCHAR(32) NOT NULL DEFAULT 'indeterminate',
        assignee TEXT NOT NULL DEFAULT '',
        external_id TEXT NOT NULL DEFAULT '',
        tags JSONB NOT NULL DEFAULT '[]'::jsonb,
        notes JSONB NOT NULL DEFAULT '[]'::jsonb,
        history JSONB NOT NULL DEFAULT '[]'::jsonb,
        created_by TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_receive_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        closed_at TIMESTAMPTZ NULL
    );

    CREATE INDEX IF NOT EXISTS idx_incidents_status_lrt ON incidents (status, last_receive_time DESC);
    CREATE INDEX IF NOT EXISTS idx_incidents_assignee ON incidents (assignee);

    CREATE TABLE IF NOT EXISTS incident_alerts (
        incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        alert_id TEXT NOT NULL,
        resource TEXT NOT NULL DEFAULT '',
        event TEXT NOT NULL DEFAULT '',
        environment TEXT NOT NULL DEFAULT '',
        service JSONB NOT NULL DEFAULT '[]'::jsonb,
        severity TEXT NOT NULL DEFAULT 'indeterminate',
        status TEXT NOT NULL DEFAULT 'open',
        text TEXT NOT NULL DEFAULT '',
        value TEXT NOT NULL DEFAULT '',
        customer TEXT NOT NULL DEFAULT '',
        location TEXT NOT NULL DEFAULT '',
        tags JSONB NOT NULL DEFAULT '[]'::jsonb,
        duplicate_count INTEGER NOT NULL DEFAULT 0,
        receive_time TIMESTAMPTZ NULL,
        last_receive_time TIMESTAMPTZ NULL,
        added_by TEXT NOT NULL DEFAULT '',
        added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (incident_id, alert_id)
    );

    CREATE INDEX IF NOT EXISTS idx_incident_alerts_alert_id ON incident_alerts (alert_id);

    CREATE TABLE IF NOT EXISTS incident_history (
        id SERIAL PRIMARY KEY,
        incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        action VARCHAR(64) NOT NULL,
        user_name TEXT NOT NULL DEFAULT '',
        text TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_incident_history_incident_id ON incident_history (incident_id, created_at ASC, id ASC);
    """

    def __init__(self, dsn: str, *, minconn: int = 1, maxconn: int = 8) -> None:
        self.dsn = dsn
        self.minconn = minconn
        self.maxconn = maxconn
        self._pool: Any = None
        self._lock = threading.Lock()

    def _get_pool(self) -> Any:
        if self._pool is not None:
            return self._pool
        with self._lock:
            if self._pool is not None:
                return self._pool
            import psycopg2.pool

            self._pool = psycopg2.pool.ThreadedConnectionPool(
                minconn=self.minconn,
                maxconn=self.maxconn,
                dsn=self.dsn,
                connect_timeout=5,
            )
            return self._pool

    @contextmanager
    def _conn(self) -> Iterator[Any]:
        pool = self._get_pool()
        conn = pool.getconn()
        try:
            yield conn
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            try:
                pool.putconn(conn, close=bool(getattr(conn, "closed", False)))
            except Exception:
                pass

    def init_schema(self) -> None:
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(self._SCHEMA_SQL)
        logger.info("PostgreSQL incidents schema (incidents, incident_alerts, incident_history) ready.")

    def close(self) -> None:
        with self._lock:
            if self._pool is not None:
                try:
                    self._pool.closeall()
                except Exception:
                    pass
                self._pool = None

    def resolve_id(self, id_or_prefix: str) -> str | None:
        key = id_or_prefix.strip().lower()
        with self._conn() as conn:
            with conn.cursor() as cur:
                if UUID_RE.match(key):
                    cur.execute("SELECT id::text FROM incidents WHERE id = %s::uuid", (key,))
                    row = cur.fetchone()
                    return str(row[0]) if row else None
                if SHORT_ID_RE.match(key):
                    cur.execute("SELECT id::text FROM incidents WHERE id::text LIKE %s LIMIT 2", (f"{key}%",))
                    rows = cur.fetchall()
                    if len(rows) == 1:
                        return str(rows[0][0])
        return None

    def _row_to_summary(self, row: dict[str, Any]) -> dict[str, Any]:
        iid = str(row["id"])
        tags = row.get("tags") if isinstance(row.get("tags"), list) else []
        notes = row.get("notes") if isinstance(row.get("notes"), list) else []
        history = row.get("history") if isinstance(row.get("history"), list) else []
        latest_note = _latest_note_from_history(notes, history)
        return {
            "id": iid,
            "shortId": short_incident_id(iid),
            "title": row["title"],
            "status": row["status"],
            "severity": row["severity"] or "indeterminate",
            "assignee": row["assignee"] or "",
            "owner": row["assignee"] or "",
            "external_id": row["external_id"] or "",
            "externalId": row["external_id"] or "",
            "tags": tags,
            "notes": notes,
            "latestNote": latest_note,
            "createdBy": row["created_by"] or "",
            "created_at": _iso(row["created_at"]),
            "createdAt": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
            "updatedAt": _iso(row["updated_at"]),
            "last_receive_time": _iso(row["last_receive_time"]),
            "lastReceiveTime": _iso(row["last_receive_time"]),
            "closed_at": _iso(row["closed_at"]),
            "closedAt": _iso(row["closed_at"]),
            "alertCount": int(row.get("alert_count") or 0),
            "noteCount": len(notes),
            "historyCount": int(row.get("history_count") or len(history)),
        }

    def _append_history_tx(self, cur: Any, incident_id: str, *, action: str, user: str, text: str, when: datetime) -> dict[str, Any]:
        cur.execute(
            """
            INSERT INTO incident_history (incident_id, action, user_name, text, created_at)
            VALUES (%s::uuid, %s, %s, %s, %s)
            RETURNING id
            """,
            (incident_id, action, user, text, when),
        )
        hid = int(cur.fetchone()[0])
        entry = {
            "id": hid,
            "incidentId": incident_id,
            "action": action,
            "user": user,
            "text": text,
            "timestamp": _iso(when),
            "createdAt": _iso(when),
        }
        entry_json = json.dumps([entry])
        if action == "note":
            cur.execute(
                """
                UPDATE incidents
                SET notes = notes || %s::jsonb,
                    history = history || %s::jsonb,
                    updated_at = %s
                WHERE id = %s::uuid
                """,
                (entry_json, entry_json, when, incident_id),
            )
        else:
            cur.execute(
                """
                UPDATE incidents
                SET history = history || %s::jsonb,
                    updated_at = %s
                WHERE id = %s::uuid
                """,
                (entry_json, when, incident_id),
            )
        return entry

    def _recompute_summary_tx(self, cur: Any, incident_id: str, *, sync_status: bool = False) -> None:
        cur.execute(
            """
            SELECT severity, status, last_receive_time, receive_time, added_at
            FROM incident_alerts
            WHERE incident_id = %s::uuid
            """,
            (incident_id,),
        )
        rows = cur.fetchall()
        if not rows:
            cur.execute(
                "UPDATE incidents SET severity = 'indeterminate' WHERE id = %s::uuid",
                (incident_id,),
            )
            return
        alerts = [
            {
                "severity": r[0],
                "status": r[1],
                "lastReceiveTime": r[2],
                "receiveTime": r[3],
                "addedAt": r[4],
            }
            for r in rows
        ]
        sev = pick_highest_severity(alerts)
        lrt = pick_last_receive_time(alerts)
        if sync_status:
            cur.execute("SELECT status FROM incidents WHERE id = %s::uuid", (incident_id,))
            cur_row = cur.fetchone()
            fallback = str(cur_row[0]) if cur_row else "open"
            new_status = derive_incident_status(alerts, fallback)
            cur.execute(
                """
                UPDATE incidents
                SET severity = %s,
                    last_receive_time = %s,
                    status = %s,
                    closed_at = CASE WHEN %s = 'closed' THEN COALESCE(closed_at, NOW()) ELSE NULL END
                WHERE id = %s::uuid
                """,
                (sev, lrt, new_status, new_status, incident_id),
            )
        else:
            cur.execute(
                "UPDATE incidents SET severity = %s, last_receive_time = %s WHERE id = %s::uuid",
                (sev, lrt, incident_id),
            )

    def list_incidents(
        self,
        *,
        statuses: list[str] | None = None,
        owner: str = "",
        tag: str = "",
        query: str = "",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        import psycopg2.extras

        clauses: list[str] = []
        params: list[Any] = []
        if statuses:
            clauses.append("i.status = ANY(%s)")
            params.append(statuses)
        if owner.strip():
            clauses.append("LOWER(i.assignee) = LOWER(%s)")
            params.append(owner.strip())
        if tag.strip():
            clauses.append("EXISTS (SELECT 1 FROM jsonb_array_elements_text(i.tags) t WHERE LOWER(t) = LOWER(%s))")
            params.append(tag.strip())
        if query.strip():
            like = f"%{query.strip()}%"
            clauses.append(
                """(
                    i.id::text ILIKE %s OR i.title ILIKE %s OR i.assignee ILIKE %s OR i.external_id ILIKE %s
                    OR i.tags::text ILIKE %s OR i.notes::text ILIKE %s
                    OR EXISTS (
                        SELECT 1 FROM incident_alerts a
                        WHERE a.incident_id = i.id
                          AND (a.resource ILIKE %s OR a.event ILIKE %s)
                    )
                )"""
            )
            params.extend([like, like, like, like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT
                i.id::text AS id, i.title, i.status, i.severity, i.assignee, i.external_id,
                i.tags, i.notes, i.history, i.created_by,
                i.created_at, i.updated_at, i.last_receive_time, i.closed_at,
                (SELECT COUNT(*) FROM incident_alerts a WHERE a.incident_id = i.id) AS alert_count,
                (SELECT COUNT(*) FROM incident_history h WHERE h.incident_id = i.id) AS history_count
            FROM incidents i
            {where_sql}
            ORDER BY i.last_receive_time DESC, i.updated_at DESC
            LIMIT %s
        """
        params.append(limit)
        with self._conn() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        return [self._row_to_summary(dict(r)) for r in rows]

    def list_owners(self) -> list[str]:
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT DISTINCT assignee FROM incidents WHERE assignee <> '' ORDER BY assignee ASC"
                )
                return [str(r[0]) for r in cur.fetchall() if r[0]]

    def list_tags(self) -> list[str]:
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT DISTINCT t
                    FROM incidents, jsonb_array_elements_text(tags) AS t
                    WHERE t <> ''
                    ORDER BY t ASC
                    """
                )
                return [str(r[0]) for r in cur.fetchall() if r[0]]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        import psycopg2.extras

        with self._conn() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """
                    SELECT
                        i.id::text AS id, i.title, i.status, i.severity, i.assignee, i.external_id,
                        i.tags, i.notes, i.history, i.created_by,
                        i.created_at, i.updated_at, i.last_receive_time, i.closed_at,
                        (SELECT COUNT(*) FROM incident_alerts a WHERE a.incident_id = i.id) AS alert_count,
                        (SELECT COUNT(*) FROM incident_history h WHERE h.incident_id = i.id) AS history_count
                    FROM incidents i
                    WHERE i.id = %s::uuid
                    """,
                    (incident_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                out = self._row_to_summary(dict(row))

                cur.execute(
                    """
                    SELECT alert_id, resource, event, environment, service, severity, status, text, value,
                           customer, location, tags, duplicate_count, receive_time, last_receive_time,
                           added_by, added_at
                    FROM incident_alerts
                    WHERE incident_id = %s::uuid
                    ORDER BY added_at ASC
                    """,
                    (incident_id,),
                )
                alerts = [
                    {
                        "id": str(r["alert_id"]),
                        "resource": r["resource"] or "",
                        "event": r["event"] or "",
                        "environment": r["environment"] or "",
                        "service": r["service"] if isinstance(r["service"], list) else [],
                        "severity": r["severity"] or "indeterminate",
                        "status": r["status"] or "open",
                        "text": r["text"] or "",
                        "value": r["value"] or "",
                        "customer": r["customer"] or "",
                        "location": r["location"] or "",
                        "tags": r["tags"] if isinstance(r["tags"], list) else [],
                        "duplicateCount": int(r["duplicate_count"] or 0),
                        "receiveTime": _iso(r["receive_time"]),
                        "lastReceiveTime": _iso(r["last_receive_time"]),
                        "addedBy": r["added_by"] or "",
                        "addedAt": _iso(r["added_at"]),
                    }
                    for r in cur.fetchall()
                ]
                alerts.sort(
                    key=lambda a: (SEVERITY_RANK.get(str(a.get("severity") or "").lower(), 99), str(a.get("addedAt") or ""))
                )
                out["alerts"] = alerts

                cur.execute(
                    """
                    SELECT id, incident_id::text AS incident_id, action, user_name, text, created_at
                    FROM incident_history
                    WHERE incident_id = %s::uuid
                    ORDER BY created_at ASC, id ASC
                    """,
                    (incident_id,),
                )
                out["history"] = [
                    {
                        "id": int(r["id"]),
                        "incidentId": str(r["incident_id"]),
                        "action": r["action"],
                        "user": r["user_name"] or "",
                        "text": r["text"] or "",
                        "timestamp": _iso(r["created_at"]),
                        "createdAt": _iso(r["created_at"]),
                    }
                    for r in cur.fetchall()
                ]
                return out

    def get_history(self, incident_id: str) -> list[dict[str, Any]] | None:
        import psycopg2.extras

        with self._conn() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT 1 FROM incidents WHERE id = %s::uuid", (incident_id,))
                if not cur.fetchone():
                    return None
                cur.execute(
                    """
                    SELECT id, incident_id::text AS incident_id, action, user_name, text, created_at
                    FROM incident_history
                    WHERE incident_id = %s::uuid
                    ORDER BY created_at ASC, id ASC
                    """,
                    (incident_id,),
                )
                return [
                    {
                        "id": int(r["id"]),
                        "incidentId": str(r["incident_id"]),
                        "action": r["action"],
                        "user": r["user_name"] or "",
                        "text": r["text"] or "",
                        "timestamp": _iso(r["created_at"]),
                        "createdAt": _iso(r["created_at"]),
                    }
                    for r in cur.fetchall()
                ]

    def incident_exists(self, incident_id: str) -> bool:
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM incidents WHERE id = %s::uuid", (incident_id,))
                return cur.fetchone() is not None

    def create_incident(
        self,
        *,
        incident_id: str,
        title: str,
        status: str,
        severity: str,
        assignee: str,
        external_id: str,
        tags: list[str],
        created_by: str,
        alerts: list[dict[str, Any]],
        initial_note: str = "",
        last_receive_time: datetime | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        lrt = last_receive_time or pick_last_receive_time(alerts, now)
        closed_at = now if status == "closed" else None
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO incidents
                        (id, title, status, severity, assignee, external_id, tags, notes, history,
                         created_by, created_at, updated_at, last_receive_time, closed_at)
                    VALUES (%s::uuid, %s, %s, %s, %s, %s, %s::jsonb, '[]'::jsonb, '[]'::jsonb,
                            %s, %s, %s, %s, %s)
                    """,
                    (
                        incident_id,
                        title,
                        status,
                        severity,
                        assignee,
                        external_id,
                        json.dumps(tags),
                        created_by,
                        now,
                        now,
                        lrt,
                        closed_at,
                    ),
                )
                for a in alerts:
                    aid = str(a["id"])
                    cur.execute("DELETE FROM incident_alerts WHERE alert_id = %s AND incident_id <> %s::uuid", (aid, incident_id))
                    cur.execute(
                        """
                        INSERT INTO incident_alerts
                            (incident_id, alert_id, resource, event, environment, service, severity, status,
                             text, value, customer, location, tags, duplicate_count, receive_time, last_receive_time,
                             added_by, added_at)
                        VALUES (%s::uuid, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)
                        ON CONFLICT (incident_id, alert_id) DO UPDATE SET
                            resource = EXCLUDED.resource,
                            event = EXCLUDED.event,
                            severity = EXCLUDED.severity,
                            status = EXCLUDED.status,
                            text = EXCLUDED.text,
                            value = EXCLUDED.value,
                            duplicate_count = EXCLUDED.duplicate_count,
                            last_receive_time = EXCLUDED.last_receive_time
                        """,
                        (
                            incident_id,
                            aid,
                            str(a.get("resource") or ""),
                            str(a.get("event") or ""),
                            str(a.get("environment") or ""),
                            json.dumps(list(a.get("service") or [])),
                            str(a.get("severity") or "indeterminate"),
                            str(a.get("status") or "open"),
                            str(a.get("text") or ""),
                            str(a.get("value") or ""),
                            str(a.get("customer") or ""),
                            str(a.get("location") or _extract_location(a)),
                            json.dumps(list(a.get("tags") or [])),
                            int(a.get("duplicateCount") or 0),
                            _parse_dt(a.get("receiveTime")),
                            _parse_dt(a.get("lastReceiveTime")) or now,
                            created_by,
                            now,
                        ),
                    )
                self._append_history_tx(
                    cur,
                    incident_id,
                    action="created",
                    user=created_by,
                    text=f"Created incident {short_incident_id(incident_id)} with {len(alerts)} alert(s).",
                    when=now,
                )
                if initial_note.strip():
                    self._append_history_tx(cur, incident_id, action="note", user=created_by, text=initial_note.strip(), when=now)
        return self.get_incident(incident_id) or {}

    def update_incident(
        self,
        incident_id: str,
        *,
        title: str | None = None,
        assignee: str | None = None,
        external_id: str | None = None,
        tags: list[str] | None = None,
        status: str | None = None,
        severity: str | None = None,
        last_receive_time: datetime | None = None,
        history_entry: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        now = utc_now()
        sets: list[str] = ["updated_at = %s"]
        params: list[Any] = [now]
        if title is not None:
            sets.append("title = %s")
            params.append(title)
        if assignee is not None:
            sets.append("assignee = %s")
            params.append(assignee)
        if external_id is not None:
            sets.append("external_id = %s")
            params.append(external_id)
        if tags is not None:
            sets.append("tags = %s::jsonb")
            params.append(json.dumps(tags))
        if status is not None:
            sets.append("status = %s")
            params.append(status)
            if status == "closed":
                sets.append("closed_at = %s")
                params.append(now)
            else:
                sets.append("closed_at = NULL")
        if severity is not None:
            sets.append("severity = %s")
            params.append(severity)
        if last_receive_time is not None:
            sets.append("last_receive_time = %s")
            params.append(last_receive_time)
        params.append(incident_id)

        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id = %s::uuid", params)
                if cur.rowcount == 0:
                    return None
                if history_entry:
                    self._append_history_tx(
                        cur,
                        incident_id,
                        action=str(history_entry.get("action") or "updated"),
                        user=str(history_entry.get("user") or "operator"),
                        text=str(history_entry.get("text") or ""),
                        when=now,
                    )
        return self.get_incident(incident_id)

    def add_alerts(self, incident_id: str, alerts: list[dict[str, Any]], *, added_by: str) -> list[str]:
        now = utc_now()
        prev_ids: set[str] = set()
        with self._conn() as conn:
            with conn.cursor() as cur:
                for a in alerts:
                    aid = str(a["id"])
                    cur.execute(
                        "SELECT incident_id::text FROM incident_alerts WHERE alert_id = %s AND incident_id <> %s::uuid",
                        (aid, incident_id),
                    )
                    for (pid,) in cur.fetchall():
                        prev_ids.add(str(pid))
                    cur.execute(
                        "DELETE FROM incident_alerts WHERE alert_id = %s AND incident_id <> %s::uuid",
                        (aid, incident_id),
                    )
                    cur.execute(
                        """
                        INSERT INTO incident_alerts
                            (incident_id, alert_id, resource, event, environment, service, severity, status,
                             text, value, customer, location, tags, duplicate_count, receive_time, last_receive_time,
                             added_by, added_at)
                        VALUES (%s::uuid, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)
                        ON CONFLICT (incident_id, alert_id) DO UPDATE SET
                            resource = CASE WHEN EXCLUDED.resource <> '' THEN EXCLUDED.resource ELSE incident_alerts.resource END,
                            event = CASE WHEN EXCLUDED.event <> '' THEN EXCLUDED.event ELSE incident_alerts.event END,
                            severity = CASE WHEN EXCLUDED.severity <> '' THEN EXCLUDED.severity ELSE incident_alerts.severity END,
                            status = CASE WHEN EXCLUDED.status <> '' THEN EXCLUDED.status ELSE incident_alerts.status END,
                            text = CASE WHEN EXCLUDED.text <> '' THEN EXCLUDED.text ELSE incident_alerts.text END,
                            value = CASE WHEN EXCLUDED.value <> '' THEN EXCLUDED.value ELSE incident_alerts.value END,
                            service = EXCLUDED.service,
                            tags = EXCLUDED.tags,
                            duplicate_count = EXCLUDED.duplicate_count,
                            last_receive_time = COALESCE(EXCLUDED.last_receive_time, incident_alerts.last_receive_time)
                        """,
                        (
                            incident_id,
                            aid,
                            str(a.get("resource") or ""),
                            str(a.get("event") or ""),
                            str(a.get("environment") or ""),
                            json.dumps(list(a.get("service") or [])),
                            str(a.get("severity") or "indeterminate"),
                            str(a.get("status") or "open"),
                            str(a.get("text") or ""),
                            str(a.get("value") or ""),
                            str(a.get("customer") or ""),
                            str(a.get("location") or _extract_location(a)),
                            json.dumps(list(a.get("tags") or [])),
                            int(a.get("duplicateCount") or 0),
                            _parse_dt(a.get("receiveTime")),
                            _parse_dt(a.get("lastReceiveTime")) or now,
                            added_by,
                            now,
                        ),
                    )
                for pid in prev_ids:
                    self._recompute_summary_tx(cur, pid, sync_status=True)
                self._recompute_summary_tx(cur, incident_id, sync_status=False)
                self._append_history_tx(
                    cur,
                    incident_id,
                    action="alert_linked",
                    user=added_by,
                    text=f"Linked {len(alerts)} alert(s) to incident.",
                    when=now,
                )
        return sorted(prev_ids)

    def remove_alert(self, incident_id: str, alert_id: str, *, user: str) -> bool:
        now = utc_now()
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT resource, event FROM incident_alerts WHERE incident_id = %s::uuid AND alert_id = %s",
                    (incident_id, alert_id),
                )
                row = cur.fetchone()
                if not row:
                    return False
                cur.execute(
                    "DELETE FROM incident_alerts WHERE incident_id = %s::uuid AND alert_id = %s",
                    (incident_id, alert_id),
                )
                self._recompute_summary_tx(cur, incident_id, sync_status=True)
                label = str(row[0] or alert_id[:8])
                ev = str(row[1] or "")
                self._append_history_tx(
                    cur,
                    incident_id,
                    action="alert_unlinked",
                    user=user,
                    text=f"Unlinked alert {label}" + (f" ({ev})" if ev else ""),
                    when=now,
                )
                return True

    def update_alert_snapshots(
        self,
        incident_id: str,
        snapshots: dict[str, dict[str, Any]],
        *,
        sync_status: bool = True,
    ) -> None:
        if not snapshots:
            return
        with self._conn() as conn:
            with conn.cursor() as cur:
                for aid, snap in snapshots.items():
                    cur.execute(
                        """
                        UPDATE incident_alerts SET
                            resource = COALESCE(NULLIF(%s, ''), resource),
                            event = COALESCE(NULLIF(%s, ''), event),
                            environment = COALESCE(NULLIF(%s, ''), environment),
                            service = COALESCE(%s::jsonb, service),
                            severity = COALESCE(NULLIF(%s, ''), severity),
                            status = COALESCE(NULLIF(%s, ''), status),
                            text = COALESCE(NULLIF(%s, ''), text),
                            value = COALESCE(NULLIF(%s, ''), value),
                            customer = COALESCE(NULLIF(%s, ''), customer),
                            location = COALESCE(NULLIF(%s, ''), location),
                            tags = COALESCE(%s::jsonb, tags),
                            duplicate_count = COALESCE(%s, duplicate_count),
                            receive_time = COALESCE(%s, receive_time),
                            last_receive_time = COALESCE(%s, last_receive_time)
                        WHERE incident_id = %s::uuid AND alert_id = %s
                        """,
                        (
                            str(snap.get("resource") or ""),
                            str(snap.get("event") or ""),
                            str(snap.get("environment") or ""),
                            json.dumps(list(snap["service"])) if snap.get("service") is not None else None,
                            str(snap.get("severity") or ""),
                            str(snap.get("status") or ""),
                            str(snap.get("text") or ""),
                            str(snap.get("value") or ""),
                            str(snap.get("customer") or ""),
                            str(snap.get("location") or ""),
                            json.dumps(list(snap["tags"])) if snap.get("tags") is not None else None,
                            int(snap["duplicateCount"]) if snap.get("duplicateCount") is not None else None,
                            _parse_dt(snap.get("receiveTime")),
                            _parse_dt(snap.get("lastReceiveTime")),
                            incident_id,
                            aid,
                        ),
                    )
                self._recompute_summary_tx(cur, incident_id, sync_status=sync_status)

    def add_note(self, incident_id: str, *, text: str, user: str) -> dict[str, Any]:
        with self._conn() as conn:
            with conn.cursor() as cur:
                return self._append_history_tx(cur, incident_id, action="note", user=user, text=text, when=utc_now())

    def add_history(self, incident_id: str, *, action: str, user: str, text: str) -> dict[str, Any]:
        with self._conn() as conn:
            with conn.cursor() as cur:
                return self._append_history_tx(cur, incident_id, action=action, user=user, text=text, when=utc_now())

    def delete_incident(self, incident_id: str) -> list[str] | None:
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT alert_id FROM incident_alerts WHERE incident_id = %s::uuid", (incident_id,))
                ids = [str(r[0]) for r in cur.fetchall()]
                cur.execute("DELETE FROM incidents WHERE id = %s::uuid", (incident_id,))
                if cur.rowcount == 0:
                    return None
                return ids


# --- FastAPI Router Factory ---


def create_incidents_router(
    repo: IncidentRepository | None,
    alerta: AlertaClient,
    *,
    auth_required: bool = True,
) -> APIRouter:
    router = APIRouter(prefix="/api/incidents", tags=["incidents"])

    def require_repo() -> IncidentRepository:
        if repo is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Incidents database is not configured (INCIDENTS_DATABASE_URL is empty).",
            )
        return repo

    def resolve_auth(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        api_key: str | None = Query(default=None, alias="api-key"),
    ) -> tuple[str | None, str]:
        header = (authorization or "").strip()
        if not header and x_api_key:
            header = f"Key {x_api_key.strip()}"
        if not header and api_key:
            header = f"Key {api_key.strip()}"

        if not auth_required:
            return (header or None), "operator"

        if not header:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
        ok, identity = alerta.verify_auth(header)
        if not ok:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired Alerta credentials.")
        return header, identity or "operator"

    def _safe(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("Incident database operation failed: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Incident storage error: {exc}",
            ) from exc

    def _must_resolve_id(store: IncidentRepository, raw_id: str) -> str:
        resolved = _safe(store.resolve_id, raw_id)
        if not resolved:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {raw_id} not found")
        return resolved

    def _hydrate_incident(
        incident: dict[str, Any],
        store: IncidentRepository,
        auth_header: str | None,
    ) -> dict[str, Any]:
        iid = incident["id"]
        try:
            live_alerts = alerta.find_alerts(
                params={"q": f'attributes.incident:"{iid}"', "page-size": "250"},
                auth_header=auth_header,
            )
        except AlertaClientError:
            return incident

        live_by_id = {str(a.get("id")): a for a in live_alerts if a.get("id")}
        if not live_by_id:
            return incident

        snapshots: dict[str, dict[str, Any]] = {}
        merged: list[dict[str, Any]] = []
        seen: set[str] = set()

        for saved in incident.get("alerts") or []:
            aid = str(saved["id"])
            seen.add(aid)
            live = live_by_id.get(aid)
            if live:
                updated = {
                    "id": aid,
                    "resource": str(live.get("resource") or saved.get("resource") or ""),
                    "event": str(live.get("event") or saved.get("event") or ""),
                    "environment": str(live.get("environment") or saved.get("environment") or ""),
                    "service": live.get("service") if isinstance(live.get("service"), list) else (saved.get("service") or []),
                    "severity": str(live.get("severity") or saved.get("severity") or "indeterminate"),
                    "status": str(live.get("status") or saved.get("status") or "open"),
                    "text": str(live.get("text") or saved.get("text") or ""),
                    "value": str(live.get("value") or saved.get("value") or ""),
                    "customer": str(live.get("customer") or saved.get("customer") or ""),
                    "location": _extract_location(live) or str(saved.get("location") or ""),
                    "tags": live.get("tags") if isinstance(live.get("tags"), list) else (saved.get("tags") or []),
                    "duplicateCount": int(live.get("duplicateCount") if live.get("duplicateCount") is not None else (saved.get("duplicateCount") or 0)),
                    "receiveTime": live.get("receiveTime") or saved.get("receiveTime"),
                    "lastReceiveTime": live.get("lastReceiveTime") or saved.get("lastReceiveTime"),
                    "attributes": live.get("attributes") or {},
                    "addedBy": saved.get("addedBy") or "",
                    "addedAt": saved.get("addedAt"),
                    "live": True,
                }
                snapshots[aid] = updated
                merged.append(updated)
            else:
                copy = dict(saved)
                copy["live"] = False
                merged.append(copy)

        extras: list[dict[str, Any]] = []
        for aid, live in live_by_id.items():
            if aid in seen:
                continue
            item = {
                "id": aid,
                "resource": str(live.get("resource") or ""),
                "event": str(live.get("event") or ""),
                "environment": str(live.get("environment") or ""),
                "service": live.get("service") if isinstance(live.get("service"), list) else [],
                "severity": str(live.get("severity") or "indeterminate"),
                "status": str(live.get("status") or "open"),
                "text": str(live.get("text") or ""),
                "value": str(live.get("value") or ""),
                "customer": str(live.get("customer") or ""),
                "location": _extract_location(live),
                "tags": live.get("tags") if isinstance(live.get("tags"), list) else [],
                "duplicateCount": int(live.get("duplicateCount") or 0),
                "receiveTime": live.get("receiveTime"),
                "lastReceiveTime": live.get("lastReceiveTime"),
                "attributes": live.get("attributes") or {},
                "addedBy": "alerta-sync",
                "addedAt": live.get("lastReceiveTime"),
                "live": True,
            }
            extras.append(item)
            merged.append(item)

        if extras:
            try:
                store.add_alerts(iid, extras, added_by="alerta-sync")
            except Exception:
                pass
        if snapshots:
            try:
                store.update_alert_snapshots(iid, snapshots, sync_status=True)
            except Exception:
                pass

        merged.sort(key=lambda a: (SEVERITY_RANK.get(str(a.get("severity") or "").lower(), 99), str(a.get("lastReceiveTime") or "")))
        incident["alerts"] = merged
        incident["alertCount"] = len(merged)
        incident["severity"] = pick_highest_severity(merged)
        incident["status"] = derive_incident_status(merged, incident["status"])
        lrt_iso = _iso(pick_last_receive_time(merged))
        if lrt_iso:
            incident["lastReceiveTime"] = lrt_iso
            incident["last_receive_time"] = lrt_iso
        return incident

    def _enrich_alert_refs(refs: list[AlertRef], auth_header: str | None) -> list[dict[str, Any]]:
        enriched: list[dict[str, Any]] = []
        seen: set[str] = set()
        for ref in refs:
            aid = ref.id.strip()
            if not aid or aid in seen:
                continue
            seen.add(aid)
            item = ref.model_dump()
            item["id"] = aid
            if not item.get("resource") or not item.get("event") or not item.get("severity"):
                try:
                    live = alerta.get_alert(aid, auth_header=auth_header)
                    if isinstance(live, dict):
                        item["resource"] = item["resource"] or str(live.get("resource") or "")
                        item["event"] = item["event"] or str(live.get("event") or "")
                        item["environment"] = item["environment"] or str(live.get("environment") or "")
                        item["service"] = item["service"] or (live.get("service") if isinstance(live.get("service"), list) else [])
                        item["severity"] = item["severity"] or str(live.get("severity") or "")
                        item["status"] = item["status"] or str(live.get("status") or "")
                        item["text"] = item["text"] or str(live.get("text") or "")
                        item["value"] = item["value"] or str(live.get("value") or "")
                        item["customer"] = item["customer"] or str(live.get("customer") or "")
                        item["location"] = item["location"] or _extract_location(live)
                        item["tags"] = item["tags"] or (live.get("tags") if isinstance(live.get("tags"), list) else [])
                        item["duplicateCount"] = item["duplicateCount"] or int(live.get("duplicateCount") or 0)
                        item["receiveTime"] = item["receiveTime"] or live.get("receiveTime")
                        item["lastReceiveTime"] = item["lastReceiveTime"] or live.get("lastReceiveTime")
                except AlertaClientError:
                    pass
            if not item.get("location"):
                item["location"] = _extract_location(item)
            enriched.append(item)
        return enriched

    @router.get("/owners")
    def get_owners(
        _auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        owners = _safe(store.list_owners)
        return {"status": "ok", "owners": owners}

    @router.get("/tags")
    def get_tags(
        _auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        tags = _safe(store.list_tags)
        return {"status": "ok", "tags": tags}

    @router.get("")
    def list_incidents(
        status_filter: str = Query(default="all", alias="status"),
        owner: str = Query(default=""),
        assignee: str = Query(default=""),
        tag: str = Query(default=""),
        q: str = Query(default=""),
        limit: int = Query(default=200, ge=1, le=500),
        _auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        raw = status_filter.strip().lower()
        statuses: list[str] | None
        if not raw or raw == "all":
            statuses = None
        elif raw == "active":
            statuses = ["open", "ack", "shelved"]
        else:
            statuses = [s.strip() for s in raw.split(",") if s.strip() in VALID_STATUSES] or None

        owner_val = assignee.strip() or owner.strip()
        items = _safe(store.list_incidents, statuses=statuses, owner=owner_val, tag=tag, query=q, limit=limit)
        owners = _safe(store.list_owners)
        all_tags = _safe(store.list_tags)
        return {"status": "ok", "incidents": items, "owners": owners, "tags": all_tags, "total": len(items)}

    @router.get("/{incident_id}")
    def get_incident(
        incident_id: str,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = _must_resolve_id(store, incident_id)
        incident = _safe(store.get_incident, iid)
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")
        auth_header, _ = auth
        incident = _hydrate_incident(incident, store, auth_header)
        return {"status": "ok", "incident": incident}

    @router.get("/{incident_id}/history")
    def get_incident_history(
        incident_id: str,
        _auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = _must_resolve_id(store, incident_id)
        history = _safe(store.get_history, iid)
        if history is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")
        return {"status": "ok", "incidentId": iid, "history": history, "total": len(history)}

    @router.post("", status_code=status.HTTP_201_CREATED)
    def create_incident(
        body: CreateIncidentRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        auth_header, identity = auth
        requested_id = (body.id or "").strip().lower()
        if requested_id:
            if not UUID_RE.match(requested_id):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Incident ID must be a valid UUID.")
            if _safe(store.incident_exists, requested_id):
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Incident {requested_id} already exists.")
            incident_id = requested_id
        else:
            incident_id = generate_incident_uuid()

        alerts = _enrich_alert_refs(body.alerts, auth_header) if body.alerts else []
        title = body.title.strip() or _default_incident_title(alerts, incident_id)
        assignee = (body.assignee or body.owner or "").strip()
        external_id = (body.external_id or body.externalId or "").strip()
        tags = _normalize_tags(body.tags)
        severity = pick_highest_severity(alerts) if alerts else "indeterminate"
        inc_status = "ack" if (body.ackAll and alerts) else derive_incident_status(alerts, "open")

        incident = _safe(
            store.create_incident,
            incident_id=incident_id,
            title=title,
            status=inc_status,
            severity=severity,
            assignee=assignee,
            external_id=external_id,
            tags=tags,
            created_by=identity,
            alerts=alerts,
            initial_note=body.note,
            last_receive_time=pick_last_receive_time(alerts, utc_now()),
        )

        attrs_payload = _incident_attr_payload(incident_id, title, assignee, external_id)
        linked = 0
        acked = 0
        failed: list[dict[str, str]] = []
        for a in alerts:
            aid = a["id"]
            try:
                alerta.update_alert_attributes(aid, attrs_payload, auth_header=auth_header)
                linked += 1
            except AlertaClientError as exc:
                failed.append({"alertId": aid, "step": "attributes", "error": str(exc)})
                continue
            if body.syncTags and tags:
                try:
                    alerta.tag_alert(aid, tags, auth_header=auth_header)
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "tags", "error": str(exc)})
            if body.ackAll:
                ack_text = body.note.strip() or f"Acknowledged via incident {short_incident_id(incident_id)}: {title}"
                try:
                    alerta.perform_alert_action(aid, "ack", text=ack_text, auth_header=auth_header)
                    acked += 1
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "ack", "error": str(exc)})
            if body.note.strip() and body.propagateNote:
                try:
                    alerta.add_alert_note(aid, f"[Incident {short_incident_id(incident_id)}] {body.note.strip()}", auth_header=auth_header)
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "note", "error": str(exc)})

        if body.ackAll and alerts:
            _safe(store.add_history, incident_id, action="ack", user=identity, text=f"Acknowledged {acked}/{len(alerts)} linked alert(s) on creation.")
            _safe(store.update_alert_snapshots, incident_id, {a["id"]: {"status": "ack"} for a in alerts}, sync_status=False)
            incident = _safe(store.get_incident, incident_id) or incident

        return {"status": "ok", "incident": incident, "linked": linked, "acked": acked, "failed": failed}

    @router.patch("/{incident_id}")
    @router.put("/{incident_id}")
    def update_incident(
        incident_id: str,
        body: UpdateIncidentRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = _must_resolve_id(store, incident_id)
        existing = _safe(store.get_incident, iid)
        if not existing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        auth_header, identity = auth
        new_title = body.title.strip() if body.title is not None else None
        if new_title == "":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Incident title cannot be empty.")
        new_assignee = (body.assignee if body.assignee is not None else body.owner)
        if new_assignee is not None:
            new_assignee = new_assignee.strip()
        new_ext = body.external_id if body.external_id is not None else body.externalId
        if new_ext is not None:
            new_ext = new_ext.strip()
        new_tags = _normalize_tags(body.tags) if body.tags is not None else None
        new_status = body.status.strip().lower() if body.status is not None else None
        if new_status is not None and new_status not in VALID_STATUSES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid status: {new_status}")

        changed_fields: list[str] = []
        if new_title is not None and new_title != existing["title"]:
            changed_fields.append(f"title='{new_title}'")
        if new_assignee is not None and new_assignee != existing["assignee"]:
            changed_fields.append(f"assignee='{new_assignee or 'Unassigned'}'")
        if new_ext is not None and new_ext != existing["external_id"]:
            changed_fields.append(f"external_id='{new_ext}'")
        if new_tags is not None and new_tags != existing["tags"]:
            changed_fields.append(f"tags=[{', '.join(new_tags)}]")
        if new_status is not None and new_status != existing["status"]:
            changed_fields.append(f"status='{new_status}'")

        history_entry = (
            {"action": "updated", "user": identity, "text": "Updated " + ", ".join(changed_fields)}
            if changed_fields
            else None
        )
        updated = _safe(
            store.update_incident,
            iid,
            title=new_title,
            assignee=new_assignee,
            external_id=new_ext,
            tags=new_tags,
            status=new_status,
            history_entry=history_entry,
        )
        if not updated:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        if new_title is not None or new_assignee is not None or new_ext is not None:
            attrs_payload = _incident_attr_payload(iid, updated["title"], updated["assignee"], updated["external_id"])
            for a in updated.get("alerts") or []:
                try:
                    alerta.update_alert_attributes(a["id"], attrs_payload, auth_header=auth_header)
                except AlertaClientError:
                    pass
        if body.syncTags and new_tags:
            for a in updated.get("alerts") or []:
                try:
                    alerta.tag_alert(a["id"], new_tags, auth_header=auth_header)
                except AlertaClientError:
                    pass

        return {"status": "ok", "incident": updated}

    @router.post("/{incident_id}/alerts")
    def link_alerts(
        incident_id: str,
        body: AddAlertsRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = _must_resolve_id(store, incident_id)
        existing = _safe(store.get_incident, iid)
        if not existing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        auth_header, identity = auth
        alerts = _enrich_alert_refs(body.alerts, auth_header)
        if not alerts:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No valid alerts provided.")

        moved_from = _safe(store.add_alerts, iid, alerts, added_by=identity)
        attrs_payload = _incident_attr_payload(iid, existing["title"], existing["assignee"], existing["external_id"])
        linked = 0
        acked = 0
        failed: list[dict[str, str]] = []
        for a in alerts:
            aid = a["id"]
            try:
                alerta.update_alert_attributes(aid, attrs_payload, auth_header=auth_header)
                linked += 1
            except AlertaClientError as exc:
                failed.append({"alertId": aid, "step": "attributes", "error": str(exc)})
                continue
            if body.syncTags and existing.get("tags"):
                try:
                    alerta.tag_alert(aid, list(existing["tags"]), auth_header=auth_header)
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "tags", "error": str(exc)})
            if body.ackAll:
                ack_text = body.note.strip() or f"Acknowledged via incident {short_incident_id(iid)}: {existing['title']}"
                try:
                    alerta.perform_alert_action(aid, "ack", text=ack_text, auth_header=auth_header)
                    acked += 1
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "ack", "error": str(exc)})
            if body.note.strip() and body.propagateNote:
                try:
                    alerta.add_alert_note(aid, f"[Incident {short_incident_id(iid)}] {body.note.strip()}", auth_header=auth_header)
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "note", "error": str(exc)})

        if body.note.strip():
            _safe(store.add_note, iid, text=body.note.strip(), user=identity)
        if body.ackAll:
            _safe(store.update_alert_snapshots, iid, {a["id"]: {"status": "ack"} for a in alerts}, sync_status=False)
            _safe(store.update_incident, iid, status="ack", history_entry={"action": "ack", "user": identity, "text": f"Acknowledged {acked}/{len(alerts)} newly linked alert(s)."})

        updated = _safe(store.get_incident, iid)
        return {"status": "ok", "incident": updated, "linked": linked, "acked": acked, "movedFromIncidents": moved_from, "failed": failed}

    @router.delete("/{incident_id}/alerts/{alert_id}")
    def unlink_alert(
        incident_id: str,
        alert_id: str,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = _must_resolve_id(store, incident_id)
        aid = alert_id.strip()
        auth_header, identity = auth
        removed = _safe(store.remove_alert, iid, aid, user=identity)
        cleared = False
        try:
            alerta.update_alert_attributes(
                aid,
                {"incident": None, "incidentTitle": None, "incidentOwner": None, "incidentExternalId": None},
                auth_header=auth_header,
            )
            cleared = True
        except AlertaClientError as exc:
            logger.warning("Failed clearing incident attributes on alert %s: %s", aid, exc)

        if not removed and not cleared:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Alert {aid} not linked to incident {iid}")
        updated = _safe(store.get_incident, iid)
        return {"status": "ok", "incident": updated, "attrCleared": cleared}

    @router.post("/{incident_id}/action")
    def perform_action(
        incident_id: str,
        body: IncidentActionRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = _must_resolve_id(store, incident_id)
        action = body.action.strip().lower()
        if action not in VALID_ACTIONS:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unsupported action '{action}'.")
        incident = _safe(store.get_incident, iid)
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        auth_header, identity = auth
        incident = _hydrate_incident(incident, store, auth_header)
        alerts = incident.get("alerts") or []
        target_status = ACTION_TO_STATUS[action]
        note_text = body.text.strip()
        prop_text = note_text or f"Incident {short_incident_id(iid)} ({incident['title']}) — {action}"

        succeeded = 0
        failed: list[dict[str, str]] = []
        snaps: dict[str, dict[str, Any]] = {}
        for a in alerts:
            aid = a["id"]
            try:
                alerta.perform_alert_action(aid, action, text=prop_text, timeout=body.timeout, auth_header=auth_header)
                succeeded += 1
                snaps[aid] = {"status": target_status}
            except AlertaClientError as exc:
                failed.append({"alertId": aid, "error": str(exc)})

        if snaps:
            _safe(store.update_alert_snapshots, iid, snaps, sync_status=False)
        msg = f"Action '{action}' applied to {succeeded}/{len(alerts)} alert(s)."
        if note_text:
            msg += f" {note_text}"
        updated = _safe(
            store.update_incident,
            iid,
            status=target_status,
            history_entry={"action": action, "user": identity, "text": msg},
        )
        return {"status": "ok", "action": action, "incident": updated, "succeeded": succeeded, "total": len(alerts), "failed": failed}

    def _handle_add_note(
        incident_id: str,
        body: AddNoteRequest,
        auth: tuple[str | None, str],
        store: IncidentRepository,
    ) -> dict[str, Any]:
        iid = _must_resolve_id(store, incident_id)
        incident = _safe(store.get_incident, iid)
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")
        text = body.text.strip()
        if not text:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Note text cannot be empty.")
        auth_header, identity = auth
        note = _safe(store.add_note, iid, text=text, user=identity)

        propagated = 0
        failed: list[dict[str, str]] = []
        if body.propagateToAlerts:
            for a in incident.get("alerts") or []:
                aid = a["id"]
                try:
                    alerta.add_alert_note(aid, f"[Incident {short_incident_id(iid)}] {text}", auth_header=auth_header)
                    propagated += 1
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "error": str(exc)})
        updated = _safe(store.get_incident, iid)
        return {"status": "ok", "note": note, "incident": updated, "propagated": propagated, "failed": failed}

    @router.post("/{incident_id}/note", status_code=status.HTTP_201_CREATED)
    def add_incident_note(
        incident_id: str,
        body: AddNoteRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        return _handle_add_note(incident_id, body, auth, store)

    @router.post("/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
    def add_incident_notes_alias(
        incident_id: str,
        body: AddNoteRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        return _handle_add_note(incident_id, body, auth, store)

    @router.delete("/{incident_id}")
    def delete_incident(
        incident_id: str,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = _must_resolve_id(store, incident_id)
        alert_ids = _safe(store.delete_incident, iid)
        if alert_ids is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")
        auth_header, _ = auth
        cleared = 0
        for aid in alert_ids:
            try:
                alerta.update_alert_attributes(
                    aid,
                    {"incident": None, "incidentTitle": None, "incidentOwner": None, "incidentExternalId": None},
                    auth_header=auth_header,
                )
                cleared += 1
            except AlertaClientError:
                pass
        return {"status": "ok", "deleted": iid, "alertsCleared": cleared}

    return router
