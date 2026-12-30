from __future__ import annotations

import logging
import re
import secrets
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Protocol

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel, Field

from alerta_client import AlertaClient, AlertaClientError

logger = logging.getLogger(__name__)

INCIDENT_ID_RE = re.compile(r"^[0-9a-f]{4,16}$")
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


def generate_incident_id() -> str:
    return secrets.token_hex(4)


def pick_highest_severity(alerts: list[dict[str, Any]]) -> str:
    best = "indeterminate"
    best_rank = 999
    for alert in alerts:
        sev = str(alert.get("severity") or "").strip().lower()
        rank = SEVERITY_RANK.get(sev, 99)
        if rank < best_rank:
            best_rank = rank
            best = sev or "indeterminate"
    return best


def _default_incident_title(alerts: list[dict[str, Any]], incident_id: str) -> str:
    if not alerts:
        return f"Incident {incident_id}"
    primary = alerts[0]
    resource = str(primary.get("resource") or "").strip()
    event = str(primary.get("event") or "").strip()
    if resource and event:
        return f"{resource} — {event}"
    return resource or event or str(primary.get("text") or "").strip()[:80] or f"Incident {incident_id}"


def _incident_attr_payload(incident_id: str, title: str, owner: str = "") -> dict[str, Any]:
    attrs: dict[str, Any] = {
        "incident": incident_id,
        "incidentTitle": title,
    }
    attrs["incidentOwner"] = owner if owner else None
    return attrs


# --- Request Models ---


class AlertRef(BaseModel):
    id: str = Field(..., min_length=1)
    resource: str = ""
    event: str = ""
    environment: str = ""
    severity: str = ""
    status: str = ""
    text: str = ""
    value: str = ""


class CreateIncidentRequest(BaseModel):
    id: str | None = None
    title: str = ""
    summary: str = ""
    owner: str = ""
    note: str = ""
    ackAll: bool = False
    propagateNote: bool = False
    alerts: list[AlertRef] = Field(default_factory=list)


class UpdateIncidentRequest(BaseModel):
    title: str | None = None
    summary: str | None = None
    owner: str | None = None
    status: str | None = None


class AddAlertsRequest(BaseModel):
    alerts: list[AlertRef] = Field(..., min_length=1)
    note: str = ""
    ackAll: bool = False
    propagateNote: bool = False


class IncidentActionRequest(BaseModel):
    action: str
    text: str = ""
    timeout: int | None = None


class AddNoteRequest(BaseModel):
    text: str = Field(..., min_length=1)
    propagateToAlerts: bool = True


# --- Repository Protocol & Implementations ---


class IncidentRepository(Protocol):
    def init_schema(self) -> None: ...
    def close(self) -> None: ...
    def list_incidents(
        self,
        *,
        statuses: list[str] | None = None,
        query: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]: ...
    def get_incident(self, incident_id: str) -> dict[str, Any] | None: ...
    def incident_exists(self, incident_id: str) -> bool: ...
    def create_incident(
        self,
        *,
        incident_id: str,
        title: str,
        summary: str,
        owner: str,
        incident_status: str,
        severity: str,
        created_by: str,
        alerts: list[dict[str, Any]],
        initial_note: str = "",
    ) -> dict[str, Any]: ...
    def update_incident(
        self,
        incident_id: str,
        *,
        title: str | None = None,
        summary: str | None = None,
        owner: str | None = None,
        incident_status: str | None = None,
        severity: str | None = None,
    ) -> dict[str, Any] | None: ...
    def add_alerts(
        self,
        incident_id: str,
        alerts: list[dict[str, Any]],
        *,
        added_by: str,
    ) -> list[str]: ...
    def remove_alert(self, incident_id: str, alert_id: str) -> bool: ...
    def update_alert_snapshots(
        self,
        incident_id: str,
        snapshots: dict[str, dict[str, Any]],
    ) -> None: ...
    def add_note(self, incident_id: str, *, text: str, author: str) -> dict[str, Any]: ...
    def delete_incident(self, incident_id: str) -> list[str] | None: ...


class InMemoryIncidentRepository:
    """Thread-safe in-memory incident store used for unit tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._incidents: dict[str, dict[str, Any]] = {}
        self._alerts: dict[str, dict[str, dict[str, Any]]] = {}
        self._notes: dict[str, list[dict[str, Any]]] = {}
        self._note_seq = 1

    def init_schema(self) -> None:
        return None

    def close(self) -> None:
        return None

    def _serialize_summary(self, inc: dict[str, Any]) -> dict[str, Any]:
        iid = inc["id"]
        alerts = list(self._alerts.get(iid, {}).values())
        notes = self._notes.get(iid, [])
        return {
            "id": iid,
            "title": inc["title"],
            "summary": inc["summary"],
            "owner": inc["owner"],
            "status": inc["status"],
            "severity": inc["severity"],
            "createdBy": inc["created_by"],
            "createdAt": _iso(inc["created_at"]),
            "updatedAt": _iso(inc["updated_at"]),
            "closedAt": _iso(inc["closed_at"]),
            "alertCount": len(alerts),
            "noteCount": len(notes),
        }

    def list_incidents(
        self,
        *,
        statuses: list[str] | None = None,
        query: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        q = query.strip().lower()
        with self._lock:
            results: list[dict[str, Any]] = []
            for inc in self._incidents.values():
                if statuses and inc["status"] not in statuses:
                    continue
                if q:
                    alerts = self._alerts.get(inc["id"], {}).values()
                    haystack = " ".join(
                        [
                            inc["id"],
                            inc["title"],
                            inc["summary"],
                            inc["owner"],
                            " ".join(f"{a.get('resource', '')} {a.get('event', '')}" for a in alerts),
                        ]
                    ).lower()
                    if q not in haystack:
                        continue
                results.append(self._serialize_summary(inc))
            results.sort(key=lambda r: r.get("updatedAt") or "", reverse=True)
            return results[:limit]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            inc = self._incidents.get(incident_id)
            if not inc:
                return None
            out = self._serialize_summary(inc)
            alerts = sorted(
                self._alerts.get(incident_id, {}).values(),
                key=lambda a: (SEVERITY_RANK.get(str(a.get("severity") or "").lower(), 99), a.get("addedAt") or ""),
            )
            out["alerts"] = [dict(a) for a in alerts]
            out["notes"] = [dict(n) for n in self._notes.get(incident_id, [])]
            return out

    def incident_exists(self, incident_id: str) -> bool:
        with self._lock:
            return incident_id in self._incidents

    def create_incident(
        self,
        *,
        incident_id: str,
        title: str,
        summary: str,
        owner: str,
        incident_status: str,
        severity: str,
        created_by: str,
        alerts: list[dict[str, Any]],
        initial_note: str = "",
    ) -> dict[str, Any]:
        now = utc_now()
        with self._lock:
            self._incidents[incident_id] = {
                "id": incident_id,
                "title": title,
                "summary": summary,
                "owner": owner,
                "status": incident_status,
                "severity": severity,
                "created_by": created_by,
                "created_at": now,
                "updated_at": now,
                "closed_at": now if incident_status == "closed" else None,
            }
            alert_map = self._alerts.setdefault(incident_id, {})
            for alert in alerts:
                aid = str(alert["id"])
                # Move alert out of any previous incident so 1 alert maps to 1 incident
                for other_id, other_map in self._alerts.items():
                    if other_id != incident_id:
                        other_map.pop(aid, None)
                alert_map[aid] = {
                    "id": aid,
                    "resource": str(alert.get("resource") or ""),
                    "event": str(alert.get("event") or ""),
                    "environment": str(alert.get("environment") or ""),
                    "severity": str(alert.get("severity") or "indeterminate"),
                    "status": str(alert.get("status") or "open"),
                    "text": str(alert.get("text") or ""),
                    "value": str(alert.get("value") or ""),
                    "addedBy": created_by,
                    "addedAt": _iso(now),
                }
            notes = self._notes.setdefault(incident_id, [])
            if initial_note.strip():
                notes.append(
                    {
                        "id": self._note_seq,
                        "incidentId": incident_id,
                        "text": initial_note.strip(),
                        "author": created_by,
                        "createdAt": _iso(now),
                    }
                )
                self._note_seq += 1
        return self.get_incident(incident_id) or {}

    def update_incident(
        self,
        incident_id: str,
        *,
        title: str | None = None,
        summary: str | None = None,
        owner: str | None = None,
        incident_status: str | None = None,
        severity: str | None = None,
    ) -> dict[str, Any] | None:
        now = utc_now()
        with self._lock:
            inc = self._incidents.get(incident_id)
            if not inc:
                return None
            if title is not None:
                inc["title"] = title
            if summary is not None:
                inc["summary"] = summary
            if owner is not None:
                inc["owner"] = owner
            if incident_status is not None:
                inc["status"] = incident_status
                inc["closed_at"] = now if incident_status == "closed" else None
            if severity is not None:
                inc["severity"] = severity
            inc["updated_at"] = now
        return self.get_incident(incident_id)

    def add_alerts(
        self,
        incident_id: str,
        alerts: list[dict[str, Any]],
        *,
        added_by: str,
    ) -> list[str]:
        now = utc_now()
        previous_incidents: set[str] = set()
        with self._lock:
            inc = self._incidents.get(incident_id)
            if not inc:
                return []
            alert_map = self._alerts.setdefault(incident_id, {})
            for alert in alerts:
                aid = str(alert["id"])
                for other_id, other_map in self._alerts.items():
                    if other_id != incident_id and aid in other_map:
                        other_map.pop(aid, None)
                        previous_incidents.add(other_id)
                alert_map[aid] = {
                    "id": aid,
                    "resource": str(alert.get("resource") or ""),
                    "event": str(alert.get("event") or ""),
                    "environment": str(alert.get("environment") or ""),
                    "severity": str(alert.get("severity") or "indeterminate"),
                    "status": str(alert.get("status") or "open"),
                    "text": str(alert.get("text") or ""),
                    "value": str(alert.get("value") or ""),
                    "addedBy": added_by,
                    "addedAt": _iso(now),
                }
            inc["severity"] = pick_highest_severity(list(alert_map.values()))
            inc["updated_at"] = now
        return sorted(previous_incidents)

    def remove_alert(self, incident_id: str, alert_id: str) -> bool:
        with self._lock:
            alert_map = self._alerts.get(incident_id)
            if not alert_map or alert_id not in alert_map:
                return False
            alert_map.pop(alert_id, None)
            inc = self._incidents.get(incident_id)
            if inc:
                inc["severity"] = pick_highest_severity(list(alert_map.values())) if alert_map else "indeterminate"
                inc["updated_at"] = utc_now()
            return True

    def update_alert_snapshots(
        self,
        incident_id: str,
        snapshots: dict[str, dict[str, Any]],
    ) -> None:
        if not snapshots:
            return
        with self._lock:
            alert_map = self._alerts.get(incident_id)
            if not alert_map:
                return
            for aid, snap in snapshots.items():
                if aid not in alert_map:
                    continue
                for field in ("resource", "event", "environment", "severity", "status", "text", "value"):
                    if snap.get(field) not in (None, ""):
                        alert_map[aid][field] = str(snap[field])
            inc = self._incidents.get(incident_id)
            if inc:
                inc["severity"] = pick_highest_severity(list(alert_map.values()))

    def add_note(self, incident_id: str, *, text: str, author: str) -> dict[str, Any]:
        now = utc_now()
        with self._lock:
            note = {
                "id": self._note_seq,
                "incidentId": incident_id,
                "text": text,
                "author": author,
                "createdAt": _iso(now),
            }
            self._note_seq += 1
            self._notes.setdefault(incident_id, []).append(note)
            inc = self._incidents.get(incident_id)
            if inc:
                inc["updated_at"] = now
            return dict(note)

    def delete_incident(self, incident_id: str) -> list[str] | None:
        with self._lock:
            if incident_id not in self._incidents:
                return None
            alert_ids = list(self._alerts.get(incident_id, {}).keys())
            self._incidents.pop(incident_id, None)
            self._alerts.pop(incident_id, None)
            self._notes.pop(incident_id, None)
            return alert_ids


class PostgresIncidentRepository:
    """PostgreSQL-backed incident storage inside the existing alerta_obs database."""

    _SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS obs_incidents (
        id VARCHAR(16) PRIMARY KEY,
        title TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL DEFAULT '',
        status VARCHAR(32) NOT NULL DEFAULT 'open',
        severity VARCHAR(32) NOT NULL DEFAULT 'indeterminate',
        created_by TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        closed_at TIMESTAMPTZ NULL
    );

    CREATE TABLE IF NOT EXISTS obs_incident_alerts (
        incident_id VARCHAR(16) NOT NULL REFERENCES obs_incidents(id) ON DELETE CASCADE,
        alert_id TEXT NOT NULL,
        resource TEXT NOT NULL DEFAULT '',
        event TEXT NOT NULL DEFAULT '',
        environment TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL DEFAULT 'indeterminate',
        status TEXT NOT NULL DEFAULT 'open',
        text TEXT NOT NULL DEFAULT '',
        value TEXT NOT NULL DEFAULT '',
        added_by TEXT NOT NULL DEFAULT '',
        added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (incident_id, alert_id)
    );

    CREATE INDEX IF NOT EXISTS idx_obs_incident_alerts_alert_id ON obs_incident_alerts (alert_id);
    CREATE INDEX IF NOT EXISTS idx_obs_incidents_status_updated ON obs_incidents (status, updated_at DESC);

    CREATE TABLE IF NOT EXISTS obs_incident_notes (
        id SERIAL PRIMARY KEY,
        incident_id VARCHAR(16) NOT NULL REFERENCES obs_incidents(id) ON DELETE CASCADE,
        text TEXT NOT NULL,
        author TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_obs_incident_notes_incident_id ON obs_incident_notes (incident_id, created_at ASC);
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
        logger.info("Incident PostgreSQL schema verified/initialized.")

    def close(self) -> None:
        with self._lock:
            if self._pool is not None:
                try:
                    self._pool.closeall()
                except Exception:
                    pass
                self._pool = None

    def _row_to_summary(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "title": row["title"],
            "summary": row["summary"] or "",
            "owner": row["owner"] or "",
            "status": row["status"],
            "severity": row["severity"] or "indeterminate",
            "createdBy": row["created_by"] or "",
            "createdAt": _iso(row["created_at"]),
            "updatedAt": _iso(row["updated_at"]),
            "closedAt": _iso(row["closed_at"]),
            "alertCount": int(row.get("alert_count") or 0),
            "noteCount": int(row.get("note_count") or 0),
        }

    def list_incidents(
        self,
        *,
        statuses: list[str] | None = None,
        query: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        import psycopg2.extras

        clauses: list[str] = []
        params: list[Any] = []
        if statuses:
            clauses.append("i.status = ANY(%s)")
            params.append(statuses)
        q = query.strip()
        if q:
            like = f"%{q}%"
            clauses.append(
                """(
                    i.id ILIKE %s OR i.title ILIKE %s OR i.summary ILIKE %s OR i.owner ILIKE %s
                    OR EXISTS (
                        SELECT 1 FROM obs_incident_alerts a
                        WHERE a.incident_id = i.id
                          AND (a.resource ILIKE %s OR a.event ILIKE %s)
                    )
                )"""
            )
            params.extend([like, like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT
                i.id, i.title, i.summary, i.owner, i.status, i.severity,
                i.created_by, i.created_at, i.updated_at, i.closed_at,
                (SELECT COUNT(*) FROM obs_incident_alerts a WHERE a.incident_id = i.id) AS alert_count,
                (SELECT COUNT(*) FROM obs_incident_notes n WHERE n.incident_id = i.id) AS note_count
            FROM obs_incidents i
            {where_sql}
            ORDER BY i.updated_at DESC
            LIMIT %s
        """
        params.append(limit)
        with self._conn() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        return [self._row_to_summary(dict(r)) for r in rows]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        import psycopg2.extras

        with self._conn() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """
                    SELECT
                        i.id, i.title, i.summary, i.owner, i.status, i.severity,
                        i.created_by, i.created_at, i.updated_at, i.closed_at,
                        (SELECT COUNT(*) FROM obs_incident_alerts a WHERE a.incident_id = i.id) AS alert_count,
                        (SELECT COUNT(*) FROM obs_incident_notes n WHERE n.incident_id = i.id) AS note_count
                    FROM obs_incidents i
                    WHERE i.id = %s
                    """,
                    (incident_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                out = self._row_to_summary(dict(row))

                cur.execute(
                    """
                    SELECT alert_id, resource, event, environment, severity, status, text, value, added_by, added_at
                    FROM obs_incident_alerts
                    WHERE incident_id = %s
                    ORDER BY added_at ASC
                    """,
                    (incident_id,),
                )
                alert_rows = [
                    {
                        "id": r["alert_id"],
                        "resource": r["resource"] or "",
                        "event": r["event"] or "",
                        "environment": r["environment"] or "",
                        "severity": r["severity"] or "indeterminate",
                        "status": r["status"] or "open",
                        "text": r["text"] or "",
                        "value": r["value"] or "",
                        "addedBy": r["added_by"] or "",
                        "addedAt": _iso(r["added_at"]),
                    }
                    for r in cur.fetchall()
                ]
                alert_rows.sort(
                    key=lambda a: (SEVERITY_RANK.get(str(a.get("severity") or "").lower(), 99), a.get("addedAt") or "")
                )
                out["alerts"] = alert_rows

                cur.execute(
                    """
                    SELECT id, incident_id, text, author, created_at
                    FROM obs_incident_notes
                    WHERE incident_id = %s
                    ORDER BY created_at ASC, id ASC
                    """,
                    (incident_id,),
                )
                out["notes"] = [
                    {
                        "id": r["id"],
                        "incidentId": r["incident_id"],
                        "text": r["text"],
                        "author": r["author"] or "",
                        "createdAt": _iso(r["created_at"]),
                    }
                    for r in cur.fetchall()
                ]
                return out

    def incident_exists(self, incident_id: str) -> bool:
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM obs_incidents WHERE id = %s", (incident_id,))
                return cur.fetchone() is not None

    def create_incident(
        self,
        *,
        incident_id: str,
        title: str,
        summary: str,
        owner: str,
        incident_status: str,
        severity: str,
        created_by: str,
        alerts: list[dict[str, Any]],
        initial_note: str = "",
    ) -> dict[str, Any]:
        now = utc_now()
        closed_at = now if incident_status == "closed" else None
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO obs_incidents
                        (id, title, summary, owner, status, severity, created_by, created_at, updated_at, closed_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        incident_id,
                        title,
                        summary,
                        owner,
                        incident_status,
                        severity,
                        created_by,
                        now,
                        now,
                        closed_at,
                    ),
                )
                for alert in alerts:
                    aid = str(alert["id"])
                    cur.execute("DELETE FROM obs_incident_alerts WHERE alert_id = %s AND incident_id <> %s", (aid, incident_id))
                    cur.execute(
                        """
                        INSERT INTO obs_incident_alerts
                            (incident_id, alert_id, resource, event, environment, severity, status, text, value, added_by, added_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (incident_id, alert_id) DO UPDATE SET
                            resource = EXCLUDED.resource,
                            event = EXCLUDED.event,
                            environment = EXCLUDED.environment,
                            severity = EXCLUDED.severity,
                            status = EXCLUDED.status,
                            text = EXCLUDED.text,
                            value = EXCLUDED.value
                        """,
                        (
                            incident_id,
                            aid,
                            str(alert.get("resource") or ""),
                            str(alert.get("event") or ""),
                            str(alert.get("environment") or ""),
                            str(alert.get("severity") or "indeterminate"),
                            str(alert.get("status") or "open"),
                            str(alert.get("text") or ""),
                            str(alert.get("value") or ""),
                            created_by,
                            now,
                        ),
                    )
                if initial_note.strip():
                    cur.execute(
                        """
                        INSERT INTO obs_incident_notes (incident_id, text, author, created_at)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (incident_id, initial_note.strip(), created_by, now),
                    )
        return self.get_incident(incident_id) or {}

    def update_incident(
        self,
        incident_id: str,
        *,
        title: str | None = None,
        summary: str | None = None,
        owner: str | None = None,
        incident_status: str | None = None,
        severity: str | None = None,
    ) -> dict[str, Any] | None:
        sets: list[str] = ["updated_at = %s"]
        params: list[Any] = [utc_now()]
        if title is not None:
            sets.append("title = %s")
            params.append(title)
        if summary is not None:
            sets.append("summary = %s")
            params.append(summary)
        if owner is not None:
            sets.append("owner = %s")
            params.append(owner)
        if incident_status is not None:
            sets.append("status = %s")
            params.append(incident_status)
            if incident_status == "closed":
                sets.append("closed_at = %s")
                params.append(utc_now())
            else:
                sets.append("closed_at = NULL")
        if severity is not None:
            sets.append("severity = %s")
            params.append(severity)

        params.append(incident_id)
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"UPDATE obs_incidents SET {', '.join(sets)} WHERE id = %s",
                    params,
                )
                if cur.rowcount == 0:
                    return None
        return self.get_incident(incident_id)

    def add_alerts(
        self,
        incident_id: str,
        alerts: list[dict[str, Any]],
        *,
        added_by: str,
    ) -> list[str]:
        now = utc_now()
        previous_incidents: set[str] = set()
        with self._conn() as conn:
            with conn.cursor() as cur:
                for alert in alerts:
                    aid = str(alert["id"])
                    cur.execute(
                        "SELECT incident_id FROM obs_incident_alerts WHERE alert_id = %s AND incident_id <> %s",
                        (aid, incident_id),
                    )
                    for (prev_id,) in cur.fetchall():
                        previous_incidents.add(str(prev_id))
                    cur.execute(
                        "DELETE FROM obs_incident_alerts WHERE alert_id = %s AND incident_id <> %s",
                        (aid, incident_id),
                    )
                    cur.execute(
                        """
                        INSERT INTO obs_incident_alerts
                            (incident_id, alert_id, resource, event, environment, severity, status, text, value, added_by, added_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (incident_id, alert_id) DO UPDATE SET
                            resource = CASE WHEN EXCLUDED.resource <> '' THEN EXCLUDED.resource ELSE obs_incident_alerts.resource END,
                            event = CASE WHEN EXCLUDED.event <> '' THEN EXCLUDED.event ELSE obs_incident_alerts.event END,
                            environment = CASE WHEN EXCLUDED.environment <> '' THEN EXCLUDED.environment ELSE obs_incident_alerts.environment END,
                            severity = CASE WHEN EXCLUDED.severity <> '' THEN EXCLUDED.severity ELSE obs_incident_alerts.severity END,
                            status = CASE WHEN EXCLUDED.status <> '' THEN EXCLUDED.status ELSE obs_incident_alerts.status END,
                            text = CASE WHEN EXCLUDED.text <> '' THEN EXCLUDED.text ELSE obs_incident_alerts.text END,
                            value = CASE WHEN EXCLUDED.value <> '' THEN EXCLUDED.value ELSE obs_incident_alerts.value END
                        """,
                        (
                            incident_id,
                            aid,
                            str(alert.get("resource") or ""),
                            str(alert.get("event") or ""),
                            str(alert.get("environment") or ""),
                            str(alert.get("severity") or "indeterminate"),
                            str(alert.get("status") or "open"),
                            str(alert.get("text") or ""),
                            str(alert.get("value") or ""),
                            added_by,
                            now,
                        ),
                    )
                cur.execute(
                    "SELECT severity FROM obs_incident_alerts WHERE incident_id = %s",
                    (incident_id,),
                )
                sev = pick_highest_severity([{"severity": r[0]} for r in cur.fetchall()])
                cur.execute(
                    "UPDATE obs_incidents SET severity = %s, updated_at = %s WHERE id = %s",
                    (sev, now, incident_id),
                )
        return sorted(previous_incidents)

    def remove_alert(self, incident_id: str, alert_id: str) -> bool:
        now = utc_now()
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM obs_incident_alerts WHERE incident_id = %s AND alert_id = %s",
                    (incident_id, alert_id),
                )
                if cur.rowcount == 0:
                    return False
                cur.execute(
                    "SELECT severity FROM obs_incident_alerts WHERE incident_id = %s",
                    (incident_id,),
                )
                rows = cur.fetchall()
                sev = pick_highest_severity([{"severity": r[0]} for r in rows]) if rows else "indeterminate"
                cur.execute(
                    "UPDATE obs_incidents SET severity = %s, updated_at = %s WHERE id = %s",
                    (sev, now, incident_id),
                )
                return True

    def update_alert_snapshots(
        self,
        incident_id: str,
        snapshots: dict[str, dict[str, Any]],
    ) -> None:
        if not snapshots:
            return
        with self._conn() as conn:
            with conn.cursor() as cur:
                for aid, snap in snapshots.items():
                    cur.execute(
                        """
                        UPDATE obs_incident_alerts SET
                            resource = COALESCE(NULLIF(%s, ''), resource),
                            event = COALESCE(NULLIF(%s, ''), event),
                            environment = COALESCE(NULLIF(%s, ''), environment),
                            severity = COALESCE(NULLIF(%s, ''), severity),
                            status = COALESCE(NULLIF(%s, ''), status),
                            text = COALESCE(NULLIF(%s, ''), text),
                            value = COALESCE(NULLIF(%s, ''), value)
                        WHERE incident_id = %s AND alert_id = %s
                        """,
                        (
                            str(snap.get("resource") or ""),
                            str(snap.get("event") or ""),
                            str(snap.get("environment") or ""),
                            str(snap.get("severity") or ""),
                            str(snap.get("status") or ""),
                            str(snap.get("text") or ""),
                            str(snap.get("value") or ""),
                            incident_id,
                            aid,
                        ),
                    )
                cur.execute(
                    "SELECT severity FROM obs_incident_alerts WHERE incident_id = %s",
                    (incident_id,),
                )
                rows = cur.fetchall()
                sev = pick_highest_severity([{"severity": r[0]} for r in rows]) if rows else "indeterminate"
                cur.execute(
                    "UPDATE obs_incidents SET severity = %s WHERE id = %s",
                    (sev, incident_id),
                )

    def add_note(self, incident_id: str, *, text: str, author: str) -> dict[str, Any]:
        now = utc_now()
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO obs_incident_notes (incident_id, text, author, created_at)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id
                    """,
                    (incident_id, text, author, now),
                )
                note_id = cur.fetchone()[0]
                cur.execute(
                    "UPDATE obs_incidents SET updated_at = %s WHERE id = %s",
                    (now, incident_id),
                )
                return {
                    "id": note_id,
                    "incidentId": incident_id,
                    "text": text,
                    "author": author,
                    "createdAt": _iso(now),
                }

    def delete_incident(self, incident_id: str) -> list[str] | None:
        with self._conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT alert_id FROM obs_incident_alerts WHERE incident_id = %s",
                    (incident_id,),
                )
                alert_ids = [str(r[0]) for r in cur.fetchall()]
                cur.execute("DELETE FROM obs_incidents WHERE id = %s", (incident_id,))
                if cur.rowcount == 0:
                    return None
                return alert_ids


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
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required to access incidents.",
            )
        ok, identity = alerta.verify_auth(header)
        if not ok:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired Alerta credentials.",
            )
        return header, identity or "operator"

    def _safe_call(fn, *args, **kwargs):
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

    def _hydrate_incident_alerts(
        incident: dict[str, Any],
        store: IncidentRepository,
        auth_header: str | None,
    ) -> dict[str, Any]:
        iid = incident["id"]
        try:
            live_alerts = alerta.find_alerts(
                params={"q": f'attributes.incident:"{iid}"', "page-size": "200"},
                auth_header=auth_header,
            )
        except AlertaClientError:
            return incident

        live_by_id = {str(a.get("id")): a for a in live_alerts if a.get("id")}
        if not live_by_id:
            return incident

        snapshots: dict[str, dict[str, Any]] = {}
        merged_alerts: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        for saved in incident.get("alerts") or []:
            aid = str(saved["id"])
            seen_ids.add(aid)
            live = live_by_id.get(aid)
            if live:
                updated = {
                    "id": aid,
                    "resource": str(live.get("resource") or saved.get("resource") or ""),
                    "event": str(live.get("event") or saved.get("event") or ""),
                    "environment": str(live.get("environment") or saved.get("environment") or ""),
                    "severity": str(live.get("severity") or saved.get("severity") or "indeterminate"),
                    "status": str(live.get("status") or saved.get("status") or "open"),
                    "text": str(live.get("text") or saved.get("text") or ""),
                    "value": str(live.get("value") or saved.get("value") or ""),
                    "lastReceiveTime": live.get("lastReceiveTime"),
                    "tags": live.get("tags") or [],
                    "attributes": live.get("attributes") or {},
                    "addedBy": saved.get("addedBy") or "",
                    "addedAt": saved.get("addedAt"),
                    "live": True,
                }
                snapshots[aid] = updated
                merged_alerts.append(updated)
            else:
                saved_copy = dict(saved)
                saved_copy["live"] = False
                merged_alerts.append(saved_copy)

        # Include any alert that carries attributes.incident=<id> in Alerta even if linked via direct API
        extra_alerts: list[dict[str, Any]] = []
        for aid, live in live_by_id.items():
            if aid in seen_ids:
                continue
            item = {
                "id": aid,
                "resource": str(live.get("resource") or ""),
                "event": str(live.get("event") or ""),
                "environment": str(live.get("environment") or ""),
                "severity": str(live.get("severity") or "indeterminate"),
                "status": str(live.get("status") or "open"),
                "text": str(live.get("text") or ""),
                "value": str(live.get("value") or ""),
                "lastReceiveTime": live.get("lastReceiveTime"),
                "tags": live.get("tags") or [],
                "attributes": live.get("attributes") or {},
                "addedBy": "alerta-sync",
                "addedAt": live.get("lastReceiveTime"),
                "live": True,
            }
            extra_alerts.append(item)
            merged_alerts.append(item)

        if extra_alerts:
            try:
                store.add_alerts(iid, extra_alerts, added_by="alerta-sync")
            except Exception:
                pass
        if snapshots:
            try:
                store.update_alert_snapshots(iid, snapshots)
            except Exception:
                pass

        merged_alerts.sort(
            key=lambda a: (SEVERITY_RANK.get(str(a.get("severity") or "").lower(), 99), str(a.get("addedAt") or ""))
        )
        incident["alerts"] = merged_alerts
        incident["alertCount"] = len(merged_alerts)
        incident["severity"] = pick_highest_severity(merged_alerts) if merged_alerts else incident.get("severity")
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
                        item["severity"] = item["severity"] or str(live.get("severity") or "")
                        item["status"] = item["status"] or str(live.get("status") or "")
                        item["text"] = item["text"] or str(live.get("text") or "")
                        item["value"] = item["value"] or str(live.get("value") or "")
                except AlertaClientError:
                    pass
            enriched.append(item)
        return enriched

    @router.get("")
    def list_incidents(
        status_filter: str = Query(default="all", alias="status"),
        q: str = Query(default=""),
        limit: int = Query(default=100, ge=1, le=500),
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
            statuses = [s.strip() for s in raw.split(",") if s.strip() in VALID_STATUSES]
            if not statuses:
                statuses = None

        incidents = _safe_call(store.list_incidents, statuses=statuses, query=q, limit=limit)
        return {"status": "ok", "incidents": incidents, "total": len(incidents)}

    @router.get("/{incident_id}")
    def get_incident(
        incident_id: str,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = incident_id.strip().lower()
        incident = _safe_call(store.get_incident, iid)
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")
        auth_header, _ = auth
        incident = _hydrate_incident_alerts(incident, store, auth_header)
        return {"status": "ok", "incident": incident}

    @router.post("", status_code=status.HTTP_201_CREATED)
    def create_incident(
        body: CreateIncidentRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        auth_header, identity = auth
        requested_id = (body.id or "").strip().lower()
        if requested_id:
            if not INCIDENT_ID_RE.match(requested_id):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Incident ID must be 4-16 lowercase hexadecimal characters.",
                )
            if _safe_call(store.incident_exists, requested_id):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Incident {requested_id} already exists.",
                )
            incident_id = requested_id
        else:
            incident_id = generate_incident_id()
            for _ in range(10):
                if not _safe_call(store.incident_exists, incident_id):
                    break
                incident_id = generate_incident_id()

        alerts = _enrich_alert_refs(body.alerts, auth_header)
        if not alerts:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="At least one alert must be selected to create an incident.",
            )

        title = body.title.strip() or _default_incident_title(alerts, incident_id)
        summary = body.summary.strip()
        owner = body.owner.strip()
        severity = pick_highest_severity(alerts)
        incident_status = "ack" if body.ackAll else "open"

        incident = _safe_call(
            store.create_incident,
            incident_id=incident_id,
            title=title,
            summary=summary,
            owner=owner,
            incident_status=incident_status,
            severity=severity,
            created_by=identity,
            alerts=alerts,
            initial_note=body.note,
        )

        attrs_payload = _incident_attr_payload(incident_id, title, owner)
        failed: list[dict[str, str]] = []
        linked = 0
        acked = 0
        for alert in alerts:
            aid = alert["id"]
            try:
                alerta.update_alert_attributes(aid, attrs_payload, auth_header=auth_header)
                linked += 1
            except AlertaClientError as exc:
                logger.warning("Failed setting incident %s on alert %s: %s", incident_id, aid, exc)
                failed.append({"alertId": aid, "step": "attributes", "error": str(exc)})
                continue

            if body.ackAll:
                ack_text = body.note.strip() or f"Acknowledged as part of incident {incident_id}: {title}"
                try:
                    alerta.perform_alert_action(aid, "ack", text=ack_text, auth_header=auth_header)
                    acked += 1
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "ack", "error": str(exc)})

            if body.note.strip() and body.propagateNote:
                try:
                    alerta.add_alert_note(aid, f"[Incident {incident_id}] {body.note.strip()}", auth_header=auth_header)
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "note", "error": str(exc)})

        if body.ackAll:
            _safe_call(
                store.add_note,
                incident_id,
                text=f"Acknowledged {acked}/{len(alerts)} linked alert(s) on creation.",
                author=identity,
            )
            _safe_call(
                store.update_alert_snapshots,
                incident_id,
                {a["id"]: {"status": "ack"} for a in alerts},
            )
            incident = _safe_call(store.get_incident, incident_id) or incident

        return {
            "status": "ok",
            "incident": incident,
            "linked": linked,
            "acked": acked,
            "failed": failed,
        }

    @router.patch("/{incident_id}")
    def update_incident(
        incident_id: str,
        body: UpdateIncidentRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = incident_id.strip().lower()
        existing = _safe_call(store.get_incident, iid)
        if not existing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        new_status = body.status.strip().lower() if body.status is not None else None
        if new_status is not None and new_status not in VALID_STATUSES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid status: {new_status}")

        new_title = body.title.strip() if body.title is not None else None
        if new_title == "":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Incident title cannot be empty.")

        updated = _safe_call(
            store.update_incident,
            iid,
            title=new_title,
            summary=body.summary.strip() if body.summary is not None else None,
            owner=body.owner.strip() if body.owner is not None else None,
            incident_status=new_status,
        )
        if not updated:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        auth_header, _ = auth
        if new_title is not None or body.owner is not None:
            attrs_payload = _incident_attr_payload(iid, updated["title"], updated["owner"])
            for alert in updated.get("alerts") or []:
                try:
                    alerta.update_alert_attributes(alert["id"], attrs_payload, auth_header=auth_header)
                except AlertaClientError as exc:
                    logger.warning("Failed propagating metadata for incident %s to alert %s: %s", iid, alert["id"], exc)

        return {"status": "ok", "incident": updated}

    @router.post("/{incident_id}/alerts")
    def add_alerts_to_incident(
        incident_id: str,
        body: AddAlertsRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = incident_id.strip().lower()
        existing = _safe_call(store.get_incident, iid)
        if not existing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        auth_header, identity = auth
        alerts = _enrich_alert_refs(body.alerts, auth_header)
        if not alerts:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No valid alerts provided.")

        previous_incidents = _safe_call(store.add_alerts, iid, alerts, added_by=identity)

        attrs_payload = _incident_attr_payload(iid, existing["title"], existing["owner"])
        linked = 0
        acked = 0
        failed: list[dict[str, str]] = []

        for alert in alerts:
            aid = alert["id"]
            try:
                alerta.update_alert_attributes(aid, attrs_payload, auth_header=auth_header)
                linked += 1
            except AlertaClientError as exc:
                failed.append({"alertId": aid, "step": "attributes", "error": str(exc)})
                continue

            if body.ackAll:
                ack_text = body.note.strip() or f"Acknowledged as part of incident {iid}: {existing['title']}"
                try:
                    alerta.perform_alert_action(aid, "ack", text=ack_text, auth_header=auth_header)
                    acked += 1
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "ack", "error": str(exc)})

            if body.note.strip() and body.propagateNote:
                try:
                    alerta.add_alert_note(aid, f"[Incident {iid}] {body.note.strip()}", auth_header=auth_header)
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "step": "note", "error": str(exc)})

        if body.note.strip():
            _safe_call(store.add_note, iid, text=body.note.strip(), author=identity)
        else:
            _safe_call(
                store.add_note,
                iid,
                text=f"Linked {len(alerts)} alert(s) to incident.",
                author=identity,
            )

        if body.ackAll:
            _safe_call(store.update_incident, iid, incident_status="ack")
            _safe_call(
                store.update_alert_snapshots,
                iid,
                {a["id"]: {"status": "ack"} for a in alerts},
            )

        updated = _safe_call(store.get_incident, iid)
        return {
            "status": "ok",
            "incident": updated,
            "linked": linked,
            "acked": acked,
            "movedFromIncidents": previous_incidents,
            "failed": failed,
        }

    @router.delete("/{incident_id}/alerts/{alert_id}")
    def unlink_alert(
        incident_id: str,
        alert_id: str,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = incident_id.strip().lower()
        aid = alert_id.strip()
        if not _safe_call(store.incident_exists, iid):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        removed = _safe_call(store.remove_alert, iid, aid)
        auth_header, identity = auth
        attr_cleared = False
        try:
            alerta.update_alert_attributes(
                aid,
                {"incident": None, "incidentTitle": None, "incidentOwner": None},
                auth_header=auth_header,
            )
            attr_cleared = True
        except AlertaClientError as exc:
            logger.warning("Failed clearing incident attributes on alert %s: %s", aid, exc)

        if not removed and not attr_cleared:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Alert {aid} not linked to incident {iid}")

        _safe_call(store.add_note, iid, text=f"Unlinked alert {aid[:8]} from incident.", author=identity)
        updated = _safe_call(store.get_incident, iid)
        return {"status": "ok", "incident": updated, "attrCleared": attr_cleared}

    @router.post("/{incident_id}/action")
    def perform_incident_action(
        incident_id: str,
        body: IncidentActionRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = incident_id.strip().lower()
        action = body.action.strip().lower()
        if action not in VALID_ACTIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported action '{action}'. Must be one of: {', '.join(sorted(VALID_ACTIONS))}.",
            )

        incident = _safe_call(store.get_incident, iid)
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        auth_header, identity = auth
        incident = _hydrate_incident_alerts(incident, store, auth_header)
        alerts = incident.get("alerts") or []
        target_status = ACTION_TO_STATUS[action]
        note_text = body.text.strip()
        propagated_text = note_text or f"Incident {iid} ({incident['title']}) — action: {action}"

        succeeded = 0
        failed: list[dict[str, str]] = []
        status_snapshots: dict[str, dict[str, Any]] = {}

        for alert in alerts:
            aid = alert["id"]
            try:
                alerta.perform_alert_action(
                    aid,
                    action,
                    text=propagated_text,
                    timeout=body.timeout,
                    auth_header=auth_header,
                )
                succeeded += 1
                status_snapshots[aid] = {"status": target_status}
            except AlertaClientError as exc:
                failed.append({"alertId": aid, "error": str(exc)})

        if status_snapshots:
            _safe_call(store.update_alert_snapshots, iid, status_snapshots)
        _safe_call(store.update_incident, iid, incident_status=target_status)

        audit_msg = f"Applied '{action}' to {succeeded}/{len(alerts)} alert(s)."
        if note_text:
            audit_msg = f"{audit_msg} Note: {note_text}"
        _safe_call(store.add_note, iid, text=audit_msg, author=identity)

        updated = _safe_call(store.get_incident, iid)
        return {
            "status": "ok",
            "action": action,
            "incident": updated,
            "succeeded": succeeded,
            "total": len(alerts),
            "failed": failed,
        }

    @router.post("/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
    def add_incident_note(
        incident_id: str,
        body: AddNoteRequest,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = incident_id.strip().lower()
        incident = _safe_call(store.get_incident, iid)
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        text = body.text.strip()
        if not text:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Note text cannot be empty.")

        auth_header, identity = auth
        note = _safe_call(store.add_note, iid, text=text, author=identity)

        propagated = 0
        failed: list[dict[str, str]] = []
        if body.propagateToAlerts:
            for alert in incident.get("alerts") or []:
                aid = alert["id"]
                try:
                    alerta.add_alert_note(aid, f"[Incident {iid}] {text}", auth_header=auth_header)
                    propagated += 1
                except AlertaClientError as exc:
                    failed.append({"alertId": aid, "error": str(exc)})

        return {
            "status": "ok",
            "note": note,
            "propagated": propagated,
            "failed": failed,
        }

    @router.delete("/{incident_id}")
    def delete_incident(
        incident_id: str,
        auth: tuple[str | None, str] = Depends(resolve_auth),
        store: IncidentRepository = Depends(require_repo),
    ) -> dict[str, Any]:
        iid = incident_id.strip().lower()
        alert_ids = _safe_call(store.delete_incident, iid)
        if alert_ids is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident {iid} not found")

        auth_header, _ = auth
        cleared = 0
        for aid in alert_ids:
            try:
                alerta.update_alert_attributes(
                    aid,
                    {"incident": None, "incidentTitle": None, "incidentOwner": None},
                    auth_header=auth_header,
                )
                cleared += 1
            except AlertaClientError:
                pass
        return {"status": "ok", "deleted": iid, "alertsCleared": cleared}

    return router
