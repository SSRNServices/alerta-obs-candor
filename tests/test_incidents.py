from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import requests
from fastapi.testclient import TestClient

from alerta_client import AlertaClient
from app import create_app
from config import Config
from incidents import InMemoryIncidentRepository, derive_incident_status, pick_highest_severity

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class _Resp:
    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text or (json.dumps(payload) if payload is not None else "")

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def _cfg(tmp_path: Path, **overrides: Any) -> Config:
    defaults: dict[str, Any] = {
        "observium_url": "https://obs.ssrnservices.in",
        "observium_user": "admin",
        "observium_pass": "secret",
        "alerta_api_url": "http://alerta-obs-api:8080/api",
        "alerta_api_key": "admin-key",
        "state_file": str(tmp_path / "state.json"),
        "enable_poller": False,
        "incidents_auth_required": True,
    }
    defaults.update(overrides)
    return Config(**defaults)


def _mock_alerta(identity: str = "noc@ssrnservices.in") -> MagicMock:
    alerta = MagicMock(spec=AlertaClient)
    alerta.verify_auth.return_value = (True, identity)
    alerta.update_alert_attributes.return_value = {"status": "ok"}
    alerta.tag_alert.return_value = {"status": "ok"}
    alerta.perform_alert_action.return_value = {"status": "ok"}
    alerta.add_alert_note.return_value = {"status": "ok"}
    alerta.get_alert.return_value = {}
    alerta.find_alerts.return_value = []
    return alerta


def test_alerta_client_preserves_incident_attributes_including_external_id() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.return_value = _Resp(
        200,
        {
            "alerts": [
                {
                    "id": "alert-1",
                    "environment": "Production",
                    "resource": "GHITORNI-DLF",
                    "event": "Device status",
                    "status": "open",
                    "attributes": {
                        "incident": "4763ba7c-1234-4abc-9def-0123456789ab",
                        "incidentTitle": "Paharganj (Om Namo) is down",
                        "incidentOwner": "Dagar Ventures (OH)-Delhi",
                        "incidentExternalId": "4356",
                    },
                }
            ]
        },
    )
    session.post.return_value = _Resp(201, {"status": "ok", "id": "alert-1"})

    client = AlertaClient("http://alerta-obs-api:8080/api", "key", max_retries=0, session=session)
    incoming = {
        "environment": "Production",
        "resource": "GHITORNI-DLF",
        "event": "Device status",
        "severity": "normal",
        "attributes": {"hostname": "GHITORNI-DLF"},
    }
    client.send_alert(incoming)

    assert "incident" not in incoming["attributes"]
    posted = session.post.call_args.kwargs["json"]["attributes"]
    assert posted["incident"] == "4763ba7c-1234-4abc-9def-0123456789ab"
    assert posted["incidentTitle"] == "Paharganj (Om Namo) is down"
    assert posted["incidentOwner"] == "Dagar Ventures (OH)-Delhi"
    assert posted["incidentExternalId"] == "4356"


def test_alerta_client_fails_open_when_incident_lookup_errors() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = requests.Timeout("lookup timed out")
    session.post.return_value = _Resp(201, {"status": "ok", "id": "alert-1"})

    client = AlertaClient("http://alerta-obs-api:8080/api", "key", max_retries=0, session=session)
    resp = client.send_alert(
        {
            "environment": "Production",
            "resource": "10G-DEVLA",
            "event": "Device status",
            "severity": "critical",
            "attributes": {},
        }
    )
    assert resp["id"] == "alert-1"
    session.post.assert_called_once()


def test_alerta_client_note_falls_back_to_post_on_405() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = [
        _Resp(405, text="Method Not Allowed"),
        _Resp(201, {"status": "ok"}),
    ]
    client = AlertaClient("http://alerta-obs-api:8080/api", "key", max_retries=0, session=session)
    assert client.add_alert_note("a-1", "checking fiber", auth_header="Bearer tok")["status"] == "ok"


def test_status_and_severity_derivation_helpers() -> None:
    assert pick_highest_severity([{"severity": "minor", "status": "open"}, {"severity": "critical", "status": "closed"}]) == "minor"
    assert pick_highest_severity([{"severity": "major", "status": "open"}, {"severity": "critical", "status": "ack"}]) == "critical"
    assert derive_incident_status([{"status": "closed"}, {"status": "expired"}]) == "closed"
    assert derive_incident_status([{"status": "ack"}, {"status": "closed"}]) == "ack"
    assert derive_incident_status([{"status": "open"}, {"status": "ack"}]) == "open"
    assert derive_incident_status([{"status": "shelved"}]) == "shelved"


def test_incidents_api_auth_and_503(tmp_path: Path) -> None:
    alerta = _mock_alerta()
    alerta.verify_auth.return_value = (False, "")
    repo = InMemoryIncidentRepository()
    app = create_app(_cfg(tmp_path), alerta_client=alerta, incident_repo=repo, start_poller=False)
    client = TestClient(app)

    assert client.get("/api/incidents").status_code == 401
    assert client.get("/api/incidents", headers={"Authorization": "Bearer bad"}).status_code == 401

    app_no_db = create_app(_cfg(tmp_path, incidents_auth_required=False), alerta_client=alerta, incident_repo=None, start_poller=False)
    assert TestClient(app_no_db).get("/api/incidents").status_code == 503


def test_incidents_full_excitel_uuid_lifecycle(tmp_path: Path) -> None:
    alerta = _mock_alerta(identity="ops@ssrnservices.in")
    repo = InMemoryIncidentRepository()
    app = create_app(_cfg(tmp_path), alerta_client=alerta, incident_repo=repo, start_poller=False)
    client = TestClient(app)
    headers = {"Authorization": "Bearer valid-jwt"}

    # 1. Create UUID incident with assignee, external_id, tags, note, ackAll
    resp = client.post(
        "/api/incidents",
        headers=headers,
        json={
            "title": "Paharganj (Om Namo) is down",
            "assignee": "Dagar Ventures (OH)-Delhi",
            "external_id": "4356",
            "tags": ["sa", "fiber"],
            "syncTags": True,
            "note": "Fiber splicing dispatched",
            "ackAll": True,
            "propagateNote": True,
            "alerts": [
                {
                    "id": "alert-1",
                    "resource": "GHITORNI-DLF",
                    "event": "Device status",
                    "environment": "Production",
                    "service": ["Observium"],
                    "severity": "critical",
                    "status": "open",
                    "text": "Device DOWN",
                    "tags": ["Ghitorni DLF"],
                    "duplicateCount": 4,
                    "lastReceiveTime": "2026-12-30T06:00:00+00:00",
                },
                {
                    "id": "alert-2",
                    "resource": "GHITORNI-DLF",
                    "event": "Gi0/21",
                    "environment": "Production",
                    "service": ["Observium"],
                    "severity": "major",
                    "status": "open",
                    "text": "Switch Trunk Port DOWN",
                },
            ],
        },
    )
    assert resp.status_code == 201
    inc = resp.json()["incident"]
    iid = inc["id"]
    assert UUID_RE.match(iid)
    assert len(inc["shortId"]) == 8
    assert iid.startswith(inc["shortId"])
    assert inc["assignee"] == "Dagar Ventures (OH)-Delhi"
    assert inc["external_id"] == "4356"
    assert inc["tags"] == ["sa", "fiber"]
    assert inc["status"] == "ack"
    assert inc["severity"] == "critical"
    assert inc["latestNote"]["text"] == "Fiber splicing dispatched"
    assert inc["alertCount"] == 2
    assert resp.json()["linked"] == 2
    assert resp.json()["acked"] == 2
    assert alerta.tag_alert.call_count == 2

    # 2. Short-ID prefix resolution on GET /api/incidents/<shortId> and /api/incidents/tags
    short_resp = client.get(f"/api/incidents/{inc['shortId']}", headers=headers)
    assert short_resp.status_code == 200
    assert short_resp.json()["incident"]["id"] == iid

    tags_resp = client.get("/api/incidents/tags", headers=headers)
    assert tags_resp.status_code == 200
    assert tags_resp.json()["tags"] == ["fiber", "sa"]

    # 3. Owners endpoint & owner/tag filter
    owners_resp = client.get("/api/incidents/owners", headers=headers)
    assert owners_resp.status_code == 200
    assert owners_resp.json()["owners"] == ["Dagar Ventures (OH)-Delhi"]

    filtered = client.get("/api/incidents?status=active&owner=Dagar%20Ventures%20(OH)-Delhi&tag=sa", headers=headers)
    assert filtered.status_code == 200
    assert [i["id"] for i in filtered.json()["incidents"]] == [iid]

    # 4. Reject invalid custom UUID
    assert client.post("/api/incidents", headers=headers, json={"id": "not-a-uuid", "title": "bad"}).status_code == 400

    # 5. Standalone incident without alerts (ADD INCIDENT button)
    standalone = client.post(
        "/api/incidents",
        headers=headers,
        json={"title": "Scheduled Fiber Maintenance", "owner": "NOC", "tags": ["nsa"]},
    )
    assert standalone.status_code == 201
    sid = standalone.json()["incident"]["id"]
    assert UUID_RE.match(sid)
    assert standalone.json()["incident"]["alertCount"] == 0

    # 6. Edit metadata via PATCH -> propagates to linked alerts
    alerta.update_alert_attributes.reset_mock()
    upd = client.patch(
        f"/api/incidents/{iid}",
        headers=headers,
        json={"title": "Paharganj Core Fiber Cut", "external_id": "9999", "tags": ["sa", "core"]},
    )
    assert upd.status_code == 200
    assert upd.json()["incident"]["externalId"] == "9999"
    assert upd.json()["incident"]["tags"] == ["sa", "core"]
    assert alerta.update_alert_attributes.call_count == 2

    # 7. Link another alert & add note via /note endpoint
    link_resp = client.post(
        f"/api/incidents/{iid}/alerts",
        headers=headers,
        json={"alerts": [{"id": "alert-3", "resource": "OKHALA-OFFICE", "event": "Gi0/1", "severity": "minor"}]},
    )
    assert link_resp.status_code == 200
    assert link_resp.json()["incident"]["alertCount"] == 3

    note_resp = client.post(
        f"/api/incidents/{iid}/note",
        headers=headers,
        json={"text": "ETR 45 minutes", "propagateToAlerts": True},
    )
    assert note_resp.status_code == 201
    assert note_resp.json()["propagated"] == 3
    assert note_resp.json()["incident"]["latestNote"]["text"] == "ETR 45 minutes"

    # 8. History endpoint contains full audit trail
    hist_resp = client.get(f"/api/incidents/{iid}/history", headers=headers)
    assert hist_resp.status_code == 200
    actions = [h["action"] for h in hist_resp.json()["history"]]
    assert "created" in actions
    assert "updated" in actions
    assert "alert_linked" in actions
    assert "note" in actions

    # 9. Hydrate live alerts derives closed status automatically when all closed
    alerta.find_alerts.return_value = [
        {"id": "alert-1", "resource": "GHITORNI-DLF", "event": "Device status", "severity": "normal", "status": "closed"},
        {"id": "alert-2", "resource": "GHITORNI-DLF", "event": "Gi0/21", "severity": "normal", "status": "closed"},
        {"id": "alert-3", "resource": "OKHALA-OFFICE", "event": "Gi0/1", "severity": "normal", "status": "closed"},
    ]
    hydrated = client.get(f"/api/incidents/{iid}", headers=headers).json()["incident"]
    assert hydrated["status"] == "closed"
    assert hydrated["severity"] == "normal"
    alerta.find_alerts.return_value = []

    # 10. Action endpoint (open -> shelve -> close)
    assert client.post(f"/api/incidents/{iid}/action", headers=headers, json={"action": "open"}).json()["incident"]["status"] == "open"
    assert client.post(f"/api/incidents/{iid}/action", headers=headers, json={"action": "shelve", "timeout": 3600}).json()["incident"]["status"] == "shelved"
    assert client.post(f"/api/incidents/{iid}/action", headers=headers, json={"action": "close"}).json()["incident"]["status"] == "closed"

    # 11. Unlink clears all 4 attributes including incidentExternalId
    alerta.update_alert_attributes.reset_mock()
    unlink = client.delete(f"/api/incidents/{iid}/alerts/alert-3", headers=headers)
    assert unlink.status_code == 200
    assert alerta.update_alert_attributes.call_args.args[1] == {
        "incident": None,
        "incidentTitle": None,
        "incidentOwner": None,
        "incidentExternalId": None,
    }

    # 12. Delete incident clears remaining alerts
    alerta.update_alert_attributes.reset_mock()
    deleted = client.delete(f"/api/incidents/{iid}", headers=headers)
    assert deleted.status_code == 200
    assert deleted.json()["alertsCleared"] == 2
    assert client.get(f"/api/incidents/{iid}", headers=headers).status_code == 404
