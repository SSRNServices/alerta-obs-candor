from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from fastapi.testclient import TestClient

from alerta_client import AlertaClient, AlertaClientError
from app import create_app
from config import Config
from incidents import InMemoryIncidentRepository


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
    alerta.perform_alert_action.return_value = {"status": "ok"}
    alerta.add_alert_note.return_value = {"status": "ok"}
    alerta.get_alert.return_value = {}
    alerta.find_alerts.return_value = []
    return alerta


def test_alerta_client_preserves_incident_attributes_on_repeat_and_recovery() -> None:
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
                        "incident": "4763ba7c",
                        "incidentTitle": "Ghitorni POP Fiber Cut",
                        "incidentOwner": "noc@ssrnservices.in",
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

    # Original caller dict is untouched
    assert "incident" not in incoming["attributes"]

    posted_payload = session.post.call_args.kwargs["json"]
    assert posted_payload["attributes"]["hostname"] == "GHITORNI-DLF"
    assert posted_payload["attributes"]["incident"] == "4763ba7c"
    assert posted_payload["attributes"]["incidentTitle"] == "Ghitorni POP Fiber Cut"
    assert posted_payload["attributes"]["incidentOwner"] == "noc@ssrnservices.in"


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


def test_alerta_client_skips_lookup_if_incident_already_present() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.post.return_value = _Resp(201, {"status": "ok", "id": "alert-2"})

    client = AlertaClient("http://alerta-obs-api:8080/api", "key", max_retries=0, session=session)
    client.send_alert(
        {
            "environment": "Production",
            "resource": "10G-DEVLA",
            "event": "Device status",
            "attributes": {"incident": "deadbeef"},
        }
    )
    session.request.assert_not_called()
    assert session.post.call_args.kwargs["json"]["attributes"]["incident"] == "deadbeef"


def test_alerta_client_note_falls_back_to_post_on_405() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = [
        _Resp(405, text="Method Not Allowed"),
        _Resp(201, {"status": "ok"}),
    ]
    client = AlertaClient("http://alerta-obs-api:8080/api", "key", max_retries=0, session=session)
    resp = client.add_alert_note("a-1", "checking fiber", auth_header="Bearer tok")
    assert resp["status"] == "ok"
    assert session.request.call_args_list[0].args[0] == "PUT"
    assert session.request.call_args_list[1].args[0] == "POST"


def test_alerta_client_verify_auth_falls_back_for_api_key() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = [
        _Resp(401, text="Bearer required"),
        _Resp(200, {"alerts": []}),
    ]
    client = AlertaClient("http://alerta-obs-api:8080/api", "key", max_retries=0, session=session)
    ok, identity = client.verify_auth("Key my-api-key")
    assert ok is True
    assert identity == "api-key"


def test_incidents_api_requires_auth_and_503_when_unconfigured(tmp_path: Path) -> None:
    alerta = _mock_alerta()
    alerta.verify_auth.return_value = (False, "")
    repo = InMemoryIncidentRepository()
    app = create_app(_cfg(tmp_path), alerta_client=alerta, incident_repo=repo, start_poller=False)
    client = TestClient(app)

    assert client.get("/api/incidents").status_code == 401
    assert client.get("/api/incidents", headers={"Authorization": "Bearer bad"}).status_code == 401

    app_no_db = create_app(_cfg(tmp_path, incidents_auth_required=False), alerta_client=alerta, incident_repo=None, start_poller=False)
    assert TestClient(app_no_db).get("/api/incidents").status_code == 503


def test_incidents_full_lifecycle(tmp_path: Path) -> None:
    alerta = _mock_alerta(identity="ops@ssrnservices.in")
    repo = InMemoryIncidentRepository()
    app = create_app(_cfg(tmp_path), alerta_client=alerta, incident_repo=repo, start_poller=False)
    client = TestClient(app)
    headers = {"Authorization": "Bearer valid-jwt"}

    # 1. Create incident with auto-generated 8-char hex ID & default title
    create_resp = client.post(
        "/api/incidents",
        headers=headers,
        json={
            "owner": "noc-lead",
            "note": "Fiber cut reported near Ghitorni",
            "ackAll": True,
            "propagateNote": True,
            "alerts": [
                {
                    "id": "alert-101",
                    "resource": "GHITORNI-DLF",
                    "event": "Device status",
                    "environment": "Production",
                    "severity": "critical",
                    "status": "open",
                    "text": "Device DOWN",
                },
                {
                    "id": "alert-102",
                    "resource": "GHITORNI-DLF",
                    "event": "Gi0/21",
                    "environment": "Production",
                    "severity": "major",
                    "status": "open",
                    "text": "Switch Trunk Port DOWN",
                },
            ],
        },
    )
    assert create_resp.status_code == 201
    body = create_resp.json()
    inc = body["incident"]
    iid = inc["id"]
    assert re.fullmatch(r"[0-9a-f]{8}", iid)
    assert inc["title"] == "GHITORNI-DLF — Device status"
    assert inc["owner"] == "noc-lead"
    assert inc["status"] == "ack"
    assert inc["severity"] == "critical"
    assert inc["alertCount"] == 2
    assert body["linked"] == 2
    assert body["acked"] == 2
    assert alerta.update_alert_attributes.call_count == 2
    assert alerta.perform_alert_action.call_count == 2
    assert alerta.add_alert_note.call_count == 2

    # 2. Custom ID validation and duplicate rejection
    assert client.post(
        "/api/incidents",
        headers=headers,
        json={"id": "BAD-ID!", "alerts": [{"id": "x"}]},
    ).status_code == 400
    assert client.post(
        "/api/incidents",
        headers=headers,
        json={"id": iid, "alerts": [{"id": "x"}]},
    ).status_code == 409

    # 3. Create a second incident and then move alert-103 into the first incident
    inc2_resp = client.post(
        "/api/incidents",
        headers=headers,
        json={
            "id": "4763ba7c",
            "title": "Okhla Link Flap",
            "alerts": [{"id": "alert-103", "resource": "OKHALA-OFFICE", "event": "Gi0/1", "severity": "minor"}],
        },
    )
    assert inc2_resp.status_code == 201

    list_resp = client.get("/api/incidents?status=active&q=ghitorni", headers=headers)
    assert list_resp.status_code == 200
    assert [i["id"] for i in list_resp.json()["incidents"]] == [iid]

    attach_resp = client.post(
        f"/api/incidents/{iid}/alerts",
        headers=headers,
        json={
            "alerts": [{"id": "alert-103", "resource": "OKHALA-OFFICE", "event": "Gi0/1", "severity": "minor"}],
            "note": "Related downstream link",
        },
    )
    assert attach_resp.status_code == 200
    assert attach_resp.json()["incident"]["alertCount"] == 3
    assert "4763ba7c" in attach_resp.json()["movedFromIncidents"]
    assert client.get("/api/incidents/4763ba7c", headers=headers).json()["incident"]["alertCount"] == 0

    # 4. Update title & owner -> propagates updated attributes to all linked alerts
    alerta.update_alert_attributes.reset_mock()
    patch_resp = client.patch(
        f"/api/incidents/{iid}",
        headers=headers,
        json={"title": "Ghitorni Core Outage", "owner": "field-team"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["incident"]["title"] == "Ghitorni Core Outage"
    assert alerta.update_alert_attributes.call_count == 3

    # 5. Hydrate live alerts on GET detail
    alerta.find_alerts.return_value = [
        {
            "id": "alert-101",
            "resource": "GHITORNI-DLF",
            "event": "Device status",
            "environment": "Production",
            "severity": "normal",
            "status": "closed",
            "text": "Device UP",
            "value": "UP",
            "attributes": {"incident": iid},
        }
    ]
    detail_resp = client.get(f"/api/incidents/{iid}", headers=headers)
    assert detail_resp.status_code == 200
    a101 = next(a for a in detail_resp.json()["incident"]["alerts"] if a["id"] == "alert-101")
    assert a101["severity"] == "normal"
    assert a101["status"] == "closed"
    alerta.find_alerts.return_value = []

    # 6. Add note (propagates to linked alerts)
    alerta.add_alert_note.reset_mock()
    note_resp = client.post(
        f"/api/incidents/{iid}/notes",
        headers=headers,
        json={"text": "Splicing team dispatched", "propagateToAlerts": True},
    )
    assert note_resp.status_code == 201
    assert note_resp.json()["propagated"] == 3
    assert alerta.add_alert_note.call_count == 3

    # 7. Unlink one alert -> clears attributes.incident* to None
    alerta.update_alert_attributes.reset_mock()
    unlink_resp = client.delete(f"/api/incidents/{iid}/alerts/alert-103", headers=headers)
    assert unlink_resp.status_code == 200
    assert unlink_resp.json()["incident"]["alertCount"] == 2
    cleared_attrs = alerta.update_alert_attributes.call_args.args[1]
    assert cleared_attrs == {"incident": None, "incidentTitle": None, "incidentOwner": None}

    # 8. Bulk actions: shelve -> close -> open
    alerta.perform_alert_action.reset_mock()
    shelve_resp = client.post(
        f"/api/incidents/{iid}/action",
        headers=headers,
        json={"action": "shelve", "timeout": 3600, "text": "Waiting for vendor"},
    )
    assert shelve_resp.status_code == 200
    assert shelve_resp.json()["incident"]["status"] == "shelved"
    assert shelve_resp.json()["succeeded"] == 2

    close_resp = client.post(
        f"/api/incidents/{iid}/action",
        headers=headers,
        json={"action": "close", "text": "Fiber restored"},
    )
    assert close_resp.status_code == 200
    closed_inc = close_resp.json()["incident"]
    assert closed_inc["status"] == "closed"
    assert closed_inc["closedAt"] is not None

    # Active filter excludes closed incident
    active_ids = [i["id"] for i in client.get("/api/incidents?status=active", headers=headers).json()["incidents"]]
    assert iid not in active_ids

    reopen_resp = client.post(
        f"/api/incidents/{iid}/action",
        headers=headers,
        json={"action": "open"},
    )
    assert reopen_resp.status_code == 200
    assert reopen_resp.json()["incident"]["status"] == "open"
    assert reopen_resp.json()["incident"]["closedAt"] is None

    # 9. Delete incident clears attributes from remaining alerts
    alerta.update_alert_attributes.reset_mock()
    del_resp = client.delete(f"/api/incidents/{iid}", headers=headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["alertsCleared"] == 2
    assert client.get(f"/api/incidents/{iid}", headers=headers).status_code == 404
