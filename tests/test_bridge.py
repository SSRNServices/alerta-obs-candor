from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from fastapi.testclient import TestClient

from alerta_client import AlertaClient, AlertaClientError
from app import create_app
from bridge import (
    ObserviumAlertaBridge,
    build_tags,
    format_port_description_and_value,
    normalize_webhook_payload,
)
from config import Config
from observium_client import (
    ObserviumAPIUnsupportedError,
    ObserviumClient,
    ObserviumClientError,
    clean_location,
    parse_devices_html,
    parse_eventlog_html,
    parse_mempools_html,
    parse_ports_html,
    parse_processors_html,
    parse_sensors_html,
    parse_uptime_seconds,
)
from poller import PollerRunner
from state import StateStore


def _make_config(tmp_path: Path, **overrides: Any) -> Config:
    defaults: dict[str, Any] = {
        "observium_url": "https://obs.ssrnservices.in",
        "observium_user": "admin",
        "observium_pass": "secret",
        "observium_verify_ssl": True,
        "alerta_api_url": "https://alerta.ssrnservices.in/api",
        "alerta_api_key": "test-api-key",
        "alerta_environment": "Production",
        "alerta_service": ["OBS"],
        "poll_interval_seconds": 30,
        "state_file": str(tmp_path / "state.json"),
        "heartbeat_origin": "obs-alerta-bridge",
        "heartbeat_timeout": 180,
        "monitor_ports": False,
        "monitor_utilization": False,
        "monitor_health": False,
        "monitor_eventlog": False,
    }
    defaults.update(overrides)
    return Config(**defaults)


def _sample_devices(*, ghitorni_status: str = "0", devla_status: str = "1") -> list[dict[str, Any]]:
    return [
        {
            "device_id": "1",
            "hostname": "10g-devla",
            "sysName": "10g-devla",
            "status": devla_status,
            "status_type": "snmp",
            "location": "Devla",
            "hardware": "CloudEngine S5735-L-V2",
            "os": "vrp",
            "version": "V200R023",
            "uptime": "864000",
            "disabled": "0",
        },
        {
            "device_id": "2",
            "hostname": "balaji-internet",
            "sysName": "balaji-internet",
            "status": "1",
            "status_type": "snmp",
            "location": "Unknown",
            "hardware": "WS-C2960G-24TC-L",
            "os": "ios",
            "version": "12.2(55)SE",
            "uptime": "540000",
            "disabled": "0",
        },
        {
            "device_id": "3",
            "hostname": "bersrai-cisco",
            "sysName": "bersrai-cisco",
            "status": "1",
            "status_type": "snmp",
            "location": "Ber Sarai",
            "hardware": "WS-C2960G-24TC-L",
            "os": "ios",
            "version": "12.2(55)SE",
            "uptime": "320000",
            "disabled": "0",
        },
        {
            "device_id": "4",
            "hostname": "candor-uttam-nagar-local",
            "sysName": "candor-uttam-nagar-local",
            "status": "1",
            "status_type": "snmp",
            "location": "Uttam Nagar",
            "hardware": "WS-C2960S-24TS-L",
            "os": "ios",
            "version": "15.2(2)E",
            "uptime": "120000",
            "disabled": "0",
        },
        {
            "device_id": "5",
            "hostname": "chaudhary-broadband-2",
            "sysName": "chaudhary-broadband-2",
            "status": "1",
            "status_type": "snmp",
            "location": "",
            "hardware": "S5735-L8T4X-A1",
            "os": "vrp",
            "version": "V200R022",
            "uptime": "98000",
            "disabled": "0",
        },
        {
            "device_id": "6",
            "hostname": "ghitorni-dlf",
            "sysName": "ghitorni-dlf",
            "status": ghitorni_status,
            "status_type": "snmp",
            "location": "Ghitorni DLF",
            "hardware": "WS-C2960G-24TC-L",
            "os": "ios",
            "version": "12.2(55)SE",
            "uptime": "0" if ghitorni_status == "0" else "4500",
            "last_polled": "2026-12-28 18:30:00",
            "disabled": "0",
        },
        {
            "device_id": "7",
            "hostname": "okhala-office",
            "sysName": "okhala-office",
            "status": "1",
            "status_type": "snmp",
            "location": "Okhla",
            "hardware": "WS-C3560X-24T-S",
            "os": "ios",
            "version": "15.0(2)SE",
            "uptime": "720000",
            "disabled": "0",
        },
        {
            "device_id": "8",
            "hostname": "okhala-office-l2",
            "sysName": "okhala-office-l2",
            "status": "1",
            "status_type": "snmp",
            "location": "Okhla",
            "hardware": "WS-C2960G-24TC-L",
            "os": "ios",
            "version": "12.2(55)SE",
            "uptime": "640000",
            "disabled": "0",
        },
        {
            "device_id": "9",
            "hostname": "shree-balaji",
            "sysName": "shree-balaji",
            "status": "1",
            "status_type": "snmp",
            "location": "N/A",
            "hardware": "WS-C2960S-24TS-L",
            "os": "ios",
            "version": "15.2(2)E",
            "uptime": "210000",
            "disabled": "0",
        },
        {
            "device_id": "10",
            "hostname": "vipin-garden",
            "sysName": "vipin-garden",
            "status": "1",
            "status_type": "snmp",
            "location": "Vipin Garden",
            "hardware": "WS-C2960S-24TS-L",
            "os": "ios",
            "version": "15.2(2)E",
            "uptime": "180000",
            "disabled": "0",
        },
    ]


class FakeResponse:
    def __init__(
        self,
        status_code: int,
        json_data: Any = None,
        text: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._json_data = json_data
        self.text = text or (json.dumps(json_data) if json_data is not None else "")
        self.headers = headers or {}

    def json(self) -> Any:
        if self._json_data is None:
            raise ValueError("No JSON body")
        return self._json_data


def _make_mock_clients() -> tuple[MagicMock, MagicMock]:
    obs = MagicMock(spec=ObserviumClient)
    alerta = MagicMock(spec=AlertaClient)
    alerta.send_alert.return_value = {"status": "ok", "id": "alert-1"}
    alerta.send_heartbeat.return_value = {"status": "ok"}
    return obs, alerta


def test_initial_bootstrap_alerts_only_down_device(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="0")
    store = StateStore(cfg.state_file)
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, store)

    result = bridge.run_cycle()

    assert result.success is True
    assert result.is_bootstrap is True
    assert result.devices_checked == 10
    assert result.devices_down == 1
    assert result.alerts_sent == 1
    assert result.recoveries_sent == 0
    assert result.heartbeat_sent is True

    assert alerta.send_alert.call_count == 1
    payload = alerta.send_alert.call_args[0][0]
    assert payload["environment"] == "Production"
    assert payload["service"] == ["OBS"]
    assert payload["origin"] == "GHITORNI-DLF"
    assert payload["resource"] == "GHITORNI-DLF"
    assert payload["event"] == "Device status"
    assert payload["severity"] == "critical"
    assert payload["text"] == "Device DOWN"
    assert payload["value"] == "GHITORNI-DLF is DOWN | WS-C2960G-24TC-L"
    assert payload["tags"] == ["Ghitorni DLF"]
    assert "customer" not in payload
    assert payload["attributes"]["location"] == "Ghitorni DLF"
    assert payload["attributes"]["sourcePoller"] == "observium"
    assert payload["attributes"]["hostname"] == "GHITORNI-DLF"
    assert payload["attributes"]["sysName"] == "GHITORNI-DLF"
    assert payload["attributes"]["deviceId"] == "6"
    assert payload["attributes"]["hardware"] == "WS-C2960G-24TC-L"
    assert payload["attributes"]["os"] == "ios"
    assert payload["attributes"]["observiumUrl"] == "https://obs.ssrnservices.in/device/device=6/"

    alerta.send_heartbeat.assert_called_once()
    hb_kwargs = alerta.send_heartbeat.call_args.kwargs
    assert hb_kwargs["origin"] == "obs-alerta-bridge"
    assert hb_kwargs["timeout"] == 180

    assert Path(cfg.state_file).is_file()


def test_no_duplicate_alert_across_polls_and_restart(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="0")

    bridge1 = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res1 = bridge1.run_cycle()
    assert res1.alerts_sent == 1

    # Simulate subsequent poll on same instance
    res2 = bridge1.run_cycle()
    assert res2.is_bootstrap is False
    assert res2.alerts_sent == 0
    assert res2.recoveries_sent == 0
    assert alerta.send_alert.call_count == 1
    assert alerta.send_heartbeat.call_count == 2

    # Simulate full container restart loading persisted /data/state.json
    bridge2 = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res3 = bridge2.run_cycle()
    assert res3.is_bootstrap is False
    assert res3.alerts_sent == 0
    assert res3.recoveries_sent == 0
    assert alerta.send_alert.call_count == 1
    assert alerta.send_heartbeat.call_count == 3


def test_auto_recovery_normal_alert_on_zero_to_one(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    obs, alerta = _make_mock_clients()
    store = StateStore(cfg.state_file)
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, store)

    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="0")
    bridge.run_cycle()
    assert alerta.send_alert.call_count == 1

    # Device comes back up
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="1")
    res = bridge.run_cycle()
    assert res.success is True
    assert res.devices_down == 0
    assert res.alerts_sent == 0
    assert res.recoveries_sent == 1
    assert alerta.send_alert.call_count == 2

    recovery = alerta.send_alert.call_args[0][0]
    assert recovery["origin"] == "GHITORNI-DLF"
    assert recovery["resource"] == "GHITORNI-DLF"
    assert recovery["event"] == "Device status"
    assert recovery["severity"] == "normal"
    assert recovery["text"] == "Device UP"
    assert recovery["value"] == "GHITORNI-DLF is UP | WS-C2960G-24TC-L"
    assert recovery["tags"] == ["Ghitorni DLF"]

    # Third poll while UP does not spam recovery again
    res3 = bridge.run_cycle()
    assert res3.recoveries_sent == 0
    assert alerta.send_alert.call_count == 2


def test_location_tag_mapping_and_origin_is_real_hostname(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, alerta_default_tags=["network"])
    obs, alerta = _make_mock_clients()
    store = StateStore(cfg.state_file)
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, store)

    # First poll: all healthy except ghitorni-dlf
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="1")
    bridge.run_cycle()
    assert alerta.send_alert.call_count == 0

    # Mark multiple switches down with different location values
    devices = _sample_devices(ghitorni_status="0", devla_status="0")
    devices[1]["status"] = "0"  # balaji-internet, location="Unknown"
    devices[4]["status"] = "0"  # chaudhary-broadband-2, location=""
    devices[8]["status"] = "0"  # shree-balaji, location="N/A"
    obs.fetch_devices.return_value = devices

    res = bridge.run_cycle()
    assert res.alerts_sent == 5

    by_resource = {call[0][0]["resource"]: call[0][0] for call in alerta.send_alert.call_args_list}
    assert set(by_resource.keys()) == {
        "10G-DEVLA",
        "BALAJI-INTERNET",
        "CHAUDHARY-BROADBAND-2",
        "GHITORNI-DLF",
        "SHREE-BALAJI",
    }
    assert all(p["origin"] == p["resource"] for p in by_resource.values())
    assert by_resource["10G-DEVLA"]["tags"] == ["network", "Devla"]
    assert "customer" not in by_resource["10G-DEVLA"]
    assert by_resource["10G-DEVLA"]["attributes"]["location"] == "Devla"
    assert by_resource["GHITORNI-DLF"]["tags"] == ["network", "Ghitorni DLF"]
    assert "customer" not in by_resource["GHITORNI-DLF"]
    assert by_resource["GHITORNI-DLF"]["attributes"]["location"] == "Ghitorni DLF"
    assert by_resource["BALAJI-INTERNET"]["tags"] == ["network"]
    assert "customer" not in by_resource["BALAJI-INTERNET"]
    assert "location" not in by_resource["BALAJI-INTERNET"]["attributes"]
    assert by_resource["CHAUDHARY-BROADBAND-2"]["tags"] == ["network"]
    assert "customer" not in by_resource["CHAUDHARY-BROADBAND-2"]
    assert "location" not in by_resource["CHAUDHARY-BROADBAND-2"]["attributes"]
    assert by_resource["SHREE-BALAJI"]["tags"] == ["network"]
    assert "customer" not in by_resource["SHREE-BALAJI"]
    assert "location" not in by_resource["SHREE-BALAJI"]["attributes"]


def test_clean_location_ignores_placeholders() -> None:
    assert clean_location("South Delhi") == "South Delhi"
    assert clean_location("  Delhi NCR  ") == "Delhi NCR"
    assert clean_location("") == ""
    assert clean_location("Unknown") == ""
    assert clean_location("None") == ""
    assert clean_location("N/A") == ""


def test_case_insensitive_hostname_location_lookup(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, monitor_ports=True, alerta_default_tags=["observium"])
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = [
        {
            "device_id": "42",
            "hostname": "40g-sangam-vihar",
            "sysName": "40g-sangam-vihar",
            "status": "1",
            "status_type": "snmp",
            "location": "South Delhi",
            "hardware": "CloudEngine S5735",
            "os": "vrp",
            "disabled": "0",
        }
    ]
    obs.fetch_ports.return_value = [
        {
            "port_id": "77",
            "device_id": "",
            "hostname": "40G-SANGAM-VIHAR",
            "ifName": "XGigabitEthernet0/0/1",
            "ifAlias": "UPLINK-CORE",
            "ifAdminStatus": "up",
            "ifOperStatus": "down",
        }
    ]

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res = bridge.run_cycle()
    assert res.alerts_sent == 1
    payload = alerta.send_alert.call_args[0][0]
    assert "customer" not in payload
    assert payload["origin"] == "40G-SANGAM-VIHAR"
    assert payload["tags"] == ["observium", "South Delhi"]
    assert payload["attributes"]["location"] == "South Delhi"


def test_build_tags_skips_unknown_and_deduplicates() -> None:
    assert build_tags("Unknown", ["Region"]) == ["Region"]
    assert build_tags("unknown") == []
    assert build_tags("  n/a  ") == []
    assert build_tags("Okhla", ["okhla", "switch"]) == ["okhla", "switch"]
    assert build_tags("Okhla", ["switch"]) == ["switch", "Okhla"]


def test_failed_alerta_delivery_retries_next_cycle_and_skips_heartbeat(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="0")
    alerta.send_alert.side_effect = AlertaClientError("502 Bad Gateway")

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res1 = bridge.run_cycle()
    assert res1.success is False
    assert res1.heartbeat_sent is False
    assert len(res1.errors) == 1
    alerta.send_heartbeat.assert_not_called()

    # Alerta comes back online; alert must be retried on next poll!
    alerta.send_alert.side_effect = None
    alerta.send_alert.return_value = {"status": "ok"}
    res2 = bridge.run_cycle()
    assert res2.success is True
    assert res2.alerts_sent == 1
    assert res2.heartbeat_sent is True
    assert alerta.send_alert.call_count == 2
    alerta.send_heartbeat.assert_called_once()


def test_observium_fetch_failure_skips_heartbeat(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.side_effect = ObserviumClientError("timeout")

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res = bridge.run_cycle()
    assert res.success is False
    assert res.heartbeat_sent is False
    alerta.send_alert.assert_not_called()
    alerta.send_heartbeat.assert_not_called()


def test_observium_client_dict_response_and_retry() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = [
        requests.ConnectionError("transient"),
        FakeResponse(503, text="service unavailable"),
        FakeResponse(
            200,
            {
                "status": "ok",
                "count": 1,
                "devices": {
                    "6": {"hostname": "ghitorni-dlf", "status": "0", "status_type": "snmp"}
                },
            },
        ),
    ]
    sleeps: list[float] = []
    client = ObserviumClient(
        "https://obs.ssrnservices.in",
        "admin",
        "secret",
        max_retries=3,
        backoff_factor=0.5,
        session=session,
        sleep_fn=sleeps.append,
    )

    devices = client.fetch_devices()
    assert len(devices) == 1
    assert devices[0]["device_id"] == "6"
    assert devices[0]["hostname"] == "GHITORNI-DLF"
    assert client.get_cached_device("6") is not None
    assert client.get_cached_device_by_hostname("ghitorni-dlf") is not None
    assert client.get_cached_device_by_hostname("GHITORNI-DLF") is not None
    assert sleeps == [0.5, 1.0]


def test_alerta_client_auth_header_and_retry() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.post.side_effect = [
        FakeResponse(429, text="rate limited"),
        FakeResponse(201, {"status": "ok", "id": "abc"}),
    ]
    sleeps: list[float] = []
    client = AlertaClient(
        "https://alerta.ssrnservices.in/api",
        "my-secret-key",
        max_retries=2,
        backoff_factor=1.0,
        session=session,
        sleep_fn=sleeps.append,
    )

    assert session.headers["Authorization"] == "Key my-secret-key"
    resp = client.send_alert({"event": "DeviceStatus"})
    assert resp["id"] == "abc"
    assert sleeps == [1.0]


def test_monitor_ports_filters_and_recovers(tmp_path: Path) -> None:
    cfg = _make_config(
        tmp_path,
        monitor_ports=True,
        port_include_regex=r"(branch|xgig|gi0/24)",
        port_ignore_regex=r"(null|loopback)",
    )
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="1")
    obs.fetch_ports.return_value = [
        {
            "port_id": "100",
            "device_id": "1",
            "ifName": "XGigabitEthernet0/0/1",
            "ifAlias": "Branch Link",
            "ifAdminStatus": "up",
            "ifOperStatus": "down",
        },
        {
            "port_id": "101",
            "device_id": "1",
            "ifName": "GigabitEthernet0/0/5",
            "ifAlias": "Access Customer",
            "ifAdminStatus": "up",
            "ifOperStatus": "down",
        },
        {
            "port_id": "102",
            "device_id": "7",
            "ifName": "Gi0/24",
            "ifAlias": "Uplink Spare",
            "ifAdminStatus": "down",
            "ifOperStatus": "down",
        },
    ]

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res1 = bridge.run_cycle()
    assert res1.ports_checked == 1
    assert res1.alerts_sent == 1

    alert = alerta.send_alert.call_args[0][0]
    assert alert["origin"] == "10G-DEVLA"
    assert alert["resource"] == "10G-DEVLA"
    assert alert["event"] == "XGigabitEthernet0/0/1"
    assert alert["severity"] == "major"
    assert alert["text"] == "Port down"
    assert alert["value"] == "TO BRANCH LINK"
    assert alert["tags"] == ["Devla"]

    # Port recovers
    obs.fetch_ports.return_value[0]["ifOperStatus"] = "up"
    res2 = bridge.run_cycle()
    assert res2.recoveries_sent == 1
    recovery = alerta.send_alert.call_args[0][0]
    assert recovery["severity"] == "normal"
    assert recovery["text"] == "Port up"


def test_monitor_alerts_handles_ce_404_gracefully(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, monitor_alerts=True, observium_db_enabled=False)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="1")
    obs.fetch_alerts.side_effect = ObserviumAPIUnsupportedError("HTTP 404")

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res = bridge.run_cycle()
    assert res.success is True
    assert res.heartbeat_sent is True
    assert res.errors == []


def test_monitor_alerts_via_db_reader_and_recovery(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, monitor_alerts=True, observium_db_enabled=True)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="1")
    db_reader = MagicMock()
    db_reader.fetch_active_alert_table.return_value = [
        {
            "alert_table_id": "55",
            "device_id": "7",
            "entity_type": "sensor",
            "entity_id": "900",
            "alert_ok": 0,
            "last_message": "High CPU temperature 72C",
            "severity": "critical",
            "hostname": "okhala-office",
            "location": "Okhla",
        }
    ]

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file), db_reader=db_reader)
    res1 = bridge.run_cycle()
    assert res1.alerts_sent == 1
    p1 = alerta.send_alert.call_args[0][0]
    assert p1["origin"] == "OKHALA-OFFICE"
    assert p1["severity"] == "critical"
    assert p1["tags"] == ["Okhla"]

    # Alert clears
    db_reader.fetch_active_alert_table.return_value = []
    res2 = bridge.run_cycle()
    assert res2.recoveries_sent == 1
    p2 = alerta.send_alert.call_args[0][0]
    assert p2["severity"] == "normal"
    assert p2["resource"] == "OKHALA-OFFICE:sensor:900"


def test_webhook_receiver_and_auth(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, webhook_secret="hook-secret", enable_poller=False)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="0")
    runner = PollerRunner(ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file)), 30)
    app = create_app(cfg, runner=runner, alerta_client=alerta, start_poller=False)
    client = TestClient(app)

    assert client.get("/healthz").status_code == 200
    assert client.get("/status").json()["environment"] == "Production"

    # Missing secret rejected
    resp_unauth = client.post("/webhook/observium", json={"hostname": "ghitorni-dlf", "alert_state": "ALERT"})
    assert resp_unauth.status_code == 401

    # Valid secret forwarded
    webhook_body = {
        "DEVICE_ID": "6",
        "DEVICE_HOSTNAME": "ghitorni-dlf",
        "DEVICE_LOCATION": "Ghitorni DLF",
        "DEVICE_HARDWARE": "WS-C2960G-24TC-L",
        "DEVICE_OS": "ios",
        "ALERT_STATE": "ALERT",
        "ALERT_SEVERITY": "critical",
        "ALERT_MESSAGE": "Switch unreachable via SNMP",
        "ENTITY_TYPE": "device",
    }
    resp_ok = client.post(
        "/webhook/observium",
        headers={"X-Webhook-Secret": "hook-secret"},
        json=webhook_body,
    )
    assert resp_ok.status_code == 200
    normalized = resp_ok.json()["normalized_alert"]
    assert normalized["origin"] == "GHITORNI-DLF"
    assert normalized["severity"] == "critical"
    assert normalized["tags"] == ["Ghitorni DLF"]
    assert "customer" not in normalized
    assert normalized["attributes"]["location"] == "Ghitorni DLF"
    assert normalized["attributes"]["sourcePoller"] == "observium-webhook"
    assert normalized["attributes"]["deviceId"] == "6"

    # Manual /sync endpoint works with bearer token
    resp_sync = client.post("/sync", headers={"Authorization": "Bearer hook-secret"})
    assert resp_sync.status_code == 200
    assert resp_sync.json()["alerts_sent"] == 1


def test_webhook_recovery_normalization(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    normalized = normalize_webhook_payload(
        {
            "device": {"device_id": "1", "hostname": "10g-devla", "location": "Devla"},
            "alert": {"alert_state": "RECOVER", "message": "Device recovered"},
        },
        cfg,
    )
    assert normalized["origin"] == "10G-DEVLA"
    assert normalized["severity"] == "normal"
    assert normalized["tags"] == ["Devla"]
    assert "customer" not in normalized
    assert normalized["attributes"]["location"] == "Devla"


def test_config_from_env_validation() -> None:
    cfg = Config.from_env(
        {
            "OBSERVIUM_URL": "https://obs.ssrnservices.in/",
            "OBSERVIUM_USER": "admin",
            "OBSERVIUM_PASS": "pw",
            "OBSERVIUM_VERIFY_SSL": "false",
            "ALERTA_API_URL": "https://alerta.ssrnservices.in/api/",
            "ALERTA_API_KEY": "key",
            "ALERTA_SERVICE": "Observium, Network",
            "POLL_INTERVAL_SECONDS": "45",
            "MONITOR_PORTS": "true",
            "PORT_INCLUDE_REGEX": "(uplink|trunk)",
        },
        load_dotenv=False,
    )
    assert cfg.observium_url == "https://obs.ssrnservices.in"
    assert cfg.observium_verify_ssl is False
    assert cfg.alerta_api_url == "https://alerta.ssrnservices.in/api"
    assert cfg.alerta_service == ["Observium", "Network"]
    assert cfg.poll_interval_seconds == 45
    assert cfg.monitor_ports is True

    with pytest.raises(ValueError, match="PORT_INCLUDE_REGEX"):
        Config.from_env({"PORT_INCLUDE_REGEX": "[invalid("}, load_dotenv=False)


def test_default_alerta_service_is_obs() -> None:
    assert Config().alerta_service == ["OBS"]
    assert Config.from_env({}, load_dotenv=False).alerta_service == ["OBS"]


def test_parse_devices_html_and_ce_fallback() -> None:
    sample_html = """
    <table>
      <tr class="up" onclick="openLink('device/device=10/')" style="cursor: pointer;">
        <td class="state-marker"></td>
        <td><img src="https://obs.ssrnservices.in/images/os/huawei.svg" /></td>
        <td><span class="entity-title"><a href="device/device=10/" class="entity-popup" data-eid="10" data-etype="device">10g-devla</a></span><br />Devla</td>
        <td><span>15</span></td>
        <td>YunShan OS V600R022C10SPC500B359<br /> CloudEngine S5735-L-V2</td>
        <td>189d 7h 58m 27s<br />10g-devla</td>
      </tr>
      <tr class="error" onclick="openLink('device/device=6/')" style="cursor: pointer;">
        <td class="state-marker"></td>
        <td><img src="https://obs.ssrnservices.in/images/os/cisco.svg" /></td>
        <td><span class="entity-title"><a href="device/device=6/" class="entity-popup red" data-eid="6" data-etype="device">ghitorni-dlf</a></span></td>
        <td><span>26</span></td>
        <td>Cisco IOS 12.2(50)SE5 (LANBASEK9)<br /> WS-C2960G-24TC-L</td>
        <td>Down (SNMP) 3h 22m 13s<br />ghitorni-dlf</td>
      </tr>
    </table>
    """
    parsed = parse_devices_html(sample_html)
    assert len(parsed) == 2
    assert parsed[0]["device_id"] == "10"
    assert parsed[0]["hostname"] == "10G-DEVLA"
    assert parsed[0]["status"] == "1"
    assert parsed[0]["location"] == "Devla"
    assert parsed[0]["hardware"] == "CloudEngine S5735-L-V2"
    assert parsed[0]["os"] == "huawei"
    assert parsed[0]["uptime"] == "189d 7h 58m 27s"

    assert parsed[1]["device_id"] == "6"
    assert parsed[1]["hostname"] == "GHITORNI-DLF"
    assert parsed[1]["status"] == "0"
    assert parsed[1]["status_type"] == "snmp"
    assert parsed[1]["hardware"] == "WS-C2960G-24TC-L"
    assert parsed[1]["os"] == "cisco"
    assert "3h 22m 13s" in parsed[1]["last_polled"]

    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = [
        FakeResponse(200, text="<!DOCTYPE html><html></html>", headers={"Content-Type": "text/html"}),
        FakeResponse(200, text=sample_html, headers={"Content-Type": "text/html"}),
    ]
    client = ObserviumClient("https://obs.ssrnservices.in", "support", "pw", max_retries=0, session=session)
    devices = client.fetch_devices()
    assert len(devices) == 2
    assert devices[1]["hostname"] == "GHITORNI-DLF"
    assert client._use_html_devices is True


def test_parse_ports_health_and_eventlog_html() -> None:
    ports_html = """
    <table>
      <tr class="ok">
        <td class="state-marker"></td><td style="width:1px;"></td>
        <td><a href="device/device=10/" data-eid="10" data-etype="device">10g-devla</a></td>
        <td><a href="device/device=10/tab=port/port=258/" data-eid="258" data-etype="port">GE1/0/1</a><br /><span class="em">VLAN-68-MAA-INTERNET</span></td>
        <td><i class="icon-circle-arrow-down"></i> <span>35.5Mbps</span><br /><i class="icon-circle-arrow-up"></i> <span>152Mbps</span></td>
        <td><i class="icon-circle-arrow-down"></i> <span>4%</span><br /><i class="icon-circle-arrow-up"></i> <span>15%</span></td>
        <td><span>6.74kpps</span><br /><span>15.8kpps</span></td>
        <td><small>1Gbps<br />1500</small></td>
        <td><small>Ethernet</small></td>
      </tr>
      <tr class="error">
        <td class="state-marker"></td><td style="width:1px;"></td>
        <td><a href="device/device=1/" data-eid="1" data-etype="device">bersrai-cisco</a></td>
        <td><a href="device/device=1/tab=port/port=10/" data-eid="10" data-etype="port">GigabitEthernet0/9</a><br /><span class="em">UPLINK-CORE-10G</span></td>
        <td>0bps<br />0bps</td><td>0%<br />0%</td><td>0pps<br />0pps</td><td>1Gbps<br />1500</td><td>Ethernet</td>
      </tr>
      <tr class="disabled">
        <td class="state-marker"></td><td style="width:1px;"></td>
        <td><a href="device/device=10/" data-eid="10" data-etype="device">10g-devla</a></td>
        <td><a href="device/device=10/tab=port/port=268/" data-eid="268" data-etype="port">10GE1/0/3</a><br /><span class="em">SHUT-LINK</span></td>
        <td>0bps<br />0bps</td><td>0%<br />0%</td><td>0pps<br />0pps</td><td>10Gbps<br />1500</td><td>Ethernet</td>
      </tr>
    </table>
    """
    ports = parse_ports_html(ports_html)
    assert len(ports) == 3
    assert ports[0]["ifName"] == "GE1/0/1"
    assert ports[0]["ifAlias"] == "VLAN-68-MAA-INTERNET"
    assert ports[0]["ifAdminStatus"] == "up"
    assert ports[0]["ifOperStatus"] == "up"
    assert ports[0]["ifSpeed"] == "1Gbps"
    assert ports[0]["in_util_pct"] == 4.0
    assert ports[0]["out_util_pct"] == 15.0
    assert ports[1]["ifOperStatus"] == "down"
    assert ports[2]["ifAdminStatus"] == "down"

    # First .bar width MUST be used % (5%, NOT idle 95%!)
    cpu_html = """
    <tr class="information">
      <td></td>
      <td><a href="device/device=10/" data-eid="10" data-etype="device">10g-devla</a></td>
      <td><a href="device/device=10/tab=health/metric=processor/processor_id=10/" data-eid="10" data-etype="processor">S5735 CPU</a></td>
      <td></td>
      <td><div class="percbar"><div class="bar" style="width:5%; background-color:#4d9221;"></div><div class="bar" style="width:95%;"></div><div class="bar-text">95%</div><div class="bar-text">5%</div></div></td>
    </tr>
    """
    procs = parse_processors_html(cpu_html)
    assert len(procs) == 1
    assert procs[0]["usage_pct"] == 5.0

    mem_html = """
    <tr class="information">
      <td></td>
      <td><a href="device/device=2/" data-eid="2" data-etype="device">okhala-office</a></td>
      <td><a href="device/device=2/tab=health/metric=mempool/" data-eid="5" data-etype="mempool">Processor</a></td>
      <td></td><td></td><td>87%</td>
    </tr>
    """
    mems = parse_mempools_html(mem_html)
    assert len(mems) == 1
    assert mems[0]["usage_pct"] == 87.0

    sensor_html = """
    <tr class="warning">
      <td></td>
      <td><a href="device/device=2/" data-eid="2" data-etype="device">okhala-office</a></td>
      <td><a href="device/device=2/tab=health/metric=temperature/id=7/" data-eid="7" data-etype="sensor">SW#1, Sensor#1</a></td>
      <td><span class="label">temperature</span></td>
      <td>60&deg;C</td><td></td><td>1m ago</td><td>68&deg;C</td>
    </tr>
    """
    sensors = parse_sensors_html(sensor_html)
    assert len(sensors) == 1
    assert sensors[0]["state"] == "warning"
    assert sensors[0]["value_num"] == 68.0
    assert sensors[0]["sensor_class"] == "temperature"

    ev_html = """
    <tr class="error">
      <td></td><td>2026-12-28 19:00:00</td>
      <td><a href="device/device=10/" data-eid="10" data-etype="device">10g-devla</a></td>
      <td>bgp</td><td>BGP peer 10.0.0.1 transitioned to Idle</td>
    </tr>
    """
    events = parse_eventlog_html(ev_html)
    assert len(events) == 1
    assert events[0]["hostname"] == "10G-DEVLA"
    assert events[0]["severity"] == "critical"

    assert parse_uptime_seconds("1y 2d 1h 1m 5s") == 365 * 86400 + 2 * 86400 + 3600 + 60 + 5
    assert parse_uptime_seconds("41d 14h 35s") == 41 * 86400 + 14 * 3600 + 35


def test_critical_port_down_and_recovery(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, monitor_ports=True)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="1")
    obs.fetch_ports.return_value = [
        {
            "port_id": "10",
            "device_id": "3",
            "ifName": "GigabitEthernet0/24",
            "ifAlias": "CORE-UPLINK-10G",
            "ifAdminStatus": "up",
            "ifOperStatus": "down",
            "ifSpeed": "10Gbps",
        },
        {
            "port_id": "11",
            "device_id": "3",
            "ifName": "GigabitEthernet0/2",
            "ifAlias": "",
            "ifAdminStatus": "up",
            "ifOperStatus": "down",
        },
    ]
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res1 = bridge.run_cycle()
    assert res1.ports_checked == 1  # unpatched blank port skipped by smart default
    assert res1.alerts_sent == 1
    p = alerta.send_alert.call_args[0][0]
    assert p["origin"] == "BERSRAI-CISCO"
    assert p["event"] == "GigabitEthernet0/24"
    assert p["severity"] == "critical"  # escalated via CRITICAL_PORT_REGEX
    assert p["resource"] == "BERSRAI-CISCO"
    assert p["text"] == "Switch Uplink Port DOWN"
    assert p["value"] == "TO CORE UPLINK 10G"
    assert p["attributes"]["ifAlias"] == "CORE-UPLINK-10G"
    assert "rawText" in p["attributes"]

    # Port comes back up -> normal recovery
    obs.fetch_ports.return_value[0]["ifOperStatus"] = "up"
    res2 = bridge.run_cycle()
    assert res2.recoveries_sent == 1
    rec = alerta.send_alert.call_args[0][0]
    assert rec["severity"] == "normal"
    assert rec["text"] == "Switch Uplink Port UP"


def test_bandwidth_utilization_tiers_and_hysteresis(tmp_path: Path) -> None:
    cfg = _make_config(
        tmp_path,
        monitor_utilization=True,
        util_warning_pct=70.0,
        util_major_pct=80.0,
        util_critical_pct=90.0,
        util_hysteresis_pct=5.0,
    )
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="1")
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))

    def set_util(in_pct: float, out_pct: float) -> None:
        obs.fetch_ports.return_value = [
            {
                "port_id": "258",
                "device_id": "1",
                "ifName": "GE1/0/1",
                "ifAlias": "ISP-UPLINK",
                "ifAdminStatus": "up",
                "ifOperStatus": "up",
                "ifSpeed": "1Gbps",
                "in_rate": f"{in_pct * 10:.0f}Mbps",
                "out_rate": f"{out_pct * 10:.0f}Mbps",
                "in_util_pct": in_pct,
                "out_util_pct": out_pct,
            }
        ]

    # 72% -> warning
    set_util(30, 72)
    bridge.run_cycle()
    assert alerta.send_alert.call_args[0][0]["severity"] == "warning"

    # 84% -> major
    set_util(84, 50)
    bridge.run_cycle()
    assert alerta.send_alert.call_args[0][0]["severity"] == "major"

    # 93% -> critical
    set_util(93, 40)
    bridge.run_cycle()
    p_crit = alerta.send_alert.call_args[0][0]
    assert p_crit["origin"] == "10G-DEVLA"
    assert p_crit["severity"] == "critical"
    assert p_crit["resource"] == "10G-DEVLA"
    assert p_crit["event"] == "GE1/0/1"
    assert p_crit["text"] == "High Interface Utilization"
    assert p_crit["value"] == "In: 93% (930Mbps) / Out: 40% (400Mbps) | TO ISP UPLINK"

    # 67% -> within hysteresis band (70 - 5 = 65), should NOT recover yet
    count_before = alerta.send_alert.call_count
    set_util(67, 20)
    bridge.run_cycle()
    assert alerta.send_alert.call_count == count_before

    # 60% -> below hysteresis, recovers to normal
    set_util(60, 20)
    bridge.run_cycle()
    assert alerta.send_alert.call_args[0][0]["severity"] == "normal"


def test_health_cpu_memory_sensor_alerts_and_recovery(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, monitor_health=True)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = _sample_devices(ghitorni_status="1")
    obs.fetch_health.return_value = {
        "processors": [{"processor_id": "10", "device_id": "1", "descr": "CPU 1", "usage_pct": 92.0}],
        "mempools": [{"mempool_id": "5", "device_id": "7", "descr": "Processor Mem", "usage_pct": 88.0}],
        "sensors": [
            {
                "sensor_id": "7",
                "device_id": "7",
                "sensor_class": "temperature",
                "descr": "SW#1 Sensor#1",
                "value_raw": "72°C",
                "value_num": 72.0,
                "state": "warning",
            },
            {
                "sensor_id": "1",
                "device_id": "7",
                "sensor_class": "age",
                "descr": "Config Last Changed",
                "value_raw": "ok",
                "value_num": None,
                "state": "ok",
            },
        ],
    }

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res1 = bridge.run_cycle()
    assert res1.alerts_sent == 3
    by_event = {c[0][0]["event"]: c[0][0] for c in alerta.send_alert.call_args_list}
    assert by_event["ProcessorUsage"]["severity"] == "critical"
    assert by_event["MemoryUsage"]["severity"] == "warning"
    assert by_event["SensorAlert"]["severity"] == "major"

    # All recover
    obs.fetch_health.return_value = {
        "processors": [{"processor_id": "10", "device_id": "1", "descr": "CPU 1", "usage_pct": 25.0}],
        "mempools": [{"mempool_id": "5", "device_id": "7", "descr": "Processor Mem", "usage_pct": 40.0}],
        "sensors": [
            {
                "sensor_id": "7",
                "device_id": "7",
                "sensor_class": "temperature",
                "descr": "SW#1 Sensor#1",
                "value_raw": "45°C",
                "value_num": 45.0,
                "state": "ok",
            }
        ],
    }
    res2 = bridge.run_cycle()
    assert res2.recoveries_sent == 3
    assert all(c[0][0]["severity"] == "normal" for c in alerta.send_alert.call_args_list[-3:])


def test_unexpected_device_reboot_detected(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    obs, alerta = _make_mock_clients()
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))

    devices = _sample_devices(ghitorni_status="1")
    devices[0]["uptime"] = "189d 7h 58m 27s"
    obs.fetch_devices.return_value = devices
    res1 = bridge.run_cycle()
    assert res1.reboots_detected == 0

    # Uptime drops dramatically while status remains UP
    devices_rebooted = _sample_devices(ghitorni_status="1")
    devices_rebooted[0]["uptime"] = "0h 4m 12s"
    obs.fetch_devices.return_value = devices_rebooted
    res2 = bridge.run_cycle()
    assert res2.reboots_detected == 1
    assert res2.alerts_sent == 1
    p = alerta.send_alert.call_args[0][0]
    assert p["event"] == "DeviceReboot"
    assert p["severity"] == "warning"
    assert p["origin"] == "10G-DEVLA"
    assert p["resource"] == "10G-DEVLA:uptime"
    assert "rebooted" in p["text"]


def test_format_port_description_and_value_excitel_layout() -> None:
    assert format_port_description_and_value("TRUNK-TO-VASANTKUNJ-POP-P12", "1Gbps") == (
        "Switch Trunk Port DOWN",
        "TO VASANTKUNJ POP (P12)",
    )
    assert format_port_description_and_value("TRUNK-TO-DWARIKA-MOR-P11", "1Gbps") == (
        "Switch Trunk Port DOWN",
        "TO DWARIKA MOR (P11)",
    )
    assert format_port_description_and_value("TRUNK-TO-VASANTKUNJ-POP-P12", "1Gbps", is_up=True) == (
        "Switch Trunk Port UP",
        "TO VASANTKUNJ POP (P12)",
    )
    assert format_port_description_and_value("VLAN-216-SUNLIFE-BROADBAND", "10Mbps") == (
        "Port down",
        "VLAN-216: SUNLIFE-BROADBAND",
    )
    assert format_port_description_and_value("", "1Gbps") == (
        "Port down",
        "Local: Switch (1Gbps Ethernet)",
    )


def test_future_mixed_case_device_is_uppercased(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = [
        {
            "device_id": "99",
            "hostname": "new-branch-sw-01",
            "sysName": "New-Branch-Sw-01",
            "status": "0",
            "status_type": "snmp",
            "location": "Rohini",
            "hardware": "WS-C2960X-24TS-L",
            "os": "ios",
            "disabled": "0",
        }
    ]
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res = bridge.run_cycle()
    assert res.alerts_sent == 1
    p = alerta.send_alert.call_args[0][0]
    assert p["origin"] == "NEW-BRANCH-SW-01"
    assert p["resource"] == "NEW-BRANCH-SW-01"
    assert p["value"] == "NEW-BRANCH-SW-01 is DOWN | WS-C2960X-24TS-L"
    assert p["attributes"]["hostname"] == "NEW-BRANCH-SW-01"
    assert p["attributes"]["sysName"] == "NEW-BRANCH-SW-01"


def test_parse_devices_html_no_cross_row_location_leakage(tmp_path: Path) -> None:
    sample_html = """
    <table>
      <tr class="error" onclick="openLink('device/device=14/')" style="cursor: pointer;">
        <td class="state-marker"></td>
        <td><img src="https://obs.ssrnservices.in/images/os/huawei.svg" /></td>
        <td><span class="entity-title"><a href="device/device=14/" class="entity-popup text-nowrap" data-eid="14" data-etype="device">10g-noida-sec-22</a></span><br />Delhi NCR</td>
        <td><span>15</span></td>
        <td>YunShan OS V600R022<br />CloudEngine S5735</td>
        <td>Down (SNMP) 10m<br />10g-noida-sec-22</td>
      </tr>
      <tr class="error" onclick="openLink('device/device=15/')" style="cursor: pointer;">
        <td class="state-marker"></td>
        <td><img src="https://obs.ssrnservices.in/images/os/huawei.svg" /></td>
        <td><span class="entity-title"><a href="device/device=15/" class="entity-popup text-nowrap" data-eid="15" data-etype="device">10g-safdargunj-pop</a></span><small>South Delhi</small></td>
        <td><span>12</span></td>
        <td>YunShan OS V600R022<br />CloudEngine S5735</td>
        <td>Down (SNMP) 10m<br />10g-safdargunj-pop</td>
      </tr>
      <tr class="error" onclick="openLink('device/device=99/')" style="cursor: pointer;">
        <td class="state-marker"></td>
        <td><img src="https://obs.ssrnservices.in/images/os/cisco.svg" /></td>
        <td><span class="entity-title"><a href="device/device=99/" class="entity-popup text-nowrap" data-eid="99" data-etype="device">40g-unconfigured-sw</a></span><br /></td>
        <td><span>8</span></td>
        <td>Cisco IOS 15.2<br />WS-C2960X</td>
        <td>Down (SNMP) 10m<br />40g-unconfigured-sw</td>
      </tr>
    </table>
    """
    parsed = parse_devices_html(sample_html)
    assert [(d["hostname"], d["location"]) for d in parsed] == [
        ("10G-NOIDA-SEC-22", "Delhi NCR"),
        ("10G-SAFDARGUNJ-POP", "South Delhi"),
        ("40G-UNCONFIGURED-SW", ""),
    ]

    cfg = _make_config(tmp_path)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = parsed
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res = bridge.run_cycle()
    assert res.alerts_sent == 3

    by_host = {call[0][0]["origin"]: call[0][0] for call in alerta.send_alert.call_args_list}
    assert by_host["10G-NOIDA-SEC-22"]["tags"] == ["Delhi NCR"]
    assert by_host["10G-NOIDA-SEC-22"]["attributes"]["location"] == "Delhi NCR"
    assert by_host["10G-SAFDARGUNJ-POP"]["tags"] == ["South Delhi"]
    assert by_host["10G-SAFDARGUNJ-POP"]["attributes"]["location"] == "South Delhi"
    assert by_host["40G-UNCONFIGURED-SW"]["tags"] == []
    assert "location" not in by_host["40G-UNCONFIGURED-SW"]["attributes"]
    for payload in by_host.values():
        assert "customer" not in payload
        assert "Beijing China" not in payload["tags"]


def test_parse_dbm_sensors_high_low_breach_and_refresh(tmp_path: Path) -> None:
    dbm_html = """
    <table>
      <tr class="error">
        <td class="state-marker"></td>
        <td class="entity"><a href="device/device=21/" data-eid="21" data-etype="device">40g-khora-pop</a></td>
        <td class="entity"><a href="device/device=21/tab=health/metric=dbm/id=203/" data-eid="203" data-etype="sensor">10GE1/0/1 Rx Power (Syrotech GOXS-BI5312-40D)</a></td>
        <td><span class="label">Low: -24.00 dBm / High: -3.00 dBm</span></td>
        <td><a href="device/device=21/tab=health/metric=dbm/id=203/" data-eid="203" data-etype="sensor"><img src="graph.php?id=203" /></a></td>
        <td><a data-tooltip="2026-12-30 04:01:53">5m ago</a></td>
        <td><strong><a class="label label-important" data-tooltip="Critical state">alert</a></strong></td>
        <td><strong><a class="label label-important" data-tooltip="Critical state<br />0.00066W">-1.80dBm</a></strong>
      </tr>
      <tr class="error">
        <td class="state-marker"></td>
        <td class="entity"><a href="device/device=17/" data-eid="17" data-etype="device">40g-sangam-vihar</a></td>
        <td class="entity"><a href="device/device=17/tab=health/metric=dbm/id=448/" data-eid="448" data-etype="sensor">10GE1/0/48 Rx Power (OEM GOXP-BI3296-20)</a></td>
        <td><span class="label">-24dBm (-22dBm) - (-4dBm) -3dBm</span></td>
        <td><a href="device/device=17/tab=health/metric=dbm/id=448/" data-eid="448" data-etype="sensor"><img src="graph.php?id=448" /></a></td>
        <td><a data-tooltip="2026-12-30 04:01:53">5m ago</a></td>
        <td><strong><a class="label label-important" data-tooltip="Critical state">alert</a></strong></td>
        <td><strong><a class="label label-important" data-tooltip="Critical state<br />1.4E-6W">-28.50dBm</a></strong>
      </tr>
      <tr class="error">
        <td class="state-marker"></td>
        <td class="entity"><a href="device/device=14/" data-eid="14" data-etype="device">10g-noida-sec-22</a></td>
        <td class="entity"><a href="device/device=14/tab=health/metric=dbm/id=126/" data-eid="126" data-etype="sensor">XGigabitEthernet0/0/1 Rx Power</a></td>
        <td><span class="label">-30dBm - (&infin;) -3dBm</span></td>
        <td><a href="device/device=14/tab=health/metric=dbm/id=126/" data-eid="126" data-etype="sensor"><img src="graph.php?id=126" /></a></td>
        <td><a data-tooltip="2026-12-30 04:01:53">5m ago</a></td>
        <td><strong><a class="label label-important" data-tooltip="Critical state">alert</a></strong></td>
        <td><strong><a class="label label-important" data-tooltip="Critical state">alert</a></strong>
      </tr>
    </table>
    """
    sensors = parse_sensors_html(dbm_html, default_sensor_class="dbm")
    assert len(sensors) == 3

    by_id = {s["sensor_id"]: s for s in sensors}
    assert by_id["203"]["current_value"] == "-1.80 dBm"
    assert by_id["203"]["limit_high"] == "-3.00 dBm"
    assert by_id["203"]["breach_direction"] == "High"
    assert by_id["448"]["current_value"] == "-28.50 dBm"
    assert by_id["448"]["limit_low"] == "-24.00 dBm"
    assert by_id["448"]["breach_direction"] == "Low"
    assert by_id["126"]["current_value"] == ""

    cfg = _make_config(tmp_path, monitor_health=True)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = [
        {"device_id": "21", "hostname": "40g-khora-pop", "status": "1", "location": "Delhi NCR", "disabled": "0"},
        {"device_id": "17", "hostname": "40g-sangam-vihar", "status": "1", "location": "South Delhi", "disabled": "0"},
        {"device_id": "14", "hostname": "10g-noida-sec-22", "status": "1", "location": "Delhi NCR", "disabled": "0"},
    ]
    obs.fetch_health.return_value = {"processors": [], "mempools": [], "sensors": sensors}

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res1 = bridge.run_cycle()
    assert res1.alerts_sent == 3

    sent = {c[0][0]["resource"]: c[0][0] for c in alerta.send_alert.call_args_list}
    p203 = sent["40G-KHORA-POP:sensor:203"]
    assert p203["value"] == "-1.80 dBm (High > -3.00 dBm)"
    assert p203["text"] == "10GE1/0/1 Rx Power (Syrotech GOXS-BI5312-40D) — High Rx Power (-1.80 dBm)"
    assert p203["attributes"]["sensorId"] == "203"
    assert p203["attributes"]["sensorValue"] == "-1.80 dBm"
    assert p203["attributes"]["sensorLimitLow"] == "-24.00 dBm"
    assert p203["attributes"]["sensorLimitHigh"] == "-3.00 dBm"
    assert p203["attributes"]["observiumSensorUrl"] == "https://obs.ssrnservices.in/device/device=21/tab=health/metric=dbm/"

    p448 = sent["40G-SANGAM-VIHAR:sensor:448"]
    assert p448["value"] == "-28.50 dBm (Low < -24.00 dBm)"
    assert p448["text"] == "10GE1/0/48 Rx Power (OEM GOXP-BI3296-20) — Low Rx Power (-28.50 dBm)"

    p126 = sent["10G-NOIDA-SEC-22:sensor:126"]
    assert p126["value"] == "alert"
    assert ": alert" not in p126["text"]

    # Small change (< 0.5 dBm) on sensor 203 should NOT re-send, but >= 0.5 dBm OR replacing 'alert' MUST refresh
    updated_sensors = [dict(s) for s in sensors]
    updated_sensors[0]["current_value"] = "-1.50 dBm"
    updated_sensors[0]["value_num"] = -1.50
    updated_sensors[1]["current_value"] = "-29.20 dBm"
    updated_sensors[1]["value_num"] = -29.20
    updated_sensors[2]["current_value"] = "-35.00 dBm"
    updated_sensors[2]["value_num"] = -35.00
    updated_sensors[2]["breach_direction"] = "Low"
    updated_sensors[2]["limit_low"] = "-30.00 dBm"
    obs.fetch_health.return_value = {"processors": [], "mempools": [], "sensors": updated_sensors}

    res2 = bridge.run_cycle()
    assert res2.alerts_sent == 2
    refreshed = {c[0][0]["resource"]: c[0][0] for c in alerta.send_alert.call_args_list[-2:]}
    assert refreshed["40G-SANGAM-VIHAR:sensor:448"]["value"] == "-29.20 dBm (Low < -24.00 dBm)"
    assert refreshed["10G-NOIDA-SEC-22:sensor:126"]["value"] == "-35.00 dBm (Low < -30.00 dBm)"


def test_lookup_sensor_fallback_when_missing_in_cache() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.return_value = FakeResponse(
        200,
        text="<table><tr class='up'><td></td><td>No sensors</td></tr></table>",
        headers={"Content-Type": "text/html"},
    )
    client = ObserviumClient("https://obs.ssrnservices.in", "admin", "pw", max_retries=0, session=session)
    assert client.lookup_sensor("9999", device_id="21", sensor_class="dbm") is None


def test_parse_ports_html_populates_admin_and_oper_status() -> None:
    html_snippet = """
    <table>
      <tr class="disabled">
        <td></td><td></td>
        <td><a href="device/device=10/" data-eid="10" data-etype="device">10g-devla</a></td>
        <td><a href="device/device=10/tab=port/port=268/" data-eid="268" data-etype="port">10GE1/0/3</a><br /><span class="em">SHUT-LINK</span></td>
        <td>0bps<br />0bps</td><td>0%<br />0%</td><td>0pps<br />0pps</td><td>10Gbps<br />1500</td><td>Ethernet</td>
      </tr>
      <tr class="error">
        <td></td><td></td>
        <td><a href="device/device=10/" data-eid="10" data-etype="device">10g-devla</a></td>
        <td><a href="device/device=10/tab=port/port=269/" data-eid="269" data-etype="port">10GE1/0/4</a><br /><span class="em">TRUNK-BACKUP</span></td>
        <td>0bps<br />0bps</td><td>0%<br />0%</td><td>0pps<br />0pps</td><td>10Gbps<br />1500</td><td>Shutdown</td>
      </tr>
      <tr class="error">
        <td></td><td></td>
        <td><a href="device/device=10/" data-eid="10" data-etype="device">10g-devla</a></td>
        <td><a href="device/device=10/tab=port/port=270/" data-eid="270" data-etype="port">10GE1/0/5</a><br /><span class="em">TEMP-SHUTDOWN-LATER</span></td>
        <td>0bps<br />0bps</td><td>0%<br />0%</td><td>0pps<br />0pps</td><td>10Gbps<br />1500</td><td>Ethernet</td>
      </tr>
      <tr class="ok">
        <td></td><td></td>
        <td><a href="device/device=10/" data-eid="10" data-etype="device">10g-devla</a></td>
        <td><a href="device/device=10/tab=port/port=271/" data-eid="271" data-etype="port">10GE1/0/6</a><br /><span class="em">ACTIVE-UPLINK</span></td>
        <td>10Mbps<br />10Mbps</td><td>1%<br />1%</td><td>1kpps<br />1kpps</td><td>10Gbps<br />1500</td><td>Ethernet</td>
      </tr>
    </table>
    """
    ports = {p["port_id"]: p for p in parse_ports_html(html_snippet)}
    assert (ports["268"]["admin_status"], ports["268"]["oper_status"]) == ("down", "down")
    assert (ports["269"]["admin_status"], ports["269"]["oper_status"]) == ("down", "down")
    # Word 'SHUTDOWN' inside ifAlias must NOT falsely mark an admin-up error port as shut
    assert (ports["270"]["admin_status"], ports["270"]["oper_status"]) == ("up", "down")
    assert (ports["271"]["admin_status"], ports["271"]["oper_status"]) == ("up", "up")


def test_ignore_shutdown_ports_lifecycle_and_auto_close(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, monitor_ports=True, ignore_shutdown_ports=True)
    assert cfg.ignore_shutdown_ports is True
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = [
        {"device_id": "10", "hostname": "10g-devla", "status": "1", "location": "Delhi NCR", "disabled": "0"}
    ]

    # 1) Shut port from the start -> completely ignored (0 alerts)
    obs.fetch_ports.return_value = [
        {
            "port_id": "268",
            "device_id": "10",
            "ifName": "10GE1/0/3",
            "ifAlias": "TRUNK-TO-OM-TOWER",
            "admin_status": "down",
            "oper_status": "down",
        }
    ]
    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    r1 = bridge.run_cycle()
    assert r1.alerts_sent == 0
    assert r1.recoveries_sent == 0

    # 2) Port re-enabled (no shutdown) while still operationally down -> fires port-down alert
    obs.fetch_ports.return_value[0]["admin_status"] = "up"
    obs.fetch_ports.return_value[0]["oper_status"] = "down"
    r2 = bridge.run_cycle()
    assert r2.alerts_sent == 1
    p_down = alerta.send_alert.call_args[0][0]
    assert p_down["severity"] == "critical"
    assert p_down["text"] == "Switch Trunk Port DOWN"

    # 3) Engineer runs 'shutdown' on the port -> auto-closes existing open alert cleanly
    obs.fetch_ports.return_value[0]["admin_status"] = "down"
    obs.fetch_ports.return_value[0]["oper_status"] = "down"
    r3 = bridge.run_cycle()
    assert r3.alerts_sent == 0
    assert r3.recoveries_sent == 1
    p_close = alerta.send_alert.call_args[0][0]
    assert p_close["severity"] == "normal"
    assert p_close["text"] == "Port administratively shut down (ignored)"

    # 4) Port re-enabled cleanly (admin up, oper up) -> stays quiet
    obs.fetch_ports.return_value[0]["admin_status"] = "up"
    obs.fetch_ports.return_value[0]["oper_status"] = "up"
    r4 = bridge.run_cycle()
    assert r4.alerts_sent == 0
    assert r4.recoveries_sent == 0

    # 5) Port goes down then comes up cleanly -> closes alert normally
    obs.fetch_ports.return_value[0]["oper_status"] = "down"
    assert bridge.run_cycle().alerts_sent == 1
    obs.fetch_ports.return_value[0]["oper_status"] = "up"
    r6 = bridge.run_cycle()
    assert r6.recoveries_sent == 1
    assert alerta.send_alert.call_args[0][0]["severity"] == "normal"


def test_linked_sensor_suppressed_on_shutdown_port_and_resumes(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, monitor_ports=True, monitor_health=True, ignore_shutdown_ports=True)
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = [
        {"device_id": "21", "hostname": "40g-khora-pop", "status": "1", "location": "Delhi NCR", "disabled": "0"}
    ]
    obs.fetch_ports.return_value = [
        {
            "port_id": "100",
            "device_id": "21",
            "ifName": "10GE1/0/1",
            "ifAlias": "UPLINK-POP",
            "admin_status": "down",
            "oper_status": "down",
        }
    ]
    obs.fetch_health.return_value = {
        "processors": [],
        "mempools": [],
        "sensors": [
            {
                "sensor_id": "203",
                "device_id": "21",
                "sensor_class": "dbm",
                "descr": "10GE1/0/1 Rx Power (Syrotech GOXS-BI5312-40D)",
                "current_value": "-40.00 dBm",
                "value_raw": "-40.00 dBm",
                "value_num": -40.0,
                "limit_low": "-27.21 dBm",
                "limit_low_num": -27.21,
                "breach_direction": "Low",
                "state": "critical",
            }
        ],
    }

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    # Port shut -> both port alert AND linked sensor alert suppressed
    r1 = bridge.run_cycle()
    assert r1.alerts_sent == 0
    assert r1.recoveries_sent == 0

    # Port re-enabled (no shutdown, still down) -> both port & sensor alert resume
    obs.fetch_ports.return_value[0]["admin_status"] = "up"
    r2 = bridge.run_cycle()
    assert r2.alerts_sent == 2
    events = {c[0][0]["event"] for c in alerta.send_alert.call_args_list}
    assert events == {"10GE1/0/1", "SensorAlert"}

    # Port shut again -> both open alerts auto-close
    obs.fetch_ports.return_value[0]["admin_status"] = "down"
    r3 = bridge.run_cycle()
    assert r3.recoveries_sent == 2
    assert all(c[0][0]["severity"] == "normal" for c in alerta.send_alert.call_args_list[-2:])


def test_alertad_conf_rejects_heartbeat_ok_allows_fail_and_devices(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    import types

    class FakeRejectException(Exception):
        pass

    class FakeRejectPolicy:
        def pre_receive(self, alert: Any, **kwargs: Any) -> Any:
            return alert

    alerta_mod = types.ModuleType("alerta")
    exc_mod = types.ModuleType("alerta.exceptions")
    exc_mod.RejectException = FakeRejectException  # type: ignore[attr-defined]
    plugins_mod = types.ModuleType("alerta.plugins")
    reject_mod = types.ModuleType("alerta.plugins.reject")
    reject_mod.RejectPolicy = FakeRejectPolicy  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "alerta", alerta_mod)
    monkeypatch.setitem(sys.modules, "alerta.exceptions", exc_mod)
    monkeypatch.setitem(sys.modules, "alerta.plugins", plugins_mod)
    monkeypatch.setitem(sys.modules, "alerta.plugins.reject", reject_mod)

    conf_path = Path(__file__).resolve().parent.parent / "config" / "alertad.conf"
    ns: dict[str, Any] = {}
    exec(conf_path.read_text(encoding="utf-8"), ns)
    assert ns["CUSTOMER_VIEWS"] is False
    assert ns["SORT_LIST_BY"] == ["lastReceiveTime"]
    assert ns["ORIGIN_BLACKLIST"] == []

    policy = FakeRejectPolicy()
    hb_ok = types.SimpleNamespace(event="HeartbeatOK", resource="obs-alerta-bridge", service=["Alerta"])
    hb_other = types.SimpleNamespace(event="HeartbeatInfo", resource="obs-alerta-bridge", service=["Alerta"])
    hb_fail = types.SimpleNamespace(event="HeartbeatFail", resource="obs-alerta-bridge", service=["Alerta"])
    dev_alert = types.SimpleNamespace(event="Device status", resource="GHITORNI-DLF", service=["OBS"])

    with pytest.raises(FakeRejectException, match="HeartbeatOK"):
        policy.pre_receive(hb_ok)
    with pytest.raises(FakeRejectException, match="obs-alerta-bridge"):
        policy.pre_receive(hb_other)

    assert policy.pre_receive(hb_fail) is hb_fail
    assert policy.pre_receive(dev_alert) is dev_alert


def test_clean_location_filters_beijing_china_case_insensitive() -> None:
    assert clean_location("Beijing China") == ""
    assert clean_location("beijing china") == ""
    assert clean_location("  BEIJING   CHINA  ") == ""
    assert clean_location("Beijing, China") == ""
    assert clean_location("Beijing") == ""
    assert clean_location("North Delhi") == "North Delhi"
    assert clean_location("South Delhi") == "South Delhi"
    assert clean_location("West Delhi") == "West Delhi"
    assert clean_location("East Delhi") == "East Delhi"
    assert clean_location("Delhi NCR") == "Delhi NCR"
    assert build_tags("Beijing China", ["network"]) == ["network"]


def test_observium_device_cache_ttl_refresh_and_sanitize() -> None:
    now = [100.0]
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = [
        FakeResponse(
            200,
            {
                "status": "ok",
                "devices": {
                    "10": {"hostname": "ashok-vihar", "status": "1", "location": "Beijing China"}
                },
            },
        ),
        FakeResponse(
            200,
            {
                "status": "ok",
                "devices": {
                    "10": {"hostname": "ashok-vihar", "status": "1", "location": "North Delhi"}
                },
            },
        ),
    ]
    client = ObserviumClient(
        "https://obs.ssrnservices.in",
        "admin",
        "secret",
        max_retries=0,
        device_cache_ttl_seconds=300.0,
        session=session,
        monotonic_fn=lambda: now[0],
    )

    assert client.is_device_cache_stale() is True
    assert client.get_device_location(hostname="ASHOK-VIHAR", refresh_if_stale=True) == ""
    assert client.is_device_cache_stale() is False
    assert client.get_device_location(hostname="ASHOK-VIHAR", refresh_if_stale=True) == ""
    assert session.request.call_count == 1

    # Advance past 5-minute TTL -> refreshes from Observium and picks up updated location
    now[0] = 405.0
    assert client.is_device_cache_stale() is True
    assert client.get_device_location(hostname="ASHOK-VIHAR", refresh_if_stale=True) == "North Delhi"
    assert session.request.call_count == 2
    assert client.get_known_locations() == {"North Delhi"}


def test_alerta_client_untags_stale_and_beijing_before_send() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = [
        FakeResponse(
            200,
            {
                "alerts": [
                    {
                        "id": "alert-ashok",
                        "environment": "Production",
                        "resource": "ASHOK-VIHAR",
                        "event": "Device status",
                        "status": "open",
                        "tags": ["network", "South Delhi", "Beijing China", "nsa"],
                        "attributes": {"location": "South Delhi"},
                    }
                ]
            },
        ),
        FakeResponse(200, {"status": "ok"}),
    ]
    session.post.return_value = FakeResponse(201, {"status": "ok", "id": "alert-ashok"})

    client = AlertaClient(
        "http://alerta-obs-api:8080/api",
        "key",
        max_retries=0,
        default_tags=["network"],
        known_locations=["South Delhi", "North Delhi"],
        session=session,
    )
    client.send_alert(
        {
            "environment": "Production",
            "resource": "ASHOK-VIHAR",
            "event": "Device status",
            "severity": "critical",
            "tags": ["network", "North Delhi", "Beijing China"],
            "attributes": {"location": "North Delhi"},
        }
    )

    # Second session.request call must untag stale South Delhi + Beijing China, preserving network + nsa
    assert session.request.call_count == 2
    untag_call = session.request.call_args_list[1]
    assert untag_call.args[0] == "PUT"
    assert untag_call.args[1].endswith("/alert/alert-ashok/untag")
    assert untag_call.kwargs["json"] == {"tags": ["South Delhi", "Beijing China"]}

    # Outbound POST /alert tags must be sanitized (no Beijing China)
    posted = session.post.call_args.kwargs["json"]
    assert posted["tags"] == ["network", "North Delhi"]


def test_alerta_client_clears_stale_location_attr_when_unset() -> None:
    session = MagicMock(spec=requests.Session)
    session.headers = {}
    session.request.side_effect = [
        FakeResponse(
            200,
            {
                "alerts": [
                    {
                        "id": "alert-chhabra",
                        "environment": "Production",
                        "resource": "CHHABRA-SWITCH",
                        "event": "Device status",
                        "status": "open",
                        "tags": ["Beijing China", "West Delhi"],
                        "attributes": {"location": "West Delhi"},
                    }
                ]
            },
        ),
        FakeResponse(200, {"status": "ok"}),
        FakeResponse(200, {"status": "ok"}),
    ]
    session.post.return_value = FakeResponse(201, {"status": "ok", "id": "alert-chhabra"})

    client = AlertaClient(
        "http://alerta-obs-api:8080/api",
        "key",
        max_retries=0,
        session=session,
    )
    client.send_alert(
        {
            "environment": "Production",
            "resource": "CHHABRA-SWITCH",
            "event": "Device status",
            "severity": "critical",
            "tags": [],
            "attributes": {"hostname": "CHHABRA-SWITCH"},
        }
    )

    assert session.request.call_count == 3
    assert session.request.call_args_list[1].args[1].endswith("/alert/alert-chhabra/untag")
    assert session.request.call_args_list[1].kwargs["json"] == {"tags": ["Beijing China", "West Delhi"]}
    assert session.request.call_args_list[2].args[1].endswith("/alert/alert-chhabra/attributes")
    assert session.request.call_args_list[2].kwargs["json"] == {"attributes": {"location": None}}


def test_bridge_startup_and_periodic_location_cleanup(tmp_path: Path) -> None:
    cfg = _make_config(
        tmp_path,
        alerta_default_tags=["network"],
        enable_location_cleanup=True,
        location_cleanup_interval_seconds=300,
    )
    obs, alerta = _make_mock_clients()
    obs.fetch_devices.return_value = [
        {"device_id": "1", "hostname": "ASHOK-VIHAR", "status": "1", "location": "North Delhi", "disabled": "0"},
        {"device_id": "2", "hostname": "CHATARPUR-PAHADI", "status": "1", "location": "South Delhi", "disabled": "0"},
        {"device_id": "3", "hostname": "CHHABRA-SWITCH", "status": "1", "location": "Beijing China", "disabled": "0"},
    ]
    alerta.find_alerts.return_value = [
        {
            "id": "a1",
            "origin": "ASHOK-VIHAR",
            "resource": "ASHOK-VIHAR",
            "tags": ["network", "North Delhi", "Beijing China", "nsa"],
            "attributes": {"deviceId": "1", "location": "North Delhi"},
        },
        {
            "id": "a2",
            "origin": "CHATARPUR-PAHADI",
            "resource": "CHATARPUR-PAHADI",
            "tags": ["Beijing China"],
            "attributes": {"deviceId": "2", "location": "Beijing China"},
        },
        {
            "id": "a3",
            "origin": "CHHABRA-SWITCH",
            "resource": "CHHABRA-SWITCH",
            "tags": ["West Delhi", "Beijing China"],
            "attributes": {"deviceId": "3", "location": "West Delhi"},
        },
        {
            "id": "a4",
            "origin": "OTHER-DEVICE",
            "resource": "OTHER-DEVICE",
            "tags": ["Beijing China", "custom-tag"],
            "attributes": {},
        },
    ]

    bridge = ObserviumAlertaBridge(cfg, obs, alerta, StateStore(cfg.state_file))
    res1 = bridge.run_cycle()
    assert res1.success is True
    assert res1.locations_cleaned == 4

    alerta.untag_alert.assert_any_call("a1", ["Beijing China"])
    alerta.untag_alert.assert_any_call("a2", ["Beijing China"])
    alerta.tag_alert.assert_any_call("a2", ["South Delhi"])
    alerta.update_alert_attributes.assert_any_call("a2", {"location": "South Delhi"})
    alerta.untag_alert.assert_any_call("a3", ["West Delhi", "Beijing China"])
    alerta.update_alert_attributes.assert_any_call("a3", {"location": None})
    alerta.untag_alert.assert_any_call("a4", ["Beijing China"])

    # Second cycle immediately after startup should skip periodic cleanup until interval expires
    alerta.find_alerts.reset_mock()
    res2 = bridge.run_cycle()
    assert res2.locations_cleaned == 0
    assert alerta.find_alerts.call_count == 0




