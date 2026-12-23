"""Gemeinsame Testhilfen: simulierter Controller statt echter HTTP-Abrufe."""
from __future__ import annotations

from pathlib import Path
import time
from unittest.mock import patch

import custom_components
import pytest

_ROOT = str(Path(__file__).parent.parent / "custom_components")
if _ROOT not in list(custom_components.__path__):
    custom_components.__path__.append(_ROOT)

DOMAIN = "unifi_controller"
PHONE, KID_PHONE, PLUG = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03"
AP, GW = "aa:bb:cc:00:01:01", "aa:bb:cc:00:01:02"


@pytest.fixture(autouse=True)
def _custom(enable_custom_integrations):
    yield


# Bluetooth wird hier nicht gebraucht; die Mocks passen nicht zu jeder habluetooth-Version
@pytest.fixture(name="mock_bluetooth_adapters")
def _no_bluetooth_adapters():
    yield


@pytest.fixture(name="mock_bleak_scanner_start")
def _no_bleak():
    yield


class FakeController:
    """Antworten je API-Pfad; ``data`` darf im Test verändert werden."""

    def __init__(self) -> None:
        now = time.time()
        self.data: dict = {
            "stat/sysinfo": [{"version": "11.2.51"}],
            "rest/user": [
                {"_id": str(i), "mac": m, "name": n, "last_seen": now}
                for i, (m, n) in enumerate(
                    [(PHONE, "Handy A"), (KID_PHONE, "Handy K"), (PLUG, "Steckdose X")])],
            "rest/networkconf": [
                {"_id": "n1", "name": "Kinder", "purpose": "corporate", "enabled": True,
                 "ip_subnet": "10.0.0.1/24"},
                {"_id": "t1", "name": "Firma", "purpose": "site-vpn", "enabled": True}],
            "stat/sta": [{"mac": PHONE, "last_seen": now, "ip": "10.0.0.5", "ap_mac": AP,
                          "signal": -60, "radio": "na", "essid": "Test"}],
            "stat/device": [
                {"_id": "ap", "mac": AP, "name": "AP Flur", "type": "uap", "state": 1,
                 "satisfaction": 96,
                 "uplink": {"type": "wireless", "signal": -72, "uplink_device_name": "AP Wohnen"},
                 "radio_table_stats": [{"radio": "ng", "channel": 11, "cu_total": 34,
                                        "cu_self_rx": 20, "cu_self_tx": 13,
                                        "tx_retries_pct": 28.4, "num_sta": 2}]},
                {"_id": "gw", "mac": GW, "name": "gw", "type": "udm", "state": 1,
                 "total_used_power": 14.35, "total_max_power": 180, "port_table": [
                     {"port_idx": 1, "port_poe": True, "poe_power": "10.41", "up": True},
                     {"port_idx": 2, "port_poe": True, "poe_power": "0.00", "up": True}]}],
        }

    async def request(self, _client, method, path, payload=None):
        found = self.data.get(path.split("?")[0], [])
        return found(path, payload) if callable(found) else found


@pytest.fixture
def controller():
    fake = FakeController()

    async def _request(self, method, path, payload=None, url=None):
        return await fake.request(self, method, path, payload)

    with patch(f"custom_components.{DOMAIN}.api.UniFiClient._request_once", _request), \
            patch(f"custom_components.{DOMAIN}.api.UniFiClient.site_id", return_value="s"), \
            patch(f"custom_components.{DOMAIN}.certificate.read_served", side_effect=OSError("aus")):
        yield fake


@pytest.fixture
def make_entry(hass):
    from homeassistant.config_entries import ConfigSubentryData
    from pytest_homeassistant_custom_component.common import MockConfigEntry

    def _make(minor_version: int = 2, **options):
        entry = MockConfigEntry(
            domain=DOMAIN, version=1, minor_version=minor_version,
            data={"host": "192.0.2.1", "site": "default", "verify_ssl": False, "api_key": "k"},
            options={"client_switches": True, "logs_enabled": False, **options},
            subentries_data=[
                ConfigSubentryData(data={"name": "A", "devices": [PHONE]}, title="A",
                                   subentry_type="person", unique_id=None, subentry_id="SUBA"),
                ConfigSubentryData(data={"name": "K", "network_id": "n1", "devices": [KID_PHONE]},
                                   title="K", subentry_type="kid", unique_id="n1",
                                   subentry_id="SUBK")])
        entry.add_to_hass(hass)
        return entry

    return _make


@pytest.fixture
async def setup(hass, controller):
    entries = []

    async def _setup(entry):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        entries.append(entry)

    yield _setup
    for entry in entries:
        await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
