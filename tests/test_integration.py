"""Verhalten in einem echten Home Assistant (Registries, Geräte, Freigaben)."""
from __future__ import annotations

from conftest import DOMAIN, KID_PHONE, PHONE, PLUG
from homeassistant.components.homeassistant.exposed_entities import (
    async_expose_entity,
    async_should_expose,
)
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.setup import async_setup_component
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry


def eid(hass, entry, domain, suffix):
    return er.async_get(hass).async_get_entity_id(domain, DOMAIN, f"{entry.entry_id}_{suffix}")


@pytest.mark.parametrize("state", ["bis_0.39", "von_0.40.0_geloescht"])
async def test_trackers_survive_update(hass, caplog, make_entry, setup, state):
    """0.40.0 hat die Tracker gelöscht – IDs und Gerät müssen ein Update überstehen."""
    entry = make_entry()
    dev, ent = dr.async_get(hass), er.async_get(hass)
    ids = {}
    for sub, mac, name in (("SUBA", PHONE, "a_alt"), ("SUBK", KID_PHONE, "k_alt"),
                           ("SUBA", "aa:bb:cc:00:00:99", "weg")):
        device = dev.async_get_or_create(
            config_entry_id=entry.entry_id, config_subentry_id=sub,
            connections={("mac", mac)}, name="Pixel")
        ids[mac] = ent.async_get_or_create(
            "device_tracker", DOMAIN, f"{entry.entry_id}_person_{sub}_{mac}", config_entry=entry,
            config_subentry_id=sub, device_id=device.id, suggested_object_id=name).entity_id
    if state != "bis_0.39":
        for e in ids.values():
            ent.async_remove(e)
    await setup(entry)
    for _ in range(2):     # auch nach dem Neuladen
        for mac in (PHONE, KID_PHONE):
            reg = ent.async_get(ids[mac])
            assert reg is not None
            assert reg.config_subentry_id == {PHONE: "SUBA", KID_PHONE: "SUBK"}[mac]
            assert dev.async_get(reg.device_id).config_subentry_id == reg.config_subentry_id
            siblings = {e.domain for e in er.async_entries_for_device(ent, reg.device_id)}
            assert siblings == {"device_tracker", "select", "switch"}
        assert hass.states.get(ids[PHONE]).state == "home"
        assert ent.async_get(ids["aa:bb:cc:00:00:99"]) is None
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
    assert "different config subentry" not in caplog.text


async def test_foreign_device_untouched(hass, make_entry, setup):
    other = MockConfigEntry(domain="shelly")
    other.add_to_hass(hass)
    dev = dr.async_get(hass)
    plug = dev.async_get_or_create(config_entry_id=other.entry_id, connections={("mac", PLUG)},
                                   identifiers={("shelly", "1")}, name="Shelly")
    await setup(make_entry())
    assert dev.async_get(plug.id).name == "Shelly"


async def test_switches_not_exposed(hass, make_entry, setup):
    """Frühere Freigaben einmalig zurücknehmen, bewusste danach behalten."""
    assert await async_setup_component(hass, "homeassistant", {})
    entry = make_entry(minor_version=1)
    old = er.async_get(hass).async_get_or_create(
        "switch", DOMAIN, f"{entry.entry_id}_block_{PHONE}", config_entry=entry).entity_id
    async_expose_entity(hass, "conversation", old, True)
    await setup(entry)
    assert entry.minor_version == 2
    switches = [e.entity_id for e in er.async_entries_for_config_entry(
        er.async_get(hass), entry.entry_id) if e.domain == "switch"]
    assert old in switches and eid(hass, entry, "switch", "block_" + PLUG) in switches
    assert any("kind_k_internet" in s for s in switches)
    assert not [s for s in switches if async_should_expose(hass, "conversation", s)]
    async_expose_entity(hass, "conversation", old, True)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert async_should_expose(hass, "conversation", old)


async def test_quality_and_clients(hass, controller, make_entry, setup):
    entry = make_entry(client_details=True)
    await setup(entry)

    def value(domain, suffix):
        e = eid(hass, entry, domain, suffix)
        return hass.states.get(e).state if e else None

    from conftest import AP, GW

    assert value("sensor", f"{AP}_radio_ng_cu_total") == "34.0"
    assert value("sensor", f"{AP}_radio_ng_tx_retries_pct") == "28.4"
    assert value("sensor", f"{AP}_mesh_signal") == "-72.0"
    assert value("sensor", f"{AP}_satisfaction") == "96.0"
    assert float(value("sensor", f"{GW}_poe_total")) == pytest.approx(14.35, abs=0.1)
    assert value("sensor", f"{GW}_poe_power_1") == "10.4"
    assert value("sensor", f"{GW}_poe_power_2") is None       # liefert keinen Strom
    assert value("binary_sensor", f"client_online_{PHONE}") == "on"
    assert value("binary_sensor", f"client_online_{PLUG}") == "off"
    assert value("sensor", f"client_uplink_{PHONE}") == "AP Flur"
    assert value("sensor", f"client_signal_{PHONE}") == "-60.0"
    # kleine Schwankung nicht melden, große schon
    for signal, shown in ((-61, "-60.0"), (-66, "-66.0")):
        controller.data["stat/sta"][0]["signal"] = signal
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert value("sensor", f"client_signal_{PHONE}") == shown


async def test_client_details_off_by_default(hass, make_entry, setup):
    entry = make_entry()
    await setup(entry)
    assert eid(hass, entry, "binary_sensor", f"client_online_{PHONE}") is None


async def test_tunnel_sensor(hass, controller, make_entry, setup):
    import time

    now = int(time.time() * 1000)
    controller.data["v2/traffic-flows"] = {"data": [
        {"flow_start_time": now - i * 1000, "flow_end_time": now, "out": {"network_id": "t1"},
         "destination": {"ip": f"10.9.0.{i % 2}", "port": 1812},
         "traffic_data": {"packets_tx": 2, "packets_rx": 0}} for i in range(5)]}
    entry = make_entry()
    await setup(entry)
    assert hass.states.get(eid(hass, entry, "binary_sensor", "vpn_replies_t1")).state == "off"


GROUP = {"name": "Strom", "keywords": ["Steckdose"], "devices": [], "rest": False}


async def _add_group(hass, entry, **data):
    result = await hass.config_entries.subentries.async_init(
        (entry.entry_id, "group"), context={"source": "user"})
    result = await hass.config_entries.subentries.async_configure(
        result["flow_id"], {**GROUP, **data})
    await hass.async_block_till_done()
    return result


async def test_group_lifecycle(hass, make_entry, setup):
    """Gruppe anlegen, ändern, löschen – Entity-IDs und eigene Namen bleiben erhalten."""
    entry = make_entry(client_details=True)
    await setup(entry)
    ent, dev = er.async_get(hass), dr.async_get(hass)
    select = eid(hass, entry, "select", f"client_net_{PLUG}")
    renamed = ent.async_update_entity(select, new_entity_id="select.mein_name", name="Mein Name")
    await hass.async_block_till_done()
    removed = []
    hass.bus.async_listen(er.EVENT_ENTITY_REGISTRY_UPDATED, lambda e: removed.append(
        e.data["entity_id"]) if e.data["action"] == "remove" else None)

    def where(mac=PLUG):
        reg = ent.async_get(eid(hass, entry, "select", f"client_net_{mac}"))
        assert dev.async_get(reg.device_id).config_subentry_id == reg.config_subentry_id
        for e in er.async_entries_for_device(ent, reg.device_id):
            assert e.config_subentry_id == reg.config_subentry_id
            assert hass.states.get(e.entity_id).state != "unavailable"
        return reg.config_subentry_id

    assert where() is None
    assert (await _add_group(hass, entry, keywords=[]))["errors"] == {"base": "group_empty"}
    assert (await _add_group(hass, entry))["type"] == "create_entry"
    sid = next(s.subentry_id for s in entry.subentries.values() if s.subentry_type == "group")
    assert where() == sid
    assert (await _add_group(hass, entry))["errors"] == {"name": "group_exists"}
    # Person geht vor, auch bei ausdrücklicher Auswahl
    flow = await entry.start_subentry_reconfigure_flow(hass, sid)
    await hass.config_entries.subentries.async_configure(
        flow["flow_id"], {**GROUP, "keywords": ["gibtsnicht"], "devices": [PHONE]})
    await hass.async_block_till_done()
    assert where() is None
    assert where(PHONE) == "SUBA"
    await _add_group(hass, entry, name="Rest", keywords=[], rest=True)
    rest = next(s.subentry_id for s in entry.subentries.values() if s.title == "Rest")
    assert where() == rest
    assert removed == []
    hass.config_entries.async_remove_subentry(entry, rest)
    await hass.async_block_till_done()
    assert where() is None
    assert ent.async_get(renamed.entity_id).name == "Mein Name"


async def test_group_new_client_while_running(hass, controller, make_entry, setup):
    entry = make_entry()
    await setup(entry)
    await _add_group(hass, entry)
    new = "aa:bb:cc:00:00:04"
    controller.data["rest/user"].append(
        {"_id": "9", "mac": new, "name": "Steckdose Neu", "last_seen": 9e9})
    entry.runtime_data._force_config = True
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    reg = er.async_get(hass).async_get(eid(hass, entry, "select", f"client_net_{new}"))
    assert entry.subentries[reg.config_subentry_id].title == "Strom"


async def test_no_client_device_for_unifi_hardware(hass, controller, make_entry, setup):
    from conftest import AP

    controller.data["rest/user"].append(
        {"_id": "8", "mac": AP, "name": "AP Flur", "last_seen": 9e9})
    entry = make_entry()
    dev, ent = dr.async_get(hass), er.async_get(hass)
    old = dev.async_get_or_create(config_entry_id=entry.entry_id, name="AP Flur",
                                  identifiers={(DOMAIN, f"{entry.entry_id}_client_{AP}")},
                                  connections={("mac", AP)})
    ent.async_get_or_create("select", DOMAIN, f"{entry.entry_id}_client_net_{AP}",
                            config_entry=entry, device_id=old.id)
    await setup(entry)
    assert dev.async_get(old.id) is None
    assert eid(hass, entry, "select", f"client_net_{AP}") is None
    assert [d for d in dr.async_entries_for_config_entry(dev, entry.entry_id)
            if (DOMAIN, f"{entry.entry_id}_{AP}") in d.identifiers]


@pytest.mark.parametrize(("name", "words", "pos"), [
    ("Steckdose Küche Roborock", ["Roborock"], 16), ("Steckdosenleiste", ["steckdose"], 0),
    ("Ruhr", ["Uhr"], None), ("Xbox", [" ", ""], None)])
def test_keyword_position(name, words, pos):
    from custom_components.unifi_controller.groups import keyword_position

    assert keyword_position(name, words) == pos


async def test_hardware_group(hass, make_entry, setup):
    """Controller und UniFi-Geräte mit allen Entitäten in eine Gruppe und wieder heraus."""
    entry = make_entry(client_details=True)
    await setup(entry)
    ent, dev = er.async_get(hass), dr.async_get(hass)

    def entities():
        return {e.unique_id: e.entity_id
                for e in er.async_entries_for_config_entry(ent, entry.entry_id)}

    def subs(client: bool):
        """Untereinträge der UniFi-Geräte bzw. der Steckdose (Client)."""
        out = set()
        for d in dr.async_entries_for_config_entry(dev, entry.entry_id):
            ident = next(iter(d.identifiers))[1]
            if (PLUG in ident) if client else not any(
                    x in ident for x in ("_client_", "_kid_", "_person_")):
                out.add(d.config_subentry_id)
                out |= {e.config_subentry_id for e in er.async_entries_for_device(
                    ent, d.id, include_disabled_entities=True)}
        return out

    before = entities()
    states = {s.entity_id for s in hass.states.async_all() if s.state == "unavailable"}
    assert subs(False) == {None}
    await _add_group(hass, entry, name="UniFi", keywords=[], hardware=True)
    sid = next(s.subentry_id for s in entry.subentries.values() if s.title == "UniFi")
    assert subs(False) == {sid}
    assert subs(True) == {None}
    assert entities() == before
    assert {s.entity_id for s in hass.states.async_all() if s.state == "unavailable"} == states
    result = await _add_group(hass, entry, name="Zwei", keywords=[], hardware=True)
    assert result["errors"] == {"hardware": "hardware_exists"}
    hass.config_entries.async_remove_subentry(entry, sid)
    await hass.async_block_till_done()
    assert subs(False) == {None}
    assert entities() == before
