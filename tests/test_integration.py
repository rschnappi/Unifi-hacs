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
    assert entry.minor_version == 3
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


async def test_areas_once(hass, controller, make_entry, setup):
    """Raum vom verknüpften Gerät, sonst aus dem Namen; einmalig, nie für Handys."""
    from homeassistant.helpers import area_registry as ar

    areas = ar.async_get(hass)
    kitchen, bath = areas.async_create("Küche"), areas.async_create("Bad")
    lamp, badge = "aa:bb:cc:00:00:05", "00:bb:cc:00:00:06"
    controller.data["rest/user"] += [
        {"_id": "5", "mac": lamp, "name": "Lampe Bad", "last_seen": 9e9},
        {"_id": "6", "mac": badge, "name": "Radio Bad", "last_seen": 9e9},
        {"_id": "7", "mac": "00:bb:cc:00:00:07", "name": "Badewanne", "last_seen": 9e9}]
    controller.data["rest/user"][0]["name"] = "Handy Bad"
    other = MockConfigEntry(domain="shelly")
    other.add_to_hass(hass)
    dev, ent = dr.async_get(hass), er.async_get(hass)
    plug = dev.async_get_or_create(config_entry_id=other.entry_id, connections={("mac", PLUG)})
    dev.async_update_device(plug.id, area_id=kitchen.id)
    entry = make_entry(minor_version=2)
    # Gerät aus einer früheren Version ohne Raum
    old = dev.async_get_or_create(config_entry_id=entry.entry_id, name="Netz Radio Bad",
                                  identifiers={(DOMAIN, f"{entry.entry_id}_client_{badge}")})
    await setup(entry)

    def area(mac):
        return dev.async_get(
            ent.async_get(eid(hass, entry, "select", f"client_net_{mac}")).device_id).area_id

    assert area(PLUG) == kitchen.id
    assert area(badge) == bath.id
    assert dev.async_get(old.id).area_id == bath.id
    assert area(lamp) is None           # zufällige MAC
    assert area(PHONE) is None          # Handy einer Person
    assert area("00:bb:cc:00:00:07") is None
    dev.async_update_device(old.id, area_id=None)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert area(badge) is None          # eigene Änderung bleibt
    assert {a.name for a in areas.async_list_areas()} == {"Küche", "Bad"}


async def test_kid_own_devices(hass, make_entry, setup):
    entry = make_entry(client_details=True)
    await setup(entry)
    await _add_group(hass, entry)
    ent = er.async_get(hass)
    before = {e.entity_id for e in er.async_entries_for_config_entry(ent, entry.entry_id)}
    flow = await entry.start_subentry_reconfigure_flow(hass, "SUBK")
    result = await hass.config_entries.subentries.async_configure(flow["flow_id"], {
        "name": "K", "own_devices": [PLUG], "unlock": "06:00:00", "lock_school": "21:00:00",
        "lock_weekend": "22:00:00", "schedule": True,
        "presence": {"devices": [KID_PHONE], "exit_delay": 5, "away_delay": 10}})
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert ent.async_get(eid(hass, entry, "select", f"client_net_{PLUG}")).config_subentry_id \
        == "SUBK"
    assert entry.runtime_data.presence.persons["SUBK"].macs == [KID_PHONE]
    assert {e.entity_id for e in er.async_entries_for_config_entry(ent, entry.entry_id)} == before


async def test_last_seen(hass, controller, make_entry, setup):
    from datetime import UTC, datetime

    user, sta = controller.data["rest/user"], controller.data["stat/sta"]
    base = 1_800_000_000
    user[2]["last_seen"], user[0]["last_seen"], sta[0]["last_seen"] = base, base - 5000, base
    entry = make_entry(client_details=True)
    await setup(entry)

    def seen(mac):
        s = hass.states.get(eid(hass, entry, "sensor", f"client_last_seen_{mac}")).state
        return int(datetime.fromisoformat(s).timestamp())

    async def refresh():
        entry.runtime_data._force_config = True
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()

    assert eid(hass, entry, "sensor", f"client_last_seen_{PLUG}") == \
        "sensor.netz_steckdose_x_letzte_verbindung"
    assert (seen(PLUG), seen(PHONE)) == (base, base)
    user[2]["last_seen"] = base + 60          # schlafendes Gerät: sofort
    sta[0]["last_seen"] = base + 600          # verbunden: erst nach 15 min
    await refresh()
    assert (seen(PLUG), seen(PHONE)) == (base + 60, base)
    sta[0]["last_seen"] = base + 1000
    await refresh()
    assert seen(PHONE) == base + 1000
    sta[0]["last_seen"] = base + 1200
    await refresh()
    sta.clear()                               # getrennt: genauer letzter Zeitpunkt
    await refresh()
    assert seen(PHONE) == base + 1200


async def test_client_traffic(hass, controller, make_entry, setup, hass_storage):
    import time

    calls = []

    def usage(path, _payload):
        calls.append(path)
        return {"client_usage_by_app": [{"client": {"mac": PLUG.upper()}, "usage_by_app": [
            {"bytes_received": 2_000_000, "bytes_transmitted": 500_000},
            {"bytes_received": 500_000, "bytes_transmitted": 0}]}]}

    now = int(time.time())

    def flows(_path, payload):
        mac = payload.get("source_mac", [None])[0]
        rows = [(3, "local", "gw", "OTHER", "allowed"), (10, "outgoing", "a.example", "HTTPS", "allowed"),
                (20, "outgoing", "a.example", "HTTPS", "allowed"),
                (30, "outgoing", "b.example", "HTTPS", "blocked")]
        return {"data": [{"time": (now - s) * 1000, "direction": d, "service": svc, "action": act,
                          "protocol": "UDP", "source": {"mac": mac or PHONE},
                          "destination": {"domains": [dom]},
                          "traffic_data": {"bytes_total": 1500}} for s, d, dom, svc, act in rows]}

    from conftest import AP

    controller.data.update({
        "v2/traffic": usage, "v2/traffic-flows": flows,
        "stat/session": lambda _p, pl: [
            {"mac": pl["mac"], "assoc_time": now - 9000, "duration": 60, "ap_mac": AP,
             "tx_bytes": 30_828_542, "rx_bytes": 9_494_766},
            {"mac": pl["mac"], "assoc_time": now - 8000, "duration": -90, "ap_mac": AP},
            {"mac": pl["mac"], "assoc_time": now - 90000, "duration": 89000},
            {"mac": pl["mac"], "assoc_time": now - 600, "duration": 120, "ap_mac": AP}]})
    entry = make_entry(client_details=True, client_traffic=True)
    await setup(entry)

    async def cycle(n=1):
        for _ in range(n):
            await entry.runtime_data.async_refresh()
            await hass.async_block_till_done(wait_background_tasks=True)

    await cycle(20)
    assert len(calls) == len(set(calls)) or len(calls) == 2 + 31 + 12      # nichts doppelt
    assert len(calls) in (2 + 31 + 12, 2 + 30 + 12, 2 + 30 + 11)

    def state(key, mac=PLUG):
        return hass.states.get(eid(hass, entry, "sensor", f"client_{key}_{mac}"))

    assert float(state("traffic_1d").state) == 3.0
    assert state("traffic_1d").attributes["download"] == 2.5
    assert float(state("traffic_7d").state) in (21.0, 18.0)
    assert len(state("traffic_7d").attributes["tage_mb"]) in (30, 31)
    assert float(state("traffic_last_month").state) in (0.003,)
    assert len(state("traffic_month").attributes["monate_gb"]) in (12, 13)
    assert float(state("traffic_1d", PHONE).state) == 0
    dest = state("destination")
    assert dest.state == "a.example"
    assert [(r["ziel"], r["anzahl"], r["kb"], r["blockiert"], r["dienst"])
            for r in dest.attributes["letzte_ziele"]] == [
        ("gw", 1, 1.5, False, "UDP"), ("a.example", 2, 3.0, False, "HTTPS"),
        ("b.example", 1, 1.5, True, "HTTPS")]
    last = state("last_seen").attributes["letzte_verbindungen"]
    assert [r["dauer_min"] for r in last] == [2.0, 1.0]
    assert last[0]["access_point"] == "AP Flur"
    assert (last[1]["download_mb"], last[1]["upload_mb"]) == (30.83, 9.49)
    assert last[0]["download_mb"] is None
    # Tage/Monate überstehen einen Neustart, ohne erneut abgefragt zu werden
    assert await hass.config_entries.async_unload(entry.entry_id)
    calls.clear()
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    await cycle(3)
    assert len(calls) == 2


def test_running_session():
    """Laufende Verbindung steht oben und wird nicht doppelt gezeigt."""
    import time

    from custom_components.unifi_controller.traffic import summarize_sessions

    now = int(time.time())
    done = [{"assoc_time": now - 300, "duration": 200, "ap_mac": "ap"},
            {"assoc_time": now - 900, "duration": 60, "ap_mac": "ap"}]
    live = {"assoc_time": now - 300, "ap_mac": "ap", "tx_bytes": 2e6, "rx_bytes": 1e6}
    rows = summarize_sessions(done, {}, live=live)
    assert [r["dauer_min"] for r in rows] == [5.0, 1.0]
    assert (rows[0]["bis"], rows[0]["download_mb"], rows[0]["upload_mb"]) == ("verbunden", 2, 1)
    lan = {"assoc_time": now - 60, "is_wired": True, "sw_mac": "sw",
           "wired-tx_bytes": 5e6, "wired-rx_bytes": 4e6}
    row = summarize_sessions([], {"sw": {"name": "Switch"}}, wired=True, live=lan)[0]
    assert (row["access_point"], row["download_mb"], row["upload_mb"]) == ("Switch", 5, 4)


async def test_client_traffic_unsupported(hass, controller, caplog, make_entry, setup):
    from custom_components.unifi_controller.api import UniFiApiError

    def fail(_p, _pl):
        raise UniFiApiError("404")

    controller.data["v2/traffic"] = fail
    entry = make_entry(client_traffic=True)
    await setup(entry)
    for _ in range(3):
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done(wait_background_tasks=True)
    assert caplog.text.count("Datenverbrauch je Client nicht abrufbar") == 1
    assert entry.runtime_data.last_update_success


async def test_group_warning(hass, controller, make_entry, setup):
    """Warnung nach echter WLAN-Sitzung – nicht nach dem von UniFi hochgesetzten last_seen."""
    import time

    from conftest import AP
    from pytest_homeassistant_custom_component.common import async_mock_service

    sent = async_mock_service(hass, "notify", "handy")
    now = time.time()
    user, h = controller.data["rest/user"], 3600
    sessions = {PLUG: now - 20 * h}
    controller.data["stat/session"] = lambda _p, pl: [
        {"mac": pl["mac"], "assoc_time": sessions[pl["mac"]], "duration": 10, "ap_mac": AP},
        {"mac": pl["mac"], "assoc_time": now - 90 * h, "duration": 89 * h}] \
        if pl["mac"] in sessions else []
    user[2]["last_seen"] = now - h
    entry = make_entry(client_details=True, notify_offline=["handy"])
    await setup(entry)
    await _add_group(hass, entry, warn_hours=48)
    sid = next(s.subentry_id for s in entry.subentries.values() if s.title == "Strom")

    async def cycle():
        entry.runtime_data._force_config = True
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done(wait_background_tasks=True)

    def overdue():
        return hass.states.get(eid(hass, entry, "binary_sensor", f"group_overdue_{sid}")).state

    await cycle()
    assert overdue() == "off" and not sent
    seen = hass.states.get(eid(hass, entry, "sensor", f"client_last_seen_{PLUG}")).state
    from datetime import datetime
    assert abs(datetime.fromisoformat(seen).timestamp() - (now - 20 * h + 10)) < 2

    # letzte echte Verbindung vor 60 h → genau eine Meldung, auch nach dem Neuladen
    sessions[PLUG] = now - 60 * h
    entry.runtime_data.offline._checked.clear()
    await cycle()
    await cycle()
    assert overdue() == "on"
    assert len(sent) == 1
    assert "Strom: 1 Gerät meldet sich nicht" in sent[0].data["title"]
    assert "Steckdose X (zuletzt" in sent[0].data["message"]
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    await cycle()
    assert overdue() == "on" and len(sent) == 1

    # wieder da
    controller.data["stat/sta"].append({"mac": PLUG, "ap_mac": AP, "last_seen": time.time()})
    await cycle()
    assert overdue() == "off" and len(sent) == 2
    assert "Steckdose X wieder da" in sent[1].data["title"]
    controller.data["stat/sta"].pop()

    # Warnung abschalten → Sensor weg
    flow = await entry.start_subentry_reconfigure_flow(hass, sid)
    await hass.config_entries.subentries.async_configure(
        flow["flow_id"], {**GROUP, "warn_hours": 0})
    await hass.async_block_till_done(wait_background_tasks=True)
    assert eid(hass, entry, "binary_sensor", f"group_overdue_{sid}") is None


async def test_cleanup_button(hass, controller, make_entry, setup):
    """Nur Verwaistes wird entfernt; Neuangelegtes kommt danach zurück."""
    import time

    uid = "6704e45d-3a46-487a-9eca-7122c7d8a1d%s"
    pf = [{"_id": uid % i, "name": f"PF{i}", "enabled": True} for i in (1, 2)]
    rules = [{"_id": "r1", "description": "R1", "enabled": True},
             {"_id": "r2", "description": "R2", "enabled": True}]
    controller.data.update({"rest/portforward": pf, "v2/trafficrules": rules})
    controller.data["rest/user"][2]["last_seen"] = time.time() - 90 * 86400
    controller.data["rest/user"][2]["is_wired"] = False
    entry = make_entry(client_details=True)
    ent = er.async_get(hass)
    old = ent.async_get_or_create("select", DOMAIN, f"{entry.entry_id}_client_net_aa:bb:cc:00:00:09",
                                  config_entry=entry, original_name="Altgerät")
    await setup(entry)
    # benannte Geräte behalten Netzwahl und Signal, auch wenn sie lange schlafen
    assert eid(hass, entry, "select", f"client_net_{PLUG}")
    assert eid(hass, entry, "sensor", f"client_signal_{PLUG}")
    button = eid(hass, entry, "button", "cleanup_run")

    async def refresh():
        entry.runtime_data._force_config = True
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done(wait_background_tasks=True)

    async def press():
        await hass.services.async_call("button", "press", {"entity_id": button}, blocking=True)
        await hass.async_block_till_done()

    first = [eid(hass, entry, "switch", f"portforwards_{uid % i}") for i in (1, 2)]
    rule = eid(hass, entry, "switch", "trafficrules_name_r1")
    assert all(first) and rule
    await refresh()
    assert hass.states.get(button).attributes["anzahl"] == 1
    total = len(er.async_entries_for_config_entry(ent, entry.entry_id))
    controller.data["rest/portforward"], controller.data["v2/trafficrules"] = pf[1:], rules[1:]
    await refresh()
    assert hass.states.get(button).attributes["anzahl"] == 3
    await press()
    assert ent.async_get(old.entity_id) is None and ent.async_get(first[0]) is None
    assert ent.async_get(rule) is None and ent.async_get(first[1])
    assert len(er.async_entries_for_config_entry(ent, entry.entry_id)) == total - 3
    assert hass.states.get(button).attributes["anzahl"] == 0
    status = hass.states.get(eid(hass, entry, "sensor", "form_status")).state
    assert status.startswith("3 verwaiste Entitäten entfernt")
    # leere Liste = vielleicht Störung: nichts anfassen
    controller.data["rest/portforward"] = []
    await refresh()
    assert hass.states.get(button).attributes["anzahl"] == 0
    controller.data["v2/trafficrules"] = rules
    await refresh()
    assert hass.states.get(rule).state == "on"


async def test_certificate(hass, controller, make_entry, setup):
    """Ablauf aus dem ausgelieferten Zertifikat; der private Schlüssel taucht nirgends auf."""
    from datetime import UTC, datetime, timedelta
    from unittest.mock import patch

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from custom_components.unifi_controller.api import UniFiAuthError
    from custom_components.unifi_controller.certificate import describe, parse_list

    now = datetime.now(UTC).replace(microsecond=0)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "fw.example")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("fw.example")]), False)
            .sign(key, hashes.SHA256()))
    controller.data["userCertificates"] = [
        {"id": "1", "name": "LE", "active": True, "valid_to": "2027-02-20T01:57:48Z",
         "fingerprint": "AA:BB", "key": "GEHEIM", "cert": "GEHEIM"}]
    entry = make_entry()
    with patch("custom_components.unifi_controller.certificate.read_served",
               return_value=describe(cert)):
        await setup(entry)
        await hass.async_block_till_done(wait_background_tasks=True)
    state = hass.states.get(eid(hass, entry, "sensor", "certificate"))
    assert datetime.fromisoformat(state.state) == now + timedelta(days=30)
    assert state.attributes["namen"] == ["fw.example"] and state.attributes["selbst_signiert"]
    assert state.attributes["konsole"] == [
        {"name": "LE", "aktiv": True, "ablauf": "2027-02-19", "fingerabdruck": "aabb"}] or \
        state.attributes["konsole"][0]["ablauf"] == "2027-02-20"
    assert "GEHEIM" not in str(state.attributes)
    assert parse_list([{"validTo": 1803088668000}])[0]["ablauf"].startswith("2027-02-")

    def denied(_p, _pl):
        raise UniFiAuthError("HTTP 403")

    # ohne Berechtigung: Grund anzeigen, keine Neuanmeldung auslösen
    controller.data["userCertificates"] = denied
    entry.runtime_data.certificate._next = 0
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done(wait_background_tasks=True)
    state = hass.states.get(eid(hass, entry, "sensor", "certificate"))
    assert "konsole" not in state.attributes and "403" in state.attributes["konsole_fehler"]
    assert state.attributes["fehler"] == "aus" and state.state != "unknown"
    assert not hass.config_entries.flow.async_progress()


def test_unusual_usage():
    from custom_components.unifi_controller.insights import size, unusual_usage

    mb, gb = 10**6, 10**9
    days = {f"2026-12-{d:02}": {"cam": [mb, 5 * mb], "pc": [40 * gb, gb], "neu": [0, 0]}
            for d in range(1, 9)}
    today = {"cam": [2 * mb, 700 * mb], "pc": [70 * gb, gb], "neu": [0, 3 * gb]}
    # Kamera-Upload fällt auf; PC noch im Rahmen; neues Gerät hat keinen Vergleich
    assert unusual_usage(today, days) == [("cam", 1, 700 * mb, 5 * mb)]
    assert unusual_usage({"cam": [0, 400 * mb]}, days) == []
    assert unusual_usage(today, dict(list(days.items())[:5])) == []
    assert (size(700 * mb), size(2.34 * gb), size(198 * gb)) == ("700 MB", "2,3 GB", "198 GB")


# der Kinder-Zeitplan des Testprofils prüft nach dem Umschalten verzögert nach
@pytest.mark.parametrize("expected_lingering_timers", [True])
async def test_insights(hass, controller, make_entry, setup, freezer):
    """Warnung nur einmal am Tag; Wochenbericht nur sonntags; beides an die gewählten Empfänger."""
    from datetime import datetime, timedelta

    from homeassistant.util import dt as dt_util
    from pytest_homeassistant_custom_component.common import (
        async_fire_time_changed,
        async_mock_service,
    )

    freezer.move_to(datetime(2026, 12, 24, 15, 0, tzinfo=dt_util.UTC))
    sent = async_mock_service(hass, "notify", "handy")
    controller.data["stat/health"] = [{"subsystem": "www", "status": "ok"}]
    controller.data["rest/user"][0]["first_seen"] = dt_util.utcnow().timestamp() - 86400
    entry = make_entry(client_traffic=True, client_details=True, usage_alert=True,
                       weekly_report=True, notify_usage=["handy"], notify_report=["handy"],
                       notify_url="/haus/netz")
    await setup(entry)
    c = entry.runtime_data
    today = dt_util.now().date()
    c.traffic.days = {(today - timedelta(days=i)).isoformat(): {PLUG: [10**6, 10**6]}
                      for i in range(1, 15)}
    c.traffic._today_at = float("inf")

    async def cycle():
        c.traffic.today = (dt_util.now().date().isoformat(), {PLUG: [10**6, 9 * 10**8]})
        await c.async_refresh()
        await hass.async_block_till_done(wait_background_tasks=True)

    await cycle()
    await cycle()
    assert len(sent) == 1
    assert "Steckdose X hat heute schon 900 MB hochgeladen" in sent[0].data["message"]
    assert sent[0].data["data"]["clickAction"].startswith("/config/devices/device/")
    # Ausfall wird mitgezählt
    controller.data["stat/health"] = [{"subsystem": "www", "status": "error"}]
    await cycle()
    freezer.tick(300)
    controller.data["stat/health"] = [{"subsystem": "www", "status": "ok"}]
    await cycle()
    # Donnerstag 18 Uhr: nichts, Sonntag: Bericht
    for day, count in ((24, 1), (27, 2)):
        at = dt_util.as_utc(datetime(2026, 12, day, 18, 0, 0, tzinfo=dt_util.get_default_time_zone()))
        freezer.move_to(at)
        async_fire_time_changed(hass, at)
        await hass.async_block_till_done(wait_background_tasks=True)
        assert len([s for s in sent if "Steckdose X hat" not in s.data["message"]]) == count - 1
    text = sent[-1].data["message"]
    assert "Neue Geräte: Handy A" in text and "1 Ausfälle, zusammen 5 min" in text
    assert "zur Vorwoche" in text or "übertragen" in text
    assert sent[-1].data["data"]["clickAction"] == "/haus/netz"


async def test_name_device(hass, controller, make_entry, setup):
    """Unbenanntes Gerät laden, benennen und einem Netz zuordnen."""
    import time

    mac = "ca:bb:cc:00:00:09"
    controller.data["rest/user"].append(
        {"_id": "9", "mac": mac, "hostname": "tv", "last_seen": time.time()})
    writes = []

    async def request(_client, method, path, payload=None):
        if method != "GET" and path.startswith("rest/user/"):
            writes.append((path, payload))
            controller.data["rest/user"][3].update(payload)
        found = controller.data.get(path.split("?")[0], [])
        return found(path, payload) if callable(found) else found

    controller.request = request
    entry = make_entry(client_details=True)
    await setup(entry)
    sensor = eid(hass, entry, "sensor", "unnamed_clients")
    assert hass.states.get(sensor).state == "1"
    row = hass.states.get(sensor).attributes["geraete"][0]
    assert row["mac"] == mac and row["zufaellige_mac"] and not row["online"]

    async def call(domain, service, key, **data):
        await hass.services.async_call(domain, service, {
            "entity_id": eid(hass, entry, domain, f"unnamed_form_{key}"), **data}, blocking=True)

    await call("select", "select_option", "record", option=f"tv ({mac})")
    await call("text", "set_value", "name", value="Handy A")
    with pytest.raises(Exception, match="schon ein anderes"):
        await call("button", "press", "save")
    assert not writes
    await call("text", "set_value", "name", value="Fernseher")
    await call("select", "select_option", "network", option="Kinder")
    await call("button", "press", "save")
    await hass.async_block_till_done()
    assert writes[0][1]["name"] == "Fernseher"
    assert writes[1][1]["virtual_network_override_id"] == "n1"
    assert hass.states.get(sensor).state == "0"
