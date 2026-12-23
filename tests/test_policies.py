"""Reihenfolge neuer Firewall-Regeln und geblockte Gerätesuche."""
from __future__ import annotations

from conftest import DOMAIN, PHONE
from homeassistant.helpers import issue_registry as ir
import pytest

POL = "integration/sites/s/firewall/policies"
ZONES = {"zk": "Kinder", "zg": "Gateway", "zx": "External"}


def rule(pid, action, src="zk", dst="zg", ports=None, **extra):
    side = {"zoneId": src}
    if ports:
        side["trafficFilter"] = {"type": "PORT", "portFilter": {
            "type": "PORTS", "matchOpposite": False,
            "items": [{"type": "PORT_NUMBER", "value": p} for p in ports]}}
    return {"id": pid, "name": f"Regel {pid}", "enabled": True, "action": {"type": action},
            "source": side, "destination": {"zoneId": dst},
            "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
            "metadata": {"origin": "USER_DEFINED"}, **extra}


@pytest.fixture
def firewall(controller):
    """Regeln wie im Controller: neue hinten anhängen, Reihenfolge änderbar."""
    rules: list[dict] = []
    flow = {"action": "blocked", "protocol": "UDP",
            "source": {"mac": PHONE, "port": 5353, "network_id": "n1"},
            "destination": {"zone_name": "Gateway", "port": 40000}}
    controller.data["rest/networkconf"][0]["external_id"] = "e1"
    controller.data["v2/traffic-flows"] = lambda _p, _b: {"data": [flow]}
    controller.data["integration/sites/s/firewall/zones"] = {"data": [
        {"id": i, "name": n, "networkIds": ["e1"] if i == "zk" else []}
        for i, n in ZONES.items()]}

    def policies(_path, body):
        if body:
            rules.append({**body, "id": f"neu{len(rules)}", "metadata": {"origin": "USER_DEFINED"}})
            return rules[-1]
        return {"data": [{**r, "index": 10000 + i} for i, r in enumerate(rules)]}

    def ordering(path, body):
        src, dst = (p.split("=")[1] for p in path.split("?")[1].split("&"))
        if body:
            ids = body["orderedFirewallPolicyIds"]["beforeSystemDefined"]
            rules.sort(key=lambda r: ids.index(r["id"]) if r["id"] in ids else -1)
        return {"orderedFirewallPolicyIds": {"afterSystemDefined": [], "beforeSystemDefined": [
            r["id"] for r in rules
            if (r["source"]["zoneId"], r["destination"]["zoneId"]) == (src, dst)]}}

    controller.data[POL] = policies
    controller.data[POL + "/ordering"] = ordering
    return rules


async def create(hass, body):
    return await hass.services.async_call(DOMAIN, "create_object", {
        "resource": "firewall_policies", "data": body}, blocking=True, return_response=True)


async def test_new_rule_before_catch_all(hass, make_entry, setup, firewall):
    firewall += [rule("dienste", "ALLOW", ports=[53]), rule("block", "BLOCK")]
    await setup(make_entry())
    res = await create(hass, rule("x", "ALLOW", ports=[123]))
    assert res["eingereiht_vor"] == "Regel block"
    ids = [r["id"] for r in firewall if r["destination"]["zoneId"] == "zg"]
    assert ids == ["dienste", res["data"]["id"], "block"]
    # eine Regel ohne Einschränkung würde die Blockregel aushebeln → bleibt hinten
    res = await create(hass, rule("y", "ALLOW"))
    assert "eingereiht_vor" not in res and firewall[-1]["id"] == res["data"]["id"]


async def test_kid_block_before_allow_all(hass, make_entry, setup, firewall):
    """Die Sperre eines neuen Kinderprofils muss vor „Internet erlauben“ stehen."""
    firewall.append(rule("internet", "ALLOW", dst="zx"))
    await setup(make_entry())
    out = [r for r in firewall if r["destination"]["zoneId"] == "zx"]
    assert [r["action"]["type"] for r in out] == ["BLOCK", "ALLOW"]
    assert not out[0]["enabled"]


async def test_discovery_repair(hass, make_entry, setup, firewall):
    from custom_components.unifi_controller.repairs import async_create_fix_flow

    firewall += [rule("dienste", "ALLOW", ports=[53]), rule("block", "BLOCK")]
    entry = await setup(make_entry()) or hass.config_entries.async_entries(DOMAIN)[0]
    watch = entry.runtime_data.discovery
    await watch.async_check()
    assert watch.blocked() == {"zk": {PHONE: "Handy A"}}
    key = (DOMAIN, f"discovery_{entry.entry_id}_zk")
    issue = ir.async_get(hass).issues[key]
    assert issue.is_fixable and issue.translation_placeholders["devices"] == "Handy A"
    flow = await async_create_fix_flow(hass, key[1], issue.data)
    flow.hass, flow.issue_id, flow.handler, flow.flow_id = hass, key[1], DOMAIN, "f"
    assert (await flow.async_step_init())["step_id"] == "confirm"
    assert (await flow.async_step_confirm({}))["type"] == "create_entry"
    gw = [r for r in firewall if r["destination"]["zoneId"] == "zg"]
    assert [r["name"] for r in gw] == [
        "Regel dienste", "Kinder -> Gateway mDNS-Antworten erlauben", "Regel block"]
    # alte Einträge der letzten 24 h zählen nicht mehr
    assert watch.blocked() == {} and key not in ir.async_get(hass).issues


async def test_discovery_wrong_order_is_moved(hass, make_entry, setup, firewall):
    firewall += [rule("block", "BLOCK"), rule("mdns", "ALLOW", ports=[5353])]
    await setup(make_entry())
    watch = hass.config_entries.async_entries(DOMAIN)[0].runtime_data.discovery
    await watch.async_check()
    assert watch.blocked()
    await watch.async_allow("zk")
    assert [r["id"] for r in firewall if r["destination"]["zoneId"] == "zg"] == ["mdns", "block"]


async def test_discovery_ignores_guests_and_open_zones(hass, controller, make_entry, setup,
                                                       firewall):
    await setup(make_entry())
    watch = hass.config_entries.async_entries(DOMAIN)[0].runtime_data.discovery
    await watch.async_check()
    assert watch.blocked() == {}          # keine Blockregel mehr vorhanden
    firewall.append(rule("block", "BLOCK"))
    controller.data["rest/networkconf"][0]["purpose"] = "guest"
    watch.coordinator._force_config = True
    await watch.coordinator.async_refresh()
    assert watch.blocked() == {}
