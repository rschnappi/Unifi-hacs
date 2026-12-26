"""Regeländerungen: Klartext und gemeinsamer Kontext von Bus-Event und Event-Entität."""
from custom_components.unifi_controller.const import EVENT_RULE_CHANGE
from custom_components.unifi_controller.rulewatch import RuleWatcher, describe_change


def _change(kind="modified", aktiv=True, fields=()):
    return {"typ": "Firewall-Policy", "name": "Gäste", "aenderung": kind, "aktiv": aktiv,
            "geaenderte_felder": list(fields)}


def test_describe_change():
    assert describe_change(_change(fields=["enabled"], aktiv=False)) == \
        "Firewall-Policy „Gäste“ ausgeschaltet"
    assert describe_change(_change(fields=["enabled", "source"])) == \
        "Firewall-Policy „Gäste“ eingeschaltet und geändert (Quelle)"
    assert describe_change(_change(fields=["foo", "name"])) == \
        "Firewall-Policy „Gäste“ geändert (foo, Name)"
    assert describe_change(_change("added")) == "Firewall-Policy „Gäste“ angelegt"
    assert describe_change(_change("deleted")) == "Firewall-Policy „Gäste“ gelöscht"


async def test_event_and_listener_share_context(hass):
    events, seen = [], []
    hass.bus.async_listen(EVENT_RULE_CHANGE, events.append)
    watcher = RuleWatcher(hass, "e1")
    watcher.async_add_listener(lambda change, ctx: seen.append((change, ctx)))
    rule = {"_id": "1", "name": "Gäste", "enabled": True}
    watcher.check({"firewall_policies": {"1": rule}}, set())
    watcher.check({"firewall_policies": {"1": {**rule, "enabled": False}}}, set())
    await hass.async_block_till_done()
    assert len(events) == len(seen) == 1
    assert events[0].data["zusammenfassung"] == "Firewall-Policy „Gäste“ ausgeschaltet"
    assert events[0].context.id == seen[0][1].id
