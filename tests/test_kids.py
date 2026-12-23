"""Kinderprofile: App-Limit nach Nutzungszeit und „Mehr Zeit“-Anfrage."""
from __future__ import annotations

from datetime import timedelta

from homeassistant.exceptions import HomeAssistantError
from homeassistant.util import dt as dt_util
import pytest
from pytest_homeassistant_custom_component.common import async_mock_service

from custom_components.unifi_controller.flows import active_span, merge_spans

RULES = "v2/trafficrules"


@pytest.fixture
def expected_lingering_timers():
    """Die Kontrolle 30 s nach dem Freischalten läuft über das Testende hinaus."""
    return True


def video(start, end, size=5_000_000, **extra):
    return {"flow_start_time": start * 1000, "flow_end_time": end * 1000,
            "traffic_data": {"bytes_total": size}, **extra}


def test_spans():
    assert active_span(video(100, 160), 0) == [100, 160]
    assert active_span(video(100, 160), 130_000) == [130, 160]       # nur der heutige Teil
    assert active_span(video(0, 7200, size=300_000), 0) is None       # ruhende Verbindung
    assert active_span(video(100, 160, size=9_000), 0) is None
    assert active_span(video(100, 160, action="blocked"), 0) is None
    assert merge_spans([[300, 400], [0, 100], [50, 200]]) == [[0, 400]]
    assert merge_spans([[0, 100], [300, 400]]) == [[0, 100], [300, 400]]


@pytest.fixture
async def kid(hass, controller, make_entry, setup):
    """Kind K mit Sperr-Regeln, Traffic-Regeln und einem Eltern-Handy."""
    policies: list[dict] = []
    controller.data["traffic"] = rules = []
    controller.data["rest/networkconf"][0]["external_id"] = "e1"
    controller.data["integration/sites/s/firewall/zones"] = {"data": [
        {"id": "zk", "name": "Kinder", "networkIds": ["e1"]},
        {"id": "zx", "name": "External", "networkIds": []}]}

    def fw(_path, body):
        if body:
            policies.append({**body, "id": f"p{len(policies)}",
                             "metadata": {"origin": "USER_DEFINED"}})
            return policies[-1]
        return {"data": [dict(p) for p in policies]}

    def fw_put(_path, body):
        policies[0].update(body)
        return policies[0]

    def traffic(_path, body):
        if body:
            rules.append({**body, "_id": f"r{len(rules)}"})
        return [dict(r) for r in rules]

    def traffic_put(_path, body):
        rules[0].update(body)

    controller.data["integration/sites/s/firewall/policies"] = fw
    controller.data["integration/sites/s/firewall/policies/p0"] = fw_put
    controller.data[RULES] = traffic
    controller.data[RULES + "/r0"] = traffic_put
    sent = async_mock_service(hass, "notify", "mobile_app_eltern")
    entry = make_entry(notify_kids=["mobile_app_eltern"], kid_networks=["n1"])
    await setup(entry)
    k = next(iter(entry.runtime_data.kids.kids.values()))
    k.sent, k.rules = sent, rules
    return k


async def test_limit_blocks_and_releases(hass, kid, freezer):
    c = kid.coordinator
    freezer.move_to(dt_util.start_of_local_day() + timedelta(hours=15))
    await c.async_refresh()
    number = f"number.kind_{kid.name.lower()}_limit_youtube"
    now = int(dt_util.utcnow().timestamp())
    c.apps._roll()
    c.apps._spans = {"n1": {"YouTube": [[now - 1800, now]]}}
    assert c.apps.minutes("n1", "YouTube") == 30

    async def set_limit(value):
        await hass.services.async_call("number", "set_value", {
            "entity_id": number, "value": value}, blocking=True)
        await hass.async_block_till_done()

    await set_limit(60)
    assert not kid.rules
    c.apps._spans["n1"]["YouTube"] = [[now - 3660, now]]
    c.async_update_listeners()
    await hass.async_block_till_done()
    assert kid.rules[0]["enabled"] and kid.limits.blocked == ["YouTube"]
    assert len(kid.sent) == 1
    # mehr erlauben → sofort wieder frei
    await set_limit(90)
    assert not kid.rules[0]["enabled"] and not kid.limits.blocked
    c.apps._spans["n1"]["YouTube"] = [[now - 5460, now]]
    c.async_update_listeners()
    await hass.async_block_till_done()
    assert kid.rules[0]["enabled"]
    # von Hand aufgehoben → heute nicht noch einmal sperren
    kid.rules[0]["enabled"] = False
    await c.async_refresh()
    await hass.async_block_till_done()
    assert not kid.rules[0]["enabled"]
    kid.rules[0]["enabled"] = True
    freezer.tick(timedelta(days=1))
    await kid._on_new_day(dt_util.now())
    assert not kid.rules[0]["enabled"] and c.apps.minutes("n1", "YouTube") == 0


async def test_parent_block_stays(hass, kid, freezer):
    """Eine schon bestehende Sperre der Eltern hebt der Tageswechsel nicht auf."""
    from custom_components.unifi_controller.switch import async_set_app_block

    c = kid.coordinator
    freezer.move_to(dt_util.start_of_local_day() + timedelta(hours=15))
    c.apps._roll()
    await async_set_app_block(c, "n1", "TikTok", True)
    now = int(dt_util.utcnow().timestamp())
    c.apps._spans = {"n1": {"TikTok": [[now - 1800, now]]}}
    await kid.limits.async_set("TikTok", 10)
    assert kid.limits.blocked == [] and kid.rules[0]["enabled"]
    freezer.tick(timedelta(days=1))
    await kid._on_new_day(dt_util.now())
    assert kid.rules[0]["enabled"]


async def ask(hass, kid):
    await hass.services.async_call("button", "press", {
        "entity_id": f"button.kind_{kid.name.lower()}_mehr_zeit_anfragen"}, blocking=True)
    await hass.async_block_till_done()
    return [a["action"] for a in kid.sent[-1].data["data"]["actions"]]


async def answer(hass, action):
    hass.bus.async_fire("mobile_app_notification_action", {"action": action})
    await hass.async_block_till_done()


async def test_request(hass, kid, freezer):
    freezer.move_to(dt_util.start_of_local_day() + timedelta(hours=15))
    await kid.async_refresh_plan()
    sensor = f"sensor.kind_{kid.name.lower()}_anfrage"
    lock = kid.lock_today
    assert lock and kid.online
    actions = await ask(hass, kid)
    assert hass.states.get(sensor).state == "wartet"
    assert actions[0] not in str(hass.states.get(sensor).attributes)
    with pytest.raises(HomeAssistantError):
        await ask(hass, kid)
    await answer(hass, "UNIFI_BONUS_falsch_30")
    assert kid.bonus_until is None
    await answer(hass, actions[0])
    assert kid.bonus_until == dt_util.as_utc(lock) + timedelta(minutes=30)
    assert hass.states.get(sensor).state == "erlaubt"
    await answer(hass, actions[1])          # jede Anfrage nur einmal
    assert kid.bonus_until == dt_util.as_utc(lock) + timedelta(minutes=30)


async def test_request_denied(hass, kid, freezer):
    freezer.move_to(dt_util.start_of_local_day() + timedelta(hours=15))
    actions = await ask(hass, kid)
    await answer(hass, actions[-1])
    assert kid.request.status == "abgelehnt" and kid.bonus_until is None
    with pytest.raises(HomeAssistantError):
        await ask(hass, kid)
    freezer.tick(timedelta(minutes=16))
    await ask(hass, kid)
    assert kid.request.status == "wartet"


async def test_plan_waits_for_calendar(hass, kid, freezer):
    """Fehlt der Kalender nach dem Start noch, wird der Plan später neu berechnet."""
    from homeassistant.core import SupportsResponse
    from pytest_homeassistant_custom_component.common import async_fire_time_changed

    day = dt_util.start_of_local_day()
    while day.weekday() != 0:           # Montag: morgen ist kein Wochenende
        day += timedelta(days=1)
    freezer.move_to(day + timedelta(hours=15))
    await kid.async_set_free_days(calendars=["calendar.ferien"])
    assert kid.plan["free_tomorrow"] is False

    async def events(_call):
        return {"calendar.ferien": {"events": [{"summary": "Ferien"}]}}

    hass.services.async_register("calendar", "get_events", events,
                                 supports_response=SupportsResponse.ONLY)
    hass.states.async_set("calendar.ferien", "off")
    freezer.tick(timedelta(seconds=31))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert kid.plan["reason"] == "Ferien"
