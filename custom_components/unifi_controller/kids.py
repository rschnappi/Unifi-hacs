"""Kinderprofile: Internet-Freigabe mit Zeitplan, Bonuszeit, Geräte-Zuordnung.

Ein Kind ist ein Config-Subentry (Typ „kid“) mit einem eigenen Netz. Pro Kind gibt es zwei
Firewall-Policies „Sperre <Name> Internet“ und „Sperre <Name> IoT“ (Quelle = Subnetz des Kindes).
Online = beide Policies deaktiviert, offline = beide aktiv. Der Zustand wird immer aus der
Internet-Policy abgelesen – die Policy ist die Wahrheit, HA speichert nur Zeiten und Bonus.

Zeitplan:
  * morgens zur Freigabezeit → online (Bonus verfällt)
  * abends Sperre: ist MORGEN frei (Sa/So; jeder Termin in den „freien“ Kalendern, z. B.
    Feiertage; in den „gefilterten“ Kalendern nur Termine mit dem Filtertext im Titel, z. B.
    „Benjamin“ im Familienkalender) gilt die Wochenend-Zeit, sonst die Schultag-Zeit
    (läuft eine Bonuszeit, wird bis zu deren Ende verschoben)

Längere Sperre (1 Woche, 14 Tage, 3 Wochen, 1 Monat): Kind sofort offline, bleibt bis zur
Freigabezeit am letzten Tag gesperrt – Zeitplan-Freigabe, Bonus und „online“-Schalten wirken
in der Zeit nicht; nur „Sperre aufheben“ beendet sie vorzeitig.
"""
from __future__ import annotations

import calendar
from collections.abc import Callable
from datetime import date, datetime, time, timedelta
import ipaddress
import logging
from typing import TYPE_CHECKING, Any

from homeassistant.config_entries import ConfigSubentry
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.const import STATE_UNAVAILABLE
from homeassistant.helpers.event import (
    async_call_later,
    async_track_point_in_time,
    async_track_time_change,
)
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .api import UniFiApiError
from .const import DOMAIN
from .kid_limits import AppLimits
from .kid_request import ACTION_PREFIX, BonusRequest
from .policyorder import async_place
from .region import legacy_zone_id, zone_id, zone_of_network
from .resources import is_system

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator

_LOGGER = logging.getLogger(__name__)

SUBENTRY_KID = "kid"
CONF_OWN_DEVICES = "own_devices"   # weitere Geräte des Kindes (nur Anzeige, keine Anwesenheit)
CONF_NAME = "name"
CONF_NETWORK = "network_id"
CONF_UNLOCK = "unlock"
CONF_LOCK_SCHOOL = "lock_school"
CONF_LOCK_WEEKEND = "lock_weekend"
CONF_SCHEDULE = "schedule"
CONF_FREE_CALENDARS = "free_calendars"
CONF_FREE_FILTER = "free_filter"
CONF_FREE_FILTER_CALENDARS = "free_filter_calendars"

DEFAULT_UNLOCK = "06:30:00"
DEFAULT_LOCK_SCHOOL = "20:00:00"
DEFAULT_LOCK_WEEKEND = "21:00:00"
TIME_KEYS = (CONF_UNLOCK, CONF_LOCK_SCHOOL, CONF_LOCK_WEEKEND)

FREE_WEEKDAYS = {5, 6}              # Sa, So (date.weekday(): Mo=0 … So=6)
SYNC_KEYS = (*TIME_KEYS, CONF_SCHEDULE, CONF_FREE_CALENDARS, CONF_FREE_FILTER_CALENDARS,
             CONF_FREE_FILTER)
VERIFY_DELAY_S = 30
# Längere Sperren: Schlüssel → (Bezeichnung, Tage, Monate)
BAN_CHOICES: dict[str, tuple[str, int, int]] = {
    "1w": ("1 Woche", 7, 0), "14d": ("14 Tage", 14, 0),
    "3w": ("3 Wochen", 21, 0), "1m": ("1 Monat", 0, 1),
}
FW = "firewall_policies"


def policy_names(name: str) -> tuple[str, str]:
    return f"Sperre {name} Internet", f"Sperre {name} IoT"


def parse_time(value: Any, default: str) -> time:
    if isinstance(value, time):
        return value
    try:
        return time.fromisoformat(str(value or default))
    except ValueError:
        return time.fromisoformat(default)


def add_months(day: date, months: int) -> date:
    """Monate addieren; gibt es den Tag im Zielmonat nicht (31.), gilt dessen letzter Tag."""
    m = day.month - 1 + months
    year, month = day.year + m // 12, m % 12 + 1
    return date(year, month, min(day.day, calendar.monthrange(year, month)[1]))


def subnet_of(net: dict) -> str | None:
    try:
        return str(ipaddress.ip_interface(net["ip_subnet"]).network)
    except (KeyError, ValueError):
        return None


def kid_zone(data) -> str | None:
    return zone_id(data, "kinder") or zone_id(data, "kids")


# --------------------------------------------------------------------- Netz anlegen
def next_free_network(data) -> tuple[int, str]:
    """Nächste freie VLAN-ID und 192.168.x.0/24 – setzt das Muster der Kindernetze fort
    (z. B. 41, 42, 43 → 44), sonst erstes freies Netz ab 192.168.40.0/24."""
    nets = list(data.config.get("networks", {}).values())
    zone = kid_zone(data)
    vlans = {n.get("vlan") for n in nets if n.get("vlan")}
    used, kid_octets = [], []
    for n in nets:
        try:
            net = ipaddress.ip_interface(n["ip_subnet"]).network
        except (KeyError, ValueError):
            continue
        used.append(net)
        if zone and zone_of_network(data, n) == zone and str(net).startswith("192.168."):
            kid_octets.append(int(str(net).split(".")[2]))
    kid_vlans = [n.get("vlan") for n in nets
                 if zone and zone_of_network(data, n) == zone and n.get("vlan")]

    def free(o: int) -> bool:
        cand = ipaddress.ip_network(f"192.168.{o}.0/24")
        return not any(cand.overlaps(u) for u in used)

    start = max(kid_octets) + 1 if kid_octets else 40
    octet = next((o for o in range(start, 255) if free(o)), None) or \
        next(o for o in range(40, 255) if free(o))
    vstart = max(kid_vlans) + 1 if kid_vlans else 3
    vlan = next((v for v in range(vstart, 4000) if v not in vlans), None) or \
        next(v for v in range(3, 4000) if v not in vlans)
    return vlan, f"192.168.{octet}"


async def async_create_network(coordinator: UniFiCoordinator, name: str) -> str:
    data = coordinator.data
    zone = kid_zone(data)
    if not zone:
        raise UniFiApiError("Firewall-Zone „Kinder“ nicht gefunden")
    vlan, base = next_free_network(data)
    body = {
        "name": name, "purpose": "corporate", "networkgroup": "LAN",
        "vlan_enabled": True, "vlan": vlan, "ip_subnet": f"{base}.1/24",
        "dhcpd_enabled": True, "dhcpd_start": f"{base}.20", "dhcpd_stop": f"{base}.250",
        "firewall_zone_id": legacy_zone_id(data, zone) or zone,
        "internet_access_enabled": True, "mdns_enabled": True,
        "network_isolation_enabled": True, "lte_lan_enabled": True,
        "setting_preference": "manual",
        "ipv6_setting_preference": "manual", "enabled": True,
    }
    res = await coordinator.async_command(
        coordinator.client.create_object("rest/networkconf", body))
    created = (res[0] if isinstance(res, list) and res else res) or {}
    if not created.get("_id"):
        raise UniFiApiError("Netz konnte nicht angelegt werden")
    _LOGGER.info("Kindernetz %s angelegt: VLAN %s, %s.0/24", name, vlan, base)
    return created["_id"]


# --------------------------------------------------------------------- Kind
class Kid:
    """Laufzeit-Steuerung eines Kinderprofils."""

    def __init__(self, hass: HomeAssistant, coordinator: UniFiCoordinator,
                 subentry: ConfigSubentry, state: dict[str, Any], save: Callable[[], None]) -> None:
        self.hass = hass
        self.coordinator = coordinator
        self.subentry_id = subentry.subentry_id
        self.name: str = subentry.data[CONF_NAME]
        self.network_id: str = subentry.data[CONF_NETWORK]
        self._state = state          # gehört dem KidManager, wird gespeichert
        self._save = save
        self._unsubs: list[Callable[[], None]] = []
        self._bonus_unsub: Callable[[], None] | None = None
        self._ban_unsub: Callable[[], None] | None = None
        self.listeners: list[Callable[[], None]] = []
        self._cal_pending = False     # Kalender beim Start noch nicht geladen
        self._cal_tries = 0
        for key in TIME_KEYS:
            self._state.setdefault(key, subentry.data.get(key) or {
                CONF_UNLOCK: DEFAULT_UNLOCK, CONF_LOCK_SCHOOL: DEFAULT_LOCK_SCHOOL,
                CONF_LOCK_WEEKEND: DEFAULT_LOCK_WEEKEND}[key])
        self._state.setdefault(CONF_SCHEDULE, subentry.data.get(CONF_SCHEDULE, True))
        self._state.setdefault(CONF_FREE_CALENDARS, list(subentry.data.get(CONF_FREE_CALENDARS) or []))
        self._state.setdefault(CONF_FREE_FILTER_CALENDARS,
                               list(subentry.data.get(CONF_FREE_FILTER_CALENDARS) or []))
        self._state.setdefault(CONF_FREE_FILTER, subentry.data.get(CONF_FREE_FILTER) or "")
        self.plan: dict[str, Any] = {}
        self.limits = AppLimits(self)
        self.request = BonusRequest(self)

    # ------------------------------------------------------------ Zustand
    @property
    def network(self) -> dict | None:
        return self.coordinator.data.config.get("networks", {}).get(self.network_id)

    def policy(self, which: int) -> dict | None:
        want = policy_names(self.name)[which]
        for p in self.coordinator.data.config.get(FW, {}).values():
            if p.get("name") == want and not is_system(p):
                return p
        return None

    @property
    def online(self) -> bool | None:
        p = self.policy(0)
        return None if p is None else not p.get("enabled")

    @property
    def schedule(self) -> bool:
        return bool(self._state.get(CONF_SCHEDULE))

    def get_time(self, key: str) -> time:
        return parse_time(self._state.get(key), DEFAULT_UNLOCK)

    @property
    def free_calendars(self) -> list[str]:
        return list(self._state.get(CONF_FREE_CALENDARS) or [])

    @property
    def free_filter_calendars(self) -> list[str]:
        return list(self._state.get(CONF_FREE_FILTER_CALENDARS) or [])

    @property
    def free_filter(self) -> str:
        return str(self._state.get(CONF_FREE_FILTER) or "").strip()

    async def async_free_reason(self, day: date) -> str | None:
        """Grund, warum ``day`` frei ist (Wochenende, Kalendereintrag) – sonst None."""
        if day.weekday() in FREE_WEEKDAYS:
            return "Wochenende"
        needle = self.free_filter.lower()
        groups = [(self.free_calendars, None)]
        if needle:
            groups.append((self.free_filter_calendars, needle))
        start = dt_util.start_of_local_day(day)
        for cals, flt in groups:
            # Beim HA-Start stehen Kalender kurz nur als wiederhergestellter Zustand da
            # („unavailable“) – noch nicht abfragbar. Später erneut versuchen statt warnen.
            ready = [c for c in cals if (s := self.hass.states.get(c))
                     and s.state != STATE_UNAVAILABLE]
            # Beim Start fehlen sie zunächst ganz (gelöschte Kalender: nach 10 Versuchen Schluss).
            if len(ready) < len(cals):
                self._cal_pending = True
            cals = ready
            if not cals:
                continue
            try:
                resp = await self.hass.services.async_call(
                    "calendar", "get_events",
                    {"entity_id": cals, "start_date_time": start,
                     "end_date_time": start + timedelta(days=1) - timedelta(seconds=1)},
                    blocking=True, return_response=True)
            except Exception as err:  # noqa: BLE001 – Kalender darf den Zeitplan nie stoppen
                if "did not match any entities" in str(err) and self._cal_tries < 10:
                    self._cal_pending = True       # Kalender-Plattform lädt noch
                else:
                    _LOGGER.warning("Kind %s: Kalender nicht lesbar: %s", self.name, err)
                continue
            for cal in (resp or {}).values():
                for ev in (cal or {}).get("events", []):
                    title = str(ev.get("summary") or "")
                    if flt is None or flt in title.lower():
                        return title or "Kalendereintrag"
        return None

    @callback
    def _on_calendar_retry(self, _now: datetime) -> None:
        self.hass.async_create_task(self.async_refresh_plan())

    async def async_refresh_plan(self) -> None:
        """Nächste abendliche Sperre (Zeit + Grund) für Sensor/Anzeige berechnen."""
        self._cal_pending = False
        now = dt_util.now()
        plan: dict[str, Any] = {}
        for offset in (0, 1, 2):
            day = now.date() + timedelta(days=offset)
            reason = await self.async_free_reason(day + timedelta(days=1))
            key = CONF_LOCK_WEEKEND if reason else CONF_LOCK_SCHOOL
            at = datetime.combine(day, self.get_time(key), tzinfo=now.tzinfo)
            if at > now:
                plan = {"at": at, "free_tomorrow": bool(reason), "reason": reason,
                        "kind": "Wochenende/frei" if reason else "Schultag"}
                break
        self.plan = plan
        self._notify()
        if self._cal_pending and self._cal_tries < 10:
            # Kalender noch nicht bereit (HA startet) → in 30 s neu rechnen
            self._cal_tries += 1
            self._unsubs.append(async_call_later(self.hass, 30, self._on_calendar_retry))
        elif not self._cal_pending:
            self._cal_tries = 0

    @property
    def bonus_until(self) -> datetime | None:
        ts = self._state.get("bonus_until")
        if not ts:
            return None
        value = dt_util.parse_datetime(ts)
        return value if value and value > dt_util.utcnow() else None

    @property
    def ban_until(self) -> datetime | None:
        """Ende einer längeren Sperre (None = keine aktiv)."""
        ts = self._state.get("ban_until")
        if not ts:
            return None
        value = dt_util.parse_datetime(ts)
        return value if value and value > dt_util.utcnow() else None

    @property
    def ban_label(self) -> str | None:
        return self._state.get("ban_label") if self.ban_until else None

    async def async_in_free_window(self) -> bool:
        """Darf das Kind laut Zeitplan JETZT online sein (Freigabe ≤ jetzt < heutige Sperre)?"""
        if not self.schedule:
            return True
        now = dt_util.now()
        reason = await self.async_free_reason(now.date() + timedelta(days=1))
        lock = self.get_time(CONF_LOCK_WEEKEND if reason else CONF_LOCK_SCHOOL)
        start = datetime.combine(now.date(), self.get_time(CONF_UNLOCK), tzinfo=now.tzinfo)
        end = datetime.combine(now.date(), lock, tzinfo=now.tzinfo)
        return start <= now < end

    def devices(self) -> list[dict[str, Any]]:
        """Dem Kindernetz zugeordnete Geräte (Override) + aktuell verbundene."""
        out: dict[str, dict[str, Any]] = {}
        for mac, u in self.coordinator.data.users.items():
            if u.get("virtual_network_override_enabled") and \
                    u.get("virtual_network_override_id") == self.network_id:
                out[mac] = {"mac": mac, "name": u.get("name") or u.get("hostname") or mac,
                            "zugeordnet": True, "online": False, "ip": u.get("last_ip")}
        for mac, c in self.coordinator.data.clients.items():
            if c.get("network_id") == self.network_id:
                entry = out.setdefault(mac, {"mac": mac, "zugeordnet": False})
                entry.update(name=c.get("name") or c.get("hostname") or mac,
                             online=True, ip=c.get("ip"))
        return sorted(out.values(), key=lambda d: (not d["online"], d["name"].lower()))

    async def async_send(self, title: str, message: str, data: dict[str, Any]) -> None:
        from .notifications import async_send  # noqa: PLC0415

        await async_send(self.hass, self.coordinator.config_entry.options, "kids",
                         title, message, data)

    @property
    def lock_today(self) -> datetime | None:
        """Heutige Sperrzeit laut Zeitplan, falls sie noch bevorsteht."""
        at = self.plan.get("at") if self.schedule else None
        return at if at and at.date() == dt_util.now().date() and at > dt_util.now() else None

    def _notify(self) -> None:
        for cb in list(self.listeners):
            cb()

    # ------------------------------------------------------------ Policies
    async def async_ensure_policies(self) -> None:
        """Fehlende Sperr-Policies anlegen (deaktiviert = online)."""
        data = self.coordinator.data
        net = self.network
        if not net:
            _LOGGER.warning("Kind %s: Netz %s fehlt", self.name, self.network_id)
            return
        src_zone = zone_of_network(data, net) or kid_zone(data)
        subnet = subnet_of(net)
        targets = [(0, zone_id(data, "external")), (1, zone_id(data, "iot"))]
        for which, dst in targets:
            if self.policy(which) is not None or not dst or not subnet or not src_zone:
                continue
            body = {
                "enabled": False, "name": policy_names(self.name)[which],
                "description": f"Kinderprofil {self.name} (UniFi Controller Manager)",
                "action": {"type": "BLOCK"},
                "source": {"zoneId": src_zone, "trafficFilter": {
                    "type": "IP_ADDRESS", "ipAddressFilter": {
                        "type": "IP_ADDRESSES", "matchOpposite": False,
                        "items": [{"type": "SUBNET", "value": subnet}]}}},
                "destination": {"zoneId": dst},
                "ipProtocolScope": {"ipVersion": "IPV4"},
                "loggingEnabled": False,
            }
            res = await self.coordinator.async_create_object(FW, body)
            await async_place(self.coordinator, (res or {}).get("id", ""))
            _LOGGER.info("Kind %s: Policy „%s“ angelegt", self.name, body["name"])

    async def async_set_online(self, online: bool, reason: str = "") -> None:
        if online and (until := self.ban_until) is not None:
            _LOGGER.warning("Kind %s: Freigabe (%s) ignoriert – gesperrt bis %s",
                            self.name, reason, dt_util.as_local(until))
            self._notify()          # Schalter im Dashboard springt zurück
            return
        for which in (0, 1):
            p = self.policy(which)
            if p is not None and bool(p.get("enabled")) == online:
                await self.coordinator.async_update_object(FW, p, {"enabled": not online})
        _LOGGER.info("Kind %s: %s (%s)", self.name, "online" if online else "offline", reason)
        self.hass.loop.call_later(VERIFY_DELAY_S, lambda: self.hass.async_create_task(
            self._async_verify(online)))
        self._notify()

    async def _async_verify(self, online: bool) -> None:
        self.coordinator._force_config = True  # noqa: SLF001
        await self.coordinator.async_refresh()
        wrong = [policy_names(self.name)[w] for w in (0, 1)
                 if (p := self.policy(w)) is not None and bool(p.get("enabled")) == online]
        if wrong:
            msg = f"{self.name} sollte {'online' if online else 'offline'} sein, aber: " \
                  + ", ".join(wrong) + " nicht übernommen."
            _LOGGER.warning(msg)
            from .notifications import async_send  # noqa: PLC0415

            await async_send(self.hass, self.coordinator.config_entry.options, "kids",
                             "Kinder-Internet: Sperre nicht übernommen", msg,
                             {"tag": f"kid_{self.subentry_id}"})

    # ------------------------------------------------------------ Zeitplan
    @callback
    def async_start(self) -> None:
        self.async_stop()
        for key, handler in ((CONF_UNLOCK, self._on_unlock),
                             (CONF_LOCK_SCHOOL, self._on_lock_school),
                             (CONF_LOCK_WEEKEND, self._on_lock_weekend)):
            t = self.get_time(key)
            self._unsubs.append(async_track_time_change(
                self.hass, handler, hour=t.hour, minute=t.minute, second=t.second))
        # Stündlich neu berechnen: Kalender ändern sich und sind nach dem Start erst leer
        self._unsubs.append(async_track_time_change(
            self.hass, self._on_calendar_retry, minute=2, second=0))
        if not self.hass.is_running:
            @callback
            def _started(_hass: HomeAssistant) -> None:
                self._unsubs.append(async_call_later(self.hass, 60, self._on_calendar_retry))

            self._unsubs.append(async_at_started(self.hass, _started))
        self._unsubs.append(async_track_time_change(
            self.hass, self._on_new_day, hour=0, minute=1, second=0))
        self.hass.async_create_task(self.async_refresh_plan())
        if (until := self.bonus_until) is not None and self.online:
            self._schedule_bonus_end(until)
        if (until := self.ban_until) is not None:
            self._schedule_ban_end(until)
        elif self._state.get("ban_until"):      # während HA aus war abgelaufen
            self.hass.async_create_task(self._async_end_ban("Sperre abgelaufen"))

    @callback
    def async_stop(self) -> None:
        for unsub in self._unsubs:
            unsub()
        self._unsubs.clear()
        if self._bonus_unsub:
            self._bonus_unsub()
            self._bonus_unsub = None
        if self._ban_unsub:
            self._ban_unsub()
            self._ban_unsub = None
        self.request.async_cancel()

    async def _on_unlock(self, _now: datetime) -> None:
        if not self.schedule:
            return
        self._state["bonus_until"] = None
        self._save()
        if self.ban_until is None:
            await self.async_set_online(True, "Freigabe morgens")
        await self.async_refresh_plan()

    async def _on_new_day(self, _now: datetime) -> None:
        if self.limits.due():
            await self.limits.async_check()
        await self.async_refresh_plan()

    async def _on_lock_school(self, now: datetime) -> None:
        await self._on_lock(now, CONF_LOCK_SCHOOL)

    async def _on_lock_weekend(self, now: datetime) -> None:
        await self._on_lock(now, CONF_LOCK_WEEKEND)

    async def _on_lock(self, now: datetime, key: str) -> None:
        """Nur die Sperrzeit anwenden, die heute Abend gilt (morgen frei → Wochenende)."""
        tomorrow = dt_util.as_local(now).date() + timedelta(days=1)
        reason = await self.async_free_reason(tomorrow)
        if key != (CONF_LOCK_WEEKEND if reason else CONF_LOCK_SCHOOL):
            return
        label = f"Sperre {'frei morgen: ' + reason if reason else 'Schultag'}"
        await self._lock_by_schedule(label)
        await self.async_refresh_plan()

    async def _lock_by_schedule(self, reason: str) -> None:
        if not self.schedule:
            return
        if (until := self.bonus_until) is not None:
            _LOGGER.info("Kind %s: %s wegen Bonus bis %s verschoben", self.name, reason, until)
            self._schedule_bonus_end(until)
            return
        await self.async_set_online(False, reason)

    @callback
    def _schedule_bonus_end(self, until: datetime) -> None:
        if self._bonus_unsub:
            self._bonus_unsub()

        async def _end(_now: datetime) -> None:
            self._bonus_unsub = None
            self._state["bonus_until"] = None
            self._save()
            await self.async_set_online(False, "Bonuszeit abgelaufen")

        self._bonus_unsub = async_track_point_in_time(self.hass, _end, until)

    @callback
    def _schedule_ban_end(self, until: datetime) -> None:
        if self._ban_unsub:
            self._ban_unsub()

        async def _end(_now: datetime) -> None:
            self._ban_unsub = None
            await self._async_end_ban("Sperre abgelaufen")

        self._ban_unsub = async_track_point_in_time(self.hass, _end, until)

    async def _async_end_ban(self, reason: str) -> None:
        """Sperre beenden; online nur, wenn der Zeitplan es gerade erlaubt."""
        self._state["ban_until"] = None
        self._state["ban_label"] = None
        self._save()
        if self._ban_unsub:
            self._ban_unsub()
            self._ban_unsub = None
        if await self.async_in_free_window():
            await self.async_set_online(True, reason)
        else:
            _LOGGER.info("Kind %s: %s – bleibt bis zur Freigabe morgens gesperrt", self.name, reason)
            self._notify()

    # ------------------------------------------------------------ Bedienung
    async def async_set_schedule(self, enabled: bool) -> None:
        self._state[CONF_SCHEDULE] = enabled
        self._save()
        self._notify()

    async def async_set_free_days(self, calendars: list[str] | None = None,
                                  text_filter: str | None = None,
                                  filter_calendars: list[str] | None = None) -> None:
        if calendars is not None:
            self._state[CONF_FREE_CALENDARS] = list(calendars)
        if filter_calendars is not None:
            self._state[CONF_FREE_FILTER_CALENDARS] = list(filter_calendars)
        if text_filter is not None:
            self._state[CONF_FREE_FILTER] = text_filter
        self._save()
        await self.async_refresh_plan()

    async def async_set_time(self, key: str, value: time) -> None:
        self._state[key] = value.isoformat()
        self._save()
        self.async_start()          # startet auch die Plan-Neuberechnung
        self._notify()

    async def async_ban(self, choice: str | None = None, days: int | None = None) -> datetime:
        """Längere Sperre: sofort offline bis zur Freigabezeit am Ende-Tag (ab heute gerechnet;
        erneutes Setzen ersetzt eine laufende Sperre)."""
        today = dt_util.now().date()
        if days:
            end_day, label = today + timedelta(days=days), f"{days} Tage"
        elif choice in BAN_CHOICES:
            label, d, months = BAN_CHOICES[choice]
            end_day = add_months(today, months) + timedelta(days=d)
        else:
            raise UniFiApiError(f"Unbekannte Sperrdauer: {choice}")
        tz = dt_util.get_default_time_zone()
        until = datetime.combine(end_day, self.get_time(CONF_UNLOCK), tzinfo=tz)
        await self.async_cancel_bonus()
        self._state["ban_until"] = until.isoformat()
        self._state["ban_label"] = label
        self._save()
        self._schedule_ban_end(until)
        for which in (0, 1):            # direkt sperren (async_set_online(False) prüft nichts)
            p = self.policy(which)
            if p is not None and not p.get("enabled"):
                await self.coordinator.async_update_object(FW, p, {"enabled": True})
        _LOGGER.info("Kind %s: gesperrt für %s bis %s", self.name, label, until)
        self.hass.loop.call_later(VERIFY_DELAY_S, lambda: self.hass.async_create_task(
            self._async_verify(False)))
        self._notify()
        return until

    async def async_cancel_ban(self) -> None:
        if self._state.get("ban_until"):
            await self._async_end_ban("Sperre aufgehoben")

    async def async_bonus(self, minutes: int, after_lock: bool = False) -> datetime:
        """Bonuszeit: gesperrt → sofort frei bis jetzt+x; frei → abendliche Sperre verschiebt sich.

        ``after_lock``: ab der heutigen Sperrzeit rechnen, wenn sie noch bevorsteht.
        """
        if (ban := self.ban_until) is not None:
            raise UniFiApiError(f"{self.name} ist gesperrt bis "
                                f"{dt_util.as_local(ban):%d.%m.%Y %H:%M} – kein Bonus möglich")
        now = dt_util.utcnow()
        start = max(now, self.bonus_until or now)
        if after_lock and self.online and (lock := self.lock_today) is not None:
            start = max(start, dt_util.as_utc(lock))
        until = start + timedelta(minutes=minutes)
        self._state["bonus_until"] = until.isoformat()
        self._save()
        if self.online is False:
            await self.async_set_online(True, f"Bonus {minutes} min")
            self._schedule_bonus_end(until)
        elif self._bonus_unsub:          # läuft schon ein Bonus nach der Sperrzeit → verlängern
            self._schedule_bonus_end(until)
        self._notify()
        return until

    async def async_cancel_bonus(self) -> None:
        self._state["bonus_until"] = None
        self._save()
        if self._bonus_unsub:
            self._bonus_unsub()
            self._bonus_unsub = None
        self._notify()


class KidManager:
    """Alle Kinderprofile einer Config-Entry; Zustand persistent in einem Store."""

    def __init__(self, hass: HomeAssistant, coordinator: UniFiCoordinator) -> None:
        self.hass = hass
        self.coordinator = coordinator
        entry = coordinator.config_entry
        self._store: Store = Store(hass, 1, f"{DOMAIN}.{entry.entry_id}.kids")
        self._data: dict[str, Any] = {}
        self.kids: dict[str, Kid] = {}
        self._unsubs: list[Callable[[], None]] = []

    def limited_networks(self) -> set[str]:
        return {k.network_id for k in self.kids.values() if k.limits.limits}

    @callback
    def _on_data(self) -> None:
        for kid in self.kids.values():
            if kid.limits.due():
                self.hass.async_create_task(kid.limits.async_check())

    async def _on_action(self, event: Event) -> None:
        action = str(event.data.get("action") or "")
        if not action.startswith(ACTION_PREFIX):
            return
        token, _, minutes = action.removeprefix(ACTION_PREFIX).partition("_")
        for kid in self.kids.values():
            if await kid.request.async_answer(token, int(minutes) if minutes.isdigit() else 0):
                return

    def _save(self) -> None:
        self._store.async_delay_save(lambda: self._data, 2)

    async def async_setup(self) -> None:
        self._data = await self._store.async_load() or {"kids": {}}
        entry = self.coordinator.config_entry
        current = {sid: s for sid, s in entry.subentries.items() if s.subentry_type == SUBENTRY_KID}
        # entfernte Kinder aufräumen: Sperr-Policies löschen, Netz + Geräte bleiben
        for sid in [s for s in self._data["kids"] if s not in current]:
            await self._async_cleanup(sid, self._data["kids"].pop(sid))
        for sid, sub in current.items():
            state = self._data["kids"].setdefault(sid, {})
            old_name = state.get("name")
            state["name"] = sub.data[CONF_NAME]
            state["network_id"] = sub.data[CONF_NETWORK]
            if sub.data.get("rev") != state.get("rev"):   # neu angelegt / neu konfiguriert
                for key in SYNC_KEYS:
                    if key in sub.data:
                        state[key] = sub.data[key]
                state["rev"] = sub.data.get("rev")
            kid = Kid(self.hass, self.coordinator, sub, state, self._save)
            if old_name and old_name != kid.name:
                await self._async_rename_policies(old_name, kid.name)
            try:
                await kid.async_ensure_policies()
            except UniFiApiError as err:
                _LOGGER.warning("Kind %s: Policies nicht anlegbar: %s", kid.name, err)
            kid.async_start()
            self.kids[sid] = kid
        self._save()
        self._unsubs = [
            self.coordinator.async_add_listener(self._on_data),
            self.hass.bus.async_listen("mobile_app_notification_action", self._on_action)]

    @callback
    def async_unload(self) -> None:
        for unsub in self._unsubs:
            unsub()
        self._unsubs.clear()
        for kid in self.kids.values():
            kid.async_stop()

    async def _async_rename_policies(self, old: str, new: str) -> None:
        for old_name, new_name in zip(policy_names(old), policy_names(new), strict=True):
            for p in list(self.coordinator.data.config.get(FW, {}).values()):
                if p.get("name") == old_name:
                    await self.coordinator.async_update_object(FW, p, {"name": new_name})

    async def _async_cleanup(self, sid: str, state: dict[str, Any]) -> None:
        name = state.get("name")
        if not name:
            return
        for pname in policy_names(name):
            for p in list(self.coordinator.data.config.get(FW, {}).values()):
                if p.get("name") == pname and not is_system(p):
                    try:
                        await self.coordinator.async_delete_object(FW, p)
                        _LOGGER.info("Kind %s entfernt: Policy „%s“ gelöscht", name, pname)
                    except UniFiApiError as err:
                        _LOGGER.warning("Policy „%s“ nicht löschbar: %s", pname, err)

    def find(self, ident: str) -> Kid | None:
        for sid, kid in self.kids.items():
            if ident in (sid, kid.network_id) or ident.lower() == kid.name.lower():
                return kid
        return None

    async def async_assign_device(self, mac: str, network_id: str | None) -> None:
        """Gerät einem Netz zuordnen (Override) – None hebt die Zuordnung auf – und neu verbinden."""
        mac = mac.lower()
        user = self.coordinator.data.users.get(mac)
        if user is None:
            raise UniFiApiError(f"Gerät {mac} ist dem Controller nicht bekannt")
        changes: dict[str, Any] = (
            {"virtual_network_override_enabled": True, "virtual_network_override_id": network_id}
            if network_id else {"virtual_network_override_enabled": False})
        # Feste IP: im Zielnetz behalten, sonst aufheben (sonst bekommt das Gerät keine Adresse)
        if user.get("use_fixedip") and user.get("fixed_ip"):
            net = self.coordinator.data.config.get("networks", {}).get(network_id or "")
            try:
                inside = bool(net) and ipaddress.ip_address(user["fixed_ip"]) in \
                    ipaddress.ip_interface(net["ip_subnet"]).network
            except (KeyError, ValueError):
                inside = False
            if inside:
                changes["network_id"] = network_id
            else:
                changes["use_fixedip"] = False
        await self.coordinator.async_update_object("users", user, changes)
        if mac in self.coordinator.data.clients:
            try:
                await self.coordinator.client.stamgr("kick-sta", mac)
            except UniFiApiError:
                pass   # kabelgebunden o. ä. – Zuordnung greift beim nächsten Verbinden
