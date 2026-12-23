"""Wann war ein Gerät wirklich zuletzt da? – und Warnung je Gerätegruppe, wenn es zu lange her ist.

UniFi setzt ``last_seen`` bei WLAN-Geräten auch dann neu, wenn nur das Gateway eine alte Sitzung
beendet. Für WLAN-Clients zählt deshalb die letzte Sitzung mit Access Point, sonst ``last_seen``.
"""
from __future__ import annotations

import asyncio
from collections.abc import Iterable, Iterator
import logging
import time
from typing import TYPE_CHECKING, Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .api import UniFiApiError
from .const import DOMAIN
from .entity import client_name
from .groups import CONF_GROUP_WARN, HARDWARE, SUBENTRY_GROUP, client_subentry
from .notifications import async_send

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator

_LOGGER = logging.getLogger(__name__)
SESSION_DAYS = 30
SESSION_LIMIT = 30
RECHECK_S = 1800
PER_RUN = 6


async def async_sessions(coordinator: UniFiCoordinator, mac: str, now: float) -> list[dict]:
    res = await coordinator.client.request("POST", "stat/session", {
        "type": "all", "start": int(now - SESSION_DAYS * 86400), "end": int(now),
        "mac": mac, "_limit": SESSION_LIMIT, "_sort": "-assoc_time"})
    return [s for s in res or [] if str(s.get("mac") or "").lower() == mac]


def _day(ts: float) -> str:
    return dt_util.as_local(dt_util.utc_from_timestamp(ts)).strftime("%d.%m. %H:%M")


class OfflineWatch:
    def __init__(self, coordinator: UniFiCoordinator) -> None:
        self.coordinator = coordinator
        self._store: Store = Store(coordinator.hass, 1,
                                   f"{DOMAIN}.{coordinator.config_entry.entry_id}.offline")
        self._ap_seen: dict[str, float] = {}     # Ende der letzten Sitzung mit Access Point
        self._online: dict[str, float] = {}      # selbst verbunden gesehen
        self._checked: dict[str, float] = {}     # Sitzungen abgefragt (Zeitpunkt)
        self._reported: dict[str, list[str]] = {}
        self.overdue: dict[str, dict[str, float]] = {}      # Gruppe → MAC → zuletzt da
        self._busy = False

    # ---- Zuletzt da ---------------------------------------------------------------------
    def add_sessions(self, mac: str, sessions: Iterable[dict], now: float) -> None:
        self._checked[mac] = now
        ends = [float(s["assoc_time"]) + float(s.get("duration") or 0)
                for s in sessions if s.get("ap_mac") and s.get("assoc_time")]
        if ends:
            self._ap_seen[mac] = min(max(ends), now)

    def is_online(self, mac: str) -> bool:
        data = self.coordinator.data
        if (dev := data.devices.get(mac)) is not None:
            from .binary_sensor import ONLINE_STATES  # noqa: PLC0415

            return dev.get("state") in ONLINE_STATES
        c = data.clients.get(mac)
        return c is not None and bool(c.get("is_wired") or c.get("ap_mac"))

    def seen(self, mac: str) -> float:
        """Zeitpunkt (Unix) – 0, wenn unbekannt."""
        data = self.coordinator.data
        src = data.devices.get(mac) or data.clients.get(mac) or data.users.get(mac) or {}
        last = float(src.get("last_seen") or 0)
        if self.is_online(mac):
            if mac not in data.devices:
                self._online[mac] = max(last, self._online.get(mac, 0))
            return last
        if mac not in data.devices and not src.get("is_wired") and \
                (known := max(self._ap_seen.get(mac, 0), self._online.get(mac, 0))):
            return known
        return last

    # ---- Warnung je Gruppe --------------------------------------------------------------
    def groups(self) -> Iterator[tuple[str, str, float, bool]]:
        """(Untereintrag, Name, Frist in Sekunden, mit UniFi-Geräten)."""
        for sid, sub in self.coordinator.config_entry.subentries.items():
            if sub.subentry_type == SUBENTRY_GROUP and (h := sub.data.get(CONF_GROUP_WARN)):
                yield sid, sub.title, float(h) * 3600, \
                    client_subentry(self.coordinator, HARDWARE) == sid

    def members(self, sid: str, hardware: bool) -> list[str]:
        data = self.coordinator.data
        out = [m for m, u in data.users.items() if m not in data.devices
               and not u.get("blocked") and client_subentry(self.coordinator, m) == sid]
        return out + (list(data.devices) if hardware else [])

    async def async_setup(self) -> None:
        self._reported = await self._store.async_load() or {}
        entry = self.coordinator.config_entry
        entry.async_on_unload(self.coordinator.async_add_listener(self._handle))

    @callback
    def _handle(self) -> None:
        if self._busy or not self.coordinator.last_update_success or \
                (not self._reported and not any(True for _ in self.groups())):
            return
        self._busy = True
        self.coordinator.config_entry.async_create_background_task(
            self.coordinator.hass, self._async_run(), f"{DOMAIN}_offline_watch",
            eager_start=False)

    async def _async_run(self) -> None:
        try:
            await self._async_check()
        finally:
            self._busy = False

    def _name(self, mac: str) -> str:
        data = self.coordinator.data
        if dev := data.devices.get(mac):
            return dev.get("name") or mac
        return client_name(data.users.get(mac, {}), mac)

    async def _async_check(self) -> None:
        now = time.time()
        data = self.coordinator.data
        groups = [(sid, title, limit, self.members(sid, hw))
                  for sid, title, limit, hw in self.groups()]
        # Schlafende WLAN-Geräte verpasst der Abruf alle 30 s – dafür gibt es die Sitzungen
        due = [m for *_, macs in groups for m in macs
               if m not in data.devices and not self.is_online(m)
               and not (data.users.get(m) or {}).get("is_wired")
               and now - self._checked.get(m, 0) >= RECHECK_S]
        due.sort(key=lambda m: self._checked.get(m, 0))
        await asyncio.gather(*(self._async_fetch(m, now) for m in due[:PER_RUN]))
        overdue: dict[str, dict[str, float]] = {}
        for sid, _title, limit, macs in groups:
            overdue[sid] = {}
            for mac in macs:
                if self.is_online(mac):
                    self.seen(mac)
                    continue
                wired = mac in data.devices or (data.users.get(mac) or {}).get("is_wired")
                if not wired and mac not in self._checked:
                    if mac in self._reported.get(sid, []):    # Neustart: Meldung beibehalten
                        overdue[sid][mac] = self.seen(mac)
                    continue
                seen = self.seen(mac)
                if seen and now - seen > limit:
                    overdue[sid][mac] = seen
        changed = overdue != self.overdue
        self.overdue = overdue
        await self._async_report(groups)
        if changed:
            self.coordinator.async_update_listeners()

    async def _async_fetch(self, mac: str, now: float) -> None:
        try:
            self.add_sessions(mac, await async_sessions(self.coordinator, mac, now), now)
        except UniFiApiError as err:
            _LOGGER.debug("Sitzungen von %s nicht abrufbar: %s", mac, err)
            self._checked[mac] = now

    async def _async_report(self, groups: list[tuple[str, str, float, list[str]]]) -> None:
        reported = {sid: sorted(macs) for sid, macs in self.overdue.items() if macs}
        if reported == self._reported:
            return
        old, self._reported = self._reported, reported
        await self._store.async_save(reported)
        for sid, title, _limit, macs in groups:
            before = set(old.get(sid, [])) & set(macs)
            current = self.overdue[sid]
            new, back = set(current) - before, before - set(current)
            if not new and not back:
                continue
            names = ", ".join(f"{self._name(m)} (zuletzt {_day(current[m])})"
                              for m in sorted(current, key=self._name))
            if new:
                head = f"⚠️ {title}: {len(current)} " \
                       f"{'Gerät meldet' if len(current) == 1 else 'Geräte melden'} sich nicht"
                text = names
            else:
                head = f"✅ {title}: {', '.join(sorted(self._name(m) for m in back))} wieder da"
                text = f"Weiter offline: {names}" if current else "Alle Geräte der Gruppe sind da."
            await async_send(self.coordinator.hass, self.coordinator.config_entry.options,
                             "offline", head, text,
                             {"tag": f"unifi_offline_{sid}", "group": "unifi",
                              **({"priority": "high", "ttl": 0} if new else {})})


def async_remove_stale_entities(hass: HomeAssistant, coordinator: UniFiCoordinator) -> None:
    """Sensoren von Gruppen ohne Warnung (oder gelöschten Gruppen) entfernen."""
    entry = coordinator.config_entry
    valid = {f"{entry.entry_id}_group_overdue_{sid}" for sid, *_ in coordinator.offline.groups()}
    reg = er.async_get(hass)
    for ent in er.async_entries_for_config_entry(reg, entry.entry_id):
        if ent.unique_id.startswith(f"{entry.entry_id}_group_overdue_") and \
                ent.unique_id not in valid:
            reg.async_remove(ent.entity_id)


def overdue_attrs(coordinator: UniFiCoordinator, sid: str) -> dict[str, Any]:
    watch = coordinator.offline
    return {"geraete": {watch._name(m): _day(ts)  # noqa: SLF001
                        for m, ts in watch.overdue.get(sid, {}).items()}}
