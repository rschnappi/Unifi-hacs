"""Datenverbrauch, letzte Ziele und letzte Verbindungen je Client (Option ``client_traffic``).

* Verbrauch: Traffic-Auswertung des Gateways, ein Abruf je Zeitraum für alle Clients. Heute alle
  15 min, abgeschlossene Tage und Monate einmalig – sie bleiben in HA gespeichert, auch wenn der
  Controller sie später löscht.
* Ziele/Verbindungen: je Client ein kleiner Abruf, reihum wenige pro Zyklus. Schlafende Geräte
  werden nur abgefragt, wenn sie wieder im Netz waren. Diese Listen werden nicht gespeichert.
"""
from __future__ import annotations

import asyncio
from collections.abc import Iterable
from datetime import date, timedelta
import logging
import time
from typing import TYPE_CHECKING, Any

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity, SensorStateClass
from homeassistant.const import UnitOfInformation
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .api import UniFiApiError
from .const import DOMAIN
from .flows import FLOWS_PATH
from .offline import async_sessions
from .quality import _ClientLive, named_macs

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator, UniFiData

_LOGGER = logging.getLogger(__name__)

TODAY_S, MONTH_S, DETAIL_S = 900, 3600, 300
SETTLE_S = 1200            # so lange nach Tagesende gilt ein Tag als vollständig
KEEP_DAYS, KEEP_MONTHS = 31, 13
BACKFILL_PER_RUN = 3       # nachgeladene Tage/Monate je Zyklus
DETAILS_PER_RUN = 6        # Clients je Zyklus
FLOW_DAYS = 7
SHOWN = 10

Usage = dict[str, list[int]]          # MAC → [empfangen, gesendet] in Byte


def parse_usage(res: Any) -> Usage:
    out: Usage = {}
    for c in (res or {}).get("client_usage_by_app") or [] if isinstance(res, dict) else []:
        mac = str((c.get("client") or {}).get("mac") or "").lower()
        if not mac:
            continue
        acc = out.setdefault(mac, [0, 0])
        for app in c.get("usage_by_app") or []:
            acc[0] += int(app.get("bytes_received") or 0)
            acc[1] += int(app.get("bytes_transmitted") or 0)
    return out


def _local(ts: float) -> str:
    return dt_util.as_local(dt_util.utc_from_timestamp(ts)).strftime("%Y-%m-%d %H:%M")


def summarize_flows(flows: Iterable[dict]) -> list[dict[str, Any]]:
    """Neueste Ziele zuerst; gleiche Ziele zusammengefasst (Anzahl, Datenmenge)."""
    out: dict[tuple, dict[str, Any]] = {}
    for f in sorted(flows, key=lambda f: -(f.get("time") or 0)):
        dst = f.get("destination") or {}
        name = (dst.get("domains") or [None])[0] or dst.get("client_name") \
            or dst.get("device_name") or dst.get("ip")
        service = f.get("service")
        if service in (None, "OTHER"):
            service = f.get("protocol")
        size = int((f.get("traffic_data") or {}).get("bytes_total") or 0)
        blocked = f.get("action") == "blocked"
        row = out.setdefault((name, service, blocked), {
            "zeit": _local((f.get("time") or 0) / 1000), "ziel": name, "dienst": service,
            "land": dst.get("region"), "blockiert": blocked, "anzahl": 0, "kb": 0.0,
            "_extern": f.get("direction") == "outgoing"})
        row["anzahl"] += int(f.get("count") or 1)
        row["kb"] = round(row["kb"] + size / 1000, 1)
    return list(out.values())


def _mb(size: Any) -> float | None:
    return None if size is None else round(float(size) / 1e6, 2)


def summarize_sessions(sessions: Iterable[dict], names: dict[str, dict], wired: bool = False,
                       live: dict | None = None) -> list[dict[str, Any]]:
    """Neueste zuerst, die laufende Verbindung (``live``) voran – der Controller führt sie erst
    nach dem Trennen als Sitzung. WLAN-Clients: ohne die Sitzungen, die nur das Gateway zählt –
    sie haben keinen Access Point und laufen weiter, während das Gerät schläft.
    UniFi zählt aus Sicht des Access Points/Switches: ``tx`` ist der Download des Geräts."""

    def row(start: float, end: str, duration: float, src: dict, prefix: str = "") -> dict:
        up = str(src.get("ap_mac") or src.get("sw_mac") or "").lower()
        return {"von": _local(start), "bis": end, "dauer_min": round(duration / 60, 1),
                "access_point": (names.get(up) or {}).get("name") or up or None,
                "download_mb": _mb(src.get(f"{prefix}tx_bytes")),
                "upload_mb": _mb(src.get(f"{prefix}rx_bytes"))}

    out = []
    since = float((live or {}).get("assoc_time") or 0)
    if live and since and (wired or live.get("ap_mac")):
        out.append(row(since, "verbunden", max(0.0, time.time() - since), live,
                       "wired-" if live.get("is_wired") else ""))
    for s in sorted(sessions, key=lambda s: -(s.get("assoc_time") or 0)):
        start, duration = s.get("assoc_time"), int(s.get("duration") or 0)
        # negative Dauer: fehlerhafter Eintrag des Controllers
        if not start or duration < 0 or start == since or not (wired or s.get("ap_mac")):
            continue
        out.append(row(start, _local(start + duration), duration, s))
    return out[:SHOWN]


def month_start(day: date, back: int = 0) -> date:
    idx = day.year * 12 + day.month - 1 - back
    return date(idx // 12, idx % 12 + 1, 1)


def _ms(day: date) -> int:
    return int(dt_util.start_of_local_day(day).timestamp() * 1000)


class ClientTraffic:
    def __init__(self, coordinator: UniFiCoordinator) -> None:
        self.coordinator = coordinator
        entry = coordinator.config_entry
        self._store: Store = Store(
            coordinator.hass, 1, f"{DOMAIN}.{entry.entry_id}.client_traffic")
        self._loaded = self._running = False
        self.days: dict[str, Usage] = {}
        self.months: dict[str, Usage] = {}
        self.today: tuple[str, Usage] | None = None
        self.month: tuple[str, Usage] | None = None
        self._today_at = self._month_at = 0.0
        self.flows: dict[str, list[dict]] = {}
        self.sessions: dict[str, list[dict]] = {}
        self._fetched: dict[str, float] = {}
        self._error: str | None = None

    # ---- Abruf ---------------------------------------------------------------------------
    def async_start(self, data: UniFiData) -> None:
        """Im Hintergrund, damit der normale Abruf nicht warten muss."""
        if self._running:
            return
        self._running = True
        self.coordinator.config_entry.async_create_background_task(
            self.coordinator.hass, self._async_run(data), f"{DOMAIN}_client_traffic",
            eager_start=False)

    async def _async_run(self, data: UniFiData) -> None:
        try:
            changed = await self._async_usage()
            changed |= await self._async_details(data)
            self._error = None
        except UniFiApiError as err:
            changed = False
            if str(err) != self._error:
                _LOGGER.warning("Datenverbrauch je Client nicht abrufbar: %s", err)
            self._error = str(err)
            self._today_at = self._month_at = time.monotonic()    # erst später wieder versuchen
        finally:
            self._running = False
        if changed:
            self.coordinator.async_update_listeners()

    async def async_unload(self) -> None:
        """Beim Neuladen nichts verlieren, was noch auf das Speichern wartet."""
        if self._loaded:
            await self._store.async_save({"days": self.days, "months": self.months})

    async def _async_fetch(self, first: date, end_ms: int) -> Usage:
        return parse_usage(await self.coordinator.client.request(
            "GET", f"v2/traffic?start={_ms(first)}&end={end_ms}&includeUnidentified=true"))

    async def _async_usage(self) -> bool:
        if not self._loaded:
            stored = await self._store.async_load() or {}
            self.days, self.months = stored.get("days") or {}, stored.get("months") or {}
            self._loaded = True
        now, mono = dt_util.now(), time.monotonic()
        today, now_ms = now.date(), int(now.timestamp() * 1000)
        changed = False
        if self.today is None or self.today[0] != today.isoformat() or \
                mono - self._today_at >= TODAY_S:
            self.today = (today.isoformat(), await self._async_fetch(today, now_ms))
            self._today_at, changed = mono, True
        first = month_start(today)
        if self.month is None or self.month[0] != first.strftime("%Y-%m") or \
                mono - self._month_at >= MONTH_S:
            self.month = (first.strftime("%Y-%m"), await self._async_fetch(first, now_ms))
            self._month_at, changed = mono, True
        if self._error is not None and not changed:
            return False
        # Abgeschlossene Tage und Monate, neueste zuerst
        missing = [(self.days, d.isoformat(), d, d + timedelta(days=1))
                   for d in (today - timedelta(days=i) for i in range(1, KEEP_DAYS + 1))
                   if d.isoformat() not in self.days]
        missing += [(self.months, m.strftime("%Y-%m"), m, month_start(today, i - 1))
                    for i in range(1, KEEP_MONTHS)
                    if (m := month_start(today, i)).strftime("%Y-%m") not in self.months]
        missing = [x for x in missing if _ms(x[3]) + SETTLE_S * 1000 <= now_ms]
        for target, key, start, end in missing[:BACKFILL_PER_RUN]:
            target[key] = await self._async_fetch(start, _ms(end))
            changed = True
        if missing:
            oldest = (today - timedelta(days=KEEP_DAYS)).isoformat()
            self.days = {k: v for k, v in self.days.items() if k >= oldest}
            oldest = month_start(today, KEEP_MONTHS).strftime("%Y-%m")
            self.months = {k: v for k, v in self.months.items() if k >= oldest}
            self._store.async_delay_save(
                lambda: {"days": self.days, "months": self.months}, 10)
        return changed

    def _due(self, data: UniFiData, mac: str, now: float) -> bool:
        last = self._fetched.get(mac)
        if last is None:
            return True
        if now - last < DETAIL_S:
            return False
        # Flows werden erst nach ihrem Ende gemeldet → nach dem Trennen noch einmal holen
        seen = float((data.users.get(mac) or {}).get("last_seen") or 0)
        return mac in data.clients or last < seen + 600

    async def _async_details(self, data: UniFiData) -> bool:
        now = time.time()
        due = sorted((m for m in named_macs(data) if self._due(data, m, now)),
                     key=lambda m: self._fetched.get(m, 0))[:DETAILS_PER_RUN]
        await asyncio.gather(*(self._async_detail(data, mac, now) for mac in due))
        return bool(due)

    async def _async_detail(self, data: UniFiData, mac: str, now: float) -> None:
        self._fetched[mac] = now
        request = self.coordinator.client.request
        flows, sessions = await asyncio.gather(
            request("POST", FLOWS_PATH, {
                "timestampFrom": int((now - FLOW_DAYS * 86400) * 1000),
                "timestampTo": int(now * 1000), "pageNumber": 0, "pageSize": 50,
                "source_mac": [mac]}),
            async_sessions(self.coordinator, mac, now),
            return_exceptions=True)
        # Einzelne Funktion nicht verfügbar → die andere trotzdem zeigen
        for res in (flows, sessions):
            if isinstance(res, BaseException) and not isinstance(res, UniFiApiError):
                raise res
        if not isinstance(flows, BaseException):
            rows = (flows.get("data") if isinstance(flows, dict) else flows) or []
            # falls ein Controller den Filter ignoriert: nur eigene Flows
            self.flows[mac] = summarize_flows(
                f for f in rows if str((f.get("source") or {}).get("mac") or "").lower() == mac)
        if not isinstance(sessions, BaseException):
            self.coordinator.offline.add_sessions(mac, sessions, now)
            self.sessions[mac] = summarize_sessions(
                sessions,
                data.devices, wired=bool((data.users.get(mac) or {}).get("is_wired")),
                live=data.clients.get(mac))

    # ---- Auswertung ----------------------------------------------------------------------
    def last_days(self, mac: str, count: int) -> dict[str, list[int]]:
        """Datum → [empfangen, gesendet], heute zuerst; Tage ohne Daten fehlen."""
        today = dt_util.now().date()
        out = {}
        for i in range(count):
            key = (today - timedelta(days=i)).isoformat()
            src = self.days.get(key)
            if i == 0:
                src = self.today[1] if self.today and self.today[0] == key else None
            if src is not None:
                out[key] = src.get(mac, [0, 0])
        return out

    def month_usage(self, mac: str, back: int) -> list[int] | None:
        key = month_start(dt_util.now().date(), back).strftime("%Y-%m")
        if back == 0:
            src = self.month[1] if self.month and self.month[0] == key else None
        else:
            src = self.months.get(key)
        return None if src is None else src.get(mac, [0, 0])


# ------------------------------------------------------------------------------ Entitäten
class _UsageSensor(_ClientLive, SensorEntity):
    _attr_device_class = SensorDeviceClass.DATA_SIZE
    _attr_suggested_display_precision = 2
    _attr_icon = "mdi:swap-vertical"
    _unrecorded_attributes = frozenset({"tage_mb", "monate_gb", "download", "upload"})
    _factor = 1_000_000

    def __init__(self, coordinator: UniFiCoordinator, mac: str, key: str, name: str) -> None:
        super().__init__(coordinator, mac, f"client_traffic_{key}_{mac}", f"Datenverbrauch {name}")

    @property
    def traffic(self) -> ClientTraffic:
        return self.coordinator.traffic

    def _usage(self) -> list[int] | None:
        raise NotImplementedError

    @property
    def native_value(self) -> float | None:
        use = self._usage()
        return None if use is None else round(sum(use) / self._factor, 3)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        rx, tx = self._usage() or (0, 0)
        return {"download": round(rx / self._factor, 2), "upload": round(tx / self._factor, 2)}


class DaysUsage(_UsageSensor):
    _attr_native_unit_of_measurement = UnitOfInformation.MEGABYTES

    def __init__(self, coordinator: UniFiCoordinator, mac: str, days: int) -> None:
        super().__init__(coordinator, mac, f"{days}d", "heute" if days == 1 else f"{days} Tage")
        self._days = days
        if days == 1:
            self._attr_state_class = SensorStateClass.TOTAL_INCREASING

    def _usage(self) -> list[int] | None:
        rows = list(self.traffic.last_days(self._mac, self._days).values())
        return [sum(r[0] for r in rows), sum(r[1] for r in rows)] if rows else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        attrs = super().extra_state_attributes
        if self._days > 1:
            attrs["tage_mb"] = {d: round(sum(v) / 1e6, 2) for d, v in
                                self.traffic.last_days(self._mac, KEEP_DAYS).items()}
        return attrs


class MonthUsage(_UsageSensor):
    _attr_native_unit_of_measurement = UnitOfInformation.GIGABYTES
    _factor = 1_000_000_000

    def __init__(self, coordinator: UniFiCoordinator, mac: str, back: int) -> None:
        super().__init__(coordinator, mac, "last_month" if back else "month",
                         "letzter Monat" if back else "Monat")
        self._back = back
        if not back:
            self._attr_state_class = SensorStateClass.TOTAL_INCREASING

    def _usage(self) -> list[int] | None:
        return self.traffic.month_usage(self._mac, self._back)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        attrs = super().extra_state_attributes
        if not self._back:
            today = dt_util.now().date()
            attrs["monate_gb"] = {
                month_start(today, i).strftime("%Y-%m"): round(sum(use) / 1e9, 2)
                for i in range(KEEP_MONTHS)
                if (use := self.traffic.month_usage(self._mac, i)) and sum(use)}
        return attrs


class LastDestination(_ClientLive, SensorEntity):
    """Letztes Ziel im Internet (sonst im Heimnetz), die letzten Ziele als Attribut."""

    _attr_icon = "mdi:web"
    _unrecorded_attributes = frozenset({"letzte_ziele"})

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, f"client_destination_{mac}", "Letztes Ziel")

    @property
    def _rows(self) -> list[dict]:
        return self.coordinator.traffic.flows.get(self._mac) or []

    @property
    def native_value(self) -> str | None:
        rows = self._rows
        row = next((r for r in rows if r["_extern"]), rows[0] if rows else None)
        return str(row["ziel"])[:255] if row and row["ziel"] else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"letzte_ziele": [{k: v for k, v in r.items() if k != "_extern"}
                                 for r in self._rows[:SHOWN]]}


def traffic_sensors(coordinator: UniFiCoordinator) -> Iterable[SensorEntity]:
    if coordinator.traffic is None:
        return
    for mac in named_macs(coordinator.data):
        yield DaysUsage(coordinator, mac, 1)
        yield DaysUsage(coordinator, mac, 7)
        yield MonthUsage(coordinator, mac, 0)
        yield MonthUsage(coordinator, mac, 1)
        yield LastDestination(coordinator, mac)
