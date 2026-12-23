"""Warnung bei ungewöhnlichem Verbrauch und Wochenbericht (beides per Option)."""
from __future__ import annotations

from datetime import date, datetime, timedelta
import logging
import os
from typing import TYPE_CHECKING, Any

from homeassistant.core import callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.event import async_track_time_change
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import CONF_USAGE_ALERT, CONF_WEEKLY_REPORT, DOMAIN
from .entity import client_name
from .notifications import async_send

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator
    from .traffic import Usage

_LOGGER = logging.getLogger(__name__)

# (Index in [empfangen, gesendet], Mindestmenge in Byte, Text). Beim Upload früher warnen:
# Smart-Home-Geräte senden normalerweise kaum etwas.
DIRECTIONS = ((1, 500_000_000, "hochgeladen"), (0, 10_000_000_000, "heruntergeladen"))
FACTOR = 2                 # so viel mehr als am stärksten der letzten Tage
MIN_DAYS = 7               # erst ab so vielen gespeicherten Tagen vergleichen
MIN_ACTIVE_DAYS = 3        # … und so vielen Tagen, an denen das Gerät etwas übertragen hat
REPORT_DAYS = 7
KEEP_DAYS = 15
OUTAGE_MIN_S = 60
COUNTERS = ("threats", "bans", "fw_blocks", "ha_login")
REPORT_HOUR = 18


def unusual_usage(today: Usage, days: dict[str, Usage]) -> list[tuple[str, int, int, int]]:
    """(MAC, Richtung, heute, bisheriger Höchstwert) – größte Überschreitung zuerst."""
    if len(days) < MIN_DAYS:
        return []
    found = []
    for mac, use in today.items():
        for idx, minimum, _text in DIRECTIONS:
            earlier = [d.get(mac, [0, 0])[idx] for d in days.values()]
            peak = max(earlier)
            if use[idx] >= minimum and use[idx] > FACTOR * peak and \
                    sum(1 for v in earlier if v) >= MIN_ACTIVE_DAYS:
                found.append((mac, idx, use[idx], peak))
    return sorted(found, key=lambda f: -f[2])


def size(value: float) -> str:
    gb = value / 1e9
    text = f"{value / 1e6:.0f} MB" if gb < 1 else f"{gb:.0f} GB" if gb >= 20 else f"{gb:.1f} GB"
    return text.replace(".", ",")


class Insights:
    def __init__(self, coordinator: UniFiCoordinator) -> None:
        self.coordinator = coordinator
        opts = coordinator.config_entry.options
        self.alert = bool(opts.get(CONF_USAGE_ALERT)) and coordinator.traffic is not None
        self.report = bool(opts.get(CONF_WEEKLY_REPORT))
        self._store: Store = Store(coordinator.hass, 1,
                                   f"{DOMAIN}.{coordinator.config_entry.entry_id}.insights")
        self._days: dict[str, dict[str, int]] = {}        # Datum → Zähler
        self._outages: list[list[float | None]] = []      # [Beginn, Ende]
        self._alerted: dict[str, list[str]] = {}          # Datum → ["mac/richtung"]
        self._checked: Any = None

    async def async_setup(self) -> None:
        data = await self._store.async_load() or {}
        self._days = data.get("days") or {}
        self._outages = data.get("outages") or []
        self._alerted = data.get("alerted") or {}
        entry = self.coordinator.config_entry
        entry.async_on_unload(self.coordinator.async_add_listener(self._handle))
        if self.report:
            entry.async_on_unload(async_track_time_change(
                self.coordinator.hass, self._on_time, hour=REPORT_HOUR, minute=0, second=0))

    async def async_unload(self) -> None:
        await self._store.async_save(self._data())

    def _data(self) -> dict[str, Any]:
        return {"days": self._days, "outages": self._outages, "alerted": self._alerted}

    # ---- laufend ------------------------------------------------------------------------
    @callback
    def _handle(self) -> None:
        c = self.coordinator
        if not c.data or not c.last_update_success:
            return
        changed = self._count() | self._watch_internet()
        if self.alert and c.traffic.today and c.traffic.today is not self._checked:
            self._checked = c.traffic.today
            changed |= self._check_usage(*c.traffic.today)
        if changed:
            self._store.async_delay_save(self._data, 60)

    def _count(self) -> bool:
        logs, today = self.coordinator.logs, dt_util.now().date()
        if logs is None:
            return False
        now = {k: logs.stat(k) for k in COUNTERS}
        if self._days.get(today.isoformat()) == now:
            return False
        self._days[today.isoformat()] = now
        oldest = (today - timedelta(days=KEEP_DAYS)).isoformat()
        self._days = {k: v for k, v in self._days.items() if k >= oldest}
        self._alerted = {k: v for k, v in self._alerted.items() if k == today.isoformat()}
        return True

    def _watch_internet(self) -> bool:
        www = self.coordinator.data.health.get("www")
        if not www or not www.get("status"):
            return False
        now, down = dt_util.utcnow().timestamp(), www["status"] != "ok"
        running = bool(self._outages) and self._outages[-1][1] is None
        if down == running:
            return False
        if down:
            self._outages.append([now, None])
        else:
            self._outages[-1][1] = now
        limit = now - KEEP_DAYS * 86400
        self._outages = [o for o in self._outages if o[1] is None or o[1] >= limit]
        return True

    def _name(self, mac: str) -> str:
        data = self.coordinator.data
        user = data.users.get(mac) or data.clients.get(mac) or data.devices.get(mac) or {}
        name = client_name(user, mac)
        return name if name != mac else f"Unbenanntes Gerät ({mac})"

    def _check_usage(self, day: str, usage: Usage) -> bool:
        traffic = self.coordinator.traffic
        done = self._alerted.setdefault(day, [])
        found = [f for f in unusual_usage(usage, traffic.days) if f"{f[0]}/{f[1]}" not in done]
        if not found:
            return False
        texts = {idx: text for idx, _m, text in DIRECTIONS}
        lines = []
        for mac, idx, value, peak in found:
            done.append(f"{mac}/{idx}")
            line = f"{self._name(mac)} hat heute schon {size(value)} {texts[idx]} – " \
                   f"bisher höchstens {size(peak)} am Tag."
            if targets := [str(r["ziel"]) for r in traffic.flows.get(mac) or []
                           if r["_extern"] and r["ziel"]][:3]:
                line += f" Zuletzt: {', '.join(targets)}."
            lines.append(line)
        data: dict[str, Any] = {"tag": "unifi_usage", "group": "unifi"}
        entry, hass = self.coordinator.config_entry, self.coordinator.hass
        wanted = (DOMAIN, f"{entry.entry_id}_client_{found[0][0]}")
        devices = dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
        if device := next((d for d in devices if wanted in d.identifiers), None):
            url = f"/config/devices/device/{device.id}"
            data |= {"clickAction": url, "url": url}
        title = f"📈 Ungewöhnlich viel Datenverkehr: {self._name(found[0][0])}" \
            if len(found) == 1 else "📈 Ungewöhnlich viel Datenverkehr"
        entry.async_create_background_task(
            hass, async_send(hass, entry.options, "usage", title, "\n".join(lines), data),
            f"{DOMAIN}_usage_alert")
        return True

    # ---- Wochenbericht ------------------------------------------------------------------
    async def _on_time(self, now: datetime) -> None:
        if dt_util.as_local(now).weekday() == 6:
            await self.async_send_report()

    async def async_send_report(self) -> str:
        c = self.coordinator
        own = await c.hass.async_add_executor_job(_own_backup, c.hass.config.config_dir)
        text = self.report_text(own)
        await async_send(c.hass, c.config_entry.options, "report", "📋 Netzwerk: Wochenbericht",
                         text, {"tag": "unifi_report", "group": "unifi"})
        return text

    def _usage_lines(self) -> list[str]:
        traffic = self.coordinator.traffic
        if traffic is None or not traffic.today:
            return []
        today = dt_util.now().date()

        def week(first: int) -> tuple[dict[str, int], int]:
            total: dict[str, int] = {}
            found = 0
            for i in range(first, first + REPORT_DAYS):
                day = (today - timedelta(days=i)).isoformat()
                src = traffic.today[1] if i == 0 and traffic.today[0] == day \
                    else traffic.days.get(day)
                found += src is not None
                for mac, use in (src or {}).items():
                    total[mac] = total.get(mac, 0) + sum(use)
            return total, found

        now, _ = week(0)
        before, complete = week(REPORT_DAYS)
        total, earlier = sum(now.values()), sum(before.values())
        diff = f" ({(total / earlier - 1) * 100:+.0f} % zur Vorwoche)".replace("-", "−") \
            if earlier and complete == REPORT_DAYS else ""
        top = sorted(now.items(), key=lambda kv: -kv[1])[:5]
        return [f"📊 {size(total)} übertragen{diff}",
                *(f"   {i}. {self._name(m)}: {size(v)}" for i, (m, v) in enumerate(top, 1) if v)]

    def report_text(self, own_backup: float | None = None) -> str:
        c, today = self.coordinator, dt_util.now().date()
        since = dt_util.utcnow().timestamp() - REPORT_DAYS * 86400
        lines = self._usage_lines()
        new = [self._name(m) for m, u in c.data.users.items()
               if float(u.get("first_seen") or 0) >= since and m not in c.data.devices]
        lines.append(f"🆕 Neue Geräte: {_listed(new) if new else 'keine'}")
        days = {k: v for k, v in self._days.items()
                if k > (today - timedelta(days=REPORT_DAYS)).isoformat()}
        if days:
            n = {k: sum(d.get(k, 0) for d in days.values()) for k in COUNTERS}
            partial = f" (seit {date.fromisoformat(min(days)).strftime('%d.%m.')})" \
                if len(days) < REPORT_DAYS else ""
            lines.append(f"🛡️ {n['threats']} Angriffe, {n['bans']} IP-Sperren, "
                         f"{n['fw_blocks']} Firewall-Blocks, {n['ha_login']} falsche "
                         f"HA-Anmeldungen{partial}")
        now = dt_util.utcnow().timestamp()
        gone = [(o[1] or now) - max(o[0], since) for o in self._outages if (o[1] or now) >= since]
        gone = [g for g in gone if g >= OUTAGE_MIN_S]
        lines.append(f"🌐 Internet: {len(gone)} {'Ausfall' if len(gone) == 1 else 'Ausfälle'}, zusammen {sum(gone) / 60:.0f} min"
                     if gone else "🌐 Internet: kein Ausfall aufgezeichnet")
        if c.offline and (late := sorted({c.offline._name(m)  # noqa: SLF001
                                          for g in c.offline.overdue.values() for m in g})):
            lines.append(f"⏰ Melden sich nicht: {_listed(late)}")
        backups = [float(b.get("time") or 0) / 1000
                   for b in c.data.config.get("backups", {}).values()]
        if newest := max([*backups, own_backup or 0]):
            lines.append("💾 Letztes UniFi-Backup: " + dt_util.as_local(
                dt_util.utc_from_timestamp(newest)).strftime("%d.%m. %H:%M"))
        if updates := [d.get("name") or m for m, d in c.data.devices.items() if d.get("upgradable")]:
            lines.append(f"⬆️ Firmware-Update für: {_listed(updates)}")
        cert = c.certificate.served if c.certificate else None
        if cert and (left := (cert["ablauf"] - dt_util.utcnow()).days) < 30:
            lines.append(f"🔐 Zertifikat läuft in {left} Tagen ab")
        return "\n".join(lines)


def _listed(names: list[str], limit: int = 5) -> str:
    more = f" und {len(names) - limit} weitere" if len(names) > limit else ""
    return ", ".join(names[:limit]) + more


def _own_backup(config_dir: str) -> float | None:
    from .button import BACKUP_DIR  # noqa: PLC0415

    try:
        with os.scandir(os.path.join(config_dir, BACKUP_DIR)) as found:
            return max((f.stat().st_mtime for f in found if f.name.endswith(".unf")), default=None)
    except OSError:
        return None
