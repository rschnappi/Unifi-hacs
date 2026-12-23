"""Geräte ohne Namen: Liste und Formular zum Benennen und Zuordnen."""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from homeassistant.components.sensor import SensorEntity
from homeassistant.exceptions import ServiceValidationError
from homeassistant.util import dt as dt_util

from .entity import ControllerEntity
from .forms import Action, Field, Form, FormSpec, Loader

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator

RECENT_DAYS = 60
LIMIT = 40
UNCHANGED = "unverändert"
AUTOMATIC = "Automatisch (keine Zuordnung)"


def _seen(c: UniFiCoordinator, mac: str) -> float:
    return c.offline.seen(mac) if c.offline else float(c.data.users[mac].get("last_seen") or 0)


def unnamed(c: UniFiCoordinator) -> list[str]:
    """MACs ohne Namen (ohne Gäste und gesperrte), verbundene zuerst, dann zuletzt gesehene."""
    if not c.data:
        return []
    limit = time.time() - RECENT_DAYS * 86400
    found = [(m in c.data.clients, _seen(c, m), m) for m, u in c.data.users.items()
             if not u.get("name") and m not in c.data.devices
             and not u.get("is_guest") and not u.get("blocked")]
    return [m for on, seen, m in sorted(found, reverse=True) if on or seen >= limit][:LIMIT]


def _label(c: UniFiCoordinator, mac: str) -> str:
    u = c.data.users.get(mac) or {}
    return f"{u.get('hostname') or u.get('oui') or 'Unbekannt'} ({mac})"


def rows(c: UniFiCoordinator) -> list[dict[str, Any]]:
    out = []
    for mac in unnamed(c):
        u, live = c.data.users[mac], c.data.clients.get(mac) or {}
        row = {"mac": mac, "hostname": u.get("hostname"), "hersteller": u.get("oui") or None,
               "zufaellige_mac": bool(int(mac[:2], 16) & 2),
               "ip": live.get("ip") or u.get("last_ip"),
               "netz": live.get("network") or u.get("last_connection_network_name"),
               "access_point": u.get("last_uplink_name"), "online": bool(live),
               "zuletzt": dt_util.as_local(dt_util.utc_from_timestamp(_seen(c, mac)))
               .strftime("%Y-%m-%d %H:%M")}
        if c.traffic and c.traffic.today:
            row["heute_mb"] = round(sum(c.traffic.today[1].get(mac, [0, 0])) / 1e6, 1)
        out.append(row)
    return out


class UnnamedSensor(ControllerEntity, SensorEntity):
    _attr_icon = "mdi:help-network"
    _attr_native_unit_of_measurement = "Geräte"
    _unrecorded_attributes = frozenset({"geraete"})

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "unnamed_clients", "Unbenannte Geräte")

    @property
    def native_value(self) -> int:
        return len(unnamed(self.coordinator))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"geraete": rows(self.coordinator)}


# ---- Formular ---------------------------------------------------------------------------
def _networks(c: UniFiCoordinator) -> dict[str, str]:
    from .select import selectable_networks  # noqa: PLC0415

    return selectable_networks(c) if c.data else {}


def _load(form: Form, option: str | None) -> None:
    mac = next((m for m in unnamed(form.c) if _label(form.c, m) == option), None)
    if mac is None:
        form.reset()
        return
    user = form.c.data.users[mac]
    form.set(mac=mac, name=user.get("hostname") or "", network=UNCHANGED)


def _current(form: Form) -> str | None:
    mac = str(form["mac"] or "").lower()
    return _label(form.c, mac) if form.c.data and mac in form.c.data.users else None


async def _save(form: Form) -> str:
    c = form.c
    mac, name = str(form["mac"] or "").strip().lower(), str(form["name"] or "").strip()
    user = c.data.users.get(mac)
    if user is None:
        raise ServiceValidationError("Zuerst ein Gerät laden")
    if not name:
        raise ServiceValidationError("Name fehlt")
    if any((u.get("name") or "").lower() == name.lower() for m, u in c.data.users.items()
           if m != mac):
        raise ServiceValidationError(f"Den Namen „{name}“ hat schon ein anderes Gerät")
    network = form["network"]
    await c.async_update_object("users", user, {"name": name, "noted": True})
    if network not in (UNCHANGED, None):
        net_id = next((i for i, n in _networks(c).items() if n == network), None)
        if network != AUTOMATIC and net_id is None:
            raise ServiceValidationError(f"Netz „{network}“ gibt es nicht")
        await c.kids.async_assign_device(mac, net_id)
    form.reset()
    return f"„{name}“ gespeichert" + (
        "" if network in (UNCHANGED, None) else f", Netz: {network}")


UNNAMED = FormSpec(
    "unnamed", "Gerät benennen",
    fields=[Field("mac", "Gerät benennen MAC", "text", "mdi:identifier"),
            Field("name", "Gerät benennen Name", "text", "mdi:rename"),
            Field("network", "Gerät benennen Netz", "select", "mdi:lan", UNCHANGED,
                  lambda c: [UNCHANGED, AUTOMATIC, *_networks(c).values()])],
    actions=[Action("save", "Gerät benennen speichern", "mdi:content-save", _save)],
    loader=Loader("Unbenanntes Gerät laden", lambda c: [_label(c, m) for m in unnamed(c)],
                  _load, _current),
)
