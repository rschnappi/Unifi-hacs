"""WLAN-Qualität je Access Point, PoE-Leistung und Live-Werte je Client."""
from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Any

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.components.sensor import SensorDeviceClass, SensorEntity, SensorStateClass
from homeassistant.const import (
    PERCENTAGE,
    SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
    EntityCategory,
    UnitOfPower,
)
from homeassistant.core import callback
from homeassistant.util import dt as dt_util, slugify

from .const import CONF_CLIENT_DETAILS
from .coordinator import UniFiCoordinator, UniFiData
from .entity import ClientEntity, DeviceEntity, client_name, prefix

BANDS = {"ng": "2,4 GHz", "na": "5 GHz", "6e": "6 GHz"}
SEEN_STEP = 900    # s – solange ein Client verbunden ist, nur alle 15 min melden
SIGNAL_STEP = 3   # dB – kleinere Schwankungen werden nicht gemeldet (schont die Datenbank)


def _number(value: Any) -> float | None:
    try:
        return round(float(value), 1)
    except (TypeError, ValueError):
        return None


class _Measure(DeviceEntity, SensorEntity):
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_category = EntityCategory.DIAGNOSTIC


# ------------------------------------------------------------------ Access Points
class RadioSensor(_Measure):
    """Kanalauslastung bzw. Sendewiederholungen eines Funkbands."""

    _attr_native_unit_of_measurement = PERCENTAGE

    def __init__(self, coordinator: UniFiCoordinator, mac: str, radio: str, field: str) -> None:
        load = field == "cu_total"
        super().__init__(coordinator, mac, f"radio_{radio}_{field}",
                         f"WLAN {BANDS[radio]} {'Auslastung' if load else 'Wiederholungen'}")
        self._radio, self._field = radio, field
        self._attr_icon = "mdi:wifi-strength-3" if load else "mdi:wifi-sync"

    @property
    def _stats(self) -> dict:
        for r in (self.device or {}).get("radio_table_stats") or []:
            if r.get("radio") == self._radio:
                return r
        return {}

    @property
    def native_value(self) -> float | None:
        return _number(self._stats.get(self._field))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        s = self._stats
        own = [s.get("cu_self_rx"), s.get("cu_self_tx")]
        return {"kanal": s.get("channel"), "clients": s.get("num_sta"),
                "sendeleistung_dbm": s.get("tx_power"),
                "eigene_auslastung": sum(own) if None not in own else None}


class SatisfactionSensor(_Measure):
    """WLAN-Erlebnis laut UniFi (0–100 %)."""

    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_icon = "mdi:emoticon-happy-outline"

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, "satisfaction", "WLAN-Erlebnis")

    @property
    def native_value(self) -> float | None:
        v = _number((self.device or {}).get("satisfaction"))
        return v if v is not None and v >= 0 else None      # -1 = keine Clients


class MeshSignalSensor(_Measure):
    """Funkstrecke eines Access Points ohne Kabel."""

    _attr_device_class = SensorDeviceClass.SIGNAL_STRENGTH
    _attr_native_unit_of_measurement = SIGNAL_STRENGTH_DECIBELS_MILLIWATT

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, "mesh_signal", "Mesh-Signal")

    @property
    def _uplink(self) -> dict:
        up = (self.device or {}).get("uplink") or {}
        return up if up.get("type") == "wireless" else {}

    @property
    def native_value(self) -> float | None:
        return _number(self._uplink.get("signal"))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"verbunden_mit": self._uplink.get("uplink_device_name")}


# ------------------------------------------------------------------ PoE
class PoePower(_Measure):
    """PoE-Leistung eines Ports, ohne Port-Nummer die Summe des Geräts."""

    _attr_device_class = SensorDeviceClass.POWER
    _attr_native_unit_of_measurement = UnitOfPower.WATT

    def __init__(self, coordinator: UniFiCoordinator, mac: str, idx: int | None = None) -> None:
        super().__init__(coordinator, mac, "poe_total" if idx is None else f"poe_power_{idx}",
                         "PoE gesamt" if idx is None else f"Port {idx} PoE-Leistung")
        self._idx = idx

    @property
    def native_value(self) -> float | None:
        dev = self.device or {}
        if self._idx is None:
            return _number(dev.get("total_used_power"))
        for p in dev.get("port_table") or []:
            if p.get("port_idx") == self._idx:
                return _number(p.get("poe_power"))
        return None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"maximal_w": (self.device or {}).get("total_max_power")} \
            if self._idx is None else {}


def device_quality_sensors(coordinator: UniFiCoordinator) -> Iterator[SensorEntity]:
    for mac, dev in coordinator.data.devices.items():
        for r in dev.get("radio_table_stats") or []:
            if r.get("radio") in BANDS:
                for field in ("cu_total", "tx_retries_pct"):
                    if field in r:
                        yield RadioSensor(coordinator, mac, r["radio"], field)
        if dev.get("type") == "uap":
            if "satisfaction" in dev:
                yield SatisfactionSensor(coordinator, mac)
            if (dev.get("uplink") or {}).get("type") == "wireless":
                yield MeshSignalSensor(coordinator, mac)
        if dev.get("total_max_power"):
            yield PoePower(coordinator, mac)
        for p in dev.get("port_table") or []:
            # nur Ports, die schon einmal Strom geliefert haben
            if p.get("port_poe") and (_number(p.get("poe_power")) or 0) > 0:
                yield PoePower(coordinator, mac, p["port_idx"])


# ------------------------------------------------------------------ Clients
class _ClientLive(ClientEntity):
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: UniFiCoordinator, mac: str, unique_suffix: str,
                 name: str) -> None:
        super().__init__(coordinator, mac, unique_suffix, name)
        # Vorschlag für neue Entitäten: einheitlich ohne den Raum, den HA sonst voranstellt
        user = coordinator.data.users.get(mac, {})
        device_name = f"{prefix(coordinator.config_entry)} {client_name(user, mac)}"
        domain = "binary_sensor" if isinstance(self, BinarySensorEntity) else "sensor"
        self.entity_id = f"{domain}.{slugify(f'{device_name} {name}')}"

    @property
    def client(self) -> dict | None:
        return self.coordinator.data.clients.get(self._mac)


class ClientOnline(_ClientLive, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, f"client_online_{mac}", "Online")

    @property
    def is_on(self) -> bool:
        return self.client is not None


class ClientSignal(_ClientLive, SensorEntity):
    _attr_device_class = SensorDeviceClass.SIGNAL_STRENGTH
    _attr_native_unit_of_measurement = SIGNAL_STRENGTH_DECIBELS_MILLIWATT
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, f"client_signal_{mac}", "WLAN-Signal")
        self._update()

    def _update(self) -> None:
        new = _number((self.client or {}).get("signal"))
        old = self._attr_native_value
        if new is None or old is None or abs(new - old) >= SIGNAL_STEP:
            self._attr_native_value = new

    @callback
    def _handle_coordinator_update(self) -> None:
        self._update()
        super()._handle_coordinator_update()


class ClientUplink(_ClientLive, SensorEntity):
    """Access Point bzw. Switch-Port, an dem der Client gerade hängt."""

    _attr_icon = "mdi:access-point-network"

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, f"client_uplink_{mac}", "Verbunden mit")

    @property
    def native_value(self) -> str | None:
        c = self.client
        if c is None:
            return None
        up = c.get("sw_mac") if c.get("is_wired") else c.get("ap_mac")
        dev = self.coordinator.data.devices.get(str(up or "").lower()) or {}
        name = dev.get("name") or c.get("last_uplink_name")
        if name and c.get("is_wired") and c.get("sw_port"):
            return f"{name} Port {c['sw_port']}"
        return name

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        c = self.client or {}
        user = self.coordinator.data.users.get(self._mac, {})
        since = _number(c.get("assoc_time"))
        return {"wlan": c.get("essid"), "band": BANDS.get(c.get("radio")), "ip": c.get("ip"),
                "verbunden_seit": dt_util.utc_from_timestamp(since).isoformat() if since else None,
                "zuletzt_verbunden_mit": user.get("last_uplink_name")}


class ClientLastSeen(_ClientLive, SensorEntity):
    """Wann der Client zuletzt im Netz war – auch bei Batteriegeräten, die meist schlafen."""

    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_icon = "mdi:lan-connect"
    _unrecorded_attributes = frozenset({"letzte_verbindungen"})

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, f"client_last_seen_{mac}", "Letzte Verbindung")
        self._seen = 0.0       # neuester bekannter Zeitpunkt
        self._shown = 0.0
        self._update()

    def _update(self) -> None:
        user = self.coordinator.data.users.get(self._mac, {})
        client = self.client
        self._seen = max(self._seen, *(_number((src or {}).get("last_seen")) or 0
                                       for src in (user, client)))
        if client is None or self._seen - self._shown >= SEEN_STEP:
            self._shown = self._seen

    @callback
    def _handle_coordinator_update(self) -> None:
        self._update()
        super()._handle_coordinator_update()

    @property
    def native_value(self) -> datetime | None:
        return dt_util.utc_from_timestamp(int(self._shown)) if self._shown else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        traffic = self.coordinator.traffic
        return {"letzte_verbindungen": traffic.sessions.get(self._mac, [])} if traffic else {}


def detail_macs(coordinator: UniFiCoordinator) -> Iterator[str]:
    """Benannte Clients (ohne UniFi-Geräte), wenn die Option gewählt ist."""
    if not coordinator.config_entry.options.get(CONF_CLIENT_DETAILS):
        return
    yield from named_macs(coordinator.data)


def named_macs(data: UniFiData) -> Iterator[str]:
    for mac, user in data.users.items():
        if user.get("name") and mac not in data.devices:
            yield mac


def client_sensors(coordinator: UniFiCoordinator) -> Iterator[SensorEntity]:
    for mac in detail_macs(coordinator):
        yield ClientUplink(coordinator, mac)
        yield ClientLastSeen(coordinator, mac)
        if (coordinator.data.clients.get(mac) or {}).get("signal") is not None:
            yield ClientSignal(coordinator, mac)
