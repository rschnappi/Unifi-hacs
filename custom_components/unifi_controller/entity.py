"""Basisklassen und Helfer für Entitäten."""
from __future__ import annotations

from collections.abc import Callable, Iterable

from homeassistant.const import MAJOR_VERSION, MINOR_VERSION
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import CONNECTION_NETWORK_MAC, DeviceInfo
from homeassistant.helpers.entity import Entity
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import CONF_PREFIX, DEFAULT_PREFIX, DOMAIN, MANUFACTURER
from .coordinator import UniFiConfigEntry, UniFiCoordinator

DEVICE_TYPES = {
    "uap": "Access Point",
    "usw": "Switch",
    "ugw": "Gateway",
    "udm": "Gateway",
    "uxg": "Gateway",
}


def prefix(entry: UniFiConfigEntry) -> str:
    return entry.options.get(CONF_PREFIX, DEFAULT_PREFIX).strip()


def controller_device_info(entry: UniFiConfigEntry, coordinator: UniFiCoordinator) -> DeviceInfo:
    sysinfo = coordinator.data.sysinfo if coordinator.data else {}
    return DeviceInfo(
        identifiers={(DOMAIN, entry.entry_id)},
        name=f"{prefix(entry)} UniFi".strip(),
        manufacturer=MANUFACTURER,
        model="UniFi Network Controller",
        sw_version=sysinfo.get("version"),
        configuration_url=f"https://{coordinator.client.host}",
    )


def network_device_info(entry: UniFiConfigEntry, device: dict) -> DeviceInfo:
    # Kein via_device: ab HA 2026.x deprecated (Entfernung 2027.8)
    mac = device["mac"].lower()
    name = device.get("name") or device.get("model") or mac
    return DeviceInfo(
        identifiers={(DOMAIN, f"{entry.entry_id}_{mac}")},
        name=f"{prefix(entry)} {name}".strip(),
        manufacturer=MANUFACTURER,
        model=device.get("model"),
        sw_version=device.get("version"),
    )


def client_name(user: dict, mac: str) -> str:
    return user.get("name") or user.get("hostname") or mac


def client_device_info(hass: HomeAssistant, entry: UniFiConfigEntry, mac: str,
                       user: dict) -> DeviceInfo:
    """Eigenes Gerät je Client, per MAC verknüpft: HA zeigt es bei gleicher MAC als
    „Verknüpftes Gerät“ (z. B. am Shelly oder am Handy aus der Companion-App)."""
    mac = mac.lower()
    # Vor HA 2026.8 legt HA Geräte mit gleicher MAC zusammen – dort würde das fremde Gerät
    # (Shelly, Handy …) umbenannt, deshalb ohne Verknüpfung.
    linked = (MAJOR_VERSION, MINOR_VERSION) >= (2026, 8)
    from .areas import find_area  # noqa: PLC0415

    area = find_area(hass, entry, mac, client_name(user, mac))
    return DeviceInfo(
        identifiers={(DOMAIN, f"{entry.entry_id}_client_{mac}")},
        connections={(CONNECTION_NETWORK_MAC, mac)} if linked else set(),
        name=f"{prefix(entry)} {client_name(user, mac)}".strip(),
        manufacturer=user.get("oui") or None,
        model="UniFi-Client",
        # wirkt nur beim Anlegen des Geräts
        **({"suggested_area": area.name} if area else {}),
    )


def client_device_mac(entry: UniFiConfigEntry, identifiers) -> str | None:
    """MAC eines Client-Geräts dieser Integration (sonst None)."""
    pre = f"{entry.entry_id}_client_"
    for dom, ident in identifiers:
        if dom == DOMAIN and ident.startswith(pre):
            return ident[len(pre):]
    return None


class UniFiEntity(CoordinatorEntity[UniFiCoordinator]):
    """Gemeinsame Basis."""

    _attr_has_entity_name = True

    def __init__(self, coordinator: UniFiCoordinator, unique_suffix: str) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{coordinator.config_entry.entry_id}_{unique_suffix}"


class ControllerEntity(UniFiEntity):
    """Entität am Controller-Gerät."""

    def __init__(self, coordinator: UniFiCoordinator, unique_suffix: str, name: str) -> None:
        super().__init__(coordinator, unique_suffix)
        self._attr_name = name
        self._attr_device_info = controller_device_info(coordinator.config_entry, coordinator)


class ClientEntity(UniFiEntity):
    """Entität am Gerät eines Clients (verknüpft per MAC)."""

    def __init__(self, coordinator: UniFiCoordinator, mac: str, unique_suffix: str,
                 name: str) -> None:
        super().__init__(coordinator, unique_suffix)
        self._mac = mac
        self._attr_name = name
        self._attr_device_info = client_device_info(
            coordinator.hass, coordinator.config_entry, mac, coordinator.data.users.get(mac, {}))


class DeviceEntity(UniFiEntity):
    """Entität an einem UniFi-Gerät (AP/Switch/Gateway)."""

    def __init__(self, coordinator: UniFiCoordinator, mac: str, key: str, name: str) -> None:
        super().__init__(coordinator, f"{mac}_{key}")
        self._mac = mac
        self._attr_name = name
        self._attr_device_info = network_device_info(
            coordinator.config_entry, coordinator.data.devices[mac]
        )

    @property
    def device(self) -> dict | None:
        return self.coordinator.data.devices.get(self._mac)

    @property
    def available(self) -> bool:
        return super().available and self.device is not None


@callback
def async_add_dynamic(
    coordinator: UniFiCoordinator,
    add_entities: Callable[[Iterable[Entity]], None],
    factory: Callable[[], Iterable[UniFiEntity]],
) -> None:
    """Entitäten anlegen und bei neuen Objekten (Gerät, WLAN, Regel…) nachziehen."""
    from .groups import async_add_grouped  # noqa: PLC0415

    known: set[str] = set()

    @callback
    def _check() -> None:
        if not coordinator.data:
            return
        # aufgeräumte Entitäten dürfen zurückkommen (z. B. gleichnamige Regel neu angelegt)
        removed = coordinator.removed_ids
        new = [e for e in factory() if e.unique_id not in known or e.unique_id in removed]
        if new:
            removed.difference_update(e.unique_id for e in new)
            known.update(e.unique_id for e in new)
            async_add_grouped(coordinator, add_entities, new)

    _check()
    coordinator.config_entry.async_on_unload(coordinator.async_add_listener(_check))
