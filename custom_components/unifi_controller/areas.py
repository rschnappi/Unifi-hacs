"""Räume für Client-Geräte: vom verknüpften Gerät (gleiche MAC) oder aus dem Namen.

Der Raum wird nur beim Anlegen eines Geräts vorgeschlagen (bei bestehenden einmalig beim Update).
Danach gilt, was in Home Assistant eingestellt ist – auch „kein Raum“. Neue Räume entstehen nie.
"""
from __future__ import annotations

import logging
import re

from homeassistant.core import HomeAssistant
from homeassistant.helpers import area_registry as ar
from homeassistant.helpers import device_registry as dr

from .presence import CONF_DEVICES, is_private_mac

_LOGGER = logging.getLogger(__name__)
MINOR_AREAS = 3


def _personal(entry, mac: str) -> bool:
    """Handys/Uhren der Personen und Kinder sind mobil – kein Raum."""
    return any(mac in {str(m).lower() for m in s.data.get(CONF_DEVICES) or []}
               for s in entry.subentries.values() if s.subentry_type in ("person", "kid"))


def find_area(hass: HomeAssistant, entry, mac: str, name: str) -> ar.AreaEntry | None:
    mac = mac.lower()
    if _personal(entry, mac):
        return None
    areas = ar.async_get(hass)
    dev_reg = dr.async_get(hass)
    if hasattr(dev_reg, "async_get_devices"):
        for device in dev_reg.async_get_devices(
                connections={(dr.CONNECTION_NETWORK_MAC, mac)}):
            if device.config_entry_id != entry.entry_id and device.area_id and \
                    (area := areas.async_get_area(device.area_id)):
                return area
    if is_private_mac(mac):     # zufällige MAC: Handy, Uhr, Tablet
        return None
    hits = []
    for area in areas.async_list_areas():
        for label in (area.name, *(a for a in area.aliases if isinstance(a, str))):
            if label.strip() and re.search(
                    rf"(?<!\w){re.escape(label.strip())}(?!\w)", name, re.IGNORECASE):
                hits.append((len(label), area))
    return max(hits, key=lambda h: h[0])[1] if hits else None


def async_assign_areas(hass: HomeAssistant, entry, clients: dict[str, str]) -> int:
    """Bestehende Client-Geräte ohne Raum einmalig zuordnen. ``clients``: Geräte-ID → MAC."""
    if entry.minor_version >= MINOR_AREAS:
        return 0
    dev_reg = dr.async_get(hass)
    count = 0
    for device_id, mac in clients.items():
        device = dev_reg.async_get(device_id)
        if device is None or device.area_id:
            continue
        name = device.name_by_user or device.name or ""
        if area := find_area(hass, entry, mac, name):
            dev_reg.async_update_device(device_id, area_id=area.id)
            count += 1
    hass.config_entries.async_update_entry(entry, minor_version=MINOR_AREAS)
    if count:
        _LOGGER.info("%s Client-Geräten einen Raum zugeordnet", count)
    return count
