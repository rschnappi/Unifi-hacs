"""Verwaiste Entitäten finden und auf Knopfdruck entfernen.

Verwaist ist, was in HA noch eingetragen ist, die Integration aber nicht mehr liefert: gelöschte
Netze, Regeln und Portweiterleitungen, vergessene Clients oder Reste abgewählter Optionen.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import ATTR_RESTORED
from homeassistant.helpers import device_registry as dr, entity_registry as er

from .entity import client_device_mac
from .resources import SWITCH_GROUPS, switch_suffix

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator

_OBJECT = re.compile(r"(.+)_([0-9a-f]{24}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})")
_BY_ID = {
    **{g.uid_prefix: g.dataset for g in SWITCH_GROUPS if not g.by_name},
    "network_clients": "networks", "vpn_access": "networks", "rotate_wg": "networks",
    "wlan_qr": "wlans", "rotate_wlan": "wlans",
}


def orphaned_entities(coordinator: UniFiCoordinator) -> list[er.RegistryEntry]:
    data, hass = coordinator.data, coordinator.hass
    # während des Starts fehlen noch Entitäten, die gleich angelegt werden
    if coordinator.config_entry.state is not ConfigEntryState.LOADED or not data \
            or not data.users or not coordinator.last_update_success:
        return []
    entry_id = coordinator.config_entry.entry_id
    named = {g.uid_prefix: (g.dataset, {switch_suffix(g, i, o) for i, o in
                                        data.config.get(g.dataset, {}).items()})
             for g in SWITCH_GROUPS if g.by_name}

    def orphaned(ent: er.RegistryEntry) -> bool:
        suffix = ent.unique_id.removeprefix(f"{entry_id}_")
        dataset, gone = None, False
        if (hit := _OBJECT.fullmatch(suffix)) and hit[1] in _BY_ID:
            dataset = _BY_ID[hit[1]]
            gone = hit[2] not in data.config.get(dataset, {})
        elif "_name_" in suffix and (group := named.get(suffix.split("_name_", 1)[0])):
            dataset, gone = group[0], suffix not in group[1]
        if dataset and not data.config.get(dataset):
            return False            # leere Liste: könnte auch eine Störung sein
        state = hass.states.get(ent.entity_id)
        return gone or state is None or bool(state.attributes.get(ATTR_RESTORED))

    return [e for e in er.async_entries_for_config_entry(er.async_get(hass), entry_id)
            if e.disabled_by is None and orphaned(e)]


def entity_label(coordinator: UniFiCoordinator, ent: er.RegistryEntry) -> str:
    state = coordinator.hass.states.get(ent.entity_id)
    return state.name if state else ent.name or ent.original_name or ent.entity_id


def remove_orphans(coordinator: UniFiCoordinator) -> list[str]:
    """Entfernt verwaiste Entitäten und dadurch leere Client-Geräte; liefert die Namen."""
    hass, entry = coordinator.hass, coordinator.config_entry
    ent_reg, dev_reg = er.async_get(hass), dr.async_get(hass)
    names, devices = [], set()
    for ent in orphaned_entities(coordinator):
        names.append(entity_label(coordinator, ent))
        if ent.device_id:
            devices.add(ent.device_id)
        coordinator.removed_ids.add(ent.unique_id)
        ent_reg.async_remove(ent.entity_id)
    for dev_id in devices:
        device = dev_reg.async_get(dev_id)
        if device and client_device_mac(entry, device.identifiers) and \
                not er.async_entries_for_device(ent_reg, dev_id, include_disabled_entities=True):
            dev_reg.async_update_device(dev_id, remove_config_entry_id=entry.entry_id)
    return sorted(names)
