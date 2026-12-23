"""Netz-Schalter nicht für Sprachassistenten freigeben.

Neue Schalter tragen die Kategorie „Konfiguration“, die HA von sich aus nicht freigibt. HA
merkt sich aber frühere Freigaben – die werden beim Update einmalig zurückgenommen. Wer
danach einen Schalter bewusst freigibt, behält ihn.
"""
from __future__ import annotations

import logging

from homeassistant.components.homeassistant.exposed_entities import (
    async_expose_entity,
    async_get_entity_settings,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er

from .coordinator import UniFiConfigEntry

_LOGGER = logging.getLogger(__name__)
MINOR_UNEXPOSED = 2


def async_unexpose_switches(hass: HomeAssistant, entry: UniFiConfigEntry) -> int:
    """Einmalig je Eintrag; Rückgabe: Anzahl zurückgenommener Schalter."""
    if entry.minor_version >= MINOR_UNEXPOSED:
        return 0
    count = 0
    for ent in er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id):
        if ent.domain != "switch":
            continue
        hit = [a for a, s in async_get_entity_settings(hass, ent.entity_id).items()
               if s.get("should_expose")]
        for assistant in hit:
            async_expose_entity(hass, assistant, ent.entity_id, False)
        count += bool(hit)
    hass.config_entries.async_update_entry(entry, minor_version=MINOR_UNEXPOSED)
    if count:
        _LOGGER.info("%s Schalter sind nicht mehr für Sprachassistenten freigegeben", count)
    return count
