"""Zahl-Entitäten: Zahlenfelder der Dashboard-Formulare, App-Limits der Kinder."""
from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import UniFiConfigEntry
from .form_entities import form_entities
from .groups import async_add_grouped
from .kid_entities import kid_entities


async def async_setup_entry(
    hass: HomeAssistant,
    entry: UniFiConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    async_add_grouped(entry.runtime_data, async_add_entities, form_entities(entry.runtime_data, "number"))
    for sid, ents in kid_entities(entry.runtime_data, "number").items():
        async_add_entities(ents, config_subentry_id=sid)
