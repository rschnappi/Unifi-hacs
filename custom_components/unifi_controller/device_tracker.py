"""device_tracker: Geräte der Personen (Anwesenheit mit entprellten Fristen)."""
from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import UniFiConfigEntry
from .groups import async_add_grouped
from .presence_entities import tracker_entities


async def async_setup_entry(
    hass: HomeAssistant,
    entry: UniFiConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    async_add_grouped(entry.runtime_data, async_add_entities, tracker_entities(entry.runtime_data))
