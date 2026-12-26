"""Event-Entitäten: UniFi System-Log, Sicherheitsalarme und Fail2Ban-Aktionen.

Jede Zustandsänderung übernimmt den Kontext des auslösenden (beschriebenen) Bus-Events.
Dadurch zeigt HA in der Aktivitätsanzeige unter „Was ist passiert“ die Meldung im Klartext.
"""
from __future__ import annotations

from typing import Any

from homeassistant.components.event import EventEntity
from homeassistant.core import Context, Event, HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import EVENT_ALERT, EVENT_BAN
from .coordinator import UniFiConfigEntry, UniFiCoordinator
from .entity import ControllerEntity
from .groups import async_add_grouped
from .logs import EVENT_TYPES, event_type


async def async_setup_entry(
    hass: HomeAssistant,
    entry: UniFiConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    entities: list[EventEntity] = [Fail2BanEvent(coordinator), RuleChangeEvent(coordinator),
                                   HotspotEvent(coordinator)]
    if coordinator.logs and coordinator.logs.enabled:
        entities.append(LogEvent(coordinator))
        entities.append(AlertEvent(coordinator))
    async_add_grouped(coordinator, async_add_entities, entities)


class LogEvent(ControllerEntity, EventEntity):
    """Jeder neue System-Log-Eintrag (Typ = Kategorie)."""

    _attr_event_types = EVENT_TYPES
    _attr_icon = "mdi:text-box-search"
    _attr_translation_key = "log_event"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "log_event", "Log")

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self.coordinator.logs.async_add_listener(self._handle))

    @callback
    def _handle(self, entry: dict[str, Any], ctx: Context | None = None) -> None:
        attrs = {k: v for k, v in entry.items() if v is not None and k != "id"}
        if ctx is not None:
            self.async_set_context(ctx)
        self._trigger_event(event_type(entry.get("category")), attrs)
        self.async_write_ha_state()

    @callback
    def _handle_coordinator_update(self) -> None:
        """Zustand nur bei Log-Einträgen ändern, nicht bei jedem Poll."""


class AlertEvent(ControllerEntity, EventEntity):
    """Nur sicherheitsrelevante Einträge (IPS, Admin, HA-Login, externe Quellen)."""

    _attr_event_types = EVENT_TYPES + ["ha_login"]
    _attr_icon = "mdi:alert-decagram"
    _attr_translation_key = "alert_event"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "alert_event", "Sicherheit")

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self.hass.bus.async_listen(EVENT_ALERT, self._handle))

    @callback
    def _handle(self, event: Event) -> None:
        data = dict(event.data)
        etype = "ha_login" if data.get("category") == "HA_LOGIN" else event_type(data.get("category"))
        self.async_set_context(event.context)
        self._trigger_event(etype, data)
        self.async_write_ha_state()

    @callback
    def _handle_coordinator_update(self) -> None:
        """Nur auf Alarme reagieren."""


class Fail2BanEvent(ControllerEntity, EventEntity):
    _attr_event_types = ["ban", "unban"]
    _attr_icon = "mdi:shield-alert"
    _attr_translation_key = "fail2ban_event"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "fail2ban_event", "Fail2Ban")

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self.hass.bus.async_listen(EVENT_BAN, self._handle))

    @callback
    def _handle(self, event: Event) -> None:
        data = dict(event.data)
        self.async_set_context(event.context)
        self._trigger_event(data.pop("action", "ban"), data)
        self.async_write_ha_state()

    @callback
    def _handle_coordinator_update(self) -> None:
        """Nur auf Ban-Events reagieren."""


class RuleChangeEvent(ControllerEntity, EventEntity):
    """Regeln/Netze/WLANs angelegt, geändert oder gelöscht (auch über HA selbst)."""

    _attr_event_types = ["added", "modified", "deleted"]
    _attr_icon = "mdi:file-document-edit"
    _attr_translation_key = "rule_change_event"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "rule_change_event", "Regeländerung")

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self.coordinator.rules.async_add_listener(self._handle))

    @callback
    def _handle(self, change: dict[str, Any], ctx: Context) -> None:
        data = {k: v for k, v in change.items() if k != "aenderung"}
        self.async_set_context(ctx)
        self._trigger_event(change["aenderung"], data)
        self.async_write_ha_state()

    @callback
    def _handle_coordinator_update(self) -> None:
        """Nur bei Änderungen."""


class HotspotEvent(ControllerEntity, EventEntity):
    """Hotspot: Gast angemeldet, eigenes WLAN-Passwort, Freigabe-Anfrage, zugelassen/abgelehnt."""

    _attr_icon = "mdi:account-wifi"
    _attr_translation_key = "hotspot_event"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        from .hotspot import EVENT_TYPES  # noqa: PLC0415

        super().__init__(coordinator, "hotspot_event", "Hotspot")
        self._attr_event_types = EVENT_TYPES

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self.coordinator.hotspot.async_add_listener(self._handle))

    @callback
    def _handle(self, kind: str, data: dict[str, Any]) -> None:
        self._trigger_event(kind, data)
        self.async_write_ha_state()

    @callback
    def _handle_coordinator_update(self) -> None:
        """Nur bei Webhooks."""
