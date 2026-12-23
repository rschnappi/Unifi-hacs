"""Reparaturen: geblockte Gerätesuche mit einer Regel freigeben."""
from __future__ import annotations

from typing import Any

from homeassistant.components.repairs import RepairsFlow
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from .api import UniFiApiError
from .const import DOMAIN


class DiscoveryFlow(RepairsFlow):
    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    async def async_step_init(self, user_input: dict[str, str] | None = None):
        return await self.async_step_confirm()

    async def async_step_confirm(self, user_input: dict[str, str] | None = None):
        if user_input is not None:
            entry = self.hass.config_entries.async_get_entry(self._data["entry_id"])
            coordinator = getattr(entry, "runtime_data", None)
            if coordinator is None:
                return self.async_abort(reason="not_loaded")
            try:
                await coordinator.discovery.async_allow(self._data["zone"])
            except UniFiApiError as err:
                return self.async_abort(reason="failed",
                                        description_placeholders={"error": str(err)})
            return self.async_create_entry(data={})
        issue = ir.async_get(self.hass).async_get_issue(DOMAIN, self.issue_id)
        return self.async_show_form(
            step_id="confirm",
            description_placeholders=issue.translation_placeholders if issue else None)


async def async_create_fix_flow(hass: HomeAssistant, issue_id: str,
                                data: dict[str, Any] | None) -> RepairsFlow:
    return DiscoveryFlow(data or {})
