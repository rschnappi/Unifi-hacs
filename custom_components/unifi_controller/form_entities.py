"""Entitäten der Dashboard-Formulare (siehe forms.py)."""
from __future__ import annotations

from typing import Any

from homeassistant.components.button import ButtonEntity
from homeassistant.components.number import NumberEntity, NumberMode
from homeassistant.components.select import SelectEntity
from homeassistant.components.sensor import SensorEntity
from homeassistant.components.text import TextEntity
from homeassistant.core import callback

from .coordinator import UniFiCoordinator
from .entity import ControllerEntity
from .dnsform import device_records
from .forms import NEW, Action, Field, Form


class _FormEntity(ControllerEntity):
    def __init__(self, form: Form, key: str, name: str, icon: str) -> None:
        super().__init__(form.c, f"{form.spec.key}_form_{key}", name)
        self.form = form
        self._attr_icon = icon

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    _listen_key: str | None = None
    _listen = True

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self._listen:
            self.async_on_remove(self.form.async_add_listener(self.async_write_ha_state,
                                                              self._listen_key))


class FormText(_FormEntity, TextEntity):
    _attr_native_max = 255

    def __init__(self, form: Form, f: Field) -> None:
        super().__init__(form, f.key, f.name, f.icon)
        self._key = f.key
        self._listen_key = f.key

    @property
    def native_value(self) -> str:
        return str(self.form[self._key] or "")

    async def async_set_value(self, value: str) -> None:
        self.form.set(**{self._key: value.strip()})


class FormNumber(_FormEntity, NumberEntity):
    _attr_mode = NumberMode.BOX

    def __init__(self, form: Form, f: Field) -> None:
        super().__init__(form, f.key, f.name, f.icon)
        self._key = f.key
        self._listen_key = f.key
        self._attr_native_min_value = f.minimum
        self._attr_native_max_value = f.maximum
        self._attr_native_step = f.step
        self._attr_native_unit_of_measurement = f.unit

    @property
    def native_value(self) -> float | None:
        val = self.form[self._key]
        return float(val) if val not in (None, "") else None

    async def async_set_native_value(self, value: float) -> None:
        self.form.set(**{self._key: int(value) if float(value).is_integer() else value})


class FormSelect(_FormEntity, SelectEntity):
    def __init__(self, form: Form, f: Field) -> None:
        super().__init__(form, f.key, f.name, f.icon)
        self._key = f.key
        self._listen_key = f.key
        self._opts = f.options

    @property
    def options(self) -> list[str]:
        opts = self._opts(self.coordinator) if callable(self._opts) else list(self._opts or [])
        return opts or ["–"]

    @property
    def current_option(self) -> str | None:
        val = self.form[self._key]
        return val if val in self.options else None

    async def async_select_option(self, option: str) -> None:
        self.form.set(**{self._key: option})


class FormLoader(_FormEntity, SelectEntity):
    """„… laden“: bestehenden Eintrag in die Felder übernehmen oder „Neuer Eintrag“."""

    def __init__(self, form: Form) -> None:
        super().__init__(form, "record", form.spec.loader.name, "mdi:folder-open")

    @property
    def options(self) -> list[str]:
        return [NEW, *self.form.spec.loader.options(self.coordinator)]

    @property
    def current_option(self) -> str:
        cur = self.form.spec.loader.current(self.form)
        return cur if cur in self.options else NEW

    async def async_select_option(self, option: str) -> None:
        self.form.spec.loader.load(self.form, None if option == NEW else option)


class FormButton(_FormEntity, ButtonEntity):
    _listen = False
    def __init__(self, form: Form, a: Action) -> None:
        super().__init__(form, a.key, a.name, a.icon)
        self._action = a

    async def async_press(self) -> None:
        await self.form.async_run(self._action)


class FormStatusSensor(ControllerEntity, SensorEntity):
    """Ergebnis der letzten Formular-Aktion (Erfolg oder Fehler)."""

    _attr_icon = "mdi:message-badge"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "form_status", "Letzte Aktion")

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self.coordinator.forms_status.async_add_listener(self.async_write_ha_state))

    @property
    def native_value(self) -> str:
        return self.coordinator.forms_status.message

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        st = self.coordinator.forms_status
        return {"formular": st.form, "erfolgreich": st.ok,
                "zeit": st.time.isoformat() if st.time else None}


class DeviceDnsSensor(ControllerEntity, SensorEntity):
    """Lokale DNS-Namen an Geräten (feste IP + „Local DNS Record“) – für die DNS-Tabelle."""

    _attr_icon = "mdi:dns-outline"
    _attr_native_unit_of_measurement = "Einträge"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "device_dns", "DNS Gerätenamen")

    @property
    def native_value(self) -> int:
        return len(device_records(self.coordinator))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"eintraege": device_records(self.coordinator)}


class HotspotPendingSensor(ControllerEntity, SensorEntity):
    """WLAN-Gäste, die auf Freigabe warten (External Authorization)."""

    _attr_icon = "mdi:account-clock"
    _attr_native_unit_of_measurement = "Gäste"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "hotspot_pending", "Hotspot wartende Gäste")

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(self.coordinator.hotspot.async_add_listener(
            lambda *_: self.async_write_ha_state()))

    @property
    def native_value(self) -> int:
        return len(self.coordinator.hotspot.pending)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        hs = self.coordinator.hotspot
        return {"anfragen": [r.as_dict() for r in sorted(hs.pending.values(), key=lambda r: r.created)],
                "letztes_ereignis": hs.last}


class HotspotGuestsSensor(ControllerEntity, SensorEntity):
    """Aktive Hotspot-Gäste (Integration API, ab Network 11.1.58) – ohne Passwörter."""

    _attr_icon = "mdi:account-multiple-check"
    _attr_native_unit_of_measurement = "Gäste"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "hotspot_guests", "Hotspot-Gäste aktiv")

    @callback
    def async_entity_id_changed(self, old_entity_id: str) -> None:
        """HA 2026.11+: Entity-ID direkt umbenennen statt entfernen/neu anlegen."""
        if parent := getattr(super(), "async_entity_id_changed", None):
            parent(old_entity_id)

    @property
    def available(self) -> bool:
        return super().available and "hotspot_guests" in (self.coordinator.data.config or {})

    @property
    def native_value(self) -> int:
        from .hotspot import guest_rows  # noqa: PLC0415

        return len(guest_rows(self.coordinator))

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        from .hotspot import guest_rows  # noqa: PLC0415

        return {"gaeste": guest_rows(self.coordinator)[:100]}


class HotspotDecideButton(ControllerEntity, ButtonEntity):
    """Ältesten wartenden WLAN-Gast zulassen bzw. ablehnen."""

    def __init__(self, coordinator: UniFiCoordinator, approve: bool) -> None:
        super().__init__(coordinator, f"hotspot_{'allow' if approve else 'deny'}",
                         f"Hotspot-Gast {'zulassen' if approve else 'ablehnen'}")
        self._approve = approve
        self._attr_icon = "mdi:account-check" if approve else "mdi:account-cancel"

    async def async_press(self) -> None:
        who = self.coordinator.hotspot.decide(None, self._approve, von="Dashboard")
        self.coordinator.forms_status.report(
            "Hotspot", f"{who} {'zugelassen' if self._approve else 'abgelehnt'}")


def form_entities(coordinator: UniFiCoordinator, platform: str) -> list:
    out: list = []
    for form in coordinator.forms.values():
        spec = form.spec
        if platform == "select" and spec.loader:
            out.append(FormLoader(form))
        for f in spec.fields:
            if f.kind == platform:
                out.append({"text": FormText, "number": FormNumber, "select": FormSelect}[f.kind](form, f))
        if platform == "button":
            out.extend(FormButton(form, a) for a in spec.actions)
    if platform == "sensor":
        out.append(FormStatusSensor(coordinator))
        out.append(DeviceDnsSensor(coordinator))
        out.append(HotspotPendingSensor(coordinator))
        out.append(HotspotGuestsSensor(coordinator))
    if platform == "button":
        out.extend([HotspotDecideButton(coordinator, True), HotspotDecideButton(coordinator, False)])
    return out
