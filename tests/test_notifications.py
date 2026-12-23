"""Verteilung der Meldungen: eigene Empfänger oder Skript."""
from __future__ import annotations

from pytest_homeassistant_custom_component.common import async_mock_service

from custom_components.unifi_controller.notifications import async_send

OPTIONS = {"notify_kids": ["mobile_app_eltern"], "notify_script": "script.verteilen"}


async def test_script_gets_everything(hass):
    phone = async_mock_service(hass, "notify", "mobile_app_eltern")
    script = async_mock_service(hass, "script", "verteilen")
    data = {"tag": "t", "actions": [{"action": "A", "title": "Ja"}]}
    assert await async_send(hass, OPTIONS, "kids", "Titel", "Text", data) == ["script.verteilen"]
    assert not phone and script[0].data == {
        "kategorie": "kids", "titel": "Titel", "nachricht": "Text", "tag": "t", "daten": data}


async def test_fallback_without_script(hass):
    phone = async_mock_service(hass, "notify", "mobile_app_eltern")
    assert await async_send(hass, OPTIONS, "kids", "Titel", "Text") == ["mobile_app_eltern"]
    assert len(phone) == 1


async def test_fallback_when_script_fails(hass):
    phone = async_mock_service(hass, "notify", "mobile_app_eltern")

    async def broken(_call):
        raise ValueError("kaputt")

    hass.services.async_register("script", "verteilen", broken)
    assert await async_send(hass, OPTIONS, "kids", "Titel", "Text") == ["mobile_app_eltern"]
    assert len(phone) == 1
