"""Client-Geräte unter Untereinträgen zusammenfassen (Integrationsseite).

Reihenfolge: Person/Kind (Anwesenheit) → weitere Geräte eines Kindes → Gruppe mit ausdrücklicher Auswahl →
Gruppe, deren Stichwort am weitesten vorne im Namen steht → Gruppe für alle übrigen Geräte.
Ein Gerät darf nur zu einem Untereintrag gehören, deshalb gilt das Ergebnis für alle Entitäten
des Clients (Netz-Zuordnung, Sperre, Live-Werte, Tracker).

Controller, Gateway, Access Points und Switches bleiben ohne Untereintrag, außer eine Gruppe
sammelt ausdrücklich die UniFi-Geräte.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import inspect
import re

from homeassistant.config_entries import ConfigSubentry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er

from .const import DOMAIN
from .coordinator import UniFiCoordinator
from .entity import client_device_mac, client_name
from .kids import CONF_OWN_DEVICES, SUBENTRY_KID
from .presence import CONF_DEVICES, SUBENTRY_PERSON

SUBENTRY_GROUP = "group"
CONF_GROUP_NAME = "name"
CONF_GROUP_DEVICES = "devices"
CONF_GROUP_KEYWORDS = "keywords"
CONF_GROUP_REST = "rest"
CONF_GROUP_HARDWARE = "hardware"
CONF_GROUP_WARN = "warn_hours"      # 0 = keine Warnung

HARDWARE = "hardware"      # Schlüssel in client_groups für alle UniFi-Geräte


def _macs(sub: ConfigSubentry, key: str = CONF_DEVICES) -> set[str]:
    return {str(m).lower() for m in sub.data.get(key) or []}


def keyword_position(name: str, keywords: Iterable[str]) -> int | None:
    """Früheste Stelle, an der ein Wort mit einem der Stichwörter beginnt."""
    hits = [m.start() for k in keywords if k.strip()
            and (m := re.search(rf"(?<!\w){re.escape(k.strip())}", name, re.IGNORECASE))]
    return min(hits, default=None)


def find_subentry(subentries: Mapping[str, ConfigSubentry], mac: str, name: str) -> str | None:
    """Untereintrag eines Clients (None = keiner)."""
    for kind, key in ((SUBENTRY_PERSON, CONF_DEVICES), (SUBENTRY_KID, CONF_DEVICES),
                      (SUBENTRY_KID, CONF_OWN_DEVICES), (SUBENTRY_GROUP, CONF_GROUP_DEVICES)):
        for sid, sub in subentries.items():
            if sub.subentry_type == kind and mac in _macs(sub, key):
                return sid
    groups = [(sid, s.data) for sid, s in subentries.items() if s.subentry_type == SUBENTRY_GROUP]
    hits = [(pos, sid) for sid, data in groups
            if (pos := keyword_position(name, data.get(CONF_GROUP_KEYWORDS) or [])) is not None]
    if hits:
        return min(hits, key=lambda h: h[0])[1]
    return next((sid for sid, data in groups if data.get(CONF_GROUP_REST)), None)


@callback
def client_subentry(coordinator: UniFiCoordinator, mac: str) -> str | None:
    """Untereintrag eines Clients – bis zum nächsten Laden fest, auch wenn er umbenannt wird."""
    cache = coordinator.client_groups
    if cache is None:       # HA kann Geräte nicht zwischen Untereinträgen verschieben
        return None
    mac = mac.lower()
    if mac not in cache and mac == HARDWARE:
        cache[mac] = next((
            sid for sid, s in coordinator.config_entry.subentries.items()
            if s.subentry_type == SUBENTRY_GROUP and s.data.get(CONF_GROUP_HARDWARE)), None)
    elif mac not in cache:
        cache[mac] = find_subentry(coordinator.config_entry.subentries, mac,
                                   client_name(coordinator.data.users.get(mac, {}), mac))
    return cache[mac]


def device_key(entry, identifiers: Iterable) -> str | None:
    """MAC eines Clients, ``HARDWARE`` für UniFi-Geräte, None für Kinder/Personen/fremde."""
    if mac := client_device_mac(entry, identifiers):
        return mac
    for dom, ident in identifiers:
        # Controller: Entry-ID, Gerät: Entry-ID + MAC
        if dom == DOMAIN and re.fullmatch(
                rf"{re.escape(entry.entry_id)}(_[0-9a-f]{{2}}(:[0-9a-f]{{2}}){{5}})?", ident):
            return HARDWARE
    return None


@callback
def async_prepare_devices(hass: HomeAssistant, coordinator: UniFiCoordinator,
                          trackers: set[str]) -> None:
    """Geräte vor dem Start der Plattformen an ihren Platz schieben.

    HA löscht beim Verschieben alle Entitäten, die noch am alten Untereintrag hängen – deshalb
    zuerst die Entitäten, dann das Gerät. ``trackers``: Unique-IDs der gültigen Tracker; andere
    (gelöschte Person, abgewähltes Gerät) werden entfernt.
    """
    entry = coordinator.config_entry
    ent_reg, dev_reg = er.async_get(hass), dr.async_get(hass)
    for ent in er.async_entries_for_config_entry(ent_reg, entry.entry_id):
        if ent.domain == "device_tracker" and ent.unique_id not in trackers and \
                ent.unique_id.startswith(f"{entry.entry_id}_person_"):
            ent_reg.async_remove(ent.entity_id)
    if "new_config_subentry_id" not in inspect.signature(
            dev_reg.async_update_device).parameters:
        coordinator.client_groups = None
        return
    coordinator.client_groups = {}
    for device in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
        # Tracker-Geräte bis 0.39 haben nur die MAC-Verbindung
        mac = device_key(entry, device.identifiers) or next(
            (v for t, v in device.connections if t == dr.CONNECTION_NETWORK_MAC), None)
        if mac is None:
            continue
        if mac in coordinator.data.devices:   # Access Points/Switches haben ihr eigenes Gerät
            if client_device_mac(entry, device.identifiers):
                dev_reg.async_remove_device(device.id)
            continue
        sid = client_subentry(coordinator, mac)
        for ent in er.async_entries_for_device(ent_reg, device.id, include_disabled_entities=True):
            if ent.config_entry_id == entry.entry_id and ent.config_subentry_id != sid:
                ent_reg.async_update_entity(ent.entity_id, config_subentry_id=sid)
        if device.config_subentry_id != sid:
            dev_reg.async_update_device(device.id, new_config_subentry_id=sid)


def by_subentry(coordinator: UniFiCoordinator, entities: Iterable) -> dict[str | None, list]:
    """Entitäten anhand ihres Geräts auf die Untereinträge aufteilen."""
    entry = coordinator.config_entry
    out: dict[str | None, list] = {}
    for ent in entities:
        info = ent.device_info
        # Neuere HA-Versionen: Datenklasse, ältere: dict
        ids = getattr(info, "identifiers", None) or (
            info.get("identifiers") if type(info) is dict else None)
        key = device_key(entry, ids or ())
        out.setdefault(client_subentry(coordinator, key) if key else None, []).append(ent)
    return out


@callback
def async_add_grouped(coordinator: UniFiCoordinator, add_entities, entities: Iterable) -> None:
    for sid, ents in by_subentry(coordinator, entities).items():
        if sid is None:
            add_entities(ents)
        else:
            add_entities(ents, config_subentry_id=sid)
