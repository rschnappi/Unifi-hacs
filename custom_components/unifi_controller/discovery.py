"""Gerätesuche (mDNS) über Netze hinweg: geblockte Antworten finden und freigeben.

Fragt das Gateway stellvertretend nach Geräten, antworten diese von UDP-Port 5353 an einen
beliebigen Port des Gateways. Blockt die Firewall das, sind Chromecast, Drucker & Co. aus anderen
Netzen nicht zu finden. Gemeldet wird nur, was tatsächlich geblockt wurde.
"""
from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any

from homeassistant.components.sensor import SensorEntity
from homeassistant.const import EntityCategory
from homeassistant.core import callback
from homeassistant.helpers import issue_registry as ir

from .api import UniFiApiError
from .const import DOMAIN
from .entity import ControllerEntity
from .flows import FLOWS_PATH
from .policyorder import FW, async_place, matches_all, pair_policies
from .region import zone_id, zone_of_network

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator

_LOGGER = logging.getLogger(__name__)
PORT = 5353
CHECK_S = 3600
RETRY_S = 600
WINDOW_S = 86_400
PAGE = 200
RULE = "{} -> Gateway mDNS-Antworten erlauben"


def _from_mdns(policy: dict) -> bool:
    """Erlaubt die Regel (mindestens) UDP von Port 5353 ans Gateway?"""
    if (policy.get("action") or {}).get("type") != "ALLOW":
        return False
    if matches_all(policy):
        return True
    if (policy.get("destination") or {}).get("trafficFilter"):
        return False
    source = (policy.get("source") or {}).get("trafficFilter") or {}
    ports = source.get("portFilter") or {}
    proto = (policy.get("ipProtocolScope") or {}).get("protocolFilter") or {}
    name = (proto.get("protocol") or proto.get("preset") or {}).get("name", "UDP")
    return source.get("type") == "PORT" and not ports.get("matchOpposite") \
        and "UDP" in name and not proto.get("matchOpposite") \
        and any(i.get("value") == PORT for i in ports.get("items") or [])


def answers_blocked(policies: dict[str, dict], src: str, gateway: str) -> bool:
    for policy in pair_policies(policies, src, gateway):
        if _from_mdns(policy):
            return False
        if matches_all(policy):
            return True
    return False


class DiscoveryWatch:
    def __init__(self, coordinator: UniFiCoordinator) -> None:
        self.coordinator = coordinator
        self._flows: list[dict] = []
        self.error: str | None = None
        self._next = 0.0
        self._busy = False

    @callback
    def async_start(self) -> None:
        """Im Hintergrund, einmal pro Stunde."""
        if self._busy or time.monotonic() < self._next:
            return
        self._busy = True
        self.coordinator.config_entry.async_create_background_task(
            self.coordinator.hass, self.async_check(), f"{DOMAIN}_discovery", eager_start=False)

    async def async_check(self) -> None:
        now, wait = int(time.time() * 1000), CHECK_S
        try:
            res = await self.coordinator.client.request("POST", FLOWS_PATH, {
                "timestampFrom": now - WINDOW_S * 1000, "timestampTo": now,
                "pageNumber": 0, "pageSize": PAGE, "action": ["blocked"],
                "source_port": [PORT], "destination_zone_name": ["Gateway"]})
            self._flows = (res.get("data") or []) if isinstance(res, dict) else []
            self.error = None
        except UniFiApiError as err:
            self.error, wait = str(err)[:120], RETRY_S
            _LOGGER.debug("Geblockte Gerätesuche nicht abrufbar: %s", err)
        finally:
            self._next, self._busy = time.monotonic() + wait, False
        self._sync_issues()
        self.coordinator.async_update_listeners()

    def blocked(self) -> dict[str, dict[str, str]]:
        """Zone → {MAC: Gerätename}, solange die Regeln die Antworten noch blocken."""
        data = self.coordinator.data
        gateway = zone_id(data, "gateway") if data else None
        if not gateway:
            return {}
        policies, networks = data.config.get(FW, {}), data.config.get("networks", {})
        verdict: dict[str, bool] = {}
        out: dict[str, dict[str, str]] = {}
        for flow in self._flows:
            src, dst = flow.get("source") or {}, flow.get("destination") or {}
            net = networks.get(src.get("network_id")) or {}
            # Filter des Controllers nicht blind vertrauen; Gäste sollen nichts finden
            if flow.get("action") != "blocked" or src.get("port") != PORT \
                    or flow.get("protocol") != "UDP" or dst.get("zone_name") != "Gateway" \
                    or not net or net.get("purpose") == "guest":
                continue
            zone = zone_of_network(data, net)
            if not zone or zone == zone_id(data, "hotspot"):
                continue
            if zone not in verdict:
                verdict[zone] = answers_blocked(policies, zone, gateway)
            mac = str(src.get("mac") or "").lower()
            if verdict[zone] and mac:
                user = data.users.get(mac) or {}
                out.setdefault(zone, {})[mac] = str(
                    user.get("name") or user.get("hostname") or src.get("client_name") or mac)
        return out

    def zone_name(self, zone: str) -> str:
        return self.coordinator.data.config["firewall_zones"][zone].get("name") or zone

    def _issue_id(self, zone: str) -> str:
        return f"discovery_{self.coordinator.config_entry.entry_id}_{zone}"

    @callback
    def _sync_issues(self) -> None:
        hass, found = self.coordinator.hass, self.blocked()
        for zone, devices in found.items():
            names = sorted(set(devices.values()))
            ir.async_create_issue(
                hass, DOMAIN, self._issue_id(zone), is_fixable=True, is_persistent=False,
                severity=ir.IssueSeverity.WARNING, translation_key="discovery_blocked",
                data={"entry_id": self.coordinator.config_entry.entry_id, "zone": zone},
                translation_placeholders={
                    "zone": self.zone_name(zone), "rule": RULE.format(self.zone_name(zone)),
                    "devices": ", ".join(names[:10]) + (" …" if len(names) > 10 else "")})
        prefix, keep = self._issue_id(""), {self._issue_id(z) for z in found}
        for domain, issue_id in list(ir.async_get(hass).issues):
            if domain == DOMAIN and issue_id.startswith(prefix) and issue_id not in keep:
                ir.async_delete_issue(hass, DOMAIN, issue_id)

    async def async_allow(self, zone: str) -> None:
        """Nur die Antworten der Gerätesuche erlauben und die Regel vor die Blockregel setzen."""
        c = self.coordinator
        gateway = zone_id(c.data, "gateway")
        if not gateway or zone not in c.data.config.get("firewall_zones", {}):
            raise UniFiApiError("Firewall-Zone nicht gefunden")
        policies = c.data.config.get(FW, {})
        if not answers_blocked(policies, zone, gateway):
            self._sync_issues()
            return
        rule = next((p for p in pair_policies(policies, zone, gateway) if _from_mdns(p)), None)
        rule_id = rule["_id"] if rule else (await c.async_create_object(FW, {
            "enabled": True, "name": RULE.format(self.zone_name(zone)),
            "description": "Antworten der Gerätesuche (Quellport 5353) ans Gateway "
                           "(UniFi Controller Manager)",
            "action": {"type": "ALLOW", "allowReturnTraffic": False},
            "source": {"zoneId": zone, "trafficFilter": {"type": "PORT", "portFilter": {
                "type": "PORTS", "matchOpposite": False,
                "items": [{"type": "PORT_NUMBER", "value": PORT}]}}},
            "destination": {"zoneId": gateway},
            "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6", "protocolFilter": {
                "type": "NAMED_PROTOCOL", "protocol": {"name": "UDP"}, "matchOpposite": False}},
            "loggingEnabled": False}))["id"]
        await async_place(c, rule_id)
        if answers_blocked(c.data.config.get(FW, {}), zone, gateway):
            raise UniFiApiError("Die Regel steht noch hinter der Blockregel – bitte in UniFi "
                                "nach oben verschieben")
        self._sync_issues()
        c.async_update_listeners()


class DiscoverySensor(ControllerEntity, SensorEntity):
    """Geräte, deren Antworten auf die Gerätesuche in den letzten 24 h geblockt wurden."""

    _attr_icon = "mdi:cast-off"
    _attr_native_unit_of_measurement = "Geräte"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "discovery_blocked", "Gerätesuche blockiert")

    @property
    def native_value(self) -> int:
        return sum(len(d) for d in self.coordinator.discovery.blocked().values())

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        watch = self.coordinator.discovery
        return {"zonen": {watch.zone_name(z): sorted(set(d.values()))
                          for z, d in watch.blocked().items()}, "fehler": watch.error}
