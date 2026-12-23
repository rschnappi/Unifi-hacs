"""Binärsensoren: Gerät online, Update verfügbar, Internet, WAN1/WAN2, Fail2Ban aktiv, Anwesenheit."""
from __future__ import annotations

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.util import dt as dt_util

from .coordinator import UniFiConfigEntry, UniFiCoordinator
from .entity import ControllerEntity, DeviceEntity, async_add_dynamic
from .offline import overdue_attrs
from .presence_entities import presence_entities
from .quality import ClientOnline, detail_macs

VPN_TUNNEL_PURPOSES = {"site-vpn": "Site-to-Site", "vpn-client": "VPN-Client"}

# UniFi-Gerätestatus: 1 verbunden, 4 Update läuft, 5 provisioniert gerade – alles „online“
ONLINE_STATES = {1, 4, 5}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: UniFiConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data

    def factory():
        yield InternetSensor(coordinator)
        if coordinator.logs:
            yield Fail2BanActive(coordinator)
        for mac, dev in coordinator.data.devices.items():
            yield DeviceOnline(coordinator, mac)
            yield DeviceUpgradable(coordinator, mac)
            for key in ("wan1", "wan2"):
                if dev.get(key):
                    yield WanOnline(coordinator, mac, key)
        for nid, net in coordinator.data.config.get("networks", {}).items():
            if net.get("purpose") in VPN_TUNNEL_PURPOSES:
                yield VpnTunnel(coordinator, nid)
            if net.get("purpose") == "site-vpn":
                yield TunnelReplies(coordinator, nid)
        for mac in detail_macs(coordinator):
            yield ClientOnline(coordinator, mac)
        for sid, title, *_ in coordinator.offline.groups():
            yield GroupOverdue(coordinator, sid, title)

    async_add_dynamic(coordinator, async_add_entities, factory)
    for sid, ents in presence_entities(coordinator, "binary_sensor").items():
        async_add_entities(ents, config_subentry_id=sid)


class InternetSensor(ControllerEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "ctrl_internet", "Internet")

    @property
    def is_on(self) -> bool | None:
        www = self.coordinator.data.health.get("www")
        return None if www is None else www.get("status") == "ok"


class DeviceOnline(DeviceEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, "online", "Online")

    @property
    def is_on(self) -> bool:
        return (self.device or {}).get("state") in ONLINE_STATES


class DeviceUpgradable(DeviceEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.UPDATE
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: UniFiCoordinator, mac: str) -> None:
        super().__init__(coordinator, mac, "upgradable", "Firmware-Update")

    @property
    def is_on(self) -> bool:
        return bool((self.device or {}).get("upgradable"))


class Fail2BanActive(ControllerEntity, BinarySensorEntity):
    _attr_icon = "mdi:shield-check"

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "fail2ban_active", "Fail2Ban aktiv")

    @property
    def is_on(self) -> bool:
        return bool(self.coordinator.logs.f2b)

    @property
    def extra_state_attributes(self) -> dict:
        logs = self.coordinator.logs
        return {
            "maxretry": logs.maxretry, "findtime_s": logs.findtime, "bantime_min": logs.bantime,
            "bantime_instant_min": logs.bantime_instant, "recidive": logs.recidive,
            "categories": sorted(logs.categories), "instant_events": sorted(logs.instant),
            "ha_login": logs.ha_login, "group": logs.group_name,
            "whitelist": [str(n) for n in logs.whitelist], "log_error": logs.last_error,
        }


class WanOnline(DeviceEntity, BinarySensorEntity):
    """WAN-Leitung hat Link + Verfügbarkeit laut UniFi-Monitoren."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    def __init__(self, coordinator: UniFiCoordinator, mac: str, key: str) -> None:
        super().__init__(coordinator, mac, f"{key}_online", key.upper())
        self._key = key

    @property
    def _wan(self) -> dict:
        return (self.device or {}).get(self._key) or {}

    @property
    def is_on(self) -> bool:
        return bool(self._wan.get("up"))

    @property
    def extra_state_attributes(self) -> dict:
        dev = self.device or {}
        stats = (dev.get("uptime_stats") or {}).get("WAN" if self._key == "wan1" else "WAN2") or {}
        w = self._wan
        return {"ip": w.get("ip"), "port": w.get("name"), "medium": w.get("media"),
                "speed": w.get("speed"), "latenz_ms": w.get("latency"),
                "verfuegbarkeit": stats.get("availability"),
                "uptime_s": stats.get("uptime"), "downtime_s": stats.get("downtime")}


class VpnTunnel(ControllerEntity, BinarySensorEntity):
    """Site-to-Site-Tunnel bzw. VPN-Client verbunden (Live-Status vom Gateway)."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_icon = "mdi:vpn"

    def __init__(self, coordinator: UniFiCoordinator, nid: str) -> None:
        net = coordinator.data.config["networks"][nid]
        label = VPN_TUNNEL_PURPOSES.get(net.get("purpose"), "VPN")
        super().__init__(coordinator, f"vpn_tunnel_{nid}", f"{label} {net.get('name') or nid}")
        self._nid = nid

    @property
    def _net(self) -> dict | None:
        return self.coordinator.data.config.get("networks", {}).get(self._nid)

    @property
    def available(self) -> bool:
        return super().available and self._net is not None and self.coordinator.data.vpn is not None

    @property
    def is_on(self) -> bool | None:
        vpn = self.coordinator.data.vpn
        if vpn is None:
            return None
        return str((vpn.get(self._nid) or {}).get("status") or "").upper() == "CONNECTED"

    @property
    def extra_state_attributes(self) -> dict:
        net = self._net or {}
        conn = (self.coordinator.data.vpn or {}).get(self._nid) or {}
        return {
            "status": conn.get("status") or "DISCONNECTED",
            "aktiviert": net.get("enabled", True),
            "art": VPN_TUNNEL_PURPOSES.get(net.get("purpose"), net.get("purpose")),
            "vpn_typ": net.get("vpn_type"),
            "remote_netze": net.get("remote_vpn_subnets") or [],
        }


class TunnelReplies(ControllerEntity, BinarySensorEntity):
    """AUS = Tunnel steht, aber es kommen keine Antworten zurück (siehe tunnel.py)."""

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_icon = "mdi:swap-horizontal"

    def __init__(self, coordinator: UniFiCoordinator, nid: str) -> None:
        net = coordinator.data.config["networks"][nid]
        super().__init__(coordinator, f"vpn_replies_{nid}",
                         f"Tunnel antwortet {net.get('name') or nid}")
        self._nid = nid

    @property
    def available(self) -> bool:
        return super().available and self._nid in self.coordinator.tunnels.states

    @property
    def is_on(self) -> bool | None:
        st = self.coordinator.tunnels.states.get(self._nid)
        return st.ok if st else None

    @property
    def extra_state_attributes(self) -> dict:
        st = self.coordinator.tunnels.states.get(self._nid)
        if st is None:
            return {}
        return {
            "letzte_antwort": dt_util.utc_from_timestamp(st.last_reply).isoformat()
            if st.last_reply else None,
            "unbeantwortet": st.unanswered, "ziele": list(st.targets),
        }


class GroupOverdue(ControllerEntity, BinarySensorEntity):
    """AN = mindestens ein Gerät der Gruppe war länger als die eingestellte Frist nicht da."""

    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_icon = "mdi:lan-disconnect"

    def __init__(self, coordinator: UniFiCoordinator, sid: str, title: str) -> None:
        super().__init__(coordinator, f"group_overdue_{sid}", f"Gruppe {title} überfällig")
        self._sid = sid

    @property
    def is_on(self) -> bool | None:
        overdue = self.coordinator.offline.overdue
        return bool(overdue[self._sid]) if self._sid in overdue else None

    @property
    def extra_state_attributes(self) -> dict:
        return overdue_attrs(self.coordinator, self._sid)
