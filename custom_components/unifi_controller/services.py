"""Services: CRUD, Logs/Fail2Ban, Länder-Blocking, Flows, VPN-Zugänge, Betrieb, App-Sperren, Aktionen."""
from __future__ import annotations

import ipaddress
import logging
import time
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse, callback
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv

from .api import UniFiApiError
from .const import DOMAIN
from .coordinator import UniFiCoordinator
from .flows import APP_DOMAINS, async_query
from .logs import parse_entry
from .policyorder import async_place
from .region import async_apply, country_names
from .integration import RESOURCES as INT_RESOURCES
from .integration import (
    async_device_action,
    async_guest_access,
    body_of,
    device_uuid,
    quote_filter,
    voucher_view,
)
from .dnsform import DNS_TYPES, async_delete as dns_delete, async_set as dns_set
from .resources import DATASETS, OFFICIAL, object_name, redact
from .secrets_mgmt import async_rotate_wireguard, async_rotate_wlan

_LOGGER = logging.getLogger(__name__)

ATTR_ENTRY = "config_entry_id"
ATTR_MAC = "mac"
ATTR_RESOURCE = "resource"
ATTR_OBJECT = "object"

BASE = {vol.Optional(ATTR_ENTRY): cv.string}
MAC_SCHEMA = vol.Schema({**BASE, vol.Required(ATTR_MAC): cv.string})
RESOURCE = vol.In([*DATASETS, *OFFICIAL])
ANY_RESOURCE = vol.In([*DATASETS, *OFFICIAL, *INT_RESOURCES])


def _valid_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as err:
        raise vol.Invalid(f"Keine gültige IP: {value}") from err


def _coordinator(hass: HomeAssistant, call: ServiceCall) -> UniFiCoordinator:
    entries = [
        e for e in hass.config_entries.async_entries(DOMAIN)
        if e.state is ConfigEntryState.LOADED
    ]
    if entry_id := call.data.get(ATTR_ENTRY):
        entries = [e for e in entries if e.entry_id == entry_id]
    if len(entries) != 1:
        raise ServiceValidationError(
            "Genau ein geladener UniFi-Controller erforderlich – config_entry_id angeben"
        )
    return entries[0].runtime_data


async def _run(coro) -> Any:
    try:
        return await coro
    except UniFiApiError as err:
        _LOGGER.warning("UniFi-Service fehlgeschlagen: %s", err)
        raise HomeAssistantError(str(err)) from err


def _find(c: UniFiCoordinator, dataset: str, ident: str) -> dict:
    try:
        return c.find(dataset, ident)
    except UniFiApiError as err:
        raise ServiceValidationError(str(err)) from err


@callback
def async_setup_services(hass: HomeAssistant) -> None:

    # ------------------------------------------------------------ generisch
    async def api_request(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        method = call.data["method"]
        coro = c.client.request(method, call.data["path"], call.data.get("payload"))
        result = await _run(coro if method == "GET" else c.async_command(coro))
        return {"data": result if call.data.get("include_secrets") else redact(result)}

    async def get_objects(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        dataset = call.data[ATTR_RESOURCE]
        if dataset in OFFICIAL and (call.data.get("refresh") or dataset not in c.data.config):
            objs = await _run(c.client.integration_list(
                OFFICIAL[dataset], call.data.get("api_filter")))
        elif dataset in OFFICIAL:
            objs = list(c.data.config[dataset].values())
        elif dataset in INT_RESOURCES and dataset not in DATASETS:
            if call.data.get("refresh") or call.data.get("api_filter") or \
                    dataset not in c.data.config:
                objs = await _run(c.client.integration_list(
                    INT_RESOURCES[dataset], call.data.get("api_filter"),
                    page=1000 if dataset == "vouchers" else 200))
            else:
                objs = list(c.data.config[dataset].values())
        elif call.data.get("refresh") or dataset not in c.data.config:
            objs = await _run(c.client.list_objects(DATASETS[dataset]))
        else:
            objs = list(c.data.config[dataset].values())
        if name := call.data.get("filter"):
            objs = [o for o in objs if name.lower() in object_name(o).lower()]
        if not call.data.get("include_secrets"):
            objs = redact(objs)
        return {"resource": dataset, "count": len(objs), "objects": objs}

    async def update_object(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        dataset = call.data[ATTR_RESOURCE]
        obj = _find(c, dataset, call.data[ATTR_OBJECT])
        result = await _run(c.async_update_object(dataset, obj, call.data["changes"]))
        return {"data": redact(result)}

    async def create_object(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        result = await _run(c.async_create_object(call.data[ATTR_RESOURCE], call.data["data"]))
        out = {"data": redact(result)}
        if call.data[ATTR_RESOURCE] == "firewall_policies" and isinstance(result, dict) and \
                (before := await async_place(c, result.get("id", ""))):
            out["eingereiht_vor"] = before
        return out

    async def delete_object(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        dataset = call.data[ATTR_RESOURCE]
        obj = _find(c, dataset, call.data[ATTR_OBJECT])
        await _run(c.async_delete_object(dataset, obj))

    async def set_enabled(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        dataset = call.data[ATTR_RESOURCE]
        obj = _find(c, dataset, call.data[ATTR_OBJECT])
        await _run(c.async_update_object(dataset, obj, {"enabled": call.data["enabled"]}))

    async def refresh(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        c._force_config = True  # noqa: SLF001
        await c.async_refresh()

    # ------------------------------------------------------------ Logs / Fail2Ban
    async def get_logs(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        now = int(time.time() * 1000)
        res = await _run(c.logs.fetch(
            now - call.data["hours"] * 3_600_000, now, 0, call.data["limit"]))
        entries = [parse_entry(i) for i in res.get("data") or []]
        if cat := call.data.get("category"):
            entries = [e for e in entries if (e["category"] or "").upper() == cat.upper()]
        if text := call.data.get("filter"):
            entries = [e for e in entries if text.lower() in (e["message"] or "").lower()]
        return {"total": res.get("total_element_count"), "count": len(entries),
                "entries": entries}

    async def ban_ip(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        await _run(c.logs.async_ban(
            call.data["ip"], call.data.get("minutes"), call.data.get("reason", "manuell")))

    async def unban_ip(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        await _run(c.logs.async_unban(call.data["ip"]))

    async def get_bans(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        return {"group": c.logs.group_name, "bans": c.logs.ban_list()}

    # ------------------------------------------------------------ Secrets
    async def regenerate_vpn_key(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        net = _find(c, "networks", call.data["vpn"])
        return await _run(async_rotate_wireguard(c, net))

    async def regenerate_wlan_password(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        wlan = _find(c, "wlans", call.data["wlan"])
        res = await _run(async_rotate_wlan(
            c, wlan, call.data["length"], notify=call.data["notify"]))
        return res if call.return_response else {k: v for k, v in res.items() if k != "passphrase"}

    # ------------------------------------------------------------ Länder-Blocking
    async def set_region_blocking(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        st = await _run(async_apply(
            c, enabled=call.data.get("enabled"), countries=call.data.get("countries"),
            add=call.data.get("add"), remove=call.data.get("remove"),
            exceptions=call.data.get("exceptions"), zones=call.data.get("zones"),
            wireguard=call.data.get("wireguard")))
        return {**st, "names": country_names(st["countries"])}

    # ------------------------------------------------------------ Flows / VPN / Betrieb / Apps
    async def get_flows(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        return await _run(async_query(
            c, minutes=call.data["minutes"], client=call.data.get("client"),
            action=call.data["action"], policy=call.data.get("policy"),
            destination=call.data.get("destination"), limit=call.data["limit"]))

    async def create_vpn_client(call: ServiceCall) -> ServiceResponse:
        from .wireguard import async_create_client  # noqa: PLC0415

        c = _coordinator(hass, call)
        res = await _run(async_create_client(
            c, name=call.data["name"], vpn=call.data.get("vpn"),
            allowed_ips=call.data.get("allowed_ips"), dns=call.data.get("dns"),
            endpoint=call.data.get("endpoint"), notify=call.data["notify"]))
        return res if call.return_response else {k: v for k, v in res.items() if k != "config"}

    async def delete_vpn_client(call: ServiceCall) -> ServiceResponse:
        from .wireguard import async_delete_client  # noqa: PLC0415

        c = _coordinator(hass, call)
        return await _run(async_delete_client(c, name=call.data["name"], vpn=call.data.get("vpn")))

    async def run_speedtest(call: ServiceCall) -> None:
        from .button import async_run_speedtest  # noqa: PLC0415

        await _run(async_run_speedtest(_coordinator(hass, call)))

    async def create_backup(call: ServiceCall) -> ServiceResponse:
        from .button import async_create_backup  # noqa: PLC0415

        return await _run(async_create_backup(_coordinator(hass, call)))

    async def set_app_block(call: ServiceCall) -> None:
        from .switch import async_set_app_block  # noqa: PLC0415

        c = _coordinator(hass, call)
        net = _find(c, "networks", call.data["network"])
        await _run(async_set_app_block(c, net["_id"], call.data["app"], call.data["blocked"]))

    # ------------------------------------------------------------ Kinderprofile
    def _kid(c: UniFiCoordinator, ident: str):
        kid = c.kids.find(ident) if c.kids else None
        if kid is None:
            raise ServiceValidationError(f"Kinderprofil „{ident}“ nicht gefunden")
        return kid

    async def add_kid(call: ServiceCall) -> ServiceResponse:
        import time as _t  # noqa: PLC0415
        from types import MappingProxyType  # noqa: PLC0415

        from homeassistant.config_entries import ConfigSubentry  # noqa: PLC0415

        from .kids import SUBENTRY_KID, async_create_network  # noqa: PLC0415

        c = _coordinator(hass, call)
        entry = c.config_entry
        name = call.data["name"].strip()
        if any(s.subentry_type == SUBENTRY_KID and s.title.lower() == name.lower()
               for s in entry.subentries.values()):
            raise ServiceValidationError(f"Kinderprofil „{name}“ existiert bereits")
        network = call.data.get("network")
        if network:
            net_id = _find(c, "networks", network)["_id"]
        else:
            net_id = await _run(async_create_network(c, name))
        data = {"name": name, "network_id": net_id, "rev": _t.time(),
                **{k: call.data[k] for k in ("unlock", "lock_school", "lock_weekend", "schedule",
                                             "free_calendars", "free_filter_calendars",
                                             "free_filter")
                   if k in call.data}}
        hass.config_entries.async_add_subentry(entry, ConfigSubentry(
            data=MappingProxyType(data), subentry_type=SUBENTRY_KID, title=name, unique_id=net_id))
        return {"name": name, "network_id": net_id}

    async def assign_device(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        target = call.data.get("kid")
        net_id = None
        if target and target.lower() not in ("none", "keins", "-"):
            kid = c.kids.find(target) if c.kids else None
            net_id = kid.network_id if kid else _find(c, "networks", target)["_id"]
        await _run(c.kids.async_assign_device(call.data["mac"], net_id))

    async def kid_bonus(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        until = await _run(_kid(c, call.data["kid"]).async_bonus(call.data["minutes"]))
        return {"bonus_bis": until.isoformat()}

    async def kid_ban(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        until = await _run(_kid(c, call.data["kid"]).async_ban(
            call.data.get("duration"), call.data.get("days")))
        return {"gesperrt_bis": until.isoformat()}

    async def kid_ban_cancel(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        await _run(_kid(c, call.data["kid"]).async_cancel_ban())

    async def kid_free_days(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        kid = _kid(c, call.data["kid"])
        await kid.async_set_free_days(call.data.get("free_calendars"), call.data.get("free_filter"),
                                      call.data.get("free_filter_calendars"))
        p = kid.plan
        return {"naechste_sperre": p["at"].isoformat() if p.get("at") else None,
                "grund": p.get("reason"), "kalender": kid.free_calendars,
                "kalender_gefiltert": kid.free_filter_calendars, "filter": kid.free_filter}

    async def kid_internet(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        kid = _kid(c, call.data["kid"])
        if not call.data["online"]:
            await kid.async_cancel_bonus()
        await _run(kid.async_set_online(call.data["online"], "Service"))

    # ------------------------------------------------------------ Benachrichtigungen
    async def notify(call: ServiceCall) -> ServiceResponse:
        from .notifications import async_send  # noqa: PLC0415

        c = _coordinator(hass, call)
        sent = await async_send(hass, c.config_entry.options, call.data["category"],
                                call.data["title"], call.data["message"], call.data.get("data"))
        return {"empfaenger": sent}

    # ------------------------------------------------------------ Aktionen
    async def stamgr(cmd: str, call: ServiceCall, **extra: Any) -> None:
        c = _coordinator(hass, call)
        await _run(c.async_command(c.client.stamgr(cmd, call.data[ATTR_MAC], **extra)))

    async def block_client(call: ServiceCall) -> None:
        await stamgr("block-sta", call)

    async def unblock_client(call: ServiceCall) -> None:
        await stamgr("unblock-sta", call)

    async def reconnect_client(call: ServiceCall) -> None:
        await stamgr("kick-sta", call)

    async def forget_client(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        await _run(c.async_command(
            c.client.request("POST", "cmd/stamgr",
                             {"cmd": "forget-sta", "macs": [call.data[ATTR_MAC].lower()]})))

    async def authorize_guest(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        await _run(c.async_command(async_guest_access(
            c, call.data[ATTR_MAC], True, call.data.get("minutes"),
            dataUsageLimitMBytes=call.data.get("data_limit_mb"),
            rxRateLimitKbps=call.data.get("download_kbps"),
            txRateLimitKbps=call.data.get("upload_kbps"))))

    async def unauthorize_guest(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        await _run(c.async_command(async_guest_access(c, call.data[ATTR_MAC], False)))

    async def restart_device(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        await _run(c.async_command(async_device_action(c, call.data[ATTR_MAC], "RESTART")))

    async def power_cycle_port(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        await _run(c.async_command(async_device_action(
            c, call.data[ATTR_MAC], "POWER_CYCLE", call.data["port_idx"])))

    async def set_wlan(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        obj = _find(c, "wlans", call.data["wlan"])
        changes = {field: call.data[key] for key, field in (
            ("enabled", "enabled"), ("hidden", "hide_ssid"),
            ("client_isolation", "l2_isolation")) if key in call.data}
        if not changes and "passphrase" not in call.data:
            raise ServiceValidationError(
                "enabled, hidden, client_isolation oder passphrase angeben")
        if changes:   # offizielle API (wifi/broadcasts)
            await _run(c.async_update_object("wlans", obj, changes,
                                             refresh="passphrase" not in call.data))
        if "passphrase" in call.data:   # Passwort gibt es nur intern
            obj = _find(c, "wlans", call.data["wlan"]) | changes
            await _run(c.async_update_object(
                "wlans", obj, {"x_passphrase": call.data["passphrase"]}))

    # ------------------------------------------------------------ offizielle API
    async def create_vouchers(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        body: dict[str, Any] = {"count": call.data["count"], "name": call.data["name"],
                                "timeLimitMinutes": call.data["minutes"]}
        for key, api in (("guest_limit", "authorizedGuestLimit"),
                         ("data_mb", "dataUsageLimitMBytes"),
                         ("down_kbps", "rxRateLimitKbps"), ("up_kbps", "txRateLimitKbps")):
            if key in call.data:
                body[api] = call.data[key]
        res = await _run(c.async_command(
            c.client.integration("POST", "sites/{site}/hotspot/vouchers", body)))
        vouchers = [voucher_view(v) for v in (res or {}).get("vouchers", [])]
        if call.data.get("notify") and vouchers:
            from .notifications import async_send  # noqa: PLC0415

            hours = call.data["minutes"] / 60
            dauer = f"{hours:g} h" if hours >= 1 else f"{call.data['minutes']} min"
            lines = "\n".join(f"- `{v['code']}`" for v in vouchers)
            await async_send(hass, c.config_entry.options, "new_device",
                             f"Gast-WLAN: {len(vouchers)} Gutschein(e) „{call.data['name']}“",
                             f"Gültig {dauer} ab erster Anmeldung:\n{lines}",
                             {"tag": f"vouchers_{call.data['name']}"})
        return {"count": len(vouchers), "vouchers": vouchers}

    async def get_vouchers(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        objs = await _run(c.client.integration_list(
            "sites/{site}/hotspot/vouchers",
            None if call.data.get("include_expired") else "expired.eq(false)", page=1000))
        return {"count": len(objs), "vouchers": [voucher_view(v) for v in objs]}

    async def delete_vouchers(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        parts = []
        if call.data.get("expired"):
            parts.append("expired.eq(true)")
        if name := call.data.get("name"):
            parts.append(f"name.eq({quote_filter(name)})")
        if code := call.data.get("code"):
            parts.append(f"code.eq({quote_filter(str(code).replace('-', '').strip())})")
        if not parts:
            raise ServiceValidationError("expired, name oder code angeben")
        flt = parts[0] if len(parts) == 1 else f"and({', '.join(parts)})"
        from urllib.parse import quote  # noqa: PLC0415

        res = await _run(c.async_command(c.client.integration(
            "DELETE", f"sites/{{site}}/hotspot/vouchers?filter={quote(flt, safe='')}")))
        return {"deleted": (res or {}).get("vouchersDeleted", 0), "filter": flt}

    async def adopt_device(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        res = await _run(c.async_command(c.client.integration(
            "POST", "sites/{site}/devices",
            {"macAddress": call.data[ATTR_MAC].lower(),
             "ignoreDeviceLimit": call.data["ignore_device_limit"]})))
        return {"device": redact(res)}

    async def device_statistics(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        try:
            uid = device_uuid(c, call.data[ATTR_MAC])
        except UniFiApiError as err:
            raise ServiceValidationError(str(err)) from err
        res = await _run(c.client.integration(
            "GET", f"sites/{{site}}/devices/{uid}/statistics/latest"))
        return {"mac": call.data[ATTR_MAC].lower(), "id": uid, "statistics": res}

    async def set_firewall_logging(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        ident = call.data["policy"].strip()
        flt = ident if ident.count("-") == 4 and len(ident) == 36 else None
        pols = await _run(c.client.integration_list(
            "sites/{site}/firewall/policies",
            f"id.eq({flt})" if flt else f"name.eq({quote_filter(ident)})"))
        if len(pols) != 1:
            raise ServiceValidationError(
                f"Firewall-Policy „{ident}“ " + ("mehrdeutig" if pols else "nicht gefunden"))
        body = {k: call.data[s] for s, k in (("logging", "loggingEnabled"),
                                             ("report_flow", "reportFlowEnabled"))
                if s in call.data}
        if not body:
            raise ServiceValidationError("logging oder report_flow angeben")
        res = await _run(c.async_command(c.client.integration(
            "PATCH", f"sites/{{site}}/firewall/policies/{pols[0]['id']}", body)))
        return {"policy": (res or {}).get("name"), "loggingEnabled": (res or {}).get(
            "loggingEnabled"), "reportFlowEnabled": (res or {}).get("reportFlowEnabled")}

    async def set_acl_rule(call: ServiceCall) -> None:
        c = _coordinator(hass, call)
        ident = call.data["rule"].strip().lower()
        rules = [r for r in c.data.config.get("acl_rules", {}).values()
                 if ident in (str(r.get("id", "")).lower(), str(r.get("name", "")).lower())]
        if len(rules) != 1:
            raise ServiceValidationError(
                f"ACL-Regel „{call.data['rule']}“ " + ("mehrdeutig" if rules else "nicht gefunden"))
        await _run(c.async_command(c.client.integration(
            "PUT", f"sites/{{site}}/acl-rules/{rules[0]['id']}",
            body_of(rules[0], {"enabled": call.data["enabled"]}))))

    # ------------------------------------------------------------ DNS (offizielle API)
    async def set_dns_record(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        extra = {k: call.data[k] for k in ("priority", "weight", "port", "service", "protocol")
                 if k in call.data}
        res = await dns_set(c, call.data["domain"], call.data["type"], call.data["value"],
                            call.data["ttl"], call.data["enabled"], extra)
        return {"action": res["action"], "record": redact(res["record"])}

    async def delete_dns_record(call: ServiceCall) -> ServiceResponse:
        c = _coordinator(hass, call)
        return {"deleted": await dns_delete(c, call.data["domain"], call.data.get("type"))}

    async def update_devices(call: ServiceCall) -> ServiceResponse:
        """Firmware-Rollout in Topologie-Reihenfolge (Blätter zuerst, Gateway zuletzt)."""
        from .firmware import FirmwareError  # noqa: PLC0415

        c = _coordinator(hass, call)
        fw = c.firmware
        if call.data.get("cancel"):
            return {"abgebrochen": fw.cancel(), "laeuft_noch": fw.current}
        try:
            macs = [fw.resolve(d) for d in call.data.get("devices") or []] or None
        except FirmwareError as err:
            raise ServiceValidationError(str(err)) from err
        plan = fw.plan(macs, call.data.get("include_manual", False),
                       call.data.get("device_types") or None)
        todo = [r["mac"] for r in plan if r["dabei"]]
        if not call.data.get("dry_run") and todo:
            fw.enqueue(todo)
        return {"gestartet": bool(todo) and not call.data.get("dry_run"),
                "geraete": len(todo),
                "wellen": max((r.get("welle") or 0 for r in plan), default=0),
                "grenzen": fw.limits,
                "reihenfolge": plan}

    async def set_network(call: ServiceCall) -> ServiceResponse:
        """Gateway-Netz inkl. IPv4/DHCP über die offizielle API ändern."""
        from .netconfig import FIELDS, NetworkConfigError, async_set_network  # noqa: PLC0415

        c = _coordinator(hass, call)
        changes = {k: call.data[k] for k in FIELDS if k in call.data}
        try:
            return await async_set_network(c, call.data["network"], changes,
                                           call.data.get("confirm_subnet_change", False))
        except NetworkConfigError as err:
            raise ServiceValidationError(str(err)) from err
        except UniFiApiError as err:
            raise HomeAssistantError(f"Netz nicht geändert: {err}") from err

    async def site_to_site_document(call: ServiceCall) -> ServiceResponse:
        """Anleitung für die Gegenstelle neu erzeugen (liest PSK/Secret live aus UniFi)."""
        from .s2s import (  # noqa: PLC0415
            SUBENTRY_S2S,
            S2SConfig,
            S2SError,
            async_publish,
            async_run,
        )

        c = _coordinator(hass, call)
        key = call.data["tunnel"].strip().lower()
        subs = [s for s in c.config_entry.subentries.values() if s.subentry_type == SUBENTRY_S2S]
        sub = next((s for s in subs if key in (s.title.lower(), str(s.data.get("firma", "")).lower(),
                                                s.subentry_id)), None)
        if sub is None:
            raise ServiceValidationError(
                f"Tunnel „{call.data['tunnel']}“ nicht gefunden – vorhanden: "
                + (", ".join(s.title for s in subs) or "keiner"))
        cfg = S2SConfig.from_dict(dict(sub.data))
        try:
            report = await async_run(c, cfg, apply=False)
        except (S2SError, UniFiApiError) as err:
            raise HomeAssistantError(str(err)) from err
        res = await async_publish(c, cfg, report, notify=call.data.get("notify", True))
        if call.data.get("include_markdown"):
            from .s2s import guide_markdown  # noqa: PLC0415

            res["markdown"] = guide_markdown(report.values, report)
        return res

    async def site_to_site(call: ServiceCall) -> ServiceResponse:
        """Site-to-Site prüfen (apply: false) oder einrichten – wie der Assistent."""
        from .s2s import (  # noqa: PLC0415
            S2SConfig,
            S2SError,
            async_publish,
            async_run,
            normalize,
            validate_input,
        )

        c = _coordinator(hass, call)
        raw = {k: v for k, v in call.data.items()
               if k not in ("config_entry_id", "apply", "backup", "notify", "rename", "repair")}
        if errors := validate_input(raw):
            raise ServiceValidationError(
                "Ungültig: " + ", ".join(f"{k} ({v})" for k, v in errors.items()))
        cfg = S2SConfig.from_dict(normalize(raw))
        try:
            report = await async_run(c, cfg, apply=call.data.get("apply", False),
                                     backup=call.data.get("backup", True),
                                     rename=call.data.get("rename", False),
                                     repair=call.data.get("repair", False))
        except (S2SError, UniFiApiError) as err:
            raise HomeAssistantError(str(err)) from err
        return await async_publish(c, cfg, report, notify=call.data.get("notify", True))

    async def reset_port_errors(call: ServiceCall) -> ServiceResponse:
        """Port-Fehlerzähler zurücksetzen (Gerät/Port optional, sonst alle)."""
        c = _coordinator(hass, call)
        mac = None
        if dev := call.data.get("device"):
            key = dev.strip().lower()
            if key in ("gateway", "firewall"):
                mac = next((m for m, d in c.data.devices.items()
                            if (d.get("type") or "").lower() in ("udm", "ugw", "uxg")), None)
            else:
                mac = next((m for m, d in c.data.devices.items()
                            if key in (m.lower(), (d.get("name") or "").lower())), None)
            if mac is None:
                raise ServiceValidationError(f"Gerät „{dev}“ nicht gefunden")
        done = c.port_errors.reset(c.data.devices, mac, call.data.get("port"))
        c.async_update_listeners()
        return {"zurueckgesetzt": done}

    async def hotspot_decide(call: ServiceCall) -> ServiceResponse:
        """Wartenden WLAN-Gast (External Authorization) zulassen oder ablehnen."""
        c = _coordinator(hass, call)
        who = c.hotspot.decide(call.data.get("request_id"), call.data["approve"], von="Dienst",
                               minutes=call.data.get("minutes"),
                               down=call.data.get("rate_limit_down_kbps"),
                               up=call.data.get("rate_limit_up_kbps"),
                               data_mb=call.data.get("data_limit_mb"),
                               vlan=call.data.get("personal_wifi_vlan"))
        return {"gast": who, "zugelassen": call.data["approve"]}

    async def hotspot_end_access(call: ServiceCall) -> ServiceResponse:
        """Hotspot-Zugang beenden (Gast-ID/MAC/E-Mail, oder alle Gäste eines Zimmers/Gutscheins)."""
        from .hotspot import async_end_access, find_guest  # noqa: PLC0415

        c = _coordinator(hass, call)
        gid = None
        if g := call.data.get("guest"):
            gid = find_guest(c, g)["id"]
        n = await _run(async_end_access(c, guest_id=gid, mac=call.data.get("mac"),
                                        room=call.data.get("room"),
                                        voucher_id=call.data.get("voucher_id")))
        return {"beendete_geraete": n}

    async def hotspot_personal_password(call: ServiceCall) -> ServiceResponse:
        """Persönliches WLAN-Passwort eines Gasts neu ausstellen oder entziehen."""
        from .hotspot import async_personal_password, find_guest  # noqa: PLC0415

        c = _coordinator(hass, call)
        g = find_guest(c, call.data["guest"])
        res = await _run(async_personal_password(c, g["id"], call.data["action"] == "issue"))
        await c.async_request_refresh()
        return {"gast": g.get("name") or g.get("email") or g.get("mac"), **(res or {})}

    reg = hass.services.async_register
    reg(DOMAIN, "hotspot_end_access", hotspot_end_access, schema=vol.All(vol.Schema({
        **BASE,
        vol.Optional("guest"): cv.string,
        vol.Optional("mac"): cv.string,
        vol.Optional("room"): cv.string,
        vol.Optional("voucher_id"): cv.string,
    }), cv.has_at_least_one_key("guest", "mac", "room", "voucher_id")),
        supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "hotspot_personal_password", hotspot_personal_password, schema=vol.Schema({
        **BASE,
        vol.Required("guest"): cv.string,
        vol.Required("action"): vol.In(["issue", "revoke"]),
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "hotspot_decide", hotspot_decide, schema=vol.Schema({
        **BASE,
        vol.Optional("request_id"): cv.string,
        vol.Required("approve"): cv.boolean,
        vol.Optional("minutes"): vol.All(vol.Coerce(int), vol.Range(min=1, max=1_000_000)),
        vol.Optional("rate_limit_down_kbps"): vol.All(vol.Coerce(int), vol.Range(min=2, max=100000)),
        vol.Optional("rate_limit_up_kbps"): vol.All(vol.Coerce(int), vol.Range(min=2, max=100000)),
        vol.Optional("data_limit_mb"): vol.All(vol.Coerce(int), vol.Range(min=1, max=1048576)),
        vol.Optional("personal_wifi_vlan"): vol.All(vol.Coerce(int), vol.Range(min=1, max=4094)),
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "reset_port_errors", reset_port_errors, schema=vol.Schema({
        **BASE,
        vol.Optional("device"): cv.string,
        vol.Optional("port"): vol.All(vol.Coerce(int), vol.Range(min=1, max=128)),
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "site_to_site", site_to_site, schema=vol.Schema({
        **BASE,
        vol.Required("firma"): cv.string,
        vol.Required("peer_fqdn"): cv.string,
        vol.Required("local_id"): cv.string,
        vol.Required("remote_nets"): vol.Any(cv.string, [cv.string]),
        vol.Required("remote_dns"): vol.Any(cv.string, [cv.string]),
        vol.Optional("radius_servers"): vol.Any(cv.string, [cv.string]),
        vol.Optional("ssid"): cv.string,
        vol.Optional("full_tunnel", default=True): cv.boolean,
        vol.Optional("allow_support", default=True): cv.boolean,
        vol.Optional("preferred_vlan"): vol.All(vol.Coerce(int), vol.Range(min=2, max=4009)),
        vol.Optional("preferred_subnet"): cv.string,
        vol.Optional("taken_subnets"): vol.Any(cv.string, [cv.string]),
        vol.Optional("subnet_pool"): cv.string,
        vol.Optional("transfer_pool"): cv.string,
        vol.Optional("group_name"): cv.string,
        vol.Optional("zone_name"): cv.string,
        vol.Optional("net_name"): cv.string,
        vol.Optional("radius_name"): cv.string,
        vol.Optional("tunnel_name"): cv.string,
        vol.Optional("apply", default=False): cv.boolean,
        vol.Optional("backup", default=True): cv.boolean,
        vol.Optional("rename", default=False): cv.boolean,
        vol.Optional("repair", default=False): cv.boolean,
        vol.Optional("notify", default=True): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "site_to_site_document", site_to_site_document, schema=vol.Schema({
        **BASE,
        vol.Required("tunnel"): cv.string,
        vol.Optional("notify", default=True): cv.boolean,
        vol.Optional("include_markdown", default=False): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "set_network", set_network, schema=vol.Schema({
        **BASE,
        vol.Required("network"): cv.string,
        vol.Optional("name"): cv.string,
        vol.Optional("enabled"): cv.boolean,
        vol.Optional("vlan"): vol.All(vol.Coerce(int), vol.Range(min=1, max=4009)),
        vol.Optional("internet_access"): cv.boolean,
        vol.Optional("isolation"): cv.boolean,
        vol.Optional("mdns"): cv.boolean,
        vol.Optional("cellular_backup"): cv.boolean,
        vol.Optional("gateway_ip"): _valid_ip,
        vol.Optional("prefix_length"): vol.All(vol.Coerce(int), vol.Range(min=8, max=30)),
        vol.Optional("auto_scale"): cv.boolean,
        vol.Optional("dhcp_start"): _valid_ip,
        vol.Optional("dhcp_stop"): _valid_ip,
        vol.Optional("lease_time"): vol.All(vol.Coerce(int), vol.Range(min=60, max=31536000)),
        vol.Optional("domain_name"): cv.string,
        vol.Optional("ping_conflict_detection"): cv.boolean,
        vol.Optional("confirm_subnet_change", default=False): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "update_devices", update_devices, schema=vol.Schema({
        **BASE,
        vol.Optional("devices"): vol.All(cv.ensure_list, [cv.string]),
        vol.Optional("device_types"): vol.All(
            cv.ensure_list, [vol.In(["ap", "switch", "gateway", "other"])]),
        vol.Optional("include_manual", default=False): cv.boolean,
        vol.Optional("dry_run", default=False): cv.boolean,
        vol.Optional("cancel", default=False): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "api_request", api_request, schema=vol.Schema({
        **BASE,
        vol.Required("method", default="GET"): vol.All(
            cv.string, vol.Upper, vol.In(["GET", "POST", "PUT", "PATCH", "DELETE"])),
        vol.Required("path"): cv.string,
        vol.Optional("payload"): vol.Any(dict, list),
        vol.Optional("include_secrets", default=False): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "get_objects", get_objects, schema=vol.Schema({
        **BASE,
        vol.Required(ATTR_RESOURCE): ANY_RESOURCE,
        vol.Optional("filter"): cv.string,
        vol.Optional("api_filter"): cv.string,
        vol.Optional("refresh", default=False): cv.boolean,
        vol.Optional("include_secrets", default=False): cv.boolean,
    }), supports_response=SupportsResponse.ONLY)
    reg(DOMAIN, "create_vouchers", create_vouchers, schema=vol.Schema({
        **BASE,
        vol.Required("name"): vol.All(cv.string, vol.Length(min=1)),
        vol.Optional("count", default=1): vol.All(vol.Coerce(int), vol.Range(min=1, max=1000)),
        vol.Optional("minutes", default=1440): vol.All(vol.Coerce(int),
                                                       vol.Range(min=1, max=1000000)),
        vol.Optional("guest_limit"): vol.All(vol.Coerce(int), vol.Range(min=1)),
        vol.Optional("data_mb"): vol.All(vol.Coerce(int), vol.Range(min=1, max=1048576)),
        vol.Optional("down_kbps"): vol.All(vol.Coerce(int), vol.Range(min=2, max=100000)),
        vol.Optional("up_kbps"): vol.All(vol.Coerce(int), vol.Range(min=2, max=100000)),
        vol.Optional("notify", default=True): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "get_vouchers", get_vouchers, schema=vol.Schema({
        **BASE, vol.Optional("include_expired", default=False): cv.boolean,
    }), supports_response=SupportsResponse.ONLY)
    reg(DOMAIN, "delete_vouchers", delete_vouchers, schema=vol.Schema({
        **BASE,
        vol.Optional("expired"): cv.boolean,
        vol.Optional("name"): cv.string,
        vol.Optional("code"): cv.string,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "adopt_device", adopt_device, schema=MAC_SCHEMA.extend({
        vol.Optional("ignore_device_limit", default=False): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "device_statistics", device_statistics, schema=MAC_SCHEMA,
        supports_response=SupportsResponse.ONLY)
    reg(DOMAIN, "set_firewall_logging", set_firewall_logging, schema=vol.Schema({
        **BASE,
        vol.Required("policy"): cv.string,
        vol.Optional("logging"): cv.boolean,
        vol.Optional("report_flow"): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "set_acl_rule", set_acl_rule, schema=vol.Schema({
        **BASE, vol.Required("rule"): cv.string, vol.Required("enabled"): cv.boolean,
    }))
    reg(DOMAIN, "set_dns_record", set_dns_record, schema=vol.Schema({
        **BASE,
        vol.Required("domain"): vol.All(cv.string, vol.Length(min=1, max=127)),
        vol.Required("value"): cv.string,
        vol.Optional("type", default="A"): vol.In(list(DNS_TYPES)),
        vol.Optional("ttl", default=0): vol.All(vol.Coerce(int), vol.Range(min=0, max=86400)),
        vol.Optional("enabled", default=True): cv.boolean,
        vol.Optional("priority"): vol.All(vol.Coerce(int), vol.Range(min=0, max=65535)),
        vol.Optional("weight"): vol.All(vol.Coerce(int), vol.Range(min=0, max=65535)),
        vol.Optional("port"): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
        vol.Optional("service"): cv.string,
        vol.Optional("protocol"): cv.string,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "delete_dns_record", delete_dns_record, schema=vol.Schema({
        **BASE,
        vol.Required("domain"): cv.string,
        vol.Optional("type"): vol.In(list(DNS_TYPES)),
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "update_object", update_object, schema=vol.Schema({
        **BASE,
        vol.Required(ATTR_RESOURCE): RESOURCE,
        vol.Required(ATTR_OBJECT): cv.string,
        vol.Required("changes"): dict,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "create_object", create_object, schema=vol.Schema({
        **BASE,
        vol.Required(ATTR_RESOURCE): RESOURCE,
        vol.Required("data"): dict,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "delete_object", delete_object, schema=vol.Schema({
        **BASE,
        vol.Required(ATTR_RESOURCE): RESOURCE,
        vol.Required(ATTR_OBJECT): cv.string,
    }))
    reg(DOMAIN, "set_enabled", set_enabled, schema=vol.Schema({
        **BASE,
        vol.Required(ATTR_RESOURCE): RESOURCE,
        vol.Required(ATTR_OBJECT): cv.string,
        vol.Required("enabled"): cv.boolean,
    }))
    reg(DOMAIN, "refresh", refresh, schema=vol.Schema(BASE))
    reg(DOMAIN, "get_logs", get_logs, schema=vol.Schema({
        **BASE,
        vol.Optional("hours", default=24): vol.All(vol.Coerce(int), vol.Range(min=1, max=720)),
        vol.Optional("limit", default=100): vol.All(vol.Coerce(int), vol.Range(min=1, max=1000)),
        vol.Optional("category"): cv.string,
        vol.Optional("filter"): cv.string,
    }), supports_response=SupportsResponse.ONLY)
    reg(DOMAIN, "ban_ip", ban_ip, schema=vol.Schema({
        **BASE,
        vol.Required("ip"): vol.All(cv.string, _valid_ip),
        vol.Optional("minutes"): vol.All(vol.Coerce(int), vol.Range(min=1)),
        vol.Optional("reason"): cv.string,
    }))
    reg(DOMAIN, "unban_ip", unban_ip, schema=vol.Schema({
        **BASE, vol.Required("ip"): vol.All(cv.string, _valid_ip)}))
    reg(DOMAIN, "regenerate_vpn_key", regenerate_vpn_key, schema=vol.Schema({
        **BASE, vol.Required("vpn"): cv.string}), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "regenerate_wlan_password", regenerate_wlan_password, schema=vol.Schema({
        **BASE,
        vol.Required("wlan"): cv.string,
        vol.Optional("length", default=24): vol.All(vol.Coerce(int), vol.Range(min=12, max=63)),
        vol.Optional("notify", default=True): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    codes = vol.All(cv.ensure_list, [vol.All(cv.string, vol.Upper, vol.Length(min=2, max=2))])
    reg(DOMAIN, "set_region_blocking", set_region_blocking, schema=vol.Schema({
        **BASE,
        vol.Optional("enabled"): cv.boolean,
        vol.Optional("countries"): codes,
        vol.Optional("add"): codes,
        vol.Optional("remove"): codes,
        vol.Optional("exceptions"): vol.All(cv.ensure_list, [cv.string]),
        vol.Optional("zones"): vol.All(cv.ensure_list, [cv.string]),
        vol.Optional("wireguard"): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "get_flows", get_flows, schema=vol.Schema({
        **BASE,
        vol.Optional("minutes", default=30): vol.All(vol.Coerce(int), vol.Range(min=1, max=1440)),
        vol.Optional("client"): cv.string,
        vol.Optional("action", default="blocked"): vol.In(["blocked", "allowed", "all"]),
        vol.Optional("policy"): cv.string,
        vol.Optional("destination"): cv.string,
        vol.Optional("limit", default=50): vol.All(vol.Coerce(int), vol.Range(min=1, max=500)),
    }), supports_response=SupportsResponse.ONLY)
    reg(DOMAIN, "create_vpn_client", create_vpn_client, schema=vol.Schema({
        **BASE,
        vol.Required("name"): vol.All(cv.string, vol.Length(min=1, max=64)),
        vol.Optional("vpn"): cv.string,
        vol.Optional("allowed_ips"): cv.string,
        vol.Optional("dns"): cv.string,
        vol.Optional("endpoint"): cv.string,
        vol.Optional("notify", default=True): cv.boolean,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "delete_vpn_client", delete_vpn_client, schema=vol.Schema({
        **BASE, vol.Required("name"): cv.string, vol.Optional("vpn"): cv.string,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "run_speedtest", run_speedtest, schema=vol.Schema(BASE))
    reg(DOMAIN, "create_backup", create_backup, schema=vol.Schema(BASE),
        supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "set_app_block", set_app_block, schema=vol.Schema({
        **BASE,
        vol.Required("network"): cv.string,
        vol.Required("app"): vol.In(list(APP_DOMAINS)),
        vol.Required("blocked"): cv.boolean,
    }))
    hhmm = vol.All(cv.time, lambda t: t.isoformat())
    reg(DOMAIN, "add_kid", add_kid, schema=vol.Schema({
        **BASE,
        vol.Required("name"): vol.All(cv.string, vol.Length(min=1, max=40)),
        vol.Optional("network"): cv.string,
        vol.Optional("unlock"): hhmm,
        vol.Optional("lock_school"): hhmm,
        vol.Optional("lock_weekend"): hhmm,
        vol.Optional("schedule"): cv.boolean,
        vol.Optional("free_calendars"): cv.entity_ids,
        vol.Optional("free_filter_calendars"): cv.entity_ids,
        vol.Optional("free_filter"): cv.string,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "kid_free_days", kid_free_days, schema=vol.Schema({
        **BASE, vol.Required("kid"): cv.string,
        vol.Optional("free_calendars"): cv.entity_ids,
        vol.Optional("free_filter_calendars"): cv.entity_ids,
        vol.Optional("free_filter"): cv.string,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "assign_device", assign_device, schema=vol.Schema({
        **BASE, vol.Required("mac"): cv.string, vol.Optional("kid"): cv.string,
    }))
    reg(DOMAIN, "kid_bonus", kid_bonus, schema=vol.Schema({
        **BASE, vol.Required("kid"): cv.string,
        vol.Optional("minutes", default=30): vol.All(vol.Coerce(int), vol.Range(min=5, max=480)),
    }), supports_response=SupportsResponse.OPTIONAL)
    from .kids import BAN_CHOICES  # noqa: PLC0415

    reg(DOMAIN, "kid_ban", kid_ban, schema=vol.Schema({
        **BASE, vol.Required("kid"): cv.string,
        vol.Optional("duration", default="1w"): vol.In(list(BAN_CHOICES)),
        vol.Optional("days"): vol.All(vol.Coerce(int), vol.Range(min=1, max=365)),
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "kid_ban_cancel", kid_ban_cancel, schema=vol.Schema({
        **BASE, vol.Required("kid"): cv.string,
    }))
    reg(DOMAIN, "kid_internet", kid_internet, schema=vol.Schema({
        **BASE, vol.Required("kid"): cv.string, vol.Required("online"): cv.boolean,
    }))
    from .notifications import NOTIFY_CATEGORIES  # noqa: PLC0415

    reg(DOMAIN, "notify", notify, schema=vol.Schema({
        **BASE,
        vol.Required("category"): vol.In(list(NOTIFY_CATEGORIES)),
        vol.Required("title"): cv.string,
        vol.Required("message"): cv.string,
        vol.Optional("data"): dict,
    }), supports_response=SupportsResponse.OPTIONAL)
    reg(DOMAIN, "get_bans", get_bans, schema=vol.Schema(BASE),
        supports_response=SupportsResponse.ONLY)
    for name, func in (
        ("block_client", block_client),
        ("unblock_client", unblock_client),
        ("reconnect_client", reconnect_client),
        ("forget_client", forget_client),
        ("unauthorize_guest", unauthorize_guest),
        ("restart_device", restart_device),
    ):
        reg(DOMAIN, name, func, schema=MAC_SCHEMA)
    reg(DOMAIN, "authorize_guest", authorize_guest,
        schema=MAC_SCHEMA.extend({
            vol.Optional("minutes"): vol.All(int, vol.Range(min=1, max=1000000)),
            vol.Optional("data_limit_mb"): vol.All(int, vol.Range(min=1)),
            vol.Optional("download_kbps"): vol.All(int, vol.Range(min=2)),
            vol.Optional("upload_kbps"): vol.All(int, vol.Range(min=2)),
        }))
    reg(DOMAIN, "power_cycle_port", power_cycle_port,
        schema=MAC_SCHEMA.extend({vol.Required("port_idx"): vol.All(int, vol.Range(min=1))}))
    reg(DOMAIN, "set_wlan", set_wlan, schema=vol.Schema({
        **BASE,
        vol.Required("wlan"): cv.string,
        vol.Optional("enabled"): cv.boolean,
        vol.Optional("hidden"): cv.boolean,
        vol.Optional("client_isolation"): cv.boolean,
        vol.Optional("passphrase"): vol.All(cv.string, vol.Length(min=8, max=63)),
    }))
