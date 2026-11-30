"""Hotspot-Webhooks der Konsole (ab Network 11.1.47) und Gast-Freigabe aus Home Assistant.

Die Konsole schickt an die auf der Hotspot-Seite eingetragene URL:
- ``guest.signed_in``                – Gast am Portal angemeldet,
- ``personal_wifi_password.created`` – Gast hat ein eigenes WLAN-Passwort (das Passwort wird
                                       hier NIE gespeichert, geloggt oder weitergegeben),
- ``test``                           – Test-Knopf,
- ``guest.verify``                   – External Authorization: darf der Gast online?

Bei ``guest.verify`` entscheidet der Modus: immer zulassen, immer ablehnen oder nachfragen
(Push mit Zulassen/Ablehnen, Knöpfe im Dashboard, Dienst ``hotspot_decide``). Ohne Antwort
innerhalb des Timeouts gilt die eingestellte Vorgabe. Signaturen (HMAC-SHA256 über
``"<t>.<body>"``) werden geprüft, sobald ein Secret eingetragen ist; für ``guest.verify`` ist
das Secret Pflicht – ohne gültige Signatur wird nie freigegeben.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import logging
import secrets
import time
from typing import TYPE_CHECKING, Any

from aiohttp import web

from homeassistant.components import persistent_notification as pn
from homeassistant.components import webhook
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.exceptions import ServiceValidationError
from homeassistant.util import dt as dt_util

from .const import (
    CONF_HS_DATA_MB,
    CONF_HS_DOWN,
    CONF_HS_MINUTES,
    CONF_HS_MODE,
    CONF_HS_ON_TIMEOUT,
    CONF_HS_SECRET,
    CONF_HS_TIMEOUT,
    CONF_HS_UP,
    CONF_HS_VLAN,
    CONF_HS_WEBHOOK_ID,
    DEFAULT_HS_MODE,
    DEFAULT_HS_ON_TIMEOUT,
    DEFAULT_HS_TIMEOUT,
    DOMAIN,
    EVENT_HOTSPOT,
)

if TYPE_CHECKING:
    from .coordinator import UniFiConfigEntry, UniFiCoordinator

_LOGGER = logging.getLogger(__name__)

MODES = ["ask", "allow", "deny", "off"]
MAX_SKEW_S = 300
MAX_BODY = 64 * 1024
ACTION_PREFIX = "UNIFI_HOTSPOT_"
EVENT_TYPES = ["guest_signed_in", "personal_password", "verify_request", "approved", "denied",
               "test", "access_ended"]
GUESTS = "sites/{site}/hotspot/guests"
DEDUP_S = 20 * 60      # Wiederholungen kommen bis ~13 min später (Network 11.1.58)


@dataclass
class Request:
    rid: str
    guest: dict[str, Any]
    ssid: str | None
    ap: str | None
    created: float = field(default_factory=time.time)
    future: asyncio.Future = field(default_factory=lambda: asyncio.get_running_loop().create_future())

    def label(self) -> str:
        g = self.guest
        name = " ".join(x for x in (g.get("first_name"), g.get("last_name")) if x)
        who = name or g.get("email") or g.get("mac") or "?"
        room = f", Zimmer {g['room_number']}" if g.get("room_number") else ""
        return f"{who}{room}"

    def as_dict(self) -> dict[str, Any]:
        g = self.guest
        return {"id": self.rid, "mac": g.get("mac"), "email": g.get("email"),
                "felder": g.get("custom_fields") or None,
                "name": " ".join(x for x in (g.get("first_name"), g.get("last_name")) if x) or None,
                "zimmer": g.get("room_number"), "ssid": self.ssid, "access_point": self.ap,
                "seit": dt_util.utc_from_timestamp(self.created).isoformat()}


def verify_signature(secret: str, raw: bytes, header: str | None, now: float | None = None) -> bool:
    """``X-UniFi-Signature: t=<unix>,v1=<hex>`` prüfen (konstante Laufzeit, max. 5 min alt)."""
    if not secret or not header:
        return False
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    try:
        ts = int(parts.get("t", ""))
    except ValueError:
        return False
    if abs((now or time.time()) - ts) > MAX_SKEW_S:
        return False
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts.get("v1", ""))


def approval(minutes: int = 0, down: int = 0, up: int = 0, data_mb: int = 0, vlan: int = 0,
             now: float | None = None) -> dict[str, Any]:
    """Antwort für eine Freigabe; Grenzen wie in der API (sonst wertet die Konsole als Ablehnung)."""
    out: dict[str, Any] = {"approved": True}
    if minutes:
        out["expires_at"] = int((now or time.time()) + min(int(minutes), 1_000_000) * 60)
    if down:
        out["rate_limit_down_kbps"] = max(2, min(int(down), 100000))
    if up:
        out["rate_limit_up_kbps"] = max(2, min(int(up), 100000))
    if data_mb:
        out["data_limit_mb"] = max(1, min(int(data_mb), 1048576))
    if vlan and 1 <= int(vlan) <= 4094:   # ab 11.1.50: VLAN für das persönliche WLAN-Passwort
        out["personal_wifi_vlan"] = int(vlan)
    return out


class Hotspot:
    """Webhook-Empfänger + offene Freigabe-Anfragen."""

    def __init__(self, hass: HomeAssistant, entry: UniFiConfigEntry,
                 coordinator: UniFiCoordinator) -> None:
        self.hass = hass
        self.entry = entry
        self.c = coordinator
        self.pending: dict[str, Request] = {}
        self.last: dict[str, Any] | None = None
        self._listeners: list[Callable[[str, dict[str, Any]], None]] = []
        self._unsub: Callable[[], None] | None = None
        self._seen: dict[str, float] = {}   # sha256(body) → Zeit, gegen Wiederholungen
        self._newest: dict[str, int] = {}   # Ereignis|MAC → neuestes sent_at
        self._meta: dict[str, Any] = {}

    # ------------------------------------------------------------ Einrichtung
    @property
    def webhook_id(self) -> str:
        return self.entry.data[CONF_HS_WEBHOOK_ID]

    @property
    def url(self) -> str:
        try:
            return webhook.async_generate_url(self.hass, self.webhook_id, prefer_external=True)
        except Exception:  # noqa: BLE001 – keine URL konfiguriert
            return webhook.async_generate_path(self.webhook_id)

    def opt(self, key: str, default: Any = None) -> Any:
        return self.entry.options.get(key, default)

    async def async_setup(self) -> None:
        if not self.entry.data.get(CONF_HS_WEBHOOK_ID):
            self.hass.config_entries.async_update_entry(
                self.entry, data={**self.entry.data,
                                  CONF_HS_WEBHOOK_ID: f"unifi_hotspot_{secrets.token_hex(16)}"})
        webhook.async_register(self.hass, DOMAIN, f"UniFi Hotspot ({self.entry.title})",
                               self.webhook_id, self._handle, local_only=False,
                               allowed_methods=["POST"])
        self._unsub = self.hass.bus.async_listen("mobile_app_notification_action", self._on_action)

    @callback
    def async_unload(self) -> None:
        webhook.async_unregister(self.hass, self.webhook_id)
        if self._unsub:
            self._unsub()
        for req in self.pending.values():
            if not req.future.done():
                req.future.set_result(None)

    @callback
    def async_add_listener(self, cb: Callable[[str, dict[str, Any]], None]) -> Callable[[], None]:
        self._listeners.append(cb)
        return lambda: self._listeners.remove(cb)

    @callback
    def _emit(self, kind: str, data: dict[str, Any]) -> None:
        data = {**data, **self._meta}
        self.last = {"art": kind, **data, "zeit": dt_util.utcnow().isoformat()}
        self.hass.bus.async_fire(EVENT_HOTSPOT, {"entry_id": self.entry.entry_id, "art": kind, **data})
        for cb in list(self._listeners):
            cb(kind, data)

    # ------------------------------------------------------------ Empfang
    async def _handle(self, hass: HomeAssistant, webhook_id: str,
                      request: web.Request) -> web.Response:
        raw = await request.content.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            return web.Response(status=413)
        digest = hashlib.sha256(raw).hexdigest()
        now = time.time()
        self._seen = {k: t for k, t in self._seen.items() if now - t < DEDUP_S}
        try:
            body = json.loads(raw)
            event = str(body["event"])
        except (ValueError, KeyError, TypeError):
            return web.Response(status=400)
        secret = self.opt(CONF_HS_SECRET) or ""
        signed = verify_signature(secret, raw, request.headers.get("X-UniFi-Signature"))
        if secret and not signed:
            _LOGGER.warning("Hotspot-Webhook %s mit ungültiger/fehlender Signatur abgelehnt "
                            "(Secret auf der Hotspot-Seite und in den Optionen gleich?)", event)
            return web.Response(status=401)
        if event != "guest.verify":
            # Webhooks werden bei Zeitüberschreitung/5xx bitgleich wiederholt → doppelte verwerfen
            if digest in self._seen:
                return web.Response(status=200)
            self._seen[digest] = now
        if event == "guest.verify":
            if not signed:
                _LOGGER.warning("External Authorization ohne Secret – Gast abgelehnt. Secret "
                                "(whsec_…) in den Optionen unter „Hotspot“ eintragen.")
                return web.json_response({"approved": False})
            return web.json_response(await self._verify(body))
        guest = body.get("guest") or {}
        # Wiederholungen können bis ~13 min später und vertauscht ankommen → pro Gerät neuestes sent_at
        sent = body.get("sent_at") if isinstance(body.get("sent_at"), int) else None
        key = f"{event}|{(guest.get('mac') or '').lower()}"
        stale = bool(sent and self._newest.get(key, 0) > sent)
        if sent and not stale:
            self._newest[key] = sent
        if len(self._newest) > 2000:
            self._newest.clear()
        # veraltet = es kam schon ein neueres Ereignis gleicher Art für dieses Gerät
        self._meta = {"gesendet": _ts(sent), "veraltet": True} if stale else (
            {"gesendet": _ts(sent)} if sent else {})
        try:
            return self._dispatch(event, body, guest, signed)
        finally:
            self._meta = {}

    def _dispatch(self, event: str, body: dict[str, Any], guest: dict[str, Any],
                  signed: bool) -> web.Response:
        if event == "guest.signed_in":
            self._emit("guest_signed_in", {
                "mac": guest.get("mac"), "email": guest.get("email"),
                "name": " ".join(x for x in (guest.get("first_name"), guest.get("last_name")) if x) or None,
                "ssid": body.get("ssid"), "access_point": self._ap_name(body.get("access_point_mac")),
                "freigabe": body.get("authorized_by"),
                "gutschein": body.get("voucher_name"),   # Code bewusst nicht übernehmen
                "bis": _ts(body.get("expires_at"))})
        elif event == "personal_wifi_password.created":
            self._emit("personal_password", {   # Passwort bewusst NICHT übernehmen
                "mac": guest.get("mac"), "email": guest.get("email"), "ssid": body.get("ssid"),
                "selbst_gewaehlt": bool(body.get("chosen_by_guest")),   # ab 11.1.50
                "ersetzt": bool(body.get("previous_password_replaced")),  # ab 11.1.58
                "bis": _ts(body.get("expires_at"))})
        elif event == "guest.access_ended":
            self._emit("access_ended", {
                "mac": guest.get("mac"), "email": guest.get("email"),
                "grund": {"expired": "abgelaufen", "data_limit_reached": "Datenvolumen verbraucht",
                          "unauthorized": "beendet (Admin/API)"}.get(body.get("reason"),
                                                                     body.get("reason")),
                "freigabe": body.get("authorized_by"), "ende": _ts(body.get("ended_at"))})
        elif event == "test":
            self._emit("test", {"signiert": signed})
            pn.async_create(self.hass, f"Test-Webhook vom Hotspot empfangen "
                            f"({'Signatur gültig' if signed else 'ohne Signatur'}).",
                            title="UniFi Hotspot", notification_id=f"{DOMAIN}_hotspot_test")
        else:
            _LOGGER.debug("Unbekanntes Hotspot-Ereignis %s", event)
        if event in ("guest.signed_in", "guest.access_ended"):
            self._refresh_guests()
        return web.Response(status=200)

    @callback
    def _refresh_guests(self) -> None:
        """Gästeliste beim nächsten Abruf neu laden."""
        if "hotspot_guests" in ((self.c.data.config if self.c.data else {}) or {}):
            self.c._force_config = True  # noqa: SLF001
            self.hass.async_create_task(self.c.async_request_refresh())

    def _ap_name(self, mac: str | None) -> str | None:
        if not mac or not self.c.data:
            return mac
        dev = self.c.data.devices.get(mac.lower())
        return (dev or {}).get("name") or mac

    def _limits(self) -> dict[str, int]:
        return {"minutes": int(self.opt(CONF_HS_MINUTES, 0) or 0),
                "down": int(self.opt(CONF_HS_DOWN, 0) or 0),
                "up": int(self.opt(CONF_HS_UP, 0) or 0),
                "data_mb": int(self.opt(CONF_HS_DATA_MB, 0) or 0),
                "vlan": int(self.opt(CONF_HS_VLAN, 0) or 0)}

    async def _verify(self, body: dict[str, Any]) -> dict[str, Any]:
        mode = self.opt(CONF_HS_MODE, DEFAULT_HS_MODE)
        req = Request(secrets.token_hex(4), body.get("guest") or {}, body.get("ssid"),
                      self._ap_name(body.get("access_point_mac")))
        info = req.as_dict()
        if mode in ("deny", "off"):
            self._emit("denied", {**info, "grund": "Modus ablehnen"})
            return {"approved": False}
        if mode == "allow":
            self._emit("approved", {**info, "grund": "Modus immer zulassen"})
            return approval(**self._limits())
        # nachfragen
        self.pending[req.rid] = req
        self._emit("verify_request", info)
        await self._notify(req)
        timeout = int(self.opt(CONF_HS_TIMEOUT, DEFAULT_HS_TIMEOUT))
        try:
            decision = await asyncio.wait_for(asyncio.shield(req.future), timeout)
        except TimeoutError:
            decision = None
        self.pending.pop(req.rid, None)
        self._clear(req)
        if decision is None:
            allow = self.opt(CONF_HS_ON_TIMEOUT, DEFAULT_HS_ON_TIMEOUT) == "allow"
            self._emit("approved" if allow else "denied", {**info, "grund": "keine Antwort"})
            return approval(**self._limits()) if allow else {"approved": False}
        if decision.get("approved"):
            self._emit("approved", {**info, "grund": decision.get("von", "manuell")})
            return approval(**{**self._limits(), **{k: v for k, v in decision.items()
                                                    if k in ("minutes", "down", "up", "data_mb", "vlan")
                                                    and v is not None}})
        self._emit("denied", {**info, "grund": decision.get("von", "manuell")})
        return {"approved": False}

    async def _notify(self, req: Request) -> None:
        from .notifications import async_send  # noqa: PLC0415

        timeout = int(self.opt(CONF_HS_TIMEOUT, DEFAULT_HS_TIMEOUT))
        msg = (f"{req.label()} möchte ins WLAN {req.ssid or ''}"
               f"{f' (AP {req.ap})' if req.ap else ''}. Antwort innerhalb {timeout} s – "
               "„Zulassen“/„Ablehnen“ in der Meldung oder im Dashboard.")
        await async_send(self.hass, self.entry.options, "hotspot", "WLAN-Gast wartet", msg, {
            "tag": f"hotspot_{req.rid}", "ttl": 0, "priority": "high",
            "actions": [{"action": f"{ACTION_PREFIX}ALLOW_{req.rid}", "title": "Zulassen"},
                        {"action": f"{ACTION_PREFIX}DENY_{req.rid}", "title": "Ablehnen"}]})

    def _clear(self, req: Request) -> None:
        pn.async_dismiss(self.hass, f"{DOMAIN}_hotspot_{req.rid}")

    @callback
    def _on_action(self, event: Event) -> None:
        action = str(event.data.get("action") or "")
        if not action.startswith(ACTION_PREFIX):
            return
        verb, _, rid = action.removeprefix(ACTION_PREFIX).partition("_")
        if rid in self.pending:
            self.decide(rid, verb == "ALLOW", von="Push")

    # ------------------------------------------------------------ Entscheidung
    @callback
    def decide(self, rid: str | None, approve: bool, *, von: str = "manuell",
               minutes: int | None = None, down: int | None = None, up: int | None = None,
               data_mb: int | None = None, vlan: int | None = None) -> str:
        if not self.pending:
            raise ServiceValidationError("Kein WLAN-Gast wartet gerade auf Freigabe")
        if rid is None:
            rid = min(self.pending.values(), key=lambda r: r.created).rid
        req = self.pending.get(rid)
        if req is None:
            raise ServiceValidationError(f"Anfrage {rid} gibt es nicht (mehr)")
        if not req.future.done():
            req.future.set_result({"approved": approve, "von": von, "minutes": minutes,
                                   "down": down, "up": up, "data_mb": data_mb, "vlan": vlan})
        return req.label()


def _ts(value: Any) -> str | None:
    try:
        return dt_util.utc_from_timestamp(int(value)).isoformat()
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- Gäste (Integration API 11.1.58+)

def strip_guest(o: dict[str, Any]) -> dict[str, Any]:
    """Gast-Objekt ohne Passwort speichern (Admin-Keys bekommen es sonst mitgeliefert)."""
    pw = o.get("personalWifiPassword") or {}
    out = {k: v for k, v in o.items() if k != "personalWifiPassword"}
    out["_id"] = o["id"]
    out["personal_wifi"] = ({"ssid": pw.get("ssid"), "selbst_gewaehlt": pw.get("chosenByGuest")}
                            if pw else None)
    return out


def guest_rows(coordinator: Any) -> list[dict[str, Any]]:
    rows = []
    for g in (coordinator.data.config.get("hotspot_guests") or {}).values():
        a = g.get("authorization") or {}
        d = g.get("guestDetails") or {}
        u = a.get("usage") or {}
        rows.append({
            "id": g.get("id"), "mac": g.get("macAddress"),
            "name": " ".join(x for x in (d.get("firstName"), d.get("lastName")) if x) or None,
            "email": d.get("email"), "zimmer": d.get("roomNumber"),
            "freigabe": a.get("authorizationMethod"), "gutschein_id": a.get("voucherId"),
            "seit": a.get("authorizedAt"), "bis": a.get("expiresAt"),
            "verbraucht_mb": round((u.get("bytes") or 0) / 1_000_000, 1),
            "limit_mb": a.get("dataUsageLimitMBytes"),
            "persoenliches_wlan": (g.get("personal_wifi") or {}).get("ssid")})
    return sorted(rows, key=lambda r: r.get("seit") or "")


def _q(value: str) -> str:
    return "'" + str(value).replace("'", "") + "'"


async def async_end_access(coordinator: Any, *, guest_id: str | None = None,
                           mac: str | None = None, room: str | None = None,
                           voucher_id: str | None = None) -> int:
    """Zugang beenden – einzeln (ID) oder per Filter (MAC/Zimmer/Gutschein), max. 500 je Aufruf."""
    from urllib.parse import quote  # noqa: PLC0415

    client = coordinator.client
    if guest_id:
        res = await client.integration("DELETE", f"{GUESTS}/{guest_id}")
        total = int((res or {}).get("unauthorizedGuestDeviceCount", 1))
    else:
        parts = []
        if mac:
            parts.append(f"macAddress.eq({_q(mac.lower())})")
        if room:
            parts.append(f"guestDetails.roomNumber.eq({_q(room)})")
        if voucher_id:
            parts.append(f"authorization.voucherId.eq({_q(voucher_id)})")
        if not parts:
            raise ServiceValidationError("Gast-ID, MAC, Zimmer oder Gutschein angeben")
        flt = parts[0] if len(parts) == 1 else f"and({','.join(parts)})"
        total = 0
        for _ in range(20):
            res = await client.integration("DELETE", f"{GUESTS}?filter={quote(flt, safe='')}")
            n = int((res or {}).get("unauthorizedGuestDeviceCount", 0))
            total += n
            if n == 0:
                break
    await coordinator.async_request_refresh()
    return total


def find_guest(coordinator: Any, ident: str) -> dict[str, Any]:
    key = ident.strip().lower()
    for r in guest_rows(coordinator):
        if key in (str(r["id"]).lower(), str(r["mac"]).lower(), str(r["email"] or "").lower()):
            return r
    raise ServiceValidationError(f"Kein aktiver Hotspot-Gast „{ident}“")


async def async_personal_password(coordinator: Any, guest_id: str, issue: bool) -> dict | None:
    """Persönliches WLAN-Passwort neu ausstellen (Antwort enthält es) oder entziehen."""
    path = f"{GUESTS}/{guest_id}/personal-wifi-password"
    if issue:
        res = await coordinator.client.integration("POST", path) or {}
        # Passwort nie zurückgeben, loggen oder speichern
        return {"ssid": res.get("ssid"), "neu_ausgestellt": True}
    await coordinator.client.integration("DELETE", path)
    return {"entzogen": True}
