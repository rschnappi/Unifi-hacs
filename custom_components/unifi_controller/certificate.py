"""TLS-Zertifikat der Konsole: ausgeliefertes Zertifikat und Zertifikatsliste von UniFi OS.

Die Liste (``/api/userCertificates``) gehört zu UniFi OS, nicht zu UniFi Network, und ist nur für
Owner/Super-Admin lesbar. Ohne diese Berechtigung bleibt das ausgelieferte Zertifikat als Quelle.
"""
from __future__ import annotations

from datetime import datetime
import logging
import socket
import ssl
import time
from typing import TYPE_CHECKING, Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from homeassistant.components.sensor import SensorDeviceClass, SensorEntity
from homeassistant.const import EntityCategory
from homeassistant.util import dt as dt_util

from .api import UniFiApiError
from .const import DOMAIN
from .entity import ControllerEntity

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator

_LOGGER = logging.getLogger(__name__)
CHECK_S = 6 * 3600
RETRY_S = 900
TIMEOUT_S = 10


def _names(name: x509.Name, oid: Any) -> str | None:
    found = name.get_attributes_for_oid(oid)
    return str(found[0].value) if found else None


def describe(cert: x509.Certificate) -> dict[str, Any]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(n.value) for n in san]
    except x509.ExtensionNotFound:
        names = []
    issuer = _names(cert.issuer, NameOID.ORGANIZATION_NAME)
    common = _names(cert.issuer, NameOID.COMMON_NAME)
    return {
        "ablauf": cert.not_valid_after_utc, "gueltig_ab": cert.not_valid_before_utc,
        "namen": names or [n for n in [_names(cert.subject, NameOID.COMMON_NAME)] if n],
        "aussteller": " ".join(x for x in (issuer, common) if x) or None,
        "selbst_signiert": cert.issuer == cert.subject,
        "fingerabdruck": cert.fingerprint(hashes.SHA256()).hex(),
    }


def read_served(host: str) -> dict[str, Any]:
    """Ausgeliefertes Zertifikat lesen (blockierend) – auch ein abgelaufenes oder fremdes."""
    name, _, port = host.partition(":")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE       # nur lesen, es werden keine Daten gesendet
    with socket.create_connection((name, int(port or 443)), timeout=TIMEOUT_S) as sock, \
            ctx.wrap_socket(sock, server_hostname=name) as tls:
        return describe(x509.load_der_x509_certificate(tls.getpeercert(binary_form=True)))


def _time(value: Any) -> datetime | None:
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
        ts = float(value)
        return dt_util.utc_from_timestamp(ts / 1000 if ts > 1e11 else ts)
    if not isinstance(value, str):
        return None
    if (parsed := dt_util.parse_datetime(value)) is None:
        try:
            parsed = datetime.strptime(value, "%b %d %H:%M:%S %Y GMT")
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt_util.UTC)


def parse_list(items: Any) -> list[dict[str, Any]]:
    """Nur ausgewählte Felder übernehmen – der private Schlüssel darf hier nie landen."""
    if isinstance(items, dict):
        items = items.get("data") or items.get("certificates") or []
    out = []
    for c in items if isinstance(items, list) else []:
        if not isinstance(c, dict):
            continue
        low = {str(k).lower().replace("_", ""): v for k, v in c.items()}
        expires = next((t for k in ("validto", "expiresat", "expiry", "expiration", "notafter")
                        if (t := _time(low.get(k)))), None)
        if not expires:
            _LOGGER.debug("Zertifikatsliste ohne Ablauf, Felder: %s", sorted(low))
        out.append({"name": low.get("name"), "aktiv": bool(low.get("active")),
                    "ablauf": dt_util.as_local(expires).strftime("%Y-%m-%d") if expires else None,
                    "fingerabdruck": str(low.get("fingerprint") or "").replace(":", "").lower()
                    or None})
    return out


class CertificateWatch:
    def __init__(self, coordinator: UniFiCoordinator) -> None:
        self.coordinator = coordinator
        self.served: dict[str, Any] | None = None
        self.console: list[dict[str, Any]] | None = None
        self.console_error: str | None = None
        self.error: str | None = None
        self._next = 0.0
        self._busy = False

    def async_start(self) -> None:
        """Im Hintergrund, alle paar Stunden."""
        if self._busy or time.monotonic() < self._next:
            return
        self._busy = True
        self.coordinator.config_entry.async_create_background_task(
            self.coordinator.hass, self._async_run(), f"{DOMAIN}_certificate", eager_start=False)

    async def _async_run(self) -> None:
        client, wait = self.coordinator.client, CHECK_S
        try:
            try:
                self.served = await self.coordinator.hass.async_add_executor_job(
                    read_served, client.host)
                self.error = None
            except (OSError, ValueError) as err:
                self.error, wait = str(err), RETRY_S
                _LOGGER.debug("Zertifikat nicht lesbar: %s", err)
            try:
                raw = await client.console_certificates()
                self.console, self.console_error = parse_list(raw), None
            except UniFiApiError as err:
                self.console, self.console_error = None, str(err)[:120]
                _LOGGER.debug("Zertifikatsliste nicht lesbar: %s", err)
        finally:
            self._next, self._busy = time.monotonic() + wait, False
        self.coordinator.async_update_listeners()


class CertificateSensor(ControllerEntity, SensorEntity):
    """Ablauf des Zertifikats, das die Konsole gerade ausliefert."""

    _attr_device_class = SensorDeviceClass.TIMESTAMP
    _attr_icon = "mdi:certificate"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, coordinator: UniFiCoordinator) -> None:
        super().__init__(coordinator, "certificate", "Zertifikat Ablauf")

    @property
    def native_value(self) -> datetime | None:
        served = self.coordinator.certificate.served
        return served["ablauf"] if served else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        watch = self.coordinator.certificate
        c = watch.served or {}
        attrs: dict[str, Any] = {
            "gueltig_ab": c["gueltig_ab"].isoformat() if c else None,
            "tage": (c["ablauf"] - dt_util.utcnow()).days if c else None,
            **{k: c.get(k) for k in ("namen", "aussteller", "selbst_signiert", "fingerabdruck")},
            "fehler": watch.error}
        if watch.console is not None:
            attrs["konsole"] = watch.console
        else:
            attrs["konsole_fehler"] = watch.console_error
        return attrs
