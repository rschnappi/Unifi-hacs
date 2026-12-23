"""Site-to-Site-Tunnel wirklich prüfen: kommen auf gesendete Pakete auch Antworten zurück?

Der Verbindungsstatus sagt nur, dass IPsec steht. Fehlt auf der Gegenseite z. B. die
Rückroute, bleibt er „verbunden“, obwohl nichts mehr zurückkommt. Hier werden deshalb die
Traffic-Flows ausgewertet, die in den Tunnel gehen.
"""
from __future__ import annotations

from dataclasses import dataclass
import logging
import time
from typing import TYPE_CHECKING, Any

from .api import UniFiApiError

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator

_LOGGER = logging.getLogger(__name__)

POLL_S = 120
WINDOW_S = 15 * 60
PAGE_SIZE = 200
MIN_FLOWS = 4        # so viele unbeantwortete Verbindungen seit der letzten Antwort …
MIN_TARGETS = 2      # … zu mindestens so vielen Zielen (ein ausgeschaltetes Gerät zählt nicht)
RADIUS_PORTS = {1812, 1813}   # RADIUS-Server antworten immer – hier reicht ein Ziel


@dataclass
class TunnelState:
    """Ergebnis je Tunnel; ohne Verkehr bleibt der letzte Stand stehen."""

    ok: bool | None = None
    last_reply: float | None = None      # Unix-Zeit (s) der letzten Antwort
    unanswered: int = 0
    targets: tuple[str, ...] = ()
    checked: float | None = None


def evaluate(flows: list[dict], prev: TunnelState, now: float) -> TunnelState:
    """Flows eines Tunnels bewerten."""
    last = prev.last_reply or 0.0
    silent: list[tuple[float, str, int | None]] = []
    for f in flows:
        td = f.get("traffic_data") or {}
        start = (f.get("flow_start_time") or f.get("time") or 0) / 1000
        if td.get("packets_rx"):
            last = max(last, (f.get("flow_end_time") or f.get("time") or 0) / 1000)
        elif td.get("packets_tx") and f.get("action") != "blocked":
            dst = f.get("destination") or {}
            silent.append((start, str(dst.get("ip")), dst.get("port")))
    silent = [s for s in silent if s[0] > last]
    targets = {ip for _, ip, _ in silent}
    dead = len(silent) >= MIN_FLOWS and (
        len(targets) >= MIN_TARGETS
        or sum(p in RADIUS_PORTS for _, _, p in silent) >= MIN_FLOWS)
    if dead:
        ok: bool | None = False
    elif last > (prev.last_reply or 0.0):
        ok = True
    else:
        ok = prev.ok
    return TunnelState(ok, last or None, len(silent), tuple(sorted(targets)), now)


class TunnelWatch:
    def __init__(self, coordinator: UniFiCoordinator) -> None:
        self.coordinator = coordinator
        self.states: dict[str, TunnelState] = {}
        self._last_poll: float | None = None
        self._error = False

    async def async_poll(self, networks: dict[str, dict]) -> None:
        ids = [nid for nid, n in networks.items()
               if n.get("purpose") == "site-vpn" and n.get("enabled", True)]
        for gone in set(self.states) - set(ids):
            del self.states[gone]
        mono = time.monotonic()
        if not ids or (self._last_poll is not None and mono - self._last_poll < POLL_S):
            return
        self._last_poll = mono
        now = time.time()
        for nid in ids:
            try:
                res: Any = await self.coordinator.client.request("POST", "v2/traffic-flows", {
                    "out_network_id": [nid],
                    "timestampFrom": int((now - WINDOW_S) * 1000), "timestampTo": int(now * 1000),
                    "pageNumber": 0, "pageSize": PAGE_SIZE,
                })
            except UniFiApiError as err:
                if not self._error:
                    _LOGGER.debug("Tunnel-Prüfung: Flows nicht abrufbar: %s", err)
                self._error = True
                continue
            self._error = False
            flows = (res.get("data") if isinstance(res, dict) else res) or []
            # ältere Controller kennen den Filter nicht → selbst filtern
            flows = [f for f in flows if (f.get("out") or {}).get("network_id") == nid]
            new = evaluate(flows, self.states.get(nid, TunnelState()), now)
            if new.ok is False and self.states.get(nid, TunnelState()).ok is not False:
                _LOGGER.warning(
                    "Tunnel %s: verbunden, aber seit %s Verbindungen keine Antwort (%s) – "
                    "Rückroute/Firewall der Gegenseite prüfen",
                    networks[nid].get("name"), new.unanswered, ", ".join(new.targets))
            self.states[nid] = new
