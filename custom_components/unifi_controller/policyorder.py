"""Neue Firewall-Regeln an die richtige Stelle setzen.

UniFi hängt neue Regeln hinten an. Steht davor schon eine allgemeine Regel („alles blocken“ oder
„alles erlauben“) für dasselbe Zonenpaar, wirkt die neue nie. Verschoben wird nur die neue Regel.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from .api import UniFiApiError
from .resources import is_system

if TYPE_CHECKING:
    from .coordinator import UniFiCoordinator

_LOGGER = logging.getLogger(__name__)
FW = "firewall_policies"
ORDERING = ("sites/{{site}}/firewall/policies/ordering"
            "?sourceFirewallZoneId={}&destinationFirewallZoneId={}")


def _allows(policy: dict) -> bool:
    return (policy.get("action") or {}).get("type") == "ALLOW"


def _pair(policy: dict) -> tuple[str | None, str | None]:
    return tuple((policy.get(side) or {}).get("zoneId") for side in ("source", "destination"))


def matches_all(policy: dict) -> bool:
    """Gilt die Regel für jede neue Verbindung des Zonenpaars?"""
    states = policy.get("connectionStateFilter")
    schedule = (policy.get("schedule") or {}).get("mode", "ALWAYS")
    return not any((policy.get(side) or {}).get("trafficFilter")
                   for side in ("source", "destination")) \
        and not (policy.get("ipProtocolScope") or {}).get("protocolFilter") \
        and (not states or "NEW" in states) \
        and not policy.get("ipsecFilter") and schedule == "ALWAYS"


def pair_policies(policies: dict[str, dict], src: str, dst: str) -> list[dict]:
    """Aktive eigene Regeln des Zonenpaars in ihrer Reihenfolge."""
    return sorted((p for p in policies.values() if _pair(p) == (src, dst) and p.get("enabled")
                   and not is_system(p)), key=lambda p: p.get("index") or 0)


async def async_place(coordinator: UniFiCoordinator, policy_id: str) -> str | None:
    """Regel vor die erste allgemeine Regel mit gegenteiliger Aktion setzen; deren Name.

    Eine Regel ohne Einschränkung bleibt hinten: Sie würde sonst die bestehende aushebeln.
    """
    policies = coordinator.data.config.get(FW, {})
    new = policies.get(policy_id)
    if not new or matches_all(new) or not all(_pair(new)):
        return None
    path = ORDERING.format(*_pair(new))
    try:
        res = await coordinator.client.integration("GET", path)
        order = (res or {}).get("orderedFirewallPolicyIds") or {}
        ids = list(order.get("beforeSystemDefined") or [])
        if policy_id not in ids:
            return None
        earlier = ids[:ids.index(policy_id)]
        target = next((i for i in earlier if (p := policies.get(i)) and p.get("enabled")
                       and matches_all(p) and _allows(p) != _allows(new)), None)
        if target is None:
            return None
        ids.remove(policy_id)
        ids.insert(ids.index(target), policy_id)
        await coordinator.async_command(coordinator.client.integration("PUT", path, {
            "orderedFirewallPolicyIds": {
                "beforeSystemDefined": ids,
                "afterSystemDefined": order.get("afterSystemDefined") or []}}))
    except (UniFiApiError, AttributeError) as err:
        _LOGGER.warning("Regel „%s“ steht hinter einer allgemeinen Regel und ließ sich nicht "
                        "verschieben: %s", new.get("name"), err)
        return None
    return policies[target].get("name")
