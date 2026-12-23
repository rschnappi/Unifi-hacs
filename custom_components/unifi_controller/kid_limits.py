"""Tageslimit je App für ein Kind: Nutzungszeit aus den Flows, danach nur diese App sperren."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from homeassistant.util import dt as dt_util

from .api import UniFiApiError

if TYPE_CHECKING:
    from .kids import Kid

_LOGGER = logging.getLogger(__name__)


class AppLimits:
    """Zustand liegt beim Kind: ``app_limits`` {App: Minuten}, ``app_limit_hit`` für heute.

    ``done``: heute schon gesperrt oder gemeldet – hebt jemand die Sperre von Hand auf, gilt das
    bis morgen. ``blocked``: von hier gesperrt, wird am nächsten Tag wieder freigegeben.
    """

    def __init__(self, kid: Kid) -> None:
        self.kid = kid
        self.limits: dict[str, int] = kid._state.setdefault("app_limits", {})  # noqa: SLF001
        self._hit: dict[str, Any] = kid._state.setdefault(  # noqa: SLF001
            "app_limit_hit", {"date": None, "done": [], "blocked": []})
        self._busy = False

    @property
    def blocked(self) -> list[str]:
        return list(self._hit["blocked"])

    def minutes(self, app: str) -> int:
        return self.kid.coordinator.apps.minutes(self.kid.network_id, app)

    def _new_day(self) -> bool:
        return self._hit["date"] != dt_util.now().date().isoformat()

    def _reached(self) -> list[str]:
        return [a for a, limit in self.limits.items()
                if limit and self.minutes(a) >= limit
                and (self._new_day() or a not in self._hit["done"])]

    def due(self) -> bool:
        return not self._busy and bool(
            (self._new_day() and self._hit["blocked"]) or self._reached())

    async def _block(self, app: str, value: bool) -> None:
        from .switch import async_set_app_block  # noqa: PLC0415

        await async_set_app_block(self.kid.coordinator, self.kid.network_id, app, value)

    async def async_check(self) -> None:
        if self._busy or self.kid.network is None:
            return
        self._busy = True
        try:
            await self._async_check()
        except UniFiApiError as err:        # beim nächsten Abruf noch einmal
            _LOGGER.warning("Kind %s: App-Limit nicht anwendbar: %s", self.kid.name, err)
        finally:
            self._busy = False
            self.kid._save()  # noqa: SLF001
            self.kid._notify()  # noqa: SLF001

    async def _async_check(self) -> None:
        from .switch import find_app_rule  # noqa: PLC0415

        kid, hit = self.kid, self._hit
        if self._new_day():
            for app in list(hit["blocked"]):
                await self._block(app, False)
                hit["blocked"].remove(app)
            hit.update(date=dt_util.now().date().isoformat(), done=[])
        for app in self._reached():
            rule = find_app_rule(kid.coordinator, kid.network.get("name") or "", app)
            if not (rule and rule.get("enabled")):
                await self._block(app, True)
                hit["blocked"].append(app)
            hit["done"].append(app)
            _LOGGER.info("Kind %s: Limit für %s erreicht (%s min)", kid.name, app,
                         self.limits[app])
            await kid.async_send(
                f"{kid.name}: {app}-Limit erreicht",
                f"{self.limits[app]} Minuten sind verbraucht. {app} bleibt bis morgen gesperrt, "
                "das übrige Internet läuft weiter.", {"tag": f"limit_{kid.subentry_id}_{app}"})

    async def async_set(self, app: str, value: int) -> None:
        """Limit ändern; reicht das neue Limit wieder, wird eine Limit-Sperre sofort aufgehoben."""
        if value:
            self.limits[app] = value
        else:
            self.limits.pop(app, None)
        if app in self._hit["done"] and (not value or self.minutes(app) < value):
            if app in self._hit["blocked"]:
                await self._block(app, False)
                self._hit["blocked"].remove(app)
            self._hit["done"].remove(app)
        await self.async_check()
