"""„Mehr Zeit“-Anfrage eines Kindes: Push an die Eltern, Antwort über die Knöpfe der Meldung."""
from __future__ import annotations

from datetime import datetime, timedelta
import secrets
from typing import TYPE_CHECKING, Any

from homeassistant.core import CALLBACK_TYPE, callback
from homeassistant.helpers.event import async_call_later
from homeassistant.util import dt as dt_util

from .api import UniFiApiError

if TYPE_CHECKING:
    from .kids import Kid

ACTION_PREFIX = "UNIFI_BONUS_"
MINUTES = 30
VALID = timedelta(minutes=30)       # so lange gilt eine Anfrage
PAUSE = timedelta(minutes=15)       # nach einer Ablehnung
WAITING, ALLOWED, DENIED, EXPIRED = "wartet", "erlaubt", "abgelehnt", "abgelaufen"


class BonusRequest:
    def __init__(self, kid: Kid) -> None:
        self.kid = kid
        self._token: str | None = None      # steht nur in der Meldung an die Eltern
        self._status: str | None = None
        self._changed: datetime | None = None
        self._until: datetime | None = None
        self._unsub: CALLBACK_TYPE | None = None

    @property
    def status(self) -> str:
        if not self._status or dt_util.as_local(self._changed).date() != dt_util.now().date():
            return "keine"
        return self._status

    @property
    def attributes(self) -> dict[str, Any]:
        current = self.status != "keine"
        return {"seit": self._changed.isoformat() if current else None,
                "bis": self._until.isoformat() if current and self._until else None}

    def _set(self, status: str, until: datetime | None = None) -> None:
        self._status, self._changed, self._until = status, dt_util.utcnow(), until
        if status != WAITING:
            self._token = None
            self.async_cancel()
        self.kid._notify()  # noqa: SLF001

    @callback
    def async_cancel(self) -> None:
        if self._unsub:
            self._unsub()
            self._unsub = None

    @property
    def _tag(self) -> dict[str, Any]:
        return {"tag": f"bonus_{self.kid.subentry_id}"}

    async def async_ask(self) -> None:
        kid, now = self.kid, dt_util.utcnow()
        if (ban := kid.ban_until) is not None:
            raise UniFiApiError(f"Gesperrt bis {dt_util.as_local(ban):%d.%m. %H:%M}")
        if self._token:
            raise UniFiApiError("Deine Anfrage wartet noch auf eine Antwort")
        if self.status == DENIED and now - self._changed < PAUSE:
            raise UniFiApiError("Abgelehnt. Neue Anfrage ab "
                                f"{dt_util.as_local(self._changed + PAUSE):%H:%M}")
        token = self._token = secrets.token_hex(8)
        self._set(WAITING)

        @callback
        def _expire(_now: datetime) -> None:
            self._unsub = None
            self._set(EXPIRED)

        self._unsub = async_call_later(kid.hass, VALID, _expire)
        lock = kid.lock_today
        if not kid.online:
            text = "Das Internet ist gerade gesperrt."
        elif (bonus := kid.bonus_until) is not None:
            text = f"Bonus läuft bis {dt_util.as_local(bonus):%H:%M}."
        else:
            text = f"Sperre heute um {lock:%H:%M}." if lock else "Heute kommt keine Sperre mehr."
        await kid.async_send(f"{kid.name} möchte mehr Internet-Zeit", text, {
            **self._tag, "ttl": 0, "priority": "high", "timeout": int(VALID.total_seconds()),
            "actions": [*({"action": f"{ACTION_PREFIX}{token}_{m}", "title": f"+{m} min"}
                          for m in (MINUTES, 2 * MINUTES)),
                        {"action": f"{ACTION_PREFIX}{token}_0", "title": "Ablehnen"}]})

    async def async_answer(self, token: str, minutes: int) -> bool:
        """Antwort aus der Meldung; False, wenn sie nicht zu dieser Anfrage gehört."""
        if not self._token or not secrets.compare_digest(token, self._token):
            return False
        kid, self._token = self.kid, None
        if not minutes:
            self._set(DENIED)
            await kid.async_send(f"{kid.name}: abgelehnt", "Keine zusätzliche Zeit.", self._tag)
            return True
        try:
            until = await kid.async_bonus(minutes, after_lock=True)
        except UniFiApiError as err:
            self._set(EXPIRED)
            await kid.async_send(f"{kid.name}: nicht möglich", str(err), self._tag)
            return True
        self._set(ALLOWED, until)
        await kid.async_send(f"{kid.name}: +{minutes} min erlaubt",
                             f"Internet bis {dt_util.as_local(until):%H:%M}.", self._tag)
        return True
