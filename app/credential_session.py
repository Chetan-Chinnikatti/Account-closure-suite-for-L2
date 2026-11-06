"""Temporary, memory-only credential sessions for the local FastAPI process.

Credentials submitted through the setup form are held only in this Python
process. They are never written to disk, environment variables, logs or
browser storage, and they disappear when the process stops.

A session ends four hours after submission unless the user explicitly grants
another ten minutes while a user-initiated operation is in flight. Grants may
repeat; status checks and ordinary actions never extend the deadline.

Elapsed time is measured with both a monotonic clock and the UTC wall clock,
and the larger elapsed value wins. Moving the system clock backwards therefore
cannot extend a session, and a monotonic clock that pauses while the machine
sleeps cannot extend it either. Moving the clock forwards can only end a
session early.

Only ``extend`` can move the deadline. Status checks and cleanup cannot.

Memory limitation: Python strings are immutable and may be copied by the
interpreter, so their bytes cannot be reliably overwritten. Ending a session
removes every reference held by this manager so the values become eligible
for garbage collection, but complete zeroization of physical memory cannot be
guaranteed. Process termination releases all of it.

Concurrency: all state changes are serialized with one ``asyncio.Lock``. Use
the manager from coroutines running on the application's event loop.
"""

from __future__ import annotations

import asyncio
import json
import math
import secrets
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, NoReturn

if TYPE_CHECKING:
    from .models import AppConfig

SESSION_TIMEOUT = timedelta(hours=4)
SESSION_GRACE = timedelta(minutes=10)
SESSION_WARNING = timedelta(minutes=5)

DEFAULT_CLEANUP_INTERVAL_SECONDS = 60.0
SESSION_ID_BYTES = 32
MAX_SESSION_ID_LENGTH = 128
ENDED_SESSION_HISTORY_LIMIT = 32


class SessionEndReason(str, Enum):
    NO_SESSION = "no_session"
    ABSOLUTE_TIMEOUT = "absolute_timeout"
    CLEARED = "cleared"
    REPLACED = "replaced"


_REASON_MESSAGES = {
    SessionEndReason.NO_SESSION: (
        "No active credential session. Enter your credentials to continue."
    ),
    SessionEndReason.ABSOLUTE_TIMEOUT: (
        "Credential session expired. Enter your "
        "credentials again to continue."
    ),
    SessionEndReason.CLEARED: (
        "Credential session was ended. Enter your credentials again to "
        "continue."
    ),
    SessionEndReason.REPLACED: (
        "Credential session was replaced by a newer session. Enter your "
        "credentials again to continue."
    ),
}


class CredentialSessionError(Exception):
    """Raised when a credential session is missing or no longer valid.

    The message is safe to show to the user and never contains credentials.
    """

    def __init__(self, reason: SessionEndReason) -> None:
        self.reason = reason
        super().__init__(_REASON_MESSAGES[reason])


class CredentialValidationError(ValueError):
    """Raised for invalid credential input. Names the field, never the value."""


class _SecretRecord:
    """Read-only holder that refuses to reveal or serialize its values."""

    __slots__ = ("_values",)

    def __init__(self, values: dict[str, Any]) -> None:
        object.__setattr__(self, "_values", values)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("Credential records are read-only")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("Credential records are read-only")

    def __repr__(self) -> str:
        return f"<{type(self).__name__} [redacted]>"

    __str__ = __repr__

    def __reduce_ex__(self, protocol: Any) -> NoReturn:
        raise TypeError(f"{type(self).__name__} cannot be serialized or copied")

    def __getstate__(self) -> NoReturn:
        raise TypeError(f"{type(self).__name__} cannot be serialized or copied")


def _require_secret_text(field: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CredentialValidationError(f"{field} is required")
    return value


class ForgeRockCredentials(_SecretRecord):
    __slots__ = ()

    def __init__(
        self,
        *,
        service_account_id: str,
        private_jwk: Mapping[str, Any],
    ) -> None:
        if not isinstance(private_jwk, Mapping) or not private_jwk:
            raise CredentialValidationError("ForgeRock private JWK is required")
        try:
            jwk_copy = json.loads(json.dumps(dict(private_jwk)))
        except (TypeError, ValueError):
            raise CredentialValidationError(
                "ForgeRock private JWK must contain only JSON values"
            ) from None
        super().__init__(
            {
                "service_account_id": _require_secret_text(
                    "ForgeRock service account ID", service_account_id
                ),
                "private_jwk": jwk_copy,
            }
        )

    @property
    def service_account_id(self) -> str:
        return self._values["service_account_id"]

    @property
    def private_jwk(self) -> dict[str, Any]:
        # A fresh copy prevents callers from mutating the stored key.
        return json.loads(json.dumps(self._values["private_jwk"]))


class CmdCredentials(_SecretRecord):
    __slots__ = ()

    def __init__(
        self,
        *,
        lookup_username: str,
        lookup_password: str,
        delete_username: str,
        delete_password: str,
    ) -> None:
        super().__init__(
            {
                "lookup_username": _require_secret_text(
                    "CMDM Search Party username", lookup_username
                ),
                "lookup_password": _require_secret_text(
                    "CMDM Search Party password", lookup_password
                ),
                "delete_username": _require_secret_text(
                    "CMDM Write Party username", delete_username
                ),
                "delete_password": _require_secret_text(
                    "CMDM Write Party password", delete_password
                ),
            }
        )

    @property
    def lookup_username(self) -> str:
        return self._values["lookup_username"]

    @property
    def lookup_password(self) -> str:
        return self._values["lookup_password"]

    @property
    def delete_username(self) -> str:
        return self._values["delete_username"]

    @property
    def delete_password(self) -> str:
        return self._values["delete_password"]


class CdlCredentials(_SecretRecord):
    __slots__ = ()

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        tenant_id: str,
    ) -> None:
        super().__init__(
            {
                "client_id": _require_secret_text("CDL client ID", client_id),
                "client_secret": _require_secret_text(
                    "CDL client secret", client_secret
                ),
                "tenant_id": _require_secret_text("CDL tenant ID", tenant_id),
            }
        )

    @property
    def client_id(self) -> str:
        return self._values["client_id"]

    @property
    def client_secret(self) -> str:
        return self._values["client_secret"]

    @property
    def tenant_id(self) -> str:
        return self._values["tenant_id"]


class CredentialSet(_SecretRecord):
    """Credentials grouped by target system.

    Pass each integration only its own group (``forgerock``, ``cmd`` or
    ``cdl``), never the whole set.
    """

    __slots__ = ()

    def __init__(
        self,
        *,
        forgerock: ForgeRockCredentials,
        cmd: CmdCredentials,
        cdl: CdlCredentials,
    ) -> None:
        if not isinstance(forgerock, ForgeRockCredentials):
            raise CredentialValidationError("ForgeRock credentials are required")
        if not isinstance(cmd, CmdCredentials):
            raise CredentialValidationError("CMDM credentials are required")
        if not isinstance(cdl, CdlCredentials):
            raise CredentialValidationError("CDL credentials are required")
        super().__init__({"forgerock": forgerock, "cmd": cmd, "cdl": cdl})

    @property
    def forgerock(self) -> ForgeRockCredentials:
        return self._values["forgerock"]

    @property
    def cmd(self) -> CmdCredentials:
        return self._values["cmd"]

    @property
    def cdl(self) -> CdlCredentials:
        return self._values["cdl"]


def credential_set_from_config(config: AppConfig) -> CredentialSet:
    """Extract only the secret fields from a validated submission."""
    return CredentialSet(
        forgerock=ForgeRockCredentials(
            service_account_id=config.forgerock.service_account_id,
            private_jwk=config.forgerock.private_jwk,
        ),
        cmd=CmdCredentials(
            lookup_username=config.cmd.lookup_username,
            lookup_password=config.cmd.lookup_password,
            delete_username=config.cmd.delete_username,
            delete_password=config.cmd.delete_password,
        ),
        cdl=CdlCredentials(
            client_id=config.cdl.client_id,
            client_secret=config.cdl.client_secret,
            tenant_id=config.cdl.tenant_id,
        ),
    )


@dataclass(frozen=True)
class CredentialSessionStatus:
    """Safe session information that may be returned to the browser."""

    active: bool
    reason: SessionEndReason | None
    remaining_seconds: int
    expires_at: datetime | None
    extension_available: bool

    @property
    def reauthentication_required(self) -> bool:
        return not self.active

    def to_public_dict(self) -> dict[str, Any]:
        def iso(value: datetime | None) -> str | None:
            return value.isoformat() if value else None

        return {
            "active": self.active,
            "reauthentication_required": self.reauthentication_required,
            "reason": self.reason.value if self.reason else None,
            "remaining_seconds": self.remaining_seconds,
            "expires_at": iso(self.expires_at),
            "extension_available": self.extension_available,
        }


class _CredentialSession:
    __slots__ = (
        "credentials",
        "created_at",
        "created_monotonic",
        "deadline_seconds",
        "active_requests",
        "expired",
    )

    def __init__(
        self,
        credentials: CredentialSet,
        wall_now: datetime,
        monotonic_now: float,
    ) -> None:
        self.credentials: CredentialSet | None = credentials
        self.created_at = wall_now
        self.created_monotonic = monotonic_now
        self.deadline_seconds = SESSION_TIMEOUT.total_seconds()
        self.active_requests = 0
        self.expired = False

    def __repr__(self) -> str:
        return "<_CredentialSession [redacted]>"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class CredentialSessionManager:
    """Owns every credential session for this process."""

    def __init__(
        self,
        *,
        monotonic: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = _utc_now,
        on_expiry: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._monotonic = monotonic
        self._now = now
        self.on_expiry = on_expiry
        self._sessions: dict[str, _CredentialSession] = {}
        self._ended: OrderedDict[str, SessionEndReason] = OrderedDict()
        self._lock = asyncio.Lock()
        self._cleanup_task: asyncio.Task[None] | None = None

    def __repr__(self) -> str:
        return f"<CredentialSessionManager sessions={len(self._sessions)}>"

    async def create(self, credentials: CredentialSet) -> str:
        """Store credentials and return a new opaque session ID.

        The ID is always generated here, never accepted from the client, and
        any existing session is ended first. This is a single-user local app,
        so only one credential session is kept at a time.
        """
        if not isinstance(credentials, CredentialSet):
            raise CredentialValidationError("A complete credential set is required")
        async with self._lock:
            for session_id in list(self._sessions):
                self._end(session_id, SessionEndReason.REPLACED)
            session_id = secrets.token_urlsafe(SESSION_ID_BYTES)
            self._sessions[session_id] = _CredentialSession(
                credentials, self._now(), self._monotonic()
            )
            return session_id

    async def status(self, session_id: str | None) -> CredentialSessionStatus:
        """Report safe session state without changing the deadline."""
        async with self._lock:
            monotonic_now = self._monotonic()
            wall_now = self._now()
            try:
                session = await self._live_session(
                    session_id, monotonic_now, wall_now
                )
            except CredentialSessionError as exc:
                return CredentialSessionStatus(
                    active=False,
                    reason=exc.reason,
                    remaining_seconds=0,
                    expires_at=None,
                    extension_available=False,
                )
            remaining = self._remaining(session, monotonic_now, wall_now)
            return CredentialSessionStatus(
                active=True,
                reason=None,
                remaining_seconds=max(0, math.floor(remaining)),
                expires_at=wall_now + timedelta(seconds=remaining),
                extension_available=(
                    session.active_requests > 0
                    and remaining <= SESSION_WARNING.total_seconds()
                ),
            )

    async def authorize_action(self, session_id: str | None) -> CredentialSet:
        """Validate the session without changing its deadline."""
        async with self._lock:
            session = await self._live_session(
                session_id, self._monotonic(), self._now()
            )
            credentials = session.credentials
            if credentials is None:
                raise CredentialSessionError(SessionEndReason.CLEARED)
            return credentials

    async def begin_action(
        self, session_id: str | None
    ) -> tuple[CredentialSet, _CredentialSession]:
        """Mark user-initiated work in flight; return a handle for end_action."""
        async with self._lock:
            session = await self._live_session(
                session_id, self._monotonic(), self._now()
            )
            credentials = session.credentials
            if credentials is None:
                raise CredentialSessionError(SessionEndReason.CLEARED)
            session.active_requests += 1
            return credentials, session

    async def end_action(self, handle: _CredentialSession) -> None:
        async with self._lock:
            if not isinstance(handle, _CredentialSession):
                raise ValueError("Invalid credential action handle")
            handle.active_requests -= 1
            if handle.active_requests < 0:
                raise ValueError("Credential action ended more than once")
            for session_id, session in list(self._sessions.items()):
                if session is handle:
                    reason = self._expiry_reason(
                        session, self._monotonic(), self._now()
                    )
                    if reason is not None:
                        self._end(session_id, reason)
                    break
            await self._notify_expiry(handle)

    async def extend(self, session_id: str | None) -> CredentialSessionStatus:
        async with self._lock:
            session = await self._live_session(
                session_id, self._monotonic(), self._now()
            )
            remaining = self._remaining(session, self._monotonic(), self._now())
            if (
                session.active_requests == 0
                or remaining > SESSION_WARNING.total_seconds()
            ):
                raise ValueError("Extension requires active work near expiry")
            session.deadline_seconds += SESSION_GRACE.total_seconds()
        return await self.status(session_id)

    async def clear(self, session_id: str | None) -> bool:
        """End one session. Returns True if an active session was removed."""
        async with self._lock:
            if not self._is_valid_id(session_id) or session_id not in self._sessions:
                return False
            self._end(session_id, SessionEndReason.CLEARED)
            return True

    async def clear_all(self) -> None:
        """End every session, for example during application shutdown."""
        async with self._lock:
            for session_id in list(self._sessions):
                self._end(session_id, SessionEndReason.CLEARED)

    async def purge_expired(self) -> int:
        """Remove expired sessions without touching active ones."""
        async with self._lock:
            monotonic_now = self._monotonic()
            wall_now = self._now()
            removed = 0
            for session_id, session in list(self._sessions.items()):
                reason = self._expiry_reason(session, monotonic_now, wall_now)
                if reason is not None:
                    self._end(session_id, reason)
                    await self._notify_expiry(session)
                    removed += 1
            return removed

    def active_session_count(self) -> int:
        return len(self._sessions)

    def start_cleanup(
        self, interval_seconds: float = DEFAULT_CLEANUP_INTERVAL_SECONDS
    ) -> None:
        """Start periodic expiry cleanup on the running event loop.

        Cleanup is defence in depth only; every protected request still
        checks expiry itself.
        """
        if interval_seconds <= 0:
            raise ValueError("Cleanup interval must be positive")
        if self._cleanup_task is not None and not self._cleanup_task.done():
            return
        self._cleanup_task = asyncio.create_task(
            self._cleanup_loop(interval_seconds),
            name="credential-session-cleanup",
        )

    async def stop_cleanup(self) -> None:
        task, self._cleanup_task = self._cleanup_task, None
        if task is None:
            return
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task

    async def _cleanup_loop(self, interval_seconds: float) -> None:
        while True:
            await asyncio.sleep(interval_seconds)
            await self.purge_expired()

    async def _live_session(
        self,
        session_id: str | None,
        monotonic_now: float,
        wall_now: datetime,
    ) -> _CredentialSession:
        if not self._is_valid_id(session_id):
            raise CredentialSessionError(SessionEndReason.NO_SESSION)
        session = self._sessions.get(session_id)
        if session is None:
            raise CredentialSessionError(
                self._ended.get(session_id, SessionEndReason.NO_SESSION)
            )
        reason = self._expiry_reason(session, monotonic_now, wall_now)
        if reason is not None:
            self._end(session_id, reason)
            await self._notify_expiry(session)
            raise CredentialSessionError(reason)
        return session

    async def _notify_expiry(self, session: _CredentialSession) -> None:
        if session.expired and session.active_requests == 0:
            session.expired = False
            if self.on_expiry is not None:
                await self.on_expiry()

    def _remaining(
        self,
        session: _CredentialSession,
        monotonic_now: float,
        wall_now: datetime,
    ) -> float:
        elapsed = max(
            monotonic_now - session.created_monotonic,
            (wall_now - session.created_at).total_seconds(),
        )
        return session.deadline_seconds - elapsed

    def _expiry_reason(
        self,
        session: _CredentialSession,
        monotonic_now: float,
        wall_now: datetime,
    ) -> SessionEndReason | None:
        if self._remaining(session, monotonic_now, wall_now) <= 0:
            return SessionEndReason.ABSOLUTE_TIMEOUT
        return None

    def _end(self, session_id: str, reason: SessionEndReason) -> None:
        session = self._sessions.pop(session_id, None)
        if session is not None:
            session.credentials = None
            session.expired = reason is SessionEndReason.ABSOLUTE_TIMEOUT
        self._ended[session_id] = reason
        self._ended.move_to_end(session_id)
        while len(self._ended) > ENDED_SESSION_HISTORY_LIMIT:
            self._ended.popitem(last=False)

    @staticmethod
    def _is_valid_id(session_id: Any) -> bool:
        return (
            isinstance(session_id, str)
            and 0 < len(session_id) <= MAX_SESSION_ID_LENGTH
        )
