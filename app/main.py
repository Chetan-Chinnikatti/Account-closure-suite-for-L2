from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .config import ConfigManager, ConfigurationError, SettingsManager
from .credential_session import (
    SESSION_TIMEOUT,
    CredentialSessionError,
    CredentialSessionManager,
    CredentialSet,
    CredentialValidationError,
    credential_set_from_config,
)
from .models import (
    AppConfig,
    AppSettings,
    ConsoleEvent,
    CustomerReview,
    DeleteRequest,
    DeleteResponse,
    SearchRequest,
    SearchResponse,
    SystemOutcome,
)
from .orchestrator import Orchestrator, WorkflowError

BASE_DIR = Path(__file__).resolve().parent.parent
SETUP_PATH = "/setup"
CREDENTIAL_COOKIE_NAME = "l2_credential_session"
MAX_CREDENTIAL_BODY_BYTES = 64 * 1024
MAX_REQUEST_BODY_BYTES = 1024 * 1024
LOCAL_HOSTNAMES = frozenset({"127.0.0.1", "localhost"})
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
}


@dataclass
class WorkflowSession:
    started_at: str
    identifier: str
    customer: dict[str, Any]


class EventBroker:
    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._lock = asyncio.Lock()

    async def publish(self, event: ConsoleEvent) -> None:
        await self.publish_message("request", event.model_dump(mode="json"))

    async def publish_message(self, name: str, data: dict[str, Any]) -> None:
        message = {"event": name, "data": data}
        async with self._lock:
            subscribers = tuple(self._subscribers)
        for queue in subscribers:
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            queue.put_nowait(message)

    async def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        async with self._lock:
            self._subscribers.add(queue)
        return queue

    async def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        async with self._lock:
            self._subscribers.discard(queue)


class SessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, WorkflowSession] = {}
        self._lock = asyncio.Lock()

    async def create(
        self, identifier: str, customer: dict[str, Any]
    ) -> str:
        session_id = str(uuid4())
        session = WorkflowSession(
            started_at=datetime.now(timezone.utc).isoformat(),
            identifier=identifier,
            customer=customer,
        )
        async with self._lock:
            self._sessions[session_id] = session
        return session_id

    async def get(self, session_id: str) -> WorkflowSession | None:
        async with self._lock:
            return self._sessions.get(session_id)

    async def clear(self) -> None:
        async with self._lock:
            for session in self._sessions.values():
                session.identifier = ""
                session.customer.clear()
            self._sessions.clear()


def create_app(
    config_manager: ConfigManager | None = None,
    *,
    settings_manager: SettingsManager | None = None,
    credential_sessions: CredentialSessionManager | None = None,
) -> FastAPI:
    manager = config_manager or ConfigManager()
    credential_session_manager = (
        credential_sessions or CredentialSessionManager()
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.broker = EventBroker()
        application.state.sessions = SessionStore()

        async def purge_on_expiry() -> None:
            await application.state.sessions.clear()
            await application.state.broker.publish_message("clear", {})

        credential_session_manager.on_expiry = purge_on_expiry
        credential_session_manager.start_cleanup()
        yield
        await credential_session_manager.stop_cleanup()
        credential_session_manager.on_expiry = None
        await credential_session_manager.clear_all()
        await application.state.sessions.clear()

    application = FastAPI(
        title="L2 Account Closure Automation Suite",
        version="1.0.0",
        lifespan=lifespan,
    )
    application.state.config_manager = manager
    application.state.settings_manager = settings_manager or SettingsManager()
    application.state.credential_sessions = credential_session_manager
    application.mount(
        "/static", StaticFiles(directory=BASE_DIR / "static"), name="static"
    )
    application.add_middleware(
        TrustedHostMiddleware, allowed_hosts=sorted(LOCAL_HOSTNAMES)
    )

    @application.exception_handler(CredentialSessionError)
    async def credential_session_error(
        request: Request, exc: CredentialSessionError
    ) -> JSONResponse:
        return _reauthentication_response(exc)

    @application.middleware("http")
    async def local_request_guard(request: Request, call_next: Any) -> Any:
        """CSRF and size protection for every state-changing request.

        Browsers always send Origin on cross-origin POSTs, and SameSite does
        not separate ports on 127.0.0.1, so the exact origin is compared.
        """
        if request.method not in SAFE_METHODS:
            origin = request.headers.get("origin")
            expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
            if origin is not None and origin != expected:
                return JSONResponse(
                    {"detail": "Request rejected"}, status_code=403
                )
            declared_length = request.headers.get("content-length")
            if declared_length is not None and (
                not declared_length.isdigit()
                or int(declared_length) > MAX_REQUEST_BODY_BYTES
            ):
                return JSONResponse(
                    {"detail": "Request body is too large"}, status_code=413
                )
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response

    @application.middleware("http")
    async def disable_local_ui_cache(
        request: Request, call_next: Any
    ) -> Any:
        response = await call_next(request)
        if (
            request.url.path == "/"
            or request.url.path == "/api/v1/config/status"
            or request.url.path.startswith("/static/")
            or request.url.path in {SETUP_PATH, "/api/v1/setup"}
            or request.url.path.startswith("/api/v1/credentials")
        ):
            response.headers["Cache-Control"] = "no-store"
        return response

    @application.get("/", response_class=HTMLResponse)
    async def index() -> FileResponse:
        return FileResponse(
            BASE_DIR / "templates" / "index.html",
            headers={"Cache-Control": "no-store"},
        )

    @application.get(SETUP_PATH, response_class=HTMLResponse)
    async def setup_page() -> FileResponse:
        return FileResponse(
            BASE_DIR / "templates" / "configure.html",
            headers={"Cache-Control": "no-store"},
        )

    @application.get("/api/v1/setup")
    async def setup_data(request: Request) -> dict[str, Any]:
        """Defaults and saved non-secret settings for the setup form.

        Never returns credentials and never counts as an application action.
        """
        try:
            defaults = request.app.state.config_manager.load_defaults()
        except ConfigurationError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        settings = _saved_settings(request)
        status = await request.app.state.credential_sessions.status(
            request.cookies.get(CREDENTIAL_COOKIE_NAME)
        )
        return {
            "defaults": defaults,
            "settings": (
                settings.model_dump(mode="json") if settings else None
            ),
            "session": status.to_public_dict(),
        }

    @application.post("/api/v1/credentials")
    async def submit_credentials(request: Request) -> JSONResponse:
        """Start a new credential session from the setup form.

        Non-secret settings are saved to the settings file. Credentials are
        kept only in memory, and the browser receives just an opaque
        HttpOnly session cookie. Customer workflow data from any earlier
        session is purged so it cannot carry into the new run.
        """
        config = await _read_credential_submission(request)
        settings = AppSettings.from_config(config)
        try:
            credentials = credential_set_from_config(config)
        except CredentialValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        del config
        try:
            request.app.state.settings_manager.save(settings)
        except OSError:
            raise HTTPException(
                status_code=500, detail="Unable to save settings"
            ) from None
        sessions: CredentialSessionManager = (
            request.app.state.credential_sessions
        )
        session_id = await sessions.create(credentials)
        await _purge_workflow_state(request)
        status = await sessions.status(session_id)
        response = JSONResponse({"session": status.to_public_dict()})
        _set_session_cookie(response, session_id)
        return response

    @application.get("/api/v1/credentials/status")
    async def credential_status(request: Request) -> dict[str, Any]:
        """Safe session state for display. Never resets the idle timer."""
        status = await request.app.state.credential_sessions.status(
            request.cookies.get(CREDENTIAL_COOKIE_NAME)
        )
        return status.to_public_dict()

    @application.post("/api/v1/credentials/extend")
    async def extend_credentials(request: Request) -> JSONResponse:
        sessions: CredentialSessionManager = (
            request.app.state.credential_sessions
        )
        try:
            status = await sessions.extend(
                request.cookies.get(CREDENTIAL_COOKIE_NAME)
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        response = JSONResponse(status.to_public_dict())
        _set_session_cookie(
            response,
            request.cookies[CREDENTIAL_COOKIE_NAME],
            max_age=status.remaining_seconds + 1,
        )
        return response

    @application.post("/api/v1/credentials/clear")
    async def clear_credentials(request: Request) -> JSONResponse:
        sessions: CredentialSessionManager = (
            request.app.state.credential_sessions
        )
        session_id = request.cookies.get(CREDENTIAL_COOKIE_NAME)
        await sessions.clear(session_id)
        await _purge_workflow_state(request)
        status = await sessions.status(session_id)
        response = JSONResponse(status.to_public_dict())
        _delete_session_cookie(response)
        return response

    @application.get("/api/v1/config/status")
    async def config_status(request: Request) -> dict[str, bool]:
        """Whether searches can run. Never counts as an application action."""
        settings = _load_settings(request)
        status = await request.app.state.credential_sessions.status(
            request.cookies.get(CREDENTIAL_COOKIE_NAME)
        )
        return {"configured": settings is not None and status.active}

    @application.post("/api/v1/search", response_model=SearchResponse)
    async def search(payload: SearchRequest, request: Request) -> SearchResponse:
        settings = _require_settings(request)
        sessions: CredentialSessionManager = request.app.state.credential_sessions
        credentials, handle = await sessions.begin_action(
            request.cookies.get(CREDENTIAL_COOKIE_NAME)
        )
        orchestrator = Orchestrator(
            settings, credentials, request.app.state.broker.publish
        )
        try:
            customer = await orchestrator.search(payload.identifier)
            session_id = await request.app.state.sessions.create(
                payload.identifier, customer.model_dump(mode="json")
            )
            return SearchResponse(session_id=session_id, customer=customer)
        except WorkflowError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        finally:
            try:
                await orchestrator.close()
            finally:
                await sessions.end_action(handle)

    @application.post("/api/v1/delete", response_model=DeleteResponse)
    async def delete(payload: DeleteRequest, request: Request) -> DeleteResponse:
        settings = _require_settings(request)
        sessions: CredentialSessionManager = request.app.state.credential_sessions
        credentials, handle = await sessions.begin_action(
            request.cookies.get(CREDENTIAL_COOKIE_NAME)
        )
        try:
            session = await request.app.state.sessions.get(payload.session_id)
            if session is None:
                raise HTTPException(
                    status_code=404,
                    detail="Workflow session not found; search again",
                )
            customer = CustomerReview.model_validate(session.customer)
            if customer.requires_confirmation and not payload.confirmed:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "Confirmation is required before closing an account with "
                        "active VIXA and non-VIXA policies."
                    ),
                )
            orchestrator = Orchestrator(
                settings, credentials, request.app.state.broker.publish
            )
            try:
                outcomes = await orchestrator.delete_all(customer)
            except WorkflowError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            finally:
                await orchestrator.close()
            completed_at = datetime.now(timezone.utc).isoformat()
            completion_comment = None
            if _deletion_completed(outcomes):
                completion_comment = settings.comment_template.replace(
                    "XXXXEMAILXXXX", session.identifier
                )
            return DeleteResponse(
                session_id=payload.session_id,
                completed_at=completed_at,
                outcomes=outcomes,
                completion_comment=completion_comment,
            )
        finally:
            await sessions.end_action(handle)

    @application.post("/api/v1/session/purge")
    async def purge(request: Request) -> dict[str, bool]:
        # Wrap Up / Reset is a recognized user action, but customer data
        # must be purged even when the credential session has ended.
        sessions: CredentialSessionManager = (
            request.app.state.credential_sessions
        )
        try:
            _, handle = await sessions.begin_action(
                request.cookies.get(CREDENTIAL_COOKIE_NAME)
            )
        except CredentialSessionError:
            handle = None
        try:
            await _purge_workflow_state(request)
        finally:
            if handle is not None:
                await sessions.end_action(handle)
        return {"purged": True}

    @application.get("/api/v1/stream")
    async def stream(request: Request) -> StreamingResponse:
        broker: EventBroker = request.app.state.broker
        queue = await broker.subscribe()

        async def event_source() -> AsyncIterator[str]:
            try:
                yield "event: connected\ndata: {}\n\n"
                while True:
                    try:
                        message = await asyncio.wait_for(
                            queue.get(), timeout=15.0
                        )
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
                        continue
                    if await request.is_disconnected():
                        break
                    data = json.dumps(message["data"], ensure_ascii=True)
                    yield f"event: {message['event']}\ndata: {data}\n\n"
            finally:
                await broker.unsubscribe(queue)

        return StreamingResponse(
            event_source(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    return application


def _load_settings(request: Request) -> AppSettings | None:
    try:
        return request.app.state.settings_manager.load()
    except ConfigurationError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


def _require_settings(request: Request) -> AppSettings:
    settings = _load_settings(request)
    if settings is None:
        raise HTTPException(
            status_code=409,
            detail="Please configure your API settings first.",
        )
    return settings


async def _purge_workflow_state(request: Request) -> None:
    await request.app.state.sessions.clear()
    await request.app.state.broker.publish_message("clear", {})


def _deletion_completed(outcomes: list[SystemOutcome]) -> bool:
    return (
        any(
            outcome.status == "success" and outcome.verified
            for outcome in outcomes
        )
        and all(
            outcome.status in {"success", "skipped"}
            and not outcome.requires_manual_intervention
            for outcome in outcomes
        )
    )


async def authorize_business_action(request: Request) -> CredentialSet:
    """Validate the credential session and record a business action.

    Use only from recognized business endpoints, after request validation.
    An invalid or expired session raises ``CredentialSessionError``, which
    the application turns into the central 401 re-authentication response.
    """
    sessions: CredentialSessionManager = request.app.state.credential_sessions
    return await sessions.authorize_action(
        request.cookies.get(CREDENTIAL_COOKIE_NAME)
    )


def _reauthentication_response(exc: CredentialSessionError) -> JSONResponse:
    response = JSONResponse(
        status_code=401,
        content={
            "detail": str(exc),
            "reason": exc.reason.value,
            "reauthentication_required": True,
            "setup_url": SETUP_PATH,
        },
    )
    _delete_session_cookie(response)
    return response


def _set_session_cookie(
    response: JSONResponse, session_id: str, max_age: int | None = None
) -> None:
    # Secure is off because the app is served over plain HTTP on loopback;
    # a Secure cookie would not be sent back over HTTP by every browser.
    response.set_cookie(
        CREDENTIAL_COOKIE_NAME,
        session_id,
        max_age=(
            max_age if max_age is not None
            else int(SESSION_TIMEOUT.total_seconds())
        ),
        path="/",
        httponly=True,
        samesite="strict",
        secure=False,
    )


def _delete_session_cookie(response: JSONResponse) -> None:
    response.delete_cookie(
        CREDENTIAL_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict",
    )


async def _read_credential_submission(request: Request) -> AppConfig:
    """Parse and validate a credential submission without echoing values."""
    content_type = request.headers.get("content-type", "")
    if content_type.split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(
            status_code=415, detail="Credential submission must be JSON"
        )
    declared_length = request.headers.get("content-length")
    if declared_length is not None and (
        not declared_length.isdigit()
        or int(declared_length) > MAX_CREDENTIAL_BODY_BYTES
    ):
        raise HTTPException(
            status_code=413, detail="Credential submission is too large"
        )
    body = bytearray()
    raw: Any = None
    try:
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_CREDENTIAL_BODY_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="Credential submission is too large",
                )
        try:
            raw = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(
                status_code=400,
                detail="Credential submission is not valid JSON",
            ) from None
        try:
            return AppConfig.model_validate(raw)
        except ValidationError as exc:
            raise HTTPException(
                status_code=422, detail=_safe_validation_errors(exc)
            ) from None
    finally:
        # Best-effort cleanup of the raw request buffer; see the memory
        # limitation in credential_session.py.
        body[:] = bytes(len(body))
        if isinstance(raw, dict):
            raw.clear()


def _safe_validation_errors(exc: ValidationError) -> list[dict[str, Any]]:
    return [
        {"loc": list(error["loc"]), "msg": error["msg"], "type": error["type"]}
        for error in exc.errors(
            include_url=False, include_context=False, include_input=False
        )
    ]


def _saved_settings(request: Request) -> AppSettings | None:
    """Saved non-secret settings for pre-filling the setup form."""
    try:
        return request.app.state.settings_manager.load()
    except ConfigurationError:
        return None


app = create_app()
