import asyncio
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from app.config import ConfigManager, SettingsManager
from app.credential_session import (
    CredentialSessionError,
    CredentialSessionManager,
    CredentialSet,
)
from app.main import (
    CREDENTIAL_COOKIE_NAME,
    authorize_business_action,
    create_app,
)
from app.models import (
    CdlReview,
    CmdReview,
    CustomerReview,
    ForgeRockReview,
    SystemOutcome,
)
from tests.test_config_audit import TEST_PRIVATE_JWK, make_config
from tests.test_credential_session import FakeClock

BASE_URL = "http://127.0.0.1:8000"
ORIGIN = {"Origin": BASE_URL}
FR_CLIENT_ID = "fr-oauth-client-test-value"
CDL_TENANT_ID = "cdl-tenant-test-value"
SECRET_VALUES = (
    "service-account-id",
    TEST_PRIVATE_JWK["d"],
    "cmd-lookup-user",
    "cmd-lookup-password",
    "cmd-delete-user",
    "cmd-delete-password",
    "cdl-client",
    "cdl-secret",
    CDL_TENANT_ID,
)
SECRET_KEYS_BY_SECTION = {
    "forgerock": ("service_account_id", "private_jwk"),
    "cmd": (
        "lookup_username",
        "lookup_password",
        "delete_username",
        "delete_password",
    ),
    "cdl": ("client_id", "client_secret", "tenant_id"),
}


def assert_no_secret_keys(settings: dict[str, Any]) -> None:
    for section, keys in SECRET_KEYS_BY_SECTION.items():
        for key in keys:
            assert key not in settings[section]


def submission() -> dict[str, Any]:
    payload = make_config().model_dump(mode="json")
    payload["forgerock"]["client_id"] = FR_CLIENT_ID
    payload["cdl"]["tenant_id"] = CDL_TENANT_ID
    return payload


def assert_no_secrets(text: str) -> None:
    for secret in SECRET_VALUES:
        assert secret not in text


def make_test_app(
    tmp_path: Path,
    sessions: CredentialSessionManager | None = None,
) -> tuple[Any, Path, SettingsManager]:
    data_dir = tmp_path / ".l2_suite"
    settings_manager = SettingsManager(data_dir / "settings.json")
    app = create_app(
        ConfigManager(),
        settings_manager=settings_manager,
        credential_sessions=sessions,
    )
    return app, data_dir, settings_manager


def make_client(app: Any, **kwargs: Any) -> TestClient:
    return TestClient(app, base_url=BASE_URL, **kwargs)


def test_setup_page_is_served_with_masked_credential_fields(
    tmp_path: Path,
) -> None:
    app, _, _ = make_test_app(tmp_path)

    with make_client(app) as client:
        page = client.get("/setup")

    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert 'id="settingsForm"' in page.text
    for field_id in (
        "frServiceAccountId", "frPrivateJwk", "cmdLookupPassword",
        "cmdDeletePassword", "cdlClientId", "cdlClientSecret",
    ):
        assert f'id="{field_id}"' in page.text
        assert f'data-toggle-password="{field_id}"' in page.text
    assert 'data-toggle-password="frClientId"' not in page.text
    for removed_field in (
        "frBaseUrl", "frTokenPath", "frRealm", "frLookupPath",
        "frDeletePath", "frClientId", "frScope", "cmdBaseUrl",
        "cmdLookupPath", "cmdDeleteUrl", "cmdLookupUsername",
        "cmdDeleteUsername", "cmdSourceName", "cdlBaseUrl",
        "cdlTokenUrl", "cdlLookupPath", "cdlDeletePath", "cdlScope",
        "cdlTenantHeaderName", "cdlTenantId",
    ):
        assert f'id="{removed_field}"' not in page.text
    assert (
        '<input id="frPrivateJwk" name="forgerock_private_jwk" '
        'type="password" required autocomplete="current-password"'
    ) in page.text
    assert '<textarea id="frPrivateJwk"' not in page.text
    assert 'id="holdingsUsername"' not in page.text
    assert 'id="holdingsPassword"' not in page.text
    assert "never saved to disk" in page.text


def test_setup_data_returns_defaults_without_secret_values(
    tmp_path: Path,
) -> None:
    app, _, _ = make_test_app(tmp_path)

    with make_client(app) as client:
        response = client.get("/api/v1/setup")

    assert response.status_code == 200
    body = response.json()
    assert body["defaults"]["forgerock"]["client_id"] == "service-account"
    assert body["defaults"]["cdl"]["tenant_id"] == "aa-justice-prod"
    assert body["defaults"]["cdl"]["tenant_header_name"] == "x-cdl-tenant-id"
    assert "holdings" not in body["defaults"]
    assert body["settings"] is None
    assert body["session"]["active"] is False
    assert body["session"]["reason"] == "no_session"


def test_credentials_with_fixed_defaults_start_session(
    tmp_path: Path,
) -> None:
    app, _, settings_manager = make_test_app(tmp_path)
    with make_client(app) as client:
        defaults = client.get("/api/v1/setup").json()["defaults"]
        credentials = submission()
        defaults["forgerock"].update({
            key: credentials["forgerock"][key]
            for key in ("service_account_id", "private_jwk")
        })
        defaults["cmd"].update({
            key: credentials["cmd"][key]
            for key in ("lookup_password", "delete_password")
        })
        defaults["cdl"].update({
            key: credentials["cdl"][key]
            for key in ("client_id", "client_secret")
        })
        response = client.post("/api/v1/credentials", json=defaults)
        assert response.status_code == 200
        assert client.get("/api/v1/credentials/status").json()["active"]
        saved = settings_manager.load().model_dump(mode="json")
        assert_no_secret_keys(saved)


def test_setup_data_returns_only_saved_non_secret_settings(
    tmp_path: Path,
) -> None:
    app, _, _ = make_test_app(tmp_path)

    with make_client(app) as client:
        before = client.get("/api/v1/setup")
        start = submission()
        start["comment_template"] = "Saved XXXXEMAILXXXX template"
        client.post("/api/v1/credentials", json=start, headers=ORIGIN)
        after = client.get("/api/v1/setup")

    assert before.json()["settings"] is None
    settings = after.json()["settings"]
    assert settings["comment_template"] == "Saved XXXXEMAILXXXX template"
    assert settings["cmd"]["lookup_path"] == "/searchparty"
    assert_no_secrets(after.text)
    assert_no_secret_keys(settings)


def test_submission_keeps_credentials_in_memory_only(
    tmp_path: Path,
) -> None:
    sessions = CredentialSessionManager()
    app, data_dir, settings_manager = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        response = client.post(
            "/api/v1/credentials", json=submission(), headers=ORIGIN
        )
        session_id = client.cookies.get(CREDENTIAL_COOKIE_NAME)
        credentials = client.portal.call(sessions.authorize_action, session_id)
        status = client.get("/api/v1/credentials/status")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["session"]["active"] is True
    assert 14390 <= response.json()["session"]["remaining_seconds"] <= 14400
    assert_no_secrets(response.text)

    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{CREDENTIAL_COOKIE_NAME}={session_id};")
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie
    assert "Path=/" in cookie
    assert "Max-Age=14400" in cookie
    assert "Secure" not in cookie
    assert len(session_id) >= 43
    assert_no_secrets(session_id)

    assert isinstance(credentials, CredentialSet)
    assert not hasattr(credentials.forgerock, "client_id")
    assert credentials.forgerock.private_jwk == TEST_PRIVATE_JWK
    assert credentials.cmd.lookup_password == "cmd-lookup-password"
    assert credentials.cdl.tenant_id == CDL_TENANT_ID

    assert status.json()["active"] is True
    assert_no_secrets(status.text)

    assert [path.name for path in data_dir.iterdir()] == ["settings.json"]
    saved_text = settings_manager.path.read_text(encoding="utf-8")
    assert_no_secrets(saved_text)
    saved = json.loads(saved_text)
    assert_no_secret_keys(saved)
    assert saved["forgerock"]["client_id"] == FR_CLIENT_ID
    assert saved["cdl"]["tenant_header_name"] == "x-cdl-tenant-id"
    assert not list(settings_manager.path.parent.glob(".config-*.json"))
    assert settings_manager.load() is not None


def test_resubmission_rotates_the_session_id(tmp_path: Path) -> None:
    sessions = CredentialSessionManager()
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        first = client.cookies.get(CREDENTIAL_COOKIE_NAME)
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        second = client.cookies.get(CREDENTIAL_COOKIE_NAME)
        old_status = client.portal.call(sessions.status, first)

    assert first != second
    assert sessions.active_session_count() == 0
    assert old_status.reason.value == "replaced"


def test_status_polling_does_not_extend_the_session(tmp_path: Path) -> None:
    clock = FakeClock()
    sessions = CredentialSessionManager(
        monotonic=clock.monotonic,
        now=clock.now,
    )
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        for _ in range(239):
            clock.advance(minutes=1)
            assert client.get("/api/v1/credentials/status").json()["active"]
            client.get("/api/v1/setup")
        clock.advance(minutes=1)
        expired = client.get("/api/v1/credentials/status").json()

    assert expired["active"] is False
    assert expired["reauthentication_required"] is True
    assert expired["reason"] == "absolute_timeout"
    assert expired["remaining_seconds"] == 0


def test_clear_ends_session_and_removes_cookie(tmp_path: Path) -> None:
    sessions = CredentialSessionManager()
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        session_id = client.cookies.get(CREDENTIAL_COOKIE_NAME)
        stored_session = sessions._sessions[session_id]
        cleared = client.post("/api/v1/credentials/clear", headers=ORIGIN)
        status = client.portal.call(sessions.status, session_id)
        assert sessions.active_session_count() == 0
        assert stored_session.credentials is None
        assert client.cookies.get(CREDENTIAL_COOKIE_NAME) is None
        assert client.get("/api/v1/setup").json()["session"]["active"] is False
        assert client.get("/api/v1/config/status").json()["configured"] is False
        with pytest.raises(CredentialSessionError):
            client.portal.call(sessions.authorize_action, session_id)
        client.cookies.set(CREDENTIAL_COOKIE_NAME, session_id)
        rejected = client.post(
            "/api/v1/search", json={"identifier": "customer@example.com"}
        )
        assert rejected.status_code == 401
        assert rejected.json()["reason"] == "cleared"
        assert client.get("/api/v1/setup").json()["session"]["active"] is False

    assert cleared.status_code == 200
    assert cleared.json()["active"] is False
    assert f'{CREDENTIAL_COOKIE_NAME}=""' in cleared.headers["set-cookie"]
    assert "Max-Age=0" in cleared.headers["set-cookie"]
    assert status.reason.value == "cleared"
    assert sessions.active_session_count() == 0


def test_invalid_submission_never_echoes_values(tmp_path: Path) -> None:
    sessions = CredentialSessionManager()
    app, _, settings_manager = make_test_app(tmp_path, sessions)
    payload = submission()
    payload["forgerock"]["private_jwk"] = {
        key: value
        for key, value in TEST_PRIVATE_JWK.items()
        if key != "qi"
    }
    payload["cmd"]["base_url"] = "not a url cmd-lookup-password"
    payload["cdl"]["client_secret"] = ""

    with make_client(app) as client:
        response = client.post(
            "/api/v1/credentials", json=payload, headers=ORIGIN
        )

    assert response.status_code == 422
    assert_no_secrets(response.text)
    assert "not a url" not in response.text
    details = response.json()["detail"]
    assert {tuple(item["loc"])[-1] for item in details} >= {
        "private_jwk",
        "base_url",
        "client_secret",
    }
    assert all(set(item) == {"loc", "msg", "type"} for item in details)
    assert sessions.active_session_count() == 0
    assert not settings_manager.path.exists()
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize(
    ("base_url", "headers", "expected_status"),
    [
        (BASE_URL, {"Origin": "http://127.0.0.1:8001"}, 403),
        (BASE_URL, {"Origin": "http://evil.example"}, 403),
        ("http://evil.example:8000", {}, 400),
        (BASE_URL, {"Origin": BASE_URL, "Content-Type": "text/plain"}, 415),
    ],
)
def test_submission_rejects_untrusted_requests(
    tmp_path: Path,
    base_url: str,
    headers: dict[str, str],
    expected_status: int,
) -> None:
    sessions = CredentialSessionManager()
    app, _, settings_manager = make_test_app(tmp_path, sessions)

    with TestClient(app, base_url=base_url) as client:
        response = client.post(
            "/api/v1/credentials",
            content=json.dumps(submission()),
            headers={"Content-Type": "application/json", **headers},
        )

    assert response.status_code == expected_status
    assert_no_secrets(response.text)
    assert sessions.active_session_count() == 0
    assert not settings_manager.path.exists()


def test_submission_rejects_oversized_and_malformed_bodies(
    tmp_path: Path,
) -> None:
    sessions = CredentialSessionManager()
    app, _, _ = make_test_app(tmp_path, sessions)
    oversized = submission()
    oversized["comment_template"] = "XXXXEMAILXXXX" + "x" * 70_000

    with make_client(app) as client:
        too_large = client.post(
            "/api/v1/credentials", json=oversized, headers=ORIGIN
        )
        malformed = client.post(
            "/api/v1/credentials",
            content=b'{"cmd": "cmd-lookup-password"',
            headers={**ORIGIN, "Content-Type": "application/json"},
        )

    assert too_large.status_code == 413
    assert malformed.status_code == 400
    assert_no_secrets(malformed.text)
    assert sessions.active_session_count() == 0


def test_cross_origin_clear_is_rejected(tmp_path: Path) -> None:
    sessions = CredentialSessionManager()
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        rejected = client.post(
            "/api/v1/credentials/clear",
            headers={"Origin": "http://127.0.0.1:8001"},
        )
        remaining = sessions.active_session_count()

    assert rejected.status_code == 403
    assert remaining == 1


def test_central_reauthentication_response(tmp_path: Path) -> None:
    clock = FakeClock()
    sessions = CredentialSessionManager(
        monotonic=clock.monotonic,
        now=clock.now,
    )
    app, _, _ = make_test_app(tmp_path, sessions)

    async def business_action(
        credentials: CredentialSet = Depends(authorize_business_action),
    ) -> dict[str, bool]:
        return {"ok": isinstance(credentials, CredentialSet)}

    app.add_api_route("/test/business", business_action, methods=["POST"])

    with make_client(app) as client:
        missing = client.post("/test/business")
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        clock.advance(hours=3, minutes=56)
        allowed = client.post("/test/business")
        clock.advance(minutes=2)
        still_active = client.get("/api/v1/credentials/status").json()
        clock.advance(minutes=2)
        expired = client.post("/test/business")

    assert missing.status_code == 401
    assert missing.json() == {
        "detail": (
            "No active credential session. Enter your credentials to "
            "continue."
        ),
        "reason": "no_session",
        "reauthentication_required": True,
        "setup_url": "/setup",
    }
    assert allowed.status_code == 200
    assert allowed.json() == {"ok": True}
    assert still_active["active"] is True
    assert expired.status_code == 401
    assert expired.json()["reason"] == "absolute_timeout"
    assert "Max-Age=0" in expired.headers["set-cookie"]
    assert_no_secrets(expired.text)


def test_shutdown_clears_credential_sessions(tmp_path: Path) -> None:
    sessions = CredentialSessionManager()
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        assert sessions.active_session_count() == 1

    assert sessions.active_session_count() == 0


class RecordingOrchestrator:
    """Stands in for the real orchestrator and records what it receives."""

    received: list[tuple[Any, CredentialSet]] = []

    def __init__(
        self, settings: Any, credentials: CredentialSet, publisher: Any
    ) -> None:
        RecordingOrchestrator.received.append((settings, credentials))

    async def search(self, identifier: str) -> CustomerReview:
        return CustomerReview(
            forgerock=ForgeRockReview(username=identifier, frid="FR-1"),
            cmd=CmdReview(status="no_records"),
            cdl=CdlReview(status="no_records"),
        )

    async def delete_all(
        self, customer: CustomerReview
    ) -> list[SystemOutcome]:
        return [
            SystemOutcome(
                system="ForgeRock",
                status="success",
                deleted=True,
                verified=True,
                requires_manual_intervention=False,
                message="Deletion verified by HTTP 404",
            )
        ]

    async def close(self) -> None:
        return None


@pytest.fixture
def recording_orchestrator(
    monkeypatch: pytest.MonkeyPatch,
) -> type[RecordingOrchestrator]:
    RecordingOrchestrator.received = []
    monkeypatch.setattr("app.main.Orchestrator", RecordingOrchestrator)
    return RecordingOrchestrator


def test_business_requests_use_only_in_memory_credentials(
    tmp_path: Path,
    recording_orchestrator: type[RecordingOrchestrator],
) -> None:
    app, _, _ = make_test_app(tmp_path)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        search = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        )
        deleted = client.post(
            "/api/v1/delete", json={"session_id": search.json()["session_id"]}
        )

    assert search.status_code == 200
    assert deleted.status_code == 200
    assert len(recording_orchestrator.received) == 2
    for settings, credentials in recording_orchestrator.received:
        assert credentials.cmd.lookup_password == "cmd-lookup-password"
        assert credentials.cdl.tenant_id == CDL_TENANT_ID
        assert not hasattr(settings.cmd, "lookup_password")


def test_business_requests_without_session_require_reauthentication(
    tmp_path: Path,
    recording_orchestrator: type[RecordingOrchestrator],
) -> None:
    app, _, settings_manager = make_test_app(tmp_path)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        client.post("/api/v1/credentials/clear", headers=ORIGIN)
        search = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        )
        delete = client.post("/api/v1/delete", json={"session_id": "x"})
        configured = client.get("/api/v1/config/status").json()

    assert settings_manager.path.exists()
    assert configured == {"configured": False}
    for response in (search, delete):
        assert response.status_code == 401
        assert response.json()["reauthentication_required"] is True
        assert response.json()["setup_url"] == "/setup"
    assert recording_orchestrator.received == []


def test_actions_and_status_do_not_extend_four_hour_deadline(
    tmp_path: Path,
    recording_orchestrator: type[RecordingOrchestrator],
) -> None:
    clock = FakeClock()
    sessions = CredentialSessionManager(
        monotonic=clock.monotonic,
        now=clock.now,
    )
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        clock.advance(hours=3, minutes=50)
        for path in (
            "/",
            "/setup",
            "/static/app.js",
            "/api/v1/setup",
            "/api/v1/config/status",
            "/api/v1/credentials/status",
        ):
            assert client.get(path).status_code == 200
        client.post("/api/v1/search", json={"identifier": ""})
        clock.advance(minutes=9)
        search = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        )
        after_search = client.get("/api/v1/credentials/status").json()
        client.post("/api/v1/session/purge", json={})
        after_purge = client.get("/api/v1/credentials/status").json()
        clock.advance(minutes=1)
        expired = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        )

    assert search.status_code == 200
    assert after_search["remaining_seconds"] == 60
    assert after_purge["active"] is True
    assert after_purge["remaining_seconds"] == 60
    assert expired.status_code == 401
    assert expired.json()["reason"] == "absolute_timeout"


def test_absolute_limit_blocks_business_actions(
    tmp_path: Path,
    recording_orchestrator: type[RecordingOrchestrator],
) -> None:
    clock = FakeClock()
    sessions = CredentialSessionManager(
        monotonic=clock.monotonic,
        now=clock.now,
    )
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        clock.advance(hours=3, minutes=59)
        last = client.get("/api/v1/credentials/status").json()
        clock.advance(minutes=1)
        blocked = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        )

    assert last["remaining_seconds"] == 60
    assert blocked.status_code == 401
    assert blocked.json()["reason"] == "absolute_timeout"


def test_extend_requires_running_work_and_refreshes_cookie(
    tmp_path: Path,
) -> None:
    clock = FakeClock()
    sessions = CredentialSessionManager(
        monotonic=clock.monotonic,
        now=clock.now,
    )
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        cookie = client.cookies.get(CREDENTIAL_COOKIE_NAME)
        early = client.post("/api/v1/credentials/extend", headers=ORIGIN)
        clock.advance(hours=3, minutes=55)
        no_work = client.post(
            "/api/v1/credentials/extend", headers=ORIGIN
        )
        _, handle = client.portal.call(sessions.begin_action, cookie)
        active = client.get("/api/v1/credentials/status").json()
        extended = client.post(
            "/api/v1/credentials/extend", headers=ORIGIN
        )
        client.portal.call(sessions.end_action, handle)
        clock.advance(minutes=10)
        retained = client.get("/api/v1/credentials/status").json()

    assert early.status_code == no_work.status_code == 409
    assert active["extension_available"] is True
    assert extended.status_code == 200
    assert extended.json()["remaining_seconds"] == 900
    assert "Max-Age=901" in extended.headers["set-cookie"]
    assert retained["active"] is True
    assert retained["remaining_seconds"] == 300


def test_expiry_purges_customer_workflow_data(
    tmp_path: Path,
    recording_orchestrator: type[RecordingOrchestrator],
) -> None:
    clock = FakeClock()
    sessions = CredentialSessionManager(
        monotonic=clock.monotonic, now=clock.now
    )
    app, _, _ = make_test_app(tmp_path, sessions)
    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        response = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        )
        workflow_id = response.json()["session_id"]
        clock.advance(hours=4)
        expired = client.get("/api/v1/credentials/status")
        workflow = client.portal.call(app.state.sessions.get, workflow_id)

    assert expired.json()["reason"] == "absolute_timeout"
    assert workflow is None


def test_running_search_can_extend_then_finishes_after_expiry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = FakeClock()
    sessions = CredentialSessionManager(
        monotonic=clock.monotonic, now=clock.now
    )
    app, _, _ = make_test_app(tmp_path, sessions)
    started = threading.Event()
    release = threading.Event()

    class SlowOrchestrator(RecordingOrchestrator):
        async def search(self, identifier: str) -> CustomerReview:
            started.set()
            await asyncio.to_thread(release.wait)
            return await super().search(identifier)

    monkeypatch.setattr("app.main.Orchestrator", SlowOrchestrator)
    with make_client(app) as client, ThreadPoolExecutor(max_workers=1) as pool:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        clock.advance(hours=3, minutes=56)
        future = pool.submit(
            client.post, "/api/v1/search",
            json={"identifier": "user@example.com"}
        )
        try:
            assert started.wait(timeout=5)
            assert client.get("/api/v1/credentials/status").json()[
                "extension_available"
            ]
            extended = client.post(
                "/api/v1/credentials/extend", headers=ORIGIN
            )
            clock.advance(minutes=14)
            expired = client.get("/api/v1/credentials/status")
        finally:
            release.set()
        search = future.result(timeout=5)
        workflow = client.portal.call(
            app.state.sessions.get, search.json()["session_id"]
        )

    assert extended.json()["remaining_seconds"] == 840
    assert expired.json()["reason"] == "absolute_timeout"
    assert search.status_code == 200
    assert workflow is None


def test_purge_works_without_a_credential_session(tmp_path: Path) -> None:
    app, _, _ = make_test_app(tmp_path)

    with make_client(app) as client:
        response = client.post("/api/v1/session/purge", json={})

    assert response.status_code == 200
    assert response.json() == {"purged": True}


def test_new_or_cleared_session_purges_customer_workflow_data(
    tmp_path: Path,
    recording_orchestrator: type[RecordingOrchestrator],
) -> None:
    app, _, _ = make_test_app(tmp_path)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        first = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        ).json()["session_id"]
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        after_new_session = client.portal.call(app.state.sessions.get, first)
        second = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        ).json()["session_id"]
        client.post("/api/v1/credentials/clear", headers=ORIGIN)
        after_clear = client.portal.call(app.state.sessions.get, second)

    assert after_new_session is None
    assert after_clear is None


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/api/v1/search", {"identifier": "user@example.com"}),
        ("/api/v1/delete", {"session_id": "x"}),
        ("/api/v1/session/purge", {}),
        ("/api/v1/credentials/extend", {}),
        ("/api/v1/credentials/clear", {}),
    ],
)
def test_state_changing_routes_reject_cross_origin_requests(
    tmp_path: Path,
    recording_orchestrator: type[RecordingOrchestrator],
    path: str,
    body: dict[str, Any],
) -> None:
    sessions = CredentialSessionManager()
    app, _, _ = make_test_app(tmp_path, sessions)

    with make_client(app) as client:
        client.post("/api/v1/credentials", json=submission(), headers=ORIGIN)
        response = client.post(
            path, json=body, headers={"Origin": "http://127.0.0.1:8001"}
        )
        remaining = sessions.active_session_count()

    assert response.status_code == 403
    assert remaining == 1
    assert recording_orchestrator.received == []


def test_oversized_business_request_is_rejected(tmp_path: Path) -> None:
    app, _, _ = make_test_app(tmp_path)

    with make_client(app) as client:
        response = client.post(
            "/api/v1/search",
            content=b"{" + b" " * (1024 * 1024) + b"}",
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == 413


def test_security_headers_are_applied(tmp_path: Path) -> None:
    app, _, _ = make_test_app(tmp_path)

    with make_client(app) as client:
        responses = [
            client.get("/"),
            client.get("/setup"),
            client.get("/api/v1/credentials/status"),
        ]

    for response in responses:
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in (
            response.headers["content-security-policy"]
        )
