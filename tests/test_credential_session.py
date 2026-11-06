import asyncio
import copy
import json
import pickle
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.encoders import jsonable_encoder

from app.credential_session import (
    ENDED_SESSION_HISTORY_LIMIT,
    CdlCredentials,
    CmdCredentials,
    CredentialSessionError,
    CredentialSessionManager,
    CredentialSet,
    CredentialValidationError,
    ForgeRockCredentials,
    SessionEndReason,
)

SECRET_VALUES = (
    "fr-service-account-test-value",
    "fr-oauth-client-test-value",
    "jwk-private-exponent-test-value",
    "cmd-lookup-user-test-value",
    "cmd-lookup-password-test-value",
    "cmd-delete-user-test-value",
    "cmd-delete-password-test-value",
    "cdl-client-id-test-value",
    "cdl-client-secret-test-value",
    "cdl-tenant-test-value",
)

START_WALL = datetime(2026, 10, 19, 9, 0, tzinfo=timezone.utc)


class FakeClock:
    def __init__(self) -> None:
        self.monotonic_value = 1_000.0
        self.wall_value = START_WALL

    def monotonic(self) -> float:
        return self.monotonic_value

    def now(self) -> datetime:
        return self.wall_value

    def advance(self, **delta: float) -> None:
        step = timedelta(**delta)
        self.monotonic_value += step.total_seconds()
        self.wall_value += step

    def set_time(self, hour: int, minute: int = 0) -> None:
        target = START_WALL.replace(hour=hour, minute=minute)
        self.advance(seconds=(target - self.wall_value).total_seconds())


def make_credentials() -> CredentialSet:
    return CredentialSet(
        forgerock=ForgeRockCredentials(
            service_account_id=SECRET_VALUES[0],
            private_jwk={"kty": "RSA", "d": SECRET_VALUES[2]},
        ),
        cmd=CmdCredentials(
            lookup_username=SECRET_VALUES[3],
            lookup_password=SECRET_VALUES[4],
            delete_username=SECRET_VALUES[5],
            delete_password=SECRET_VALUES[6],
        ),
        cdl=CdlCredentials(
            client_id=SECRET_VALUES[7],
            client_secret=SECRET_VALUES[8],
            tenant_id=SECRET_VALUES[9],
        ),
    )


def make_manager(
    clock: FakeClock, **options: object
) -> CredentialSessionManager:
    return CredentialSessionManager(
        monotonic=clock.monotonic, now=clock.now, **options  # type: ignore[arg-type]
    )


def assert_no_secrets(text: str) -> None:
    for secret in SECRET_VALUES:
        assert secret not in text


@pytest.mark.asyncio
async def test_create_returns_strong_opaque_ids_and_credentials() -> None:
    clock = FakeClock()
    manager = make_manager(clock)

    first = await manager.create(make_credentials())
    second = await manager.create(make_credentials())

    assert first != second
    assert len(first) >= 43
    assert_no_secrets(first)
    credentials = await manager.authorize_action(second)
    assert credentials.forgerock.service_account_id == SECRET_VALUES[0]
    assert not hasattr(credentials.forgerock, "client_id")
    assert credentials.forgerock.private_jwk["d"] == SECRET_VALUES[2]
    assert credentials.cmd.lookup_username == SECRET_VALUES[3]
    assert credentials.cmd.lookup_password == SECRET_VALUES[4]
    assert credentials.cmd.delete_username == SECRET_VALUES[5]
    assert credentials.cmd.delete_password == SECRET_VALUES[6]
    assert credentials.cdl.client_id == SECRET_VALUES[7]
    assert credentials.cdl.client_secret == SECRET_VALUES[8]
    assert credentials.cdl.tenant_id == SECRET_VALUES[9]


@pytest.mark.asyncio
async def test_new_session_replaces_previous_session() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    old_session = await manager.create(make_credentials())

    await manager.create(make_credentials())

    assert manager.active_session_count() == 1
    with pytest.raises(CredentialSessionError) as error:
        await manager.authorize_action(old_session)
    assert error.value.reason is SessionEndReason.REPLACED


@pytest.mark.asyncio
async def test_session_expires_at_four_hours_without_action() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    clock.advance(hours=3, minutes=59, seconds=59)
    assert (await manager.status(session_id)).active

    clock.advance(seconds=1)
    status = await manager.status(session_id)

    assert not status.active
    assert status.reauthentication_required
    assert status.reason is SessionEndReason.ABSOLUTE_TIMEOUT
    assert manager.active_session_count() == 0
    with pytest.raises(CredentialSessionError) as error:
        await manager.authorize_action(session_id)
    assert error.value.reason is SessionEndReason.ABSOLUTE_TIMEOUT


@pytest.mark.asyncio
async def test_status_checks_never_extend_the_session() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    for _ in range(239):
        clock.advance(minutes=1)
        await manager.status(session_id)
        await manager.purge_expired()
    clock.advance(minutes=1)

    assert not (await manager.status(session_id)).active


@pytest.mark.asyncio
async def test_actions_do_not_extend_session_without_confirmation() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())
    clock.advance(hours=3, minutes=56)
    await manager.authorize_action(session_id)
    assert (await manager.status(session_id)).remaining_seconds == 240
    clock.advance(minutes=4)
    status = await manager.status(session_id)
    assert status.reason is SessionEndReason.ABSOLUTE_TIMEOUT


@pytest.mark.asyncio
async def test_wall_clock_moved_backwards_cannot_extend_session() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    clock.monotonic_value += timedelta(hours=4).total_seconds()
    clock.wall_value -= timedelta(hours=3)

    status = await manager.status(session_id)
    assert status.reason is SessionEndReason.ABSOLUTE_TIMEOUT


@pytest.mark.asyncio
async def test_paused_monotonic_clock_cannot_extend_session() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    clock.wall_value += timedelta(hours=4)

    status = await manager.status(session_id)
    assert status.reason is SessionEndReason.ABSOLUTE_TIMEOUT


@pytest.mark.asyncio
async def test_explicit_clear_removes_session() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    assert await manager.clear(session_id)
    assert not await manager.clear(session_id)
    assert manager.active_session_count() == 0
    with pytest.raises(CredentialSessionError) as error:
        await manager.authorize_action(session_id)
    assert error.value.reason is SessionEndReason.CLEARED


@pytest.mark.asyncio
async def test_clear_all_removes_every_session() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    await manager.clear_all()

    assert manager.active_session_count() == 0
    assert (await manager.status(session_id)).reason is (
        SessionEndReason.CLEARED
    )


@pytest.mark.asyncio
async def test_in_flight_operation_keeps_its_snapshot_after_clear() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())
    credentials = await manager.authorize_action(session_id)

    await manager.clear(session_id)

    assert credentials.cmd.delete_password == SECRET_VALUES[6]
    with pytest.raises(CredentialSessionError):
        await manager.authorize_action(session_id)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "session_id", [None, "", "x" * 129, 12345, "unknown-session-id"]
)
async def test_invalid_session_ids_are_rejected_safely(
    session_id: object,
) -> None:
    manager = make_manager(FakeClock())
    await manager.create(make_credentials())

    with pytest.raises(CredentialSessionError) as error:
        await manager.authorize_action(session_id)  # type: ignore[arg-type]

    assert error.value.reason is SessionEndReason.NO_SESSION
    assert not await manager.clear(session_id)  # type: ignore[arg-type]
    assert manager.active_session_count() == 1


@pytest.mark.asyncio
async def test_rejected_requests_do_not_reset_idle_timer() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    clock.advance(hours=2)
    with pytest.raises(CredentialSessionError):
        await manager.authorize_action("wrong-session-id")
    clock.advance(hours=2)

    assert not (await manager.status(session_id)).active


@pytest.mark.asyncio
async def test_purge_expired_removes_only_expired_sessions() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    clock.advance(hours=2)
    assert await manager.purge_expired() == 0
    assert (await manager.status(session_id)).remaining_seconds == 7200

    clock.advance(hours=2)
    assert await manager.purge_expired() == 1
    assert manager.active_session_count() == 0
    assert (await manager.status(session_id)).reason is (
        SessionEndReason.ABSOLUTE_TIMEOUT
    )


@pytest.mark.asyncio
async def test_ended_session_history_is_bounded() -> None:
    manager = make_manager(FakeClock())
    first = await manager.create(make_credentials())
    for _ in range(ENDED_SESSION_HISTORY_LIMIT + 1):
        await manager.create(make_credentials())

    assert (await manager.status(first)).reason is SessionEndReason.NO_SESSION


@pytest.mark.asyncio
async def test_cleanup_task_removes_expired_sessions_and_stops() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    await manager.create(make_credentials())
    clock.advance(hours=4)

    manager.start_cleanup(interval_seconds=0.01)
    manager.start_cleanup(interval_seconds=0.01)
    for _ in range(100):
        if manager.active_session_count() == 0:
            break
        await asyncio.sleep(0.01)
    await manager.stop_cleanup()
    await manager.stop_cleanup()

    assert manager.active_session_count() == 0


@pytest.mark.asyncio
async def test_concurrent_actions_and_clear_are_safe() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    results = await asyncio.gather(
        *(manager.authorize_action(session_id) for _ in range(25)),
        manager.clear(session_id),
        *(manager.authorize_action(session_id) for _ in range(25)),
        *(manager.status(session_id) for _ in range(10)),
        return_exceptions=True,
    )

    for result in results:
        if isinstance(result, BaseException):
            assert isinstance(result, CredentialSessionError)
            assert result.reason is SessionEndReason.CLEARED
    assert manager.active_session_count() == 0


@pytest.mark.asyncio
async def test_status_exposes_only_safe_fields() -> None:
    manager = make_manager(FakeClock())
    session_id = await manager.create(make_credentials())

    public = (await manager.status(session_id)).to_public_dict()

    assert set(public) == {
        "active",
        "reauthentication_required",
        "reason",
        "remaining_seconds",
        "expires_at",
        "extension_available",
    }
    assert public["active"] is True
    assert public["remaining_seconds"] == 14400
    assert_no_secrets(json.dumps(public))
    assert_no_secrets(repr(manager))


def test_credentials_cannot_be_printed_or_serialized() -> None:
    credentials = make_credentials()
    records = (
        credentials,
        credentials.forgerock,
        credentials.cmd,
        credentials.cdl,
    )

    for record in records:
        assert_no_secrets(repr(record))
        assert_no_secrets(str(record))
        assert_no_secrets(f"{record}")
        with pytest.raises(TypeError):
            pickle.dumps(record)
        with pytest.raises(TypeError):
            copy.copy(record)
        with pytest.raises(TypeError):
            copy.deepcopy(record)
        with pytest.raises(TypeError):
            json.dumps(record)
        with pytest.raises(ValueError):
            jsonable_encoder(record)
        with pytest.raises(AttributeError):
            record.client_id = "changed"  # type: ignore[misc]
        assert not hasattr(record, "__dict__")


def test_private_jwk_copy_cannot_modify_stored_key() -> None:
    credentials = make_credentials()

    leaked_copy = credentials.forgerock.private_jwk
    leaked_copy["d"] = "tampered"

    assert credentials.forgerock.private_jwk["d"] == SECRET_VALUES[2]


@pytest.mark.parametrize(
    ("factory", "field_name"),
    [
        (
            lambda: CmdCredentials(
                lookup_username=SECRET_VALUES[3],
                lookup_password="   ",
                delete_username=SECRET_VALUES[5],
                delete_password=SECRET_VALUES[6],
            ),
            "CMDM Search Party password",
        ),
        (
            lambda: CdlCredentials(
                client_id=SECRET_VALUES[7],
                client_secret="",
                tenant_id=SECRET_VALUES[9],
            ),
            "CDL client secret",
        ),
        (
            lambda: ForgeRockCredentials(
                service_account_id=None,  # type: ignore[arg-type]
                private_jwk={"kty": "RSA", "d": SECRET_VALUES[2]},
            ),
            "ForgeRock service account ID",
        ),
        (
            lambda: ForgeRockCredentials(
                service_account_id=SECRET_VALUES[0],
                private_jwk={},
            ),
            "ForgeRock private JWK",
        ),
    ],
)
def test_validation_errors_name_field_without_values(
    factory: object, field_name: str
) -> None:
    with pytest.raises(CredentialValidationError) as error:
        factory()  # type: ignore[operator]

    assert field_name in str(error.value)
    assert_no_secrets(str(error.value))
    assert error.value.__cause__ is None


@pytest.mark.asyncio
async def test_create_rejects_incomplete_credential_set() -> None:
    manager = make_manager(FakeClock())

    with pytest.raises(CredentialValidationError):
        await manager.create({"cmd": "not-a-credential-set"})  # type: ignore[arg-type]
    with pytest.raises(CredentialValidationError):
        CredentialSet(
            forgerock=make_credentials().forgerock,
            cmd=None,  # type: ignore[arg-type]
            cdl=make_credentials().cdl,
        )
    assert manager.active_session_count() == 0


@pytest.mark.asyncio
async def test_extension_requires_active_work_inside_warning_window() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    _, handle = await manager.begin_action(session_id)
    with pytest.raises(ValueError, match="active work near expiry"):
        await manager.extend(session_id)
    clock.advance(hours=3, minutes=55)
    assert (await manager.status(session_id)).extension_available
    status = await manager.extend(session_id)
    assert status.remaining_seconds == 900
    assert status.expires_at == START_WALL + timedelta(hours=4, minutes=10)
    await manager.end_action(handle)
    clock.advance(minutes=10)
    assert (await manager.status(session_id)).remaining_seconds == 300
    with pytest.raises(ValueError, match="active work near expiry"):
        await manager.extend(session_id)


@pytest.mark.asyncio
async def test_repeated_explicit_extensions_can_pass_six_hours() -> None:
    clock = FakeClock()
    manager = make_manager(clock)
    session_id = await manager.create(make_credentials())

    for index in range(14):
        clock.advance(minutes=235 if index == 0 else 10)
        _, handle = await manager.begin_action(session_id)
        await manager.extend(session_id)
        await manager.end_action(handle)
    assert (await manager.status(session_id)).active
    status = await manager.status(session_id)
    assert status.expires_at is not None
    assert status.expires_at > START_WALL + timedelta(hours=6)


@pytest.mark.asyncio
async def test_expiry_waits_for_in_flight_work_before_purging() -> None:
    clock = FakeClock()
    purged = []

    async def on_expiry() -> None:
        purged.append(True)

    manager = make_manager(clock, on_expiry=on_expiry)
    session_id = await manager.create(make_credentials())
    credentials, handle = await manager.begin_action(session_id)
    clock.advance(hours=4)
    status = await manager.status(session_id)
    assert status.reason is SessionEndReason.ABSOLUTE_TIMEOUT
    assert credentials.cmd.lookup_password == SECRET_VALUES[4]
    assert purged == []
    await manager.end_action(handle)
    assert purged == [True]
