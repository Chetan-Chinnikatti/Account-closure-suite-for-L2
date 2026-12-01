from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import ConfigManager, SettingsManager
from app.main import create_app
from app.models import (
    CdlReview,
    CmdReview,
    CustomerReview,
    ForgeRockReview,
    SystemOutcome,
)
from tests.test_config_audit import make_config

BASE_URL = "http://127.0.0.1:8000"


def make_app(tmp_path: Path) -> Any:
    return create_app(
        ConfigManager(),
        settings_manager=SettingsManager(
            tmp_path / "settings" / "settings.json"
        ),
    )


def start_credential_session(
    client: TestClient, **updates: Any
) -> None:
    payload = make_config().model_copy(update=updates).model_dump(mode="json")
    response = client.post(
        "/api/v1/credentials", json=payload, headers={"Origin": BASE_URL}
    )
    assert response.status_code == 200


def test_configuration_gate_and_session_purge(tmp_path: Path) -> None:
    app = make_app(tmp_path)

    with TestClient(app, base_url=BASE_URL) as client:
        assert client.get("/api/v1/config").status_code == 404
        assert client.get("/api/v1/config/status").json() == {
            "configured": False
        }

        blocked = client.post(
            "/api/v1/search", json={"identifier": "user@example.com"}
        )
        assert blocked.status_code == 409
        assert blocked.json()["detail"] == (
            "Please configure your API settings first."
        )

        start_credential_session(client)
        assert client.get("/api/v1/config/status").json() == {
            "configured": True
        }

        session_id = client.portal.call(
            app.state.sessions.create,
            "user@example.com",
            {
                "forgerock": {
                    "username": "user@example.com",
                    "frid": "FR-1",
                },
                "cmd": {
                    "status": "found",
                    "guid": "GUID-1",
                    "beam_policy_numbers": ["67890"],
                },
                "cdl": {
                    "status": "found",
                    "user_id": "FR-1",
                    "policy_numbers": [],
                },
            },
        )
        purged = client.post("/api/v1/session/purge", json={})
        assert purged.status_code == 200
        assert purged.json() == {"purged": True}
        assert client.portal.call(app.state.sessions.get, session_id) is None


def test_setup_page_and_shipped_defaults(tmp_path: Path) -> None:
    app = make_app(tmp_path)

    with TestClient(app, base_url=BASE_URL) as client:
        page = client.get("/setup")
        script = client.get("/static/configure.js")
        setup = client.get("/api/v1/setup")

    assert page.status_code == 200
    assert 'id="configurationTabs"' not in page.text
    assert page.text.index("Request behavior") < page.text.index(
        "Completion comments"
    )
    assert 'id="completionPanel"' not in page.text
    assert 'configure.js?v=20261201-2' in page.text
    assert 'id="commentTemplate"' in page.text
    assert script.status_code == 200
    assert "function setActiveTab" not in script.text
    assert setup.status_code == 200
    defaults = setup.json()["defaults"]
    assert defaults["comment_template"].count("XXXXEMAILXXXX") == 1
    assert defaults["comment_template"] == (
        'Hi,\n\nAs requested, online account on "XXXXEMAILXXXX" has been '
        "closed now. Please advise the customer to re-register."
    )
    assert defaults["forgerock"]["base_url"] == (
        "https://openam-theaa-euw2.id.forgerock.io"
    )
    assert defaults["cmd"]["lookup_path"] == (
        "/CustomCMDService/service/searchparty"
    )
    assert defaults["cdl"]["token_url"].endswith("/oauth2/token")
    assert defaults["cdl"]["base_url"] == (
        "https://aa-proxy-justice.prod.private.cdlcloud.co.uk"
    )
    assert defaults["cmd"]["lookup_username"] == "ta_user"
    assert defaults["cmd"]["delete_username"] == "pega_user"
    assert defaults["cdl"]["tenant_id"] == "aa-justice-prod"
    assert defaults["cdl"]["scope"] == ""
    assert defaults["cdl"]["policy_lookup_path"] == "/api/v1/policies"


def test_index_and_static_assets_are_served(tmp_path: Path) -> None:
    app = make_app(tmp_path)

    with TestClient(app, base_url=BASE_URL) as client:
        index = client.get("/")
        script = client.get("/static/app.js")
        setup_script = client.get("/static/configure.js")

    assert index.status_code == 200
    assert "L2 Account Closure" in index.text
    assert "Settings / API Configuration" not in index.text
    assert 'id="resetButton"' in index.text
    assert 'id="commentsSection"' in index.text
    assert 'id="deletionWarning"' in index.text
    assert 'id="mixedPolicyDialog"' in index.text
    assert (
        "The account contains active VIXA policy along with active non-VIXA "
        "policies. Do you want to proceed with closure?"
    ) in index.text
    assert script.status_code == 200
    assert "confirmMixedPolicyClosure" in script.text
    assert 'app.js?v=20261201-2' in index.text
    assert index.text.index('id="deletionSummarySection"') < index.text.index(
        'id="commentsSection"'
    )
    assert 'id="deletionSummaryText"' in index.text
    assert 'id="deletionSummaryCopy"' in index.text
    assert "renderDeletionSummary(result.outcomes)" in script.text
    assert "cmdBeamRows" in script.text
    assert "is a CDL BEAM Policy" in script.text
    assert "BEAM policy lookup failed" in script.text
    assert "declineMixedPolicyClosure" in script.text
    assert "audit_warning" not in script.text
    assert "new EventSource" in script.text
    assert "Delete from CMDM and CDL" in script.text
    assert "frUnindexedString1" in script.text
    assert "createCopyIconButton" in script.text
    assert "Formatted customer details" in script.text
    assert "policyDisplayValue" in script.text
    assert "VIXA Policy" not in script.text
    assert 'if (value === null) return "null";' in script.text
    assert "FRID not found in CDL" in script.text
    assert "FAILED - MANUAL INTERVENTION" in script.text
    assert "Finished - No Changes Required" in script.text
    assert 'id="sessionStatus"' in index.text
    search_form = index.text[
        index.text.index('<form id="searchForm"'):index.text.index("</form>")
    ]
    assert 'id="searchResetButton" type="button"' in search_form
    for opt_out in (
        'autocomplete="off"',
        'data-lpignore="true"',
        'data-1p-ignore="true"',
        'data-bwignore="true"',
        'data-form-type="other"',
    ):
        assert search_form.count(opt_out) == 2
    assert 'name="identifier"' not in search_form
    assert 'type="password"' not in search_form
    assert 'id="endSessionButton"' in index.text
    assert "/api/v1/credentials/status" in script.text
    assert "reauthentication_required" in script.text
    assert "configure.bat" not in script.text
    assert "localStorage" not in script.text
    assert "sessionStorage" not in script.text
    assert "localStorage" not in setup_script.text
    assert "sessionStorage" not in setup_script.text
    assert "/api/v1/config\"" not in setup_script.text


def test_deletion_summary_and_search_reset_controls(tmp_path: Path) -> None:
    app = make_app(tmp_path)
    with TestClient(app, base_url=BASE_URL) as client:
        page = client.get("/").text
        script = client.get("/static/app.js").text

    assert page.index('id="deletionSummarySection"') < page.index(
        'id="commentsSection"'
    )
    assert 'id="deletionSummarySection" hidden' in page
    search_form = page[
        page.index('<form id="searchForm"'):page.index("</form>")
    ]
    assert 'id="searchResetButton" type="button"' in search_form
    assert (
        'elements.searchResetButton.addEventListener("click", resetSearchInput)'
    ) in script
    assert (
        '() => copyText(elements.deletionSummaryText.textContent, '
        '"deletion summary"),\n    "Copy deletion summary"'
    ) in script.replace("\r\n", "\n")


def test_successful_cmd_cdl_deletion_returns_custom_comment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeOrchestrator:
        def __init__(
            self, settings: object, credentials: object, publisher: object
        ) -> None:
            return None

        async def search(self, identifier: str) -> CustomerReview:
            return CustomerReview(
                forgerock=ForgeRockReview(
                    username=identifier,
                    frid="FR-1",
                ),
                cmd=CmdReview(
                    status="found",
                    guid="GUID-1",
                    frid="FR-1",
                    has_active_vixa=True,
                    beam_policy_numbers=["67890"],
                ),
                cdl=CdlReview(status="found", user_id="FR-1"),
                deletion_mode="cmd_cdl",
            )

        async def delete_all(
            self, customer: CustomerReview
        ) -> list[SystemOutcome]:
            return [
                SystemOutcome(
                    system="ForgeRock",
                    status="skipped",
                    deleted=False,
                    verified=False,
                    requires_manual_intervention=False,
                    message="Active VIXA policy found",
                ),
                SystemOutcome(
                    system="CMD",
                    status="success",
                    deleted=True,
                    verified=True,
                    requires_manual_intervention=False,
                    message="Deletion verified",
                ),
                SystemOutcome(
                    system="CDL",
                    status="skipped",
                    deleted=False,
                    verified=False,
                    requires_manual_intervention=False,
                    message="Active VIXA policy found",
                ),
            ]

        async def close(self) -> None:
            return None

    monkeypatch.setattr("app.main.Orchestrator", FakeOrchestrator)
    app = make_app(tmp_path)

    with TestClient(app, base_url=BASE_URL) as client:
        start_credential_session(
            client, comment_template="Closed XXXXEMAILXXXX successfully."
        )
        search = client.post(
            "/api/v1/search",
            json={"identifier": "entered@example.com"},
        )
        assert search.status_code == 200
        assert search.json()["customer"]["cmd"]["beam_policy_numbers"] == [
            "67890"
        ]
        deleted = client.post(
            "/api/v1/delete",
            json={"session_id": search.json()["session_id"]},
        )

    assert deleted.status_code == 200
    assert deleted.json()["completion_comment"] == (
        "Closed entered@example.com successfully."
    )
    assert "audit_json_url" not in deleted.json()
    assert "audit_text_url" not in deleted.json()
    assert "audit_warning" not in deleted.json()


def test_mixed_vixa_deletion_requires_confirmation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    deletions: list[str] = []

    class FakeOrchestrator:
        def __init__(
            self, settings: object, credentials: object, publisher: object
        ) -> None:
            return None

        async def search(self, identifier: str) -> CustomerReview:
            return CustomerReview(
                forgerock=ForgeRockReview(username=identifier, frid="FR-1"),
                cmd=CmdReview(status="found", guid="GUID-1", frid="FR-1"),
                cdl=CdlReview(status="found", user_id="FR-1"),
                requires_confirmation=True,
                deletion_warning=(
                    "The account contains active VIXA policy along with "
                    "other active policies."
                ),
            )

        async def delete_all(
            self, customer: CustomerReview
        ) -> list[SystemOutcome]:
            deletions.append(customer.forgerock.frid)
            return [
                SystemOutcome(
                    system=system,
                    status="success",
                    deleted=True,
                    verified=True,
                    requires_manual_intervention=False,
                    message="Deletion verified",
                )
                for system in ("ForgeRock", "CMD", "CDL")
            ]

        async def close(self) -> None:
            return None

    monkeypatch.setattr("app.main.Orchestrator", FakeOrchestrator)
    app = make_app(tmp_path)

    with TestClient(app, base_url=BASE_URL) as client:
        start_credential_session(client)
        search = client.post(
            "/api/v1/search",
            json={"identifier": "user@example.com"},
        )
        session_id = search.json()["session_id"]
        unconfirmed = client.post(
            "/api/v1/delete",
            json={"session_id": session_id},
        )
        deletions_before_confirmation = list(deletions)
        confirmed = client.post(
            "/api/v1/delete",
            json={"session_id": session_id, "confirmed": True},
        )

    assert search.json()["customer"]["requires_confirmation"] is True
    assert search.json()["customer"]["deletion_allowed"] is True
    assert unconfirmed.status_code == 409
    assert "Confirmation is required" in unconfirmed.json()["detail"]
    assert deletions_before_confirmation == []
    assert confirmed.status_code == 200
    assert deletions == ["FR-1"]
    assert [outcome["status"] for outcome in confirmed.json()["outcomes"]] == [
        "success",
        "success",
        "success",
    ]


def test_audit_download_endpoint_is_removed(tmp_path: Path) -> None:
    app = make_app(tmp_path)

    with TestClient(app, base_url=BASE_URL) as client:
        response = client.get(
            "/api/v1/audit/00000000-0000-0000-0000-000000000000/json"
        )

    assert response.status_code == 404
    assert not any(
        "/api/v1/audit" in getattr(route, "path", "")
        for route in app.routes
    )
