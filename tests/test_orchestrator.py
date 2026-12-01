import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Literal

import httpx
import pytest
from defusedxml import ElementTree

from app.models import (
    CdlReview,
    CmdPolicy,
    CmdReview,
    CustomerReview,
    ForgeRockReview,
    SystemOutcome,
)
from app.orchestrator import Orchestrator, WorkflowError
from tests.test_config_audit import make_credentials, make_settings


@pytest.mark.asyncio
async def test_cdl_enriches_each_policy_without_losing_unavailable_associations() -> None:
    numbers = ["FAIL", "BEAM & 1", "SILVER", "AMBIGUOUS", "NO-MATCH"]
    looked_up: list[str] = []
    events: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        if request.url.path == "/api/v1/users/FR-1":
            return httpx.Response(200, json={
                "userId": "FR-1",
                "policies": [{"policyNumber": number} for number in numbers],
            })
        assert request.url.path == "/api/v1/policies"
        assert request.headers["authorization"] == "Bearer cdl-token"
        assert request.headers["x-cdl-tenant-id"] == "tenant"
        number = request.url.params["policyNumber"]
        looked_up.append(number)
        if number == "FAIL":
            return httpx.Response(503)
        policy = {
            "policyNumber": number,
            "status": "Confirmed",
            "eventInEffectNow": {
                "status": "Not the policy status",
                "result": {
                    "grantedDetailsHousehold": {"productIdentifier": "SILVER"},
                },
            },
            "eventCurrent": {
                "result": {
                    "grantedDetailsHousehold": {
                        "productIdentifier": "BEAM" if number == "BEAM & 1" else "SILVER",
                    },
                },
            },
        }
        unrelated = {"policyNumber": "OTHER", "status": "Cancelled"}
        if number == "AMBIGUOUS":
            return httpx.Response(200, json=[policy, policy])
        if number == "NO-MATCH":
            return httpx.Response(200, json=[unrelated])
        return httpx.Response(200, json=[unrelated, policy])

    async def publish(event: Any) -> None:
        events.append(event.model_dump(mode="json"))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        orchestrator = Orchestrator(
            make_settings(), make_credentials(), publish, client
        )
        review = await orchestrator._lookup_cdl("FR-1")

    assert looked_up == numbers
    assert review.status == "found"
    assert review.policy_numbers == numbers
    assert review.model_dump()["policy_details"] == {
        "BEAM & 1": {"status": "Confirmed", "product_identifier": "BEAM"},
        "SILVER": {"status": "Confirmed", "product_identifier": None},
    }
    log = json.dumps(events)
    assert "Not the policy status" not in log
    assert "policyNumber=" not in log


CMD_XML = """<?xml version="1.0" encoding="UTF-8"?>
<ns0:searchPartyResponse xmlns:ns0="urn:cs-rest.informatica.mdm"
 xmlns:ns1="urn:co-base.informatica.mdm"
 xmlns:ns2="urn:co-ors.informatica.mdm">
 <ns0:party>
  <ns1:rowidObject>203013340</ns1:rowidObject>
  <ns1:firstName>Example</ns1:firstName>
  <ns1:lastName>Customer</ns1:lastName>
  <ns1:identifier>
   <ns2:identifierType>FRGRKID</ns2:identifierType>
   <ns2:identifierValue>FR-1</ns2:identifierValue>
  </ns1:identifier>
  <ns1:contractRole>
   <ns2:contractRoleType>MPH</ns2:contractRoleType>
   <ns2:contractNumber>ACTIVE-1</ns2:contractNumber>
   <ns2:contractStatus>Open-Active</ns2:contractStatus>
  </ns1:contractRole>
  <ns1:contractRole>
   <ns2:contractRoleType>TPP</ns2:contractRoleType>
   <ns2:contractNumber>EXCLUDED-1</ns2:contractNumber>
   <ns2:contractStatus>Open-Active</ns2:contractStatus>
  </ns1:contractRole>
 </ns0:party>
</ns0:searchPartyResponse>"""
EMPTY_CMD_XML = (
    '<ns0:searchPartyResponse xmlns:ns0="urn:cs-rest.informatica.mdm">'
    "<message>No records found for the given search criteria. "
    "Please refine search!</message></ns0:searchPartyResponse>"
)
MULTIPLE_CMD_XML = CMD_XML.replace(
    "</ns0:searchPartyResponse>",
    CMD_XML.split("<ns0:party>", 1)[1]
    .split("</ns0:party>", 1)[0]
    .join(("<ns0:party>", "</ns0:party></ns0:searchPartyResponse>")),
)
CMD_DELETE_SUCCESS = (
    "<writePartyResponse><messageCode>00-SUCCESS</messageCode>"
    "</writePartyResponse>"
)
CMD_GET_PARTY_XML = """\
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
 xmlns:mdm="http://www.example.org/mdmCustomService/"
 xmlns:brand="http://www.theaa.com/CommonDataModel/BusinessEntities/Brand">
 <soapenv:Body>
  <mdm:getPartyResponse>
   <ResponseParameters>
    <rowidObject>203013340</rowidObject>
    <messageCode>00-SUCCESS</messageCode>
   </ResponseParameters>
   <Party>
    <rowidObject>203013340</rowidObject>
    <PartyContractRole>
     <contractNumber>ROLE-NUMBER-NOT-CONTRACT</contractNumber>
     <Contract>
      <contractNumber>AA-1</contractNumber>
      <BrandUsage><brand:brandCode>AA</brand:brandCode></BrandUsage>
     </Contract>
    </PartyContractRole>
    <PartyContractRole>
     <contractNumber>ROLE-NUMBER-NOT-BEAM</contractNumber>
     <Contract>
      <contractNumber>67890</contractNumber>
      <contractStatus>Inactive</contractStatus>
      <BrandUsage><brand:brandCode>BEAM</brand:brandCode></BrandUsage>
     </Contract>
    </PartyContractRole>
    <PartyContractRole>
     <Contract>
      <contractNumber>NO-BRAND</contractNumber>
     </Contract>
    </PartyContractRole>
   </Party>
  </mdm:getPartyResponse>
 </soapenv:Body>
</soapenv:Envelope>"""


@pytest.mark.asyncio
async def test_postman_workflow_and_heterogeneous_verification() -> None:
    events: list[Any] = []
    deleted: set[str] = set()
    request_bodies: dict[str, str] = {}
    workflow_cmd_xml = CMD_XML.replace(
        "</ns0:party>",
        """
  <ns1:contractRole>
   <ns2:contractRoleType>NC</ns2:contractRoleType>
   <ns2:contractNumber>ACTIVE-2</ns2:contractNumber>
   <ns2:contractStatus>ACTIVE</ns2:contractStatus>
   <ns2:productCode>HOME</ns2:productCode>
  </ns1:contractRole>
 </ns0:party>""",
    )

    async def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        if host == "forgerock.example" and request.url.path.endswith(
            "/access_token"
        ):
            form = request.content.decode()
            assert "jwt-bearer" in form
            assert "assertion=" in form
            return httpx.Response(200, json={"access_token": "fr-token"})
        if host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        if host == "forgerock.example":
            assert request.headers["authorization"] == "Bearer fr-token"
            if request.method == "DELETE":
                deleted.add("forgerock")
                return httpx.Response(204)
            if "/alpha_user/FR-1" in request.url.path:
                return httpx.Response(404)
            assert request.url.params["_queryFilter"] == (
                'userName eq "user@example.com"'
            )
            assert request.url.params["_fields"] == (
                "_id,givenName,sn,frIndexedString1,frIndexedDate2,"
                "frIndexedDate1,frUnindexedString1,userName"
            )
            return httpx.Response(
                200,
                json={
                    "result": [
                        {
                            "_id": "FR-1",
                            "givenName": "Example",
                            "sn": "Customer",
                            "userName": "user@example.com",
                            "frIndexedString1": "DIGITAL-1",
                            "frIndexedDate2": "2020-01-01T10:00:00Z",
                            "frIndexedDate1": "2026-09-26T09:00:00Z",
                            "frUnindexedString1": "UNINDEXED-1",
                        }
                    ]
                },
            )
        if host == "cmd.example":
            if b"getPartyRequest" in request.content:
                assert "authorization" not in request.headers
                return httpx.Response(200, text=CMD_GET_PARTY_XML)
            request_bodies[request.url.path] = request.content.decode()
            if request.url.path == "/MdmCustomService":
                assert request.headers["authorization"] == (
                    "Basic Y21kLWRlbGV0ZS11c2VyOmNtZC1kZWxldGUtcGFzc3dvcmQ="
                )
                assert "<username>cmd-delete-user</username>" in (
                    request_bodies[request.url.path]
                )
                assert "<password>cmd-delete-password</password>" in (
                    request_bodies[request.url.path]
                )
                deleted.add("cmd")
                return httpx.Response(200, text=CMD_DELETE_SUCCESS)
            assert request.headers["username"] == "cmd-lookup-user"
            assert request.headers["password"] == "cmd-lookup-password"
            return httpx.Response(
                200,
                text=EMPTY_CMD_XML if "cmd" in deleted else workflow_cmd_xml,
                headers={"content-type": "application/xml"},
            )
        if host == "cdl.example":
            assert request.headers["authorization"] == "Bearer cdl-token"
            assert request.headers["x-cdl-tenant-id"] == "tenant"
            if request.url.path == "/api/v1/policies":
                assert "cdl" not in deleted
                assert request.url.params["policyNumber"] == "CDL-1"
                return httpx.Response(200, json=[
                    {"policyNumber": "CDL-1", "status": "Confirmed"}
                ])
            if request.method == "DELETE":
                deleted.add("cdl")
                assert json.loads(request.content) == {
                    "deletePartyAssociation": True
                }
                return httpx.Response(204)
            policies = (
                []
                if "cdl" in deleted
                else [
                    {
                        "policyNumber": "CDL-1",
                        "policyReference": "REF-1",
                        "webReference": "WEB-1",
                    }
                ]
            )
            return httpx.Response(
                200, json={"userId": "FR-1", "policies": policies}
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    async def publish(event: Any) -> None:
        events.append(event)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)

    customer = await orchestrator.search("user@example.com")
    outcomes = await orchestrator.delete_all(customer)

    assert customer.forgerock.frid == "FR-1"
    assert customer.forgerock.full_name == "Example Customer"
    assert customer.forgerock.username == "user@example.com"
    assert customer.forgerock.digital_id == "DIGITAL-1"
    assert customer.forgerock.account_creation_date == "2020-01-01T10:00:00Z"
    assert customer.forgerock.last_login == "2026-09-26T09:00:00Z"
    assert customer.forgerock.fr_unindexed_string1 == "UNINDEXED-1"
    assert customer.cmd.full_name == "Example Customer"
    assert [policy.contract_number for policy in customer.cmd.active_policies] == [
        "ACTIVE-1",
        "ACTIVE-2",
    ]
    assert customer.cmd.guid == "203013340"
    assert customer.cmd.beam_policy_numbers == ["67890"]
    assert customer.cmd.beam_lookup_error is None
    assert customer.cdl.user_id == "FR-1"
    assert customer.cdl.policy_numbers == ["CDL-1"]
    assert customer.cdl.policy_details["CDL-1"].status == "Confirmed"
    assert all(outcome.verified for outcome in outcomes)
    assert deleted == {"forgerock", "cmd", "cdl"}
    assert "<ns1:forgeRockId>FR-1</ns1:forgeRockId>" in request_bodies[
        "/searchparty"
    ]
    assert "<identifierValue>FR-1</identifierValue>" in request_bodies[
        "/MdmCustomService"
    ]
    token_events = [
        event
        for event in events
        if event.endpoint.endswith("/oauth2/token")
        or event.endpoint.endswith("/access_token")
    ]
    assert all(
        event.payload == {"message": "Sensitive response payload hidden"}
        for event in token_events
    )
    cmd_delete_event = next(
        event
        for event in events
        if event.endpoint.endswith("/MdmCustomService")
        and event.request_payload["operation"]
        == "CMDM FRGRKID association deletion"
    )
    assert cmd_delete_event.request_payload == {
        "operation": "CMDM FRGRKID association deletion",
        "frid": "FR-1",
        "rowidObject": "203013340",
    }
    assert "cmd-delete-password" not in json.dumps(
        [event.model_dump(mode="json") for event in events]
    )
    await client.aclose()


@pytest.mark.parametrize(
    ("xml_text", "expected"),
    [
        (CMD_GET_PARTY_XML, ["67890"]),
        (CMD_GET_PARTY_XML.replace(">BEAM<", ">AA<"), []),
        (CMD_GET_PARTY_XML.replace(">BEAM<", ">beam<"), []),
        (
            CMD_GET_PARTY_XML.replace(
                "</Party>",
                "<PartyContractRole><Contract>"
                "<contractNumber>11111</contractNumber>"
                "<BrandUsage><brandCode>BEAM</brandCode></BrandUsage>"
                "</Contract></PartyContractRole></Party>",
            ),
            ["67890", "11111"],
        ),
        (
            CMD_GET_PARTY_XML.replace(
                "<Party>", '<Party xmlns="urn:party">'
            ),
            ["67890"],
        ),
        (
            CMD_GET_PARTY_XML.replace(">BEAM<", "> BEAM <"),
            ["67890"],
        ),
        (
            CMD_GET_PARTY_XML.replace(
                "<Party>\n    <rowidObject>203013340</rowidObject>",
                "<Party><rowidObject>PARTY-ROW</rowidObject>",
            ),
            ["67890"],
        ),
        (
            CMD_GET_PARTY_XML.replace(
                "<contractNumber>NO-BRAND</contractNumber>",
                "<contractNumber>NO-BRAND</contractNumber>"
                "<Other><brandCode>BEAM</brandCode></Other>",
            ).replace(">BEAM</brand:brandCode>", ">AA</brand:brandCode>"),
            [],
        ),
        (
            CMD_GET_PARTY_XML.split("<PartyContractRole>", 1)[0]
            + "</Party></mdm:getPartyResponse></soapenv:Body></soapenv:Envelope>",
            [],
        ),
    ],
)
def test_get_party_matches_brand_within_same_contract(
    xml_text: str, expected: list[str]
) -> None:
    assert Orchestrator._parse_cmd_beam_policies(
        xml_text, "203013340"
    ) == expected


@pytest.mark.parametrize(
    ("xml_text", "message"),
    [
        ("not XML", "invalid XML"),
        (
            '<!DOCTYPE x [<!ENTITY x "BEAM">]>'
            + CMD_GET_PARTY_XML.replace(">BEAM<", ">&x;<"),
            "invalid XML",
        ),
        (
            '<Envelope><Body><Fault><faultstring>'
            "Do not expose upstream details"
            "</faultstring></Fault></Body></Envelope>",
            "SOAP fault",
        ),
        (CMD_DELETE_SUCCESS, "exactly one getPartyResponse"),
        (
            CMD_GET_PARTY_XML.replace("00-SUCCESS", "01-FAILURE"),
            "messageCode 00-SUCCESS",
        ),
        (
            CMD_GET_PARTY_XML.replace("203013340", "OTHER-GUID", 1),
            "response rowidObject did not match GUID",
        ),
        (
            CMD_GET_PARTY_XML.replace(
                "<contractNumber>67890</contractNumber>", ""
            ),
            "BEAM contract did not contain contractNumber",
        ),
        (
            CMD_GET_PARTY_XML.replace(
                "</Party>", "</Party><Party/>"
            ),
            "exactly one Party",
        ),
    ],
)
def test_get_party_rejects_invalid_or_unsuccessful_response(
    xml_text: str, message: str
) -> None:
    with pytest.raises(WorkflowError, match=message):
        Orchestrator._parse_cmd_beam_policies(xml_text, "203013340")


@pytest.mark.asyncio
async def test_get_party_request_reuses_write_credentials_and_safe_logging() -> None:
    events: list[Any] = []
    credentials = make_credentials()

    async def publish(event: Any) -> None:
        events.append(event)

    async def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == str(make_settings().cmd.delete_url)
        assert request.method == "POST"
        assert request.headers["content-type"] == "text/xml; charset=utf-8"
        assert "authorization" not in request.headers
        root = ElementTree.fromstring(request.content)
        authentication = root.find(
            "./{*}Header/{*}authentication"
        )
        assert authentication is not None
        assert authentication.findtext("username") == credentials.cmd.delete_username
        assert authentication.findtext("password") == credentials.cmd.delete_password
        parameters = root.find(
            "./{*}Body/{*}getPartyRequest/RequestParameters"
        )
        assert parameters is not None
        assert parameters.findtext("rowidObject") == "203013340"
        assert parameters.find("forgeRockId") is not None
        assert parameters.findtext("forgeRockId") == ""
        assert parameters.findtext("brandFlag") == "y"
        return httpx.Response(200, text=CMD_GET_PARTY_XML)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        orchestrator = Orchestrator(
            make_settings(), credentials, publish, client
        )
        assert await orchestrator._lookup_cmd_beam_policies(
            "203013340"
        ) == ["67890"]

    assert len(events) == 1
    assert events[0].request_payload == {
        "operation": "CMDM Get Party BEAM policy lookup",
        "rowidObject": "203013340",
    }
    logged = json.dumps(events[0].model_dump())
    assert credentials.cmd.delete_username not in logged
    assert credentials.cmd.delete_password not in logged


def test_get_party_body_escapes_xml_values() -> None:
    orchestrator = object.__new__(Orchestrator)
    orchestrator._cmd_credentials = make_credentials().cmd
    root = ElementTree.fromstring(orchestrator._cmd_get_party_body("GUID<&"))
    assert root.findtext(
        "./{*}Body/{*}getPartyRequest/RequestParameters/rowidObject"
    ) == "GUID<&"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["http", "timeout", "xml", "soap"])
async def test_get_party_failure_preserves_existing_cmd_review(
    failure: str,
) -> None:
    events: list[Any] = []

    async def publish(event: Any) -> None:
        events.append(event)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/searchparty":
            return httpx.Response(200, text=CMD_XML)
        if failure == "timeout":
            raise httpx.ReadTimeout("Get Party timed out", request=request)
        if failure == "http":
            return httpx.Response(503)
        if failure == "soap":
            return httpx.Response(
                200, text="<Envelope><Body><Fault/></Body></Envelope>"
            )
        return httpx.Response(200, text="invalid XML")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        orchestrator = Orchestrator(
            make_settings(), make_credentials(), publish, client
        )
        review = await orchestrator._lookup_cmd("FR-1")

    assert review.status == "found"
    assert review.guid == "203013340"
    assert review.frid == "FR-1"
    assert [policy.contract_number for policy in review.active_policies] == [
        "ACTIVE-1"
    ]
    assert review.beam_policy_numbers == []
    assert review.beam_lookup_error
    assert Orchestrator._deletion_policy(review) == (True, None, "all")
    assert len(events) == 2
    assert events[-1].status == (
        "ERROR" if failure == "timeout" else 503 if failure == "http" else 200
    )


@pytest.mark.asyncio
async def test_active_policy_deletes_from_cmdm_and_cdl_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempted: list[str] = []

    async def publish(event: Any) -> None:
        return None

    async def delete_forgerock(customer: CustomerReview) -> SystemOutcome:
        attempted.append("ForgeRock")
        raise AssertionError("ForgeRock deletion must be skipped")

    async def delete_cmd(customer: CustomerReview) -> SystemOutcome:
        attempted.append("CMD")
        return SystemOutcome(
            system="CMD",
            status="success",
            deleted=True,
            verified=True,
            requires_manual_intervention=False,
            message="Deletion verified: FRGRKID association is absent",
        )

    async def delete_cdl(customer: CustomerReview) -> SystemOutcome:
        attempted.append("CDL")
        return SystemOutcome(
            system="CDL",
            status="success",
            deleted=True,
            verified=True,
            requires_manual_intervention=False,
            message="Deletion verified by empty CDL policies array",
        )

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(500)
        )
    )
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    customer = CustomerReview(
        forgerock=ForgeRockReview(
            username="user@example.com",
            frid="FR-1",
        ),
        cmd=CmdReview(
            status="found",
            guid="203013340",
            frid="FR-1",
            active_policies=[
                CmdPolicy(
                    contract_number="VIXA-1",
                    contract_role_type="MPH",
                    contract_status="ACTIVE",
                    product_code="VIXA",
                )
            ],
            has_active_vixa=True,
        ),
        cdl=CdlReview(status="found", user_id="FR-1"),
        deletion_mode="cmd_cdl",
    )
    monkeypatch.setattr(
        orchestrator, "_delete_forgerock", delete_forgerock
    )
    monkeypatch.setattr(orchestrator, "_delete_cmd", delete_cmd)
    monkeypatch.setattr(orchestrator, "_delete_cdl", delete_cdl)

    outcomes = await orchestrator.delete_all(customer)

    assert attempted == ["CMD", "CDL"]
    assert [outcome.status for outcome in outcomes] == [
        "skipped",
        "success",
        "success",
    ]
    assert outcomes[0].message.startswith("Active policy")
    await client.aclose()


@pytest.mark.asyncio
async def test_active_policy_cmdm_exception_does_not_block_cdl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def publish(event: Any) -> None:
        return None

    async def delete_cmd(customer: CustomerReview) -> SystemOutcome:
        raise WorkflowError("CMDM unavailable")

    async def delete_cdl(customer: CustomerReview) -> SystemOutcome:
        return Orchestrator._skipped_outcome(
            "CDL",
            "FRID not found in CDL; CDL deletion was skipped",
        )

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(500)
        )
    )
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    customer = CustomerReview(
        forgerock=ForgeRockReview(
            username="user@example.com",
            frid="FR-1",
        ),
        cmd=CmdReview(
            status="found",
            guid="203013340",
            frid="FR-1",
            has_active_vixa=True,
        ),
        cdl=CdlReview(status="found", user_id="FR-1"),
        deletion_mode="cmd_cdl",
    )
    monkeypatch.setattr(orchestrator, "_delete_cmd", delete_cmd)
    monkeypatch.setattr(orchestrator, "_delete_cdl", delete_cdl)

    outcomes = await orchestrator.delete_all(customer)

    assert [outcome.status for outcome in outcomes] == [
        "skipped",
        "failed",
        "skipped",
    ]
    assert outcomes[1].requires_manual_intervention is True
    assert outcomes[1].message == "CMDM unavailable"
    await client.aclose()


@pytest.mark.asyncio
async def test_forgerock_zero_results_reports_email_not_registered() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_token"):
            return httpx.Response(200, json={"access_token": "fr-token"})
        return httpx.Response(200, json={"result": []})

    async def publish(event: Any) -> None:
        return None

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)

    with pytest.raises(WorkflowError, match="Email not registered"):
        await orchestrator.search("missing@example.com")

    await client.aclose()


@pytest.mark.asyncio
async def test_cdl_not_found_is_reported_as_no_records() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        return httpx.Response(404)

    async def publish(event: Any) -> None:
        return None

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)

    review = await orchestrator._lookup_cdl("FR-1")

    assert review.status == "no_records"
    assert review.message == "FRID not found in CDL"
    await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("deletion_mode", ["all", "cmd_cdl"])
async def test_empty_cdl_policies_skip_deletion(
    monkeypatch: pytest.MonkeyPatch, deletion_mode: Literal["all", "cmd_cdl"]
) -> None:
    requests: list[tuple[str, str]] = []
    attempted: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append((request.method, request.url.host))
        if request.url.host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        assert request.method == "GET"
        return httpx.Response(200, json={"userId": "FR-1", "policies": []})

    async def publish(event: Any) -> None:
        return None

    def delete_other(system: str) -> Any:
        async def delete(customer: CustomerReview) -> SystemOutcome:
            attempted.append(system)
            return SystemOutcome(
                system=system,
                status="success",
                deleted=True,
                verified=True,
                requires_manual_intervention=False,
                message="Deletion verified",
            )

        return delete

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        lookup = Orchestrator(
            make_settings(), make_credentials(), publish, client
        )
        review = await lookup._lookup_cdl("FR-1")
        assert review.status == "no_records"
        assert review.user_id == "FR-1"
        assert review.message == "No policy associations found in CDL"
        before_deletion = list(requests)
        deletion = Orchestrator(
            make_settings(), make_credentials(), publish, client
        )
        monkeypatch.setattr(
            deletion, "_delete_forgerock", delete_other("ForgeRock")
        )
        monkeypatch.setattr(deletion, "_delete_cmd", delete_other("CMD"))
        customer = CustomerReview(
            forgerock=ForgeRockReview(
                username="user@example.com", frid="FR-1"
            ),
            cmd=CmdReview(status="no_records"),
            cdl=review,
            deletion_mode=deletion_mode,
        )

        outcomes = await deletion.delete_all(customer)

    assert requests == before_deletion
    assert attempted == (
        ["ForgeRock", "CMD"] if deletion_mode == "all" else ["CMD"]
    )
    outcome = next(result for result in outcomes if result.system == "CDL")
    assert outcome.status == "skipped"
    assert outcome.deleted is False
    assert outcome.verified is True
    assert outcome.requires_manual_intervention is False
    assert outcome.delete_status is None
    assert outcome.verification_status is None
    assert outcome.message == (
        "No policy associations found in CDL; CDL deletion was skipped"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "policies",
    [[{"policyNumber": "POLICY-1"}], [{"policyReference": "REF-1"}], [{}]],
)
async def test_nonempty_cdl_associations_still_delete(
    policies: list[dict[str, str]],
) -> None:
    deleted = False

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal deleted
        if request.url.host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        if request.method == "DELETE":
            deleted = True
            return httpx.Response(204)
        return httpx.Response(
            200,
            json={"userId": "FR-1", "policies": [] if deleted else policies},
        )

    async def publish(event: Any) -> None:
        return None

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        orchestrator = Orchestrator(
            make_settings(), make_credentials(), publish, client
        )
        review = await orchestrator._lookup_cdl("FR-1")
        assert review.status == "found"
        customer = CustomerReview(
            forgerock=ForgeRockReview(
                username="user@example.com", frid="FR-1"
            ),
            cmd=CmdReview(status="no_records"),
            cdl=review,
        )
        outcome = await orchestrator._delete_cdl(customer)

    assert deleted is True
    assert outcome.status == "success"
    assert outcome.verified is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"userId": "FR-1"},
        {"userId": "FR-1", "policies": None},
        {"userId": "FR-1", "policies": {}},
        {"userId": "FR-1", "policies": [None]},
        {"userId": "OTHER-FRID", "policies": []},
        {"policies": []},
    ],
)
async def test_invalid_cdl_lookup_is_not_treated_as_no_associations(
    payload: dict[str, Any],
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        return httpx.Response(200, json=payload)

    async def publish(event: Any) -> None:
        return None

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler)
    ) as client:
        orchestrator = Orchestrator(
            make_settings(), make_credentials(), publish, client
        )
        with pytest.raises(WorkflowError):
            await orchestrator._lookup_cdl("FR-1")


@pytest.mark.asyncio
async def test_forgerock_delete_404_is_verified_skipped_outcome() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/access_token"):
            return httpx.Response(200, json={"access_token": "fr-token"})
        assert request.method == "DELETE"
        return httpx.Response(404)

    async def publish(event: Any) -> None:
        return None

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    customer = CustomerReview(
        forgerock=ForgeRockReview(
            username="user@example.com",
            frid="FR-1",
        ),
        cmd=CmdReview(status="no_records"),
        cdl=CdlReview(status="no_records"),
    )

    outcome = await orchestrator._delete_forgerock(customer)

    assert outcome.status == "skipped"
    assert outcome.deleted is False
    assert outcome.verified is True
    assert outcome.requires_manual_intervention is False
    assert outcome.delete_status == 404
    assert outcome.message == (
        "FRID not found in ForgeRock; ForgeRock deletion was skipped"
    )
    await client.aclose()


@pytest.mark.asyncio
async def test_cdl_delete_404_is_verified_skipped_outcome() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        assert request.method == "DELETE"
        return httpx.Response(404)

    async def publish(event: Any) -> None:
        return None

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    customer = CustomerReview(
        forgerock=ForgeRockReview(
            username="user@example.com",
            frid="FR-1",
        ),
        cmd=CmdReview(status="no_records"),
        cdl=CdlReview(status="found", user_id="FR-1"),
    )

    outcome = await orchestrator._delete_cdl(customer)

    assert outcome.status == "skipped"
    assert outcome.deleted is False
    assert outcome.verified is True
    assert outcome.requires_manual_intervention is False
    assert outcome.delete_status == 404
    assert outcome.message == (
        "FRID not found in CDL; CDL deletion was skipped"
    )
    await client.aclose()


@pytest.mark.asyncio
async def test_delete_failure_does_not_block_other_systems() -> None:
    attempted: set[str] = set()

    async def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        if host == "forgerock.example" and request.url.path.endswith(
            "/access_token"
        ):
            return httpx.Response(200, json={"access_token": "fr-token"})
        if host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        if host == "forgerock.example" and request.method == "DELETE":
            attempted.add("forgerock")
            raise httpx.ConnectError("offline", request=request)
        if host == "cmd.example":
            if request.url.path == "/MdmCustomService":
                attempted.add("cmd")
                return httpx.Response(200, text=CMD_DELETE_SUCCESS)
            return httpx.Response(200, text=EMPTY_CMD_XML)
        if host == "cdl.example":
            if request.method == "DELETE":
                attempted.add("cdl")
                return httpx.Response(204)
            return httpx.Response(
                200, json={"userId": "FR-1", "policies": []}
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    async def publish(event: Any) -> None:
        return None

    customer = CustomerReview(
        forgerock=ForgeRockReview(username="user@example.com", frid="FR-1"),
        cmd=CmdReview(
            status="found",
            guid="203013340",
            full_name="Example Customer",
            frid="FR-1",
        ),
        cdl=CdlReview(status="found", user_id="FR-1"),
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)

    outcomes = await orchestrator.delete_all(customer)

    assert attempted == {"forgerock", "cmd", "cdl"}
    assert outcomes[0].requires_manual_intervention is True
    assert outcomes[1].verified is True
    assert outcomes[2].verified is True
    await client.aclose()


def test_rejects_unsafe_cmd_xml_entities() -> None:
    malicious = (
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
        '"file:///etc/passwd">]><searchPartyResponse>&xxe;</searchPartyResponse>'
    )

    with pytest.raises(WorkflowError, match="invalid XML"):
        Orchestrator._parse_cmd_response(malicious)


def test_cmd_parser_reports_no_active_policies() -> None:
    record = Orchestrator._parse_cmd_response(CMD_XML)["parties"][0]

    assert record["frid"] == "FR-1"
    assert record["frid_count"] == 1
    assert record["guid"] == "203013340"
    assert len(record["policies"]) == 1
    assert record["policies"][0].contract_status == "Open-Active"


def test_cmd_parser_reports_active_vixa_product() -> None:
    vixa_xml = CMD_XML.replace(
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>",
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>"
        "<ns2:productCode>VIXA</ns2:productCode>",
        1,
    )

    record = Orchestrator._parse_cmd_response(vixa_xml)["parties"][0]

    assert record["has_active_vixa"] is True
    assert record["vixa_products"][0].product_code == "VIXA"
    assert record["vixa_products"][0].contract_status == "Open-Active"
    assert record["policies"][0].product_code == "VIXA"


def test_parsed_mixed_active_products_require_confirmation() -> None:
    mixed_xml = CMD_XML.replace(
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>",
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>"
        "<ns2:productCode>VIXA</ns2:productCode>",
        1,
    ).replace(
        "</ns0:party>",
        """
  <ns1:contractRole>
   <ns2:contractRoleType>NC</ns2:contractRoleType>
   <ns2:contractNumber>HOME-1</ns2:contractNumber>
   <ns2:contractStatus>ACTIVE</ns2:contractStatus>
   <ns2:productCode>HOME</ns2:productCode>
  </ns1:contractRole>
 </ns0:party>""",
    )

    record = Orchestrator._parse_cmd_response(mixed_xml)["parties"][0]
    review = CmdReview(status="found", active_policies=record["policies"])
    allowed, reason, mode = Orchestrator._deletion_policy(review)

    assert [policy.product_code for policy in record["policies"]] == [
        "VIXA",
        "HOME",
    ]
    assert allowed is True
    assert reason is None
    assert mode == "all"
    assert Orchestrator._has_mixed_vixa_policies(review) is True


def test_mixed_case_vixa_and_additional_policy_role_require_confirmation() -> None:
    mixed_xml = CMD_XML.replace(
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>",
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>"
        "<ns2:productCode>Vixa</ns2:productCode>",
        1,
    ).replace(
        "</ns0:party>",
        """
  <ns1:contractRole>
   <ns2:contractRoleType>VB</ns2:contractRoleType>
   <ns2:contractNumber>HOME-1</ns2:contractNumber>
   <ns2:contractStatus>ACTIVE</ns2:contractStatus>
   <ns2:productCode>HOME</ns2:productCode>
  </ns1:contractRole>
 </ns0:party>""",
    )

    record = Orchestrator._parse_cmd_response(mixed_xml)["parties"][0]
    review = CmdReview(status="found", active_policies=record["policies"])
    allowed, reason, mode = Orchestrator._deletion_policy(review)

    assert [
        (policy.contract_role_type, policy.product_code)
        for policy in record["policies"]
    ] == [("MPH", "Vixa"), ("VB", "HOME")]
    assert allowed is True
    assert reason is None
    assert mode == "all"
    assert Orchestrator._has_mixed_vixa_policies(review) is True


@pytest.mark.parametrize(
    ("policies", "expected_allowed", "expected_mode"),
    [
        ([], True, "all"),
        (
            [
                CmdPolicy(
                    contract_number="HOME-1",
                    contract_role_type="MPH",
                    contract_status="ACTIVE",
                    product_code="HOME",
                )
            ],
            True,
            "all",
        ),
        (
            [
                CmdPolicy(
                    contract_number=f"VIXA-{number}",
                    contract_role_type="MPH",
                    contract_status="ACTIVE",
                    product_code="VIXA",
                )
                for number in (1, 2)
            ],
            True,
            "cmd_cdl",
        ),
        (
            [
                CmdPolicy(
                    contract_number=f"HOME-{number}",
                    contract_role_type="MPH",
                    contract_status="ACTIVE",
                    product_code="HOME",
                )
                for number in (1, 2)
            ],
            True,
            "all",
        ),
    ],
)
def test_deletion_policy_selects_targets(
    policies: list[CmdPolicy],
    expected_allowed: bool,
    expected_mode: str,
) -> None:
    allowed, reason, mode = Orchestrator._deletion_policy(
        CmdReview(status="found", active_policies=policies)
    )

    assert allowed is expected_allowed
    assert reason is None
    assert mode == expected_mode


def test_deletion_policy_flags_mixed_vixa_products() -> None:
    policies = [
        CmdPolicy(
            contract_number="VIXA-1",
            contract_role_type="MPH",
            contract_status="ACTIVE",
            product_code="VIXA",
        ),
        CmdPolicy(
            contract_number="HOME-1",
            contract_role_type="MPH",
            contract_status="ACTIVE",
            product_code="HOME",
        ),
    ]

    review = CmdReview(status="found", active_policies=policies)
    allowed, reason, mode = Orchestrator._deletion_policy(review)

    assert allowed is True
    assert reason is None
    assert mode == "all"
    assert Orchestrator._has_mixed_vixa_policies(review) is True


def test_deletion_policy_allows_single_active_vixa() -> None:
    policy = CmdPolicy(
        contract_number="VIXA-1",
        contract_role_type="MPH",
        contract_status="ACTIVE",
        product_code="VIXA",
    )

    allowed, reason, mode = Orchestrator._deletion_policy(
        CmdReview(status="found", active_policies=[policy])
    )

    assert allowed is True
    assert reason is None
    assert mode == "cmd_cdl"


def test_confirmed_vixa_with_unclassified_additional_policy_requires_confirmation() -> None:
    policies = [
        CmdPolicy(
            contract_number=f"POLICY-{number}",
            contract_role_type="MPH",
            contract_status="ACTIVE",
        )
        for number in (1, 2)
    ]

    review = CmdReview(
        status="found",
        active_policies=policies,
        has_active_vixa=True,
    )
    allowed, reason, mode = Orchestrator._deletion_policy(review)

    assert allowed is True
    assert reason is None
    assert mode == "all"
    assert Orchestrator._has_mixed_vixa_policies(review) is True


def test_single_confirmed_vixa_without_associated_code_is_allowed() -> None:
    policy = CmdPolicy(
        contract_number="VIXA-1",
        contract_role_type="MPH",
        contract_status="ACTIVE",
    )

    allowed, reason, mode = Orchestrator._deletion_policy(
        CmdReview(
            status="found",
            active_policies=[policy],
            has_active_vixa=True,
        )
    )

    assert allowed is True
    assert reason is None
    assert mode == "cmd_cdl"


def _policy(number: str, product_code: str | None) -> CmdPolicy:
    return CmdPolicy(
        contract_number=number,
        contract_role_type="MPH",
        contract_status="ACTIVE",
        product_code=product_code,
    )


@pytest.mark.parametrize(
    "review",
    [
        CmdReview(status="found", active_policies=[]),
        CmdReview(
            status="found",
            active_policies=[_policy("VIXA-1", "VIXA")],
        ),
        CmdReview(
            status="found",
            active_policies=[
                _policy("VIXA-1", "VIXA"),
                _policy("VIXA-2", "vixa"),
            ],
        ),
        CmdReview(
            status="found",
            active_policies=[
                _policy("HOME-1", "HOME"),
                _policy("HOME-2", "HOME"),
            ],
        ),
        CmdReview(status="no_records"),
        CmdReview(status="ambiguous", message="Multiple parties"),
    ],
)
def test_only_mixed_vixa_accounts_require_confirmation(
    review: CmdReview,
) -> None:
    assert Orchestrator._has_mixed_vixa_policies(review) is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("policies", "expected_confirmation", "expected_mode"),
    [
        (
            [_policy("VIXA-1", "VIXA"), _policy("HOME-1", "HOME")],
            True,
            "all",
        ),
        ([_policy("VIXA-1", "VIXA")], False, "cmd_cdl"),
        ([_policy("HOME-1", "HOME")], False, "all"),
    ],
)
async def test_search_reports_mixed_vixa_confirmation(
    monkeypatch: pytest.MonkeyPatch,
    policies: list[CmdPolicy],
    expected_confirmation: bool,
    expected_mode: str,
) -> None:
    async def publish(event: Any) -> None:
        return None

    async def lookup_forgerock(identifier: str) -> dict[str, Any]:
        return {"_id": "FR-1", "userName": identifier}

    async def lookup_cmd(frid: str) -> CmdReview:
        return CmdReview(
            status="found",
            guid="GUID-1",
            frid=frid,
            active_policies=policies,
        )

    async def lookup_cdl(frid: str) -> CdlReview:
        return CdlReview(status="found", user_id=frid)

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: pytest.fail(f"Unexpected request: {request.url}")
        )
    )
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    monkeypatch.setattr(orchestrator, "_lookup_forgerock", lookup_forgerock)
    monkeypatch.setattr(orchestrator, "_lookup_cmd", lookup_cmd)
    monkeypatch.setattr(orchestrator, "_lookup_cdl", lookup_cdl)

    customer = await orchestrator.search("user@example.com")

    assert customer.deletion_allowed is True
    assert customer.deletion_block_reason is None
    assert customer.deletion_mode == expected_mode
    assert customer.requires_confirmation is expected_confirmation
    assert customer.deletion_warning == (
        "The account contains active VIXA policy along with other active "
        "policies."
        if expected_confirmation
        else None
    )
    await client.aclose()


@pytest.mark.asyncio
async def test_mixed_vixa_deletion_runs_all_systems_independently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempted: list[str] = []

    async def publish(event: Any) -> None:
        return None

    def recorder(system: str, status: str) -> Any:
        async def delete(customer: CustomerReview) -> SystemOutcome:
            attempted.append(system)
            if status == "error":
                raise WorkflowError(f"{system} unavailable")
            return SystemOutcome(
                system=system,
                status=status,
                deleted=status == "success",
                verified=True,
                requires_manual_intervention=False,
                message=f"{system} {status}",
            )

        return delete

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: pytest.fail(f"Unexpected request: {request.url}")
        )
    )
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    monkeypatch.setattr(
        orchestrator, "_delete_forgerock", recorder("ForgeRock", "success")
    )
    monkeypatch.setattr(orchestrator, "_delete_cmd", recorder("CMD", "error"))
    monkeypatch.setattr(orchestrator, "_delete_cdl", recorder("CDL", "skipped"))
    customer = CustomerReview(
        forgerock=ForgeRockReview(username="user@example.com", frid="FR-1"),
        cmd=CmdReview(
            status="found",
            guid="GUID-1",
            frid="FR-1",
            active_policies=[
                _policy("VIXA-1", "VIXA"),
                _policy("HOME-1", "HOME"),
            ],
        ),
        cdl=CdlReview(status="no_records"),
        deletion_mode="all",
        requires_confirmation=True,
        deletion_warning="The account contains active VIXA policy along "
        "with other active policies.",
    )

    outcomes = await orchestrator.delete_all(customer)

    assert sorted(attempted) == ["CDL", "CMD", "ForgeRock"]
    assert [(outcome.system, outcome.status) for outcome in outcomes] == [
        ("ForgeRock", "success"),
        ("CMD", "failed"),
        ("CDL", "skipped"),
    ]
    assert outcomes[1].requires_manual_intervention is True
    await client.aclose()


def test_inactive_vixa_does_not_change_active_non_vixa_flow() -> None:
    cmd_xml = CMD_XML.replace(
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>",
        "<ns2:contractStatus>Closed</ns2:contractStatus>"
        "<ns2:productCode>VIXA</ns2:productCode>",
        1,
    ).replace(
        "</ns0:party>",
        """
  <ns1:contractRole>
   <ns2:contractRoleType>MPH</ns2:contractRoleType>
   <ns2:contractNumber>HOME-1</ns2:contractNumber>
   <ns2:contractStatus>ACTIVE</ns2:contractStatus>
   <ns2:productCode>HOME</ns2:productCode>
  </ns1:contractRole>
 </ns0:party>""",
    )

    record = Orchestrator._parse_cmd_response(cmd_xml)["parties"][0]
    review = CmdReview(status="found", active_policies=record["policies"])
    allowed, reason, mode = Orchestrator._deletion_policy(review)

    assert record["has_active_vixa"] is False
    assert [policy.product_code for policy in record["policies"]] == ["HOME"]
    assert [
        policy.contract_status for policy in record["inactive_vixa_policies"]
    ] == ["Closed"]
    assert allowed is True
    assert reason is None
    assert mode == "all"


def test_solitary_inactive_vixa_is_included_for_display_only() -> None:
    cmd_xml = CMD_XML.replace(
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>",
        "<ns2:contractStatus>Cancelled</ns2:contractStatus>"
        "<ns2:productCode>VIXA</ns2:productCode>",
        1,
    )

    record = Orchestrator._parse_cmd_response(cmd_xml)["parties"][0]
    review = CmdReview(
        status="found",
        active_policies=record["policies"],
        inactive_vixa_policies=record["inactive_vixa_policies"],
    )
    allowed, reason, mode = Orchestrator._deletion_policy(review)

    assert record["policies"] == []
    assert len(record["inactive_vixa_policies"]) == 1
    assert record["inactive_vixa_policies"][0].contract_number == "ACTIVE-1"
    assert record["inactive_vixa_policies"][0].contract_status == "Cancelled"
    assert allowed is True
    assert reason is None
    assert mode == "all"


def test_only_inactive_vixa_is_displayed_among_inactive_policies() -> None:
    cmd_xml = CMD_XML.replace(
        "<ns2:contractStatus>Open-Active</ns2:contractStatus>",
        "<ns2:contractStatus>Cancelled</ns2:contractStatus>"
        "<ns2:productCode>VIXA</ns2:productCode>",
        1,
    ).replace(
        "</ns0:party>",
        """
  <ns1:contractRole>
   <ns2:contractRoleType>NC</ns2:contractRoleType>
   <ns2:contractNumber>HOME-1</ns2:contractNumber>
   <ns2:contractStatus>Closed</ns2:contractStatus>
   <ns2:productCode>HOME</ns2:productCode>
  </ns1:contractRole>
  <ns1:contractRole>
   <ns2:contractRoleType>MPH</ns2:contractRoleType>
   <ns2:contractNumber>VIXA-2</ns2:contractNumber>
   <ns2:contractStatus>Lapsed</ns2:contractStatus>
   <ns2:productCode>VIXA</ns2:productCode>
  </ns1:contractRole>
 </ns0:party>""",
    )

    record = Orchestrator._parse_cmd_response(cmd_xml)["parties"][0]

    assert record["policies"] == []
    assert [
        (policy.contract_number, policy.contract_status)
        for policy in record["inactive_vixa_policies"]
    ] == [("ACTIVE-1", "Cancelled"), ("VIXA-2", "Lapsed")]


@pytest.mark.asyncio
async def test_vixa_mode_skips_missing_cmdm_and_cdl_records() -> None:
    async def publish(event: Any) -> None:
        return None

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: pytest.fail(f"Unexpected request: {request.url}")
        )
    )
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    customer = CustomerReview(
        forgerock=ForgeRockReview(
            username="user@example.com",
            frid="FR-1",
        ),
        cmd=CmdReview(
            status="no_records",
            message="FRID not found in CMDM",
        ),
        cdl=CdlReview(
            status="no_records",
            message="FRID not found in CDL",
        ),
        deletion_mode="cmd_cdl",
    )

    outcomes = await orchestrator.delete_all(customer)

    assert [outcome.status for outcome in outcomes] == [
        "skipped",
        "skipped",
        "skipped",
    ]
    assert outcomes[1].message == (
        "FRID not found in CMDM; CMDM deletion was skipped"
    )
    assert outcomes[2].message == (
        "FRID not found in CDL; CDL deletion was skipped"
    )
    assert outcomes[1].verified is True
    assert outcomes[2].verified is True
    await client.aclose()


def test_cmd_no_records_message_is_recognized() -> None:
    result = Orchestrator._parse_cmd_response(EMPTY_CMD_XML)

    assert result["no_records"] is True
    assert result["parties"] == []


def test_cmd_empty_unrecognized_response_is_not_no_records() -> None:
    result = Orchestrator._parse_cmd_response(
        "<searchPartyResponse><message>Service unavailable</message>"
        "</searchPartyResponse>"
    )

    assert result["no_records"] is False
    assert result["parties"] == []


def test_cmd_delete_requires_success_message_code() -> None:
    assert (
        Orchestrator._xml_text(CMD_DELETE_SUCCESS, "messageCode")
        == "00-SUCCESS"
    )


@pytest.mark.asyncio
async def test_cmd_delete_does_not_verify_on_unrecognized_empty_response() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/MdmCustomService":
            return httpx.Response(200, text=CMD_DELETE_SUCCESS)
        return httpx.Response(
            200,
            text=(
                "<searchPartyResponse><message>Service unavailable</message>"
                "</searchPartyResponse>"
            ),
        )

    async def publish(event: Any) -> None:
        return None

    customer = CustomerReview(
        forgerock=ForgeRockReview(
            username="user@example.com",
            frid="FR-1",
        ),
        cmd=CmdReview(
            status="found",
            guid="203013340",
            frid="FR-1",
        ),
        cdl=CdlReview(status="found", user_id="FR-1"),
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)

    outcome = await orchestrator._delete_cmd(customer)

    assert outcome.status == "failed"
    assert outcome.deleted is True
    assert outcome.verified is False
    assert outcome.requires_manual_intervention is True
    assert outcome.message == (
        "Verification failed: CMDM did not confirm FRGRKID association removal"
    )
    await client.aclose()


def test_cmd_delete_body_uses_current_gmt_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> "FixedDateTime":
            assert tz is timezone.utc
            return cls(2026, 9, 27, 13, 45, 12, tzinfo=timezone.utc)

    monkeypatch.setattr("app.orchestrator.datetime", FixedDateTime)
    orchestrator = object.__new__(Orchestrator)
    orchestrator.config = make_settings()
    orchestrator._cmd_credentials = make_credentials().cmd
    body = orchestrator._cmd_delete_body("FR-1", "GUID-1").decode()

    assert "<interactionTime>27092026134512</interactionTime>" in body
    assert "<rowidObject>GUID-1</rowidObject>" in body
    assert "<identifierType>FRGRKID</identifierType>" in body
    assert "<identifierValue>FR-1</identifierValue>" in body


@pytest.mark.asyncio
async def test_multiple_cmd_parties_block_all_deletion() -> None:
    requests_made = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests_made
        requests_made += 1
        return httpx.Response(200, text=MULTIPLE_CMD_XML)

    async def publish(event: Any) -> None:
        return None

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    cmd = await orchestrator._lookup_cmd("FR-1")
    customer = CustomerReview(
        forgerock=ForgeRockReview(username="user@example.com", frid="FR-1"),
        cmd=cmd,
        cdl=CdlReview(status="found", user_id="FR-1"),
        deletion_allowed=False,
        deletion_block_reason=cmd.message,
    )

    assert cmd.status == "ambiguous"
    assert cmd.frids == ["FR-1", "FR-1"]
    before_delete = requests_made
    with pytest.raises(WorkflowError, match="exactly one party record"):
        await orchestrator.delete_all(customer)
    assert requests_made == before_delete
    await client.aclose()


@pytest.mark.asyncio
async def test_cmd_no_records_skips_only_cmd_deletion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempted: list[str] = []

    async def publish(event: Any) -> None:
        return None

    async def delete_forgerock(customer: CustomerReview) -> Any:
        attempted.append("ForgeRock")
        return Orchestrator._failed_outcome(
            "ForgeRock", httpx.Response(500)
        ).model_copy(
            update={
                "status": "success",
                "deleted": True,
                "verified": True,
                "requires_manual_intervention": False,
                "message": "Deletion verified by HTTP 404",
            }
        )

    async def delete_cdl(customer: CustomerReview) -> Any:
        attempted.append("CDL")
        return Orchestrator._failed_outcome(
            "CDL", httpx.Response(500)
        ).model_copy(
            update={
                "status": "success",
                "deleted": True,
                "verified": True,
                "requires_manual_intervention": False,
                "message": "Deletion verified by empty CDL policies array",
            }
        )

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, text=EMPTY_CMD_XML)
        )
    )
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    cmd = await orchestrator._lookup_cmd("FR-1")
    customer = CustomerReview(
        forgerock=ForgeRockReview(username="user@example.com", frid="FR-1"),
        cmd=cmd,
        cdl=CdlReview(status="found", user_id="FR-1"),
    )
    monkeypatch.setattr(orchestrator, "_delete_forgerock", delete_forgerock)
    monkeypatch.setattr(orchestrator, "_delete_cdl", delete_cdl)

    outcomes = await orchestrator.delete_all(customer)

    assert cmd.message == "FRID not found in CMDM"
    assert attempted == ["ForgeRock", "CDL"]
    cmd_outcome = next(outcome for outcome in outcomes if outcome.system == "CMD")
    assert cmd_outcome.status == "skipped"
    assert cmd_outcome.deleted is False
    assert cmd_outcome.requires_manual_intervention is False
    await client.aclose()


@pytest.mark.asyncio
async def test_forgerock_missing_name_fields_shows_unavailable() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        if host == "forgerock.example" and request.url.path.endswith(
            "/access_token"
        ):
            form = request.content.decode()
            assert "jwt-bearer" in form
            assert "assertion=" in form
            return httpx.Response(200, json={"access_token": "fr-token"})
        if host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        if host == "forgerock.example":
            if request.method == "DELETE":
                return httpx.Response(204)
            if "/alpha_user/FR-1" in request.url.path:
                return httpx.Response(404)
            return httpx.Response(
                200,
                json={
                    "result": [
                        {
                            "_id": "FR-1",
                            "userName": "user@example.com",
                            "frIndexedDate2": "2020-01-01T10:00:00Z",
                            "frIndexedDate1": None,
                        }
                    ]
                },
            )
        if host == "cmd.example":
            if request.url.path == "/MdmCustomService":
                return httpx.Response(200, text=CMD_DELETE_SUCCESS)
            return httpx.Response(
                200,
                text=CMD_XML,
                headers={"content-type": "application/xml"},
            )
        if host == "cdl.example":
            return httpx.Response(204)
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(
        make_settings(), make_credentials(), lambda _: asyncio.sleep(0), client
    )

    customer = await orchestrator.search("user@example.com")

    assert customer.forgerock.full_name == "unavailable"
    assert customer.forgerock.digital_id == "unavailable"
    assert customer.forgerock.last_login == "null"
    await client.aclose()


@pytest.mark.asyncio
async def test_forgerock_empty_name_fields_shows_null() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        if host == "forgerock.example" and request.url.path.endswith(
            "/access_token"
        ):
            form = request.content.decode()
            assert "jwt-bearer" in form
            assert "assertion=" in form
            return httpx.Response(200, json={"access_token": "fr-token"})
        if host == "cdl-auth.example":
            return httpx.Response(200, json={"access_token": "cdl-token"})
        if host == "forgerock.example":
            if request.method == "DELETE":
                return httpx.Response(204)
            if "/alpha_user/FR-1" in request.url.path:
                return httpx.Response(404)
            return httpx.Response(
                200,
                json={
                    "result": [
                        {
                            "_id": "FR-1",
                            "userName": "user@example.com",
                            "givenName": "",
                            "sn": "",
                            "frIndexedString1": "",
                            "frIndexedDate2": "2020-01-01T10:00:00Z",
                            "frIndexedDate1": None,
                        }
                    ]
                },
            )
        if host == "cmd.example":
            if request.url.path == "/MdmCustomService":
                return httpx.Response(200, text=CMD_DELETE_SUCCESS)
            return httpx.Response(
                200,
                text=CMD_XML,
                headers={"content-type": "application/xml"},
            )
        if host == "cdl.example":
            return httpx.Response(204)
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(
        make_settings(), make_credentials(), lambda _: asyncio.sleep(0), client
    )

    customer = await orchestrator.search("user@example.com")

    assert customer.forgerock.full_name == "null"
    assert customer.forgerock.digital_id == "null"
    assert customer.forgerock.last_login == "null"
    await client.aclose()


@pytest.mark.asyncio
async def test_cmd_party_without_frid_skips_cmd_deletion() -> None:
    xml_without_frid = CMD_XML.replace(
        "<ns1:identifier>"
        "\n   <ns2:identifierType>FRGRKID</ns2:identifierType>"
        "\n   <ns2:identifierValue>FR-1</ns2:identifierValue>"
        "\n  </ns1:identifier>",
        "",
    )

    async def publish(event: Any) -> None:
        return None

    client = httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, text=xml_without_frid)
        )
    )
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)

    review = await orchestrator._lookup_cmd("FR-1")

    assert review.status == "no_records"
    assert review.message == "FRID not found in CMDM"
    await client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("xml_text", "message"),
    [
        (
            CMD_XML.replace(
                "<ns1:rowidObject>203013340</ns1:rowidObject>",
                "<ns1:rowidObject>203013340</ns1:rowidObject>"
                "<ns1:rowidObject>203013341</ns1:rowidObject>",
            ),
            "exactly one rowidObject",
        ),
        (
            CMD_XML.replace(
                "</ns1:identifier>",
                "</ns1:identifier><ns1:identifier>"
                "<ns2:identifierType>FRGRKID</ns2:identifierType>"
                "<ns2:identifierValue>FR-2</ns2:identifierValue>"
                "</ns1:identifier>",
            ),
            "exactly one FRGRKID",
        ),
        (
            CMD_XML.replace(
                "<ns2:identifierValue>FR-1</ns2:identifierValue>",
                "<ns2:identifierValue>FR-OTHER</ns2:identifierValue>",
            ),
            "The FRID is not same in ForgeRock and CMDM please check",
        ),
    ],
)
async def test_invalid_cmd_identity_blocks_all_deletion(
    xml_text: str, message: str
) -> None:
    requests_made = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests_made
        requests_made += 1
        return httpx.Response(200, text=xml_text)

    async def publish(event: Any) -> None:
        return None

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    orchestrator = Orchestrator(make_settings(), make_credentials(), publish, client)
    cmd = await orchestrator._lookup_cmd("FR-1")
    customer = CustomerReview(
        forgerock=ForgeRockReview(username="user@example.com", frid="FR-1"),
        cmd=cmd,
        cdl=CdlReview(status="found", user_id="FR-1"),
        deletion_allowed=False,
        deletion_block_reason=cmd.message,
    )

    assert cmd.status == "ambiguous"
    assert cmd.message is not None and message in cmd.message
    assert cmd.frids == (["FR-1", "FR-2"] if "FRGRKID" in message else [])
    before_delete = requests_made
    with pytest.raises(WorkflowError, match=message):
        await orchestrator.delete_all(customer)
    assert requests_made == before_delete
    await client.aclose()
