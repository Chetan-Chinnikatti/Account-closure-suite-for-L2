from __future__ import annotations

import asyncio
import json
import ssl
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import quote
from uuid import uuid4
from xml.etree import ElementTree as XmlBuilder

import httpx
import jwt
import truststore
from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException
from jwt.algorithms import RSAAlgorithm

from .credential_session import CredentialSet
from .models import (
    AppSettings,
    CdlPolicyDetails,
    CdlReview,
    CmdPolicy,
    CmdProduct,
    CmdReview,
    ConsoleEvent,
    CustomerReview,
    ForgeRockReview,
    SystemOutcome,
)

EventPublisher = Callable[[ConsoleEvent], Awaitable[None]]

CMD_SEARCH_NAMESPACE = "urn:cs-rest.informatica.mdm"
CMD_SERVICE_NAMESPACE = "http://www.example.org/mdmCustomService/"
SOAP_NAMESPACE = "http://schemas.xmlsoap.org/soap/envelope/"
CMD_POLICY_ROLE_TYPES = {"MPH", "NC", "VB", "ASSOCMBR", "ND", "JPH"}
MIXED_VIXA_WARNING = (
    "The account contains active VIXA policy along with other active "
    "policies."
)
FORGEROCK_FIELDS = ",".join(
    (
        "_id",
        "givenName",
        "sn",
        "frIndexedString1",
        "frIndexedDate2",
        "frIndexedDate1",
        "frUnindexedString1",
        "userName",
    )
)


class WorkflowError(RuntimeError):
    pass


class Orchestrator:
    """Coordinates customer search and deletion.

    ``settings`` holds only non-secret values. Credentials come from the
    in-memory credential session; each system's methods read only that
    system's credential group. Generated tokens live on this instance, which
    is created per operation and discarded by ``close()``.
    """

    def __init__(
        self,
        settings: AppSettings,
        credentials: CredentialSet,
        publisher: EventPublisher,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = settings
        self._forgerock_credentials = credentials.forgerock
        self._cmd_credentials = credentials.cmd
        self._cdl_credentials = credentials.cdl
        self.publisher = publisher
        self._owns_client = client is None
        ssl_context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.client = client or httpx.AsyncClient(
            timeout=settings.request_timeout_seconds,
            follow_redirects=False,
            verify=ssl_context,
        )
        self.private_client = client or httpx.AsyncClient(
            timeout=settings.request_timeout_seconds,
            follow_redirects=False,
            verify=ssl_context,
            trust_env=False,
        )
        self._forgerock_token: str | None = None
        self._cdl_token: str | None = None
        self._forgerock_token_lock = asyncio.Lock()
        self._cdl_token_lock = asyncio.Lock()

    async def close(self) -> None:
        self._forgerock_token = None
        self._cdl_token = None
        self._forgerock_credentials = None  # type: ignore[assignment]
        self._cmd_credentials = None  # type: ignore[assignment]
        self._cdl_credentials = None  # type: ignore[assignment]
        if self._owns_client:
            await self.client.aclose()
            await self.private_client.aclose()

    async def search(self, identifier: str) -> CustomerReview:
        forgerock_record = await self._lookup_forgerock(identifier)
        frid = self._required_string(
            forgerock_record.get("_id"),
            "Email not registered",
        )

        cmd_result, cdl_result = await asyncio.gather(
            self._lookup_cmd(frid),
            self._lookup_cdl(frid),
            return_exceptions=True,
        )

        if isinstance(cmd_result, BaseException):
            cmd_review = CmdReview(
                status="error",
                message=self._exception_message(cmd_result),
            )
        else:
            cmd_review = cmd_result
        if isinstance(cdl_result, BaseException):
            cdl_review = CdlReview(
                status="error",
                message=self._exception_message(cdl_result),
            )
        else:
            cdl_review = cdl_result
        deletion_allowed, block_reason, deletion_mode = (
            self._deletion_policy(cmd_review)
        )
        has_mixed_policies = self._has_mixed_vixa_policies(cmd_review)

        name_fields = ("givenName", "sn")
        if any(field not in forgerock_record for field in name_fields):
            full_name = "unavailable"
        else:
            given_name_str = self._optional_string(
                forgerock_record.get("givenName")
            )
            last_name_str = self._optional_string(forgerock_record.get("sn"))
            if given_name_str and last_name_str:
                full_name = " ".join(
                    (given_name_str, last_name_str)
                )
            else:
                full_name = "null"

        return CustomerReview(
            forgerock=ForgeRockReview(
                full_name=full_name,
                username=self._required_string(
                    forgerock_record.get("userName"),
                    "ForgeRock search result did not contain userName",
                ),
                frid=frid,
                digital_id=self._forgerock_display_value(
                    forgerock_record, "frIndexedString1"
                ),
                account_creation_date=self._forgerock_display_value(
                    forgerock_record, "frIndexedDate2"
                ),
                last_login=self._forgerock_display_value(
                    forgerock_record, "frIndexedDate1"
                ),
                fr_unindexed_string1=self._forgerock_display_value(
                    forgerock_record, "frUnindexedString1"
                ),
            ),
            cmd=cmd_review,
            cdl=cdl_review,
            deletion_mode=deletion_mode,
            deletion_allowed=deletion_allowed,
            deletion_block_reason=block_reason,
            requires_confirmation=has_mixed_policies,
            deletion_warning=(
                MIXED_VIXA_WARNING if has_mixed_policies else None
            ),
        )

    async def delete_all(
        self, customer: CustomerReview
    ) -> list[SystemOutcome]:
        if not customer.deletion_allowed:
            raise WorkflowError(
                customer.deletion_block_reason
                or "Deletion is blocked pending manual intervention"
            )
        if customer.deletion_mode == "cmd_cdl":
            results = await asyncio.gather(
                self._delete_cmd(customer),
                self._delete_cdl(customer),
                return_exceptions=True,
            )
            outcomes = [
                self._skipped_outcome(
                    "ForgeRock",
                    "Active policy found; ForgeRock deletion was skipped",
                )
            ]
            for name, result in zip(("CMD", "CDL"), results):
                if isinstance(result, BaseException):
                    outcomes.append(
                        SystemOutcome(
                            system=name,
                            status="failed",
                            deleted=False,
                            verified=False,
                            requires_manual_intervention=True,
                            message=self._exception_message(result),
                        )
                    )
                else:
                    outcomes.append(result)
            return outcomes
        results = await asyncio.gather(
            self._delete_forgerock(customer),
            self._delete_cmd(customer),
            self._delete_cdl(customer),
            return_exceptions=True,
        )
        names = ("ForgeRock", "CMD", "CDL")
        outcomes: list[SystemOutcome] = []
        for name, result in zip(names, results):
            if isinstance(result, BaseException):
                outcomes.append(
                    SystemOutcome(
                        system=name,
                        status="failed",
                        deleted=False,
                        verified=False,
                        requires_manual_intervention=True,
                        message=self._exception_message(result),
                    )
                )
            else:
                outcomes.append(result)
        return outcomes

    @staticmethod
    def _deletion_policy(
        cmd_review: CmdReview,
    ) -> tuple[bool, str | None, Literal["all", "cmd_cdl"]]:
        if cmd_review.status == "ambiguous":
            return False, cmd_review.message, "all"

        has_vixa, has_non_vixa = Orchestrator._classify_active_policies(
            cmd_review
        )
        # Mixed VIXA/non-VIXA accounts proceed only after user confirmation
        # and then use the full three-system workflow.
        mode = "cmd_cdl" if has_vixa and not has_non_vixa else "all"
        return True, None, mode

    @staticmethod
    def _has_mixed_vixa_policies(cmd_review: CmdReview) -> bool:
        if cmd_review.status != "found":
            return False
        has_vixa, has_non_vixa = Orchestrator._classify_active_policies(
            cmd_review
        )
        return has_vixa and has_non_vixa

    @staticmethod
    def _classify_active_policies(
        cmd_review: CmdReview,
    ) -> tuple[bool, bool]:
        active_policies = cmd_review.active_policies
        has_vixa = cmd_review.has_active_vixa or any(
            (policy.product_code or "").casefold() == "vixa"
            for policy in active_policies
        )
        has_unclassified_additional_policy = (
            has_vixa
            and len(active_policies) > 1
            and any(not policy.product_code for policy in active_policies)
        )
        has_non_vixa = (
            Orchestrator._has_explicit_active_non_vixa(cmd_review)
            or has_unclassified_additional_policy
        )
        return bool(active_policies) and has_vixa, has_non_vixa

    @staticmethod
    def _has_explicit_active_non_vixa(cmd_review: CmdReview) -> bool:
        return any(
            bool(policy.product_code)
            and policy.product_code.casefold() != "vixa"
            for policy in cmd_review.active_policies
        )

    async def _lookup_forgerock(self, identifier: str) -> dict[str, Any]:
        token = await self._forgerock_access_token()
        url = self._url(
            str(self.config.forgerock.base_url),
            self.config.forgerock.lookup_path,
            frid="",
        )
        response = await self._request(
            "GET",
            url,
            headers=self._bearer_headers(token),
            params={
                "_queryFilter": (
                    f'userName eq "{self._escape_query_value(identifier)}"'
                ),
                "_fields": FORGEROCK_FIELDS,
            },
        )
        self._require_success(response, "ForgeRock user search")
        payload = self._json_object(response, "ForgeRock user search")
        results = payload.get("result")
        if not isinstance(results, list):
            raise WorkflowError(
                "ForgeRock user search response did not contain a result array"
            )
        if len(results) != 1 or not isinstance(results[0], dict):
            if not results:
                raise WorkflowError("Email not registered")
            raise WorkflowError(
                "ForgeRock user search must return exactly one user; "
                f"received {len(results)}"
            )
        return results[0]

    async def _lookup_cmd(self, frid: str) -> CmdReview:
        search_result = await self._search_cmd_parties(frid)
        if search_result["no_records"]:
            return CmdReview(
                status="no_records",
                message="FRID not found in CMDM",
            )
        parties = search_result["parties"]
        frids = [value for party in parties for value in party["frids"] if value]
        multiple_frids = frids if len(frids) > 1 else []
        if len(parties) != 1:
            return CmdReview(
                status="ambiguous",
                frids=multiple_frids,
                message=(
                    "CMDM must return exactly one party record; received "
                    f"{len(parties)}. No deletion was executed; manual "
                    "investigation is required."
                ),
            )
        party = parties[0]
        if party["guid_count"] != 1:
            return CmdReview(
                status="ambiguous",
                frids=multiple_frids,
                message=(
                    "CMDM must return exactly one rowidObject; received "
                    f"{party['guid_count']}. No deletion was executed; "
                    "manual investigation is required."
                ),
            )
        if party["frid_count"] == 0:
            return CmdReview(
                status="no_records",
                message="FRID not found in CMDM",
            )
        if party["frid_count"] != 1:
            return CmdReview(
                status="ambiguous",
                frids=multiple_frids,
                message=(
                    "CMDM must return exactly one FRGRKID identifier; received "
                    f"{party['frid_count']}. No deletion was executed; "
                    "manual investigation is required."
                ),
            )
        if party["frid"] != frid:
            return CmdReview(
                status="ambiguous",
                message="The FRID is not same in ForgeRock and CMDM please check",
            )
        review = CmdReview(
            status="found",
            guid=party["guid"],
            full_name=party["full_name"],
            frid=party["frid"],
            active_policies=party["policies"],
            strata_policy_numbers=party["strata_policy_numbers"],
            inactive_vixa_policies=party["inactive_vixa_policies"],
            vixa_products=party["vixa_products"],
            has_active_vixa=party["has_active_vixa"],
        )
        try:
            review.beam_policy_numbers = await self._lookup_cmd_beam_policies(
                party["guid"]
            )
        except WorkflowError as exc:
            review.beam_lookup_error = str(exc)
        return review

    async def _lookup_cmd_beam_policies(self, rowid: str) -> list[str]:
        response = await self._request(
            "POST",
            str(self.config.cmd.delete_url),
            headers={
                "Content-Type": "text/xml; charset=utf-8",
                "Accept": "application/xml, text/xml",
            },
            content=self._cmd_get_party_body(rowid),
            request_payload={
                "operation": "CMDM Get Party BEAM policy lookup",
                "rowidObject": rowid,
            },
            client=self.private_client,
        )
        self._require_success(response, "CMDM Get Party")
        return self._parse_cmd_beam_policies(response.text, rowid)

    async def _search_cmd_parties(self, frid: str) -> dict[str, Any]:
        lookup_url = self._url(
            str(self.config.cmd.base_url),
            self.config.cmd.lookup_path,
            frid=frid,
        )
        response = await self._request(
            "POST",
            lookup_url,
            headers={
                "Content-Type": "application/xml",
                "Accept": "application/xml, text/xml",
                "username": self._cmd_credentials.lookup_username,
                "password": self._cmd_credentials.lookup_password,
            },
            content=self._cmd_search_body(frid),
            client=self.private_client,
        )
        self._require_success(response, "CMD party search")
        return self._parse_cmd_response(response.text)

    async def _lookup_cdl(self, frid: str) -> CdlReview:
        token = await self._cdl_access_token()
        url = self._url(
            str(self.config.cdl.base_url),
            self.config.cdl.lookup_path,
            frid=frid,
        )
        response = await self._request(
            "GET",
            url,
            headers=self._cdl_headers(token),
            client=self.private_client,
        )
        if response.status_code == 404:
            return CdlReview(
                status="no_records",
                message="FRID not found in CDL",
            )
        self._require_success(response, "CDL policy search")
        record = self._parse_cdl_record(response, frid)
        if not record["has_associations"]:
            return CdlReview(
                status="no_records",
                user_id=record["user_id"],
                message="No policy associations found in CDL",
            )
        policy_numbers: list[str] = record["policy_numbers"]
        details: dict[str, CdlPolicyDetails] = {}
        for number in dict.fromkeys(policy_numbers):
            try:
                details[number] = await self._lookup_cdl_policy_details(
                    number, token
                )
            except WorkflowError:
                # The review displays an unavailable status for this policy.
                continue
        return CdlReview(
            status="found",
            user_id=record["user_id"],
            policy_numbers=policy_numbers,
            policy_details=details,
        )

    async def _lookup_cdl_policy_details(
        self, number: str, token: str
    ) -> CdlPolicyDetails:
        response = await self._request(
            "GET",
            self._url(
                str(self.config.cdl.base_url), self.config.cdl.policy_lookup_path
            ),
            params={"policyNumber": number},
            headers=self._cdl_headers(token),
            payload_logging=False,
            client=self.private_client,
        )
        self._require_success(response, "CDL policy details lookup")
        try:
            payload = response.json()
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise WorkflowError("CDL policy details returned unreadable JSON") from exc
        if not isinstance(payload, list):
            raise WorkflowError("CDL policy details expected a JSON array")
        matches = [
            item for item in payload
            if isinstance(item, dict)
            and self._optional_string(item.get("policyNumber")) == number
        ]
        if len(matches) != 1:
            raise WorkflowError("CDL policy details did not return a unique match")
        policy = matches[0]
        status = self._required_string(
            policy.get("status"), "CDL policy details did not contain status"
        )
        for event_name in ("eventInEffectNow", "eventCurrent"):
            event = policy.get(event_name)
            result = event.get("result") if isinstance(event, dict) else None
            if not isinstance(result, dict):
                continue
            for section in result.values():
                if isinstance(section, dict):
                    product = self._optional_string(section.get("productIdentifier"))
                    if product and product.upper() == "BEAM":
                        return CdlPolicyDetails(
                            status=status, product_identifier="BEAM"
                        )
        return CdlPolicyDetails(status=status)

    async def _delete_forgerock(
        self, customer: CustomerReview
    ) -> SystemOutcome:
        token = await self._forgerock_access_token()
        url = self._url(
            str(self.config.forgerock.base_url),
            self.config.forgerock.delete_path,
            frid=customer.forgerock.frid,
        )
        response = await self._request(
            "DELETE", url, headers=self._bearer_headers(token)
        )
        if response.status_code == 404:
            return self._skipped_outcome(
                "ForgeRock",
                "FRID not found in ForgeRock; ForgeRock deletion was skipped",
                verified=True,
                delete_status=404,
            )
        if not response.is_success:
            return self._failed_outcome("ForgeRock", response)
        await self._verification_delay()
        verification = await self._request(
            "GET", url, headers=self._bearer_headers(token)
        )
        verified = verification.status_code == 404
        return SystemOutcome(
            system="ForgeRock",
            status="success" if verified else "failed",
            deleted=True,
            verified=verified,
            requires_manual_intervention=not verified,
            message=(
                "Deletion verified by HTTP 404"
                if verified
                else "Verification failed: expected HTTP 404"
            ),
            delete_status=response.status_code,
            verification_status=verification.status_code,
        )

    async def _delete_cmd(self, customer: CustomerReview) -> SystemOutcome:
        if customer.cmd.status == "no_records":
            return self._skipped_outcome(
                "CMD",
                "FRID not found in CMDM; CMDM deletion was skipped",
                verified=True,
            )
        if customer.cmd.status != "found" or not customer.cmd.guid:
            raise WorkflowError(
                customer.cmd.message
                or "CMDM deletion cannot run because a unique GUID was not found"
            )
        cmd_delete_body = self._cmd_delete_body(
            customer.forgerock.frid, customer.cmd.guid
        )
        response = await self._request(
            "POST",
            str(self.config.cmd.delete_url),
            headers={
                "Content-Type": "application/xml",
                "Accept": "application/xml, text/xml",
            },
            content=cmd_delete_body,
            auth=(
                self._cmd_credentials.delete_username,
                self._cmd_credentials.delete_password,
            ),
            request_payload={
                "operation": "CMDM FRGRKID association deletion",
                "frid": customer.forgerock.frid,
                "rowidObject": customer.cmd.guid,
            },
            client=self.private_client,
        )
        if not response.is_success:
            return self._failed_outcome("CMD", response)
        message_code = self._xml_text(response.text, "messageCode")
        if message_code != "00-SUCCESS":
            return SystemOutcome(
                system="CMD",
                status="failed",
                deleted=False,
                verified=False,
                requires_manual_intervention=True,
                message=(
                    "CMDM deletion response did not contain "
                    "messageCode 00-SUCCESS"
                ),
                delete_status=response.status_code,
            )
        await self._verification_delay()
        search_result = await self._search_cmd_parties(
            customer.forgerock.frid
        )
        verified = search_result["no_records"] or (
            bool(search_result["parties"])
            and not any(
                party["frid"] == customer.forgerock.frid
                for party in search_result["parties"]
            )
        )
        return SystemOutcome(
            system="CMD",
            status="success" if verified else "failed",
            deleted=True,
            verified=verified,
            requires_manual_intervention=not verified,
            message=(
                "Deletion verified: FRGRKID association is absent"
                if verified
                else (
                    "Verification failed: CMDM did not confirm FRGRKID "
                    "association removal"
                )
            ),
            delete_status=response.status_code,
            verification_status=200,
        )

    async def _delete_cdl(self, customer: CustomerReview) -> SystemOutcome:
        if customer.cdl.status == "no_records":
            reason = customer.cdl.message or "FRID not found in CDL"
            return self._skipped_outcome(
                "CDL",
                f"{reason}; CDL deletion was skipped",
                verified=True,
            )
        token = await self._cdl_access_token()
        url = self._url(
            str(self.config.cdl.base_url),
            self.config.cdl.delete_path,
            frid=customer.forgerock.frid,
        )
        response = await self._request(
            "DELETE",
            url,
            headers={
                **self._cdl_headers(token),
                "Content-Type": "application/json",
            },
            json_body={"deletePartyAssociation": True},
            client=self.private_client,
        )
        if response.status_code == 404:
            return self._skipped_outcome(
                "CDL",
                "FRID not found in CDL; CDL deletion was skipped",
                verified=True,
                delete_status=404,
            )
        if not response.is_success:
            return self._failed_outcome("CDL", response)
        await self._verification_delay()
        verification = await self._request(
            "GET",
            url,
            headers=self._cdl_headers(token),
            client=self.private_client,
        )
        verified = False
        if verification.is_success:
            record = self._parse_cdl_record(
                verification, customer.forgerock.frid
            )
            verified = record["policy_numbers"] == []
        return SystemOutcome(
            system="CDL",
            status="success" if verified else "failed",
            deleted=True,
            verified=verified,
            requires_manual_intervention=not verified,
            message=(
                "Deletion verified by empty CDL policies array"
                if verified
                else "Verification failed: expected an empty policies array"
            ),
            delete_status=response.status_code,
            verification_status=verification.status_code,
        )

    async def _forgerock_access_token(self) -> str:
        if self._forgerock_token:
            return self._forgerock_token
        async with self._forgerock_token_lock:
            if self._forgerock_token:
                return self._forgerock_token
            assertion = self._sign_forgerock_assertion()
            url = self._url(
                str(self.config.forgerock.base_url),
                self.config.forgerock.token_path,
                frid="",
            )
            response = await self._request(
                "POST",
                url,
                params={"realm": self.config.forgerock.realm},
                data={
                    "client_id": self.config.forgerock.client_id,
                    "grant_type": (
                        "urn:ietf:params:oauth:grant-type:jwt-bearer"
                    ),
                    "assertion": assertion,
                    "scope": self.config.forgerock.scope,
                },
                payload_logging=False,
            )
            self._require_success(response, "ForgeRock token request")
            self._forgerock_token = self._access_token_from(
                response, "ForgeRock token request"
            )
            return self._forgerock_token

    def _sign_forgerock_assertion(self) -> str:
        now = int(time.time())
        audience = self._url(
            str(self.config.forgerock.base_url),
            self.config.forgerock.token_path,
            frid="",
        )
        try:
            private_key = RSAAlgorithm.from_jwk(
                json.dumps(self._forgerock_credentials.private_jwk)
            )
            return jwt.encode(
                {
                    "iss": self._forgerock_credentials.service_account_id,
                    "sub": self._forgerock_credentials.service_account_id,
                    "aud": audience,
                    "iat": now,
                    "nbf": now,
                    "exp": now + 180,
                    "jti": str(uuid4()),
                },
                private_key,
                algorithm="RS256",
                headers={"typ": "JWT"},
            )
        except (TypeError, ValueError) as exc:
            raise WorkflowError(
                "ForgeRock private JWK could not sign an RS256 assertion"
            ) from exc

    async def _cdl_access_token(self) -> str:
        if self._cdl_token:
            return self._cdl_token
        async with self._cdl_token_lock:
            if self._cdl_token:
                return self._cdl_token
            data = {"grant_type": "client_credentials"}
            if self.config.cdl.scope:
                data["scope"] = self.config.cdl.scope
            response = await self._request(
                "POST",
                str(self.config.cdl.token_url),
                data=data,
                auth=(
                    self._cdl_credentials.client_id,
                    self._cdl_credentials.client_secret,
                ),
                payload_logging=False,
            )
            self._require_success(response, "CDL token request")
            self._cdl_token = self._access_token_from(
                response, "CDL token request"
            )
            return self._cdl_token

    async def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        content: str | bytes | None = None,
        json_body: dict[str, Any] | None = None,
        auth: tuple[str, str] | None = None,
        payload_logging: bool = True,
        request_payload: Any = None,
        client: httpx.AsyncClient | None = None,
    ) -> httpx.Response:
        started = time.perf_counter()
        try:
            response = await (client or self.client).request(
                method,
                url,
                headers=headers,
                params=params,
                data=data,
                content=content,
                json=json_body,
                auth=auth,
            )
        except httpx.HTTPError as exc:
            elapsed = (time.perf_counter() - started) * 1000
            error = str(exc) if payload_logging else "Sensitive request details hidden"
            await self.publisher(
                ConsoleEvent(
                    timestamp=datetime.now().strftime("%H:%M:%S"),
                    method=method.upper(),
                    endpoint=self._display_url(url),
                    status="ERROR",
                    latency_ms=round(elapsed, 1),
                    request_payload=request_payload,
                    payload={"error": error},
                )
            )
            raise WorkflowError(
                f"{method.upper()} request failed for "
                f"{self._display_url(url)}: {error}"
            ) from exc
        elapsed = (time.perf_counter() - started) * 1000
        await self.publisher(
            ConsoleEvent(
                timestamp=datetime.now().strftime("%H:%M:%S"),
                method=method.upper(),
                endpoint=self._display_url(str(response.request.url)),
                status=response.status_code,
                latency_ms=round(elapsed, 1),
                request_payload=request_payload,
                payload=(
                    self._safe_response_payload(response)
                    if payload_logging
                    else {"message": "Sensitive response payload hidden"}
                ),
            )
        )
        return response

    @staticmethod
    def _cmd_search_body(frid: str) -> bytes:
        namespace = CMD_SEARCH_NAMESPACE
        root = XmlBuilder.Element(
            "ns1:SearchPartyRequest", {"xmlns:ns1": namespace}
        )
        fields = (
            ("searchType", "AllParties"),
            ("rowidObject", ""),
            ("title", ""),
            ("firstName", ""),
            ("lastName", ""),
            ("dateOfBirth", ""),
            ("emailId", ""),
            ("phoneNumber", ""),
            ("houseName", ""),
            ("houseNumber", ""),
            ("street", ""),
            ("town", ""),
            ("county", ""),
            ("postCode", ""),
            ("quoteRefNumber", ""),
            ("vehicleRegNumber", ""),
            ("contractNumber", ""),
            ("forgeRockId", frid),
        )
        for name, value in fields:
            child = XmlBuilder.SubElement(root, f"ns1:{name}")
            child.text = value
        return XmlBuilder.tostring(
            root, encoding="utf-8", xml_declaration=True
        )

    def _cmd_soap_body(
        self, operation: str
    ) -> tuple[XmlBuilder.Element, XmlBuilder.Element]:
        XmlBuilder.register_namespace("soapenv", SOAP_NAMESPACE)
        XmlBuilder.register_namespace("mdm", CMD_SERVICE_NAMESPACE)
        envelope = XmlBuilder.Element(f"{{{SOAP_NAMESPACE}}}Envelope")
        header = XmlBuilder.SubElement(
            envelope, f"{{{SOAP_NAMESPACE}}}Header"
        )
        authentication = XmlBuilder.SubElement(
            header, f"{{{CMD_SERVICE_NAMESPACE}}}authentication"
        )
        XmlBuilder.SubElement(authentication, "username").text = (
            self._cmd_credentials.delete_username
        )
        XmlBuilder.SubElement(authentication, "password").text = (
            self._cmd_credentials.delete_password
        )
        body = XmlBuilder.SubElement(envelope, f"{{{SOAP_NAMESPACE}}}Body")
        request = XmlBuilder.SubElement(
            body, f"{{{CMD_SERVICE_NAMESPACE}}}{operation}"
        )
        return envelope, request

    def _cmd_get_party_body(self, rowid: str) -> bytes:
        envelope, request = self._cmd_soap_body("getPartyRequest")
        parameters = XmlBuilder.SubElement(request, "RequestParameters")
        XmlBuilder.SubElement(parameters, "rowidObject").text = rowid
        XmlBuilder.SubElement(parameters, "forgeRockId")
        XmlBuilder.SubElement(parameters, "brandFlag").text = "y"
        return XmlBuilder.tostring(
            envelope, encoding="utf-8", xml_declaration=True
        )

    def _cmd_delete_body(self, frid: str, rowid: str) -> bytes:
        envelope, request = self._cmd_soap_body("writePartyRequest")
        parameters = XmlBuilder.SubElement(request, "RequestParameters")
        XmlBuilder.SubElement(parameters, "interactionTime").text = (
            datetime.now(timezone.utc).strftime("%d%m%Y%H%M%S")
        )
        XmlBuilder.SubElement(parameters, "rowidObject").text = rowid
        XmlBuilder.SubElement(parameters, "sourceName").text = (
            self.config.cmd.source_name
        )
        party = XmlBuilder.SubElement(request, "Party")
        XmlBuilder.SubElement(party, "partyType").text = "IND"
        XmlBuilder.SubElement(party, "partyStatus").text = "ACT"
        person = XmlBuilder.SubElement(party, "Person")
        XmlBuilder.SubElement(person, "firstName")
        XmlBuilder.SubElement(person, "lastName")
        identifiers = XmlBuilder.SubElement(party, "PartyIdentifiers")
        XmlBuilder.SubElement(identifiers, "identifierType").text = "FRGRKID"
        XmlBuilder.SubElement(identifiers, "identifierValue").text = frid
        XmlBuilder.SubElement(identifiers, "deleteFlag").text = "y"
        return XmlBuilder.tostring(
            envelope, encoding="utf-8", xml_declaration=True
        )

    @classmethod
    def _parse_cmd_response(cls, xml_text: str) -> dict[str, Any]:
        root = cls._parse_xml(xml_text, "CMD party search")
        messages = [
            (element.text or "").strip()
            for element in root.iter()
            if cls._local_name(element.tag) == "message"
        ]
        no_records = any(
            message
            == "No records found for the given search criteria. Please refine search!"
            for message in messages
        )
        parties = [
            element
            for element in root.iter()
            if cls._local_name(element.tag) == "party"
        ]
        parsed: list[dict[str, Any]] = []
        for party in parties:
            identifiers = [
                element
                for element in party
                if cls._local_name(element.tag) == "identifier"
            ]
            frids = [
                cls._child_text(identifier, "identifierValue")
                for identifier in identifiers
                if cls._child_text(identifier, "identifierType") == "FRGRKID"
            ]
            active_policies: list[CmdPolicy] = []
            inactive_vixa_policies: list[CmdPolicy] = []
            strata_policy_numbers: dict[str, None] = {}
            vixa_products: list[CmdProduct] = []
            for role in party:
                if cls._local_name(role.tag) != "contractRole":
                    continue
                status = cls._child_text(role, "contractStatus")
                role_type = cls._child_text(
                    role, "contractRoleType"
                ).upper()
                contract_number = cls._child_text(role, "contractNumber")
                product_code = cls._child_text(role, "productCode")
                source_system = cls._child_text(role, "contractSourceSystem")
                if contract_number and source_system.casefold() == "strata":
                    strata_policy_numbers[contract_number] = None
                is_vixa = product_code.casefold() == "vixa"
                if is_vixa:
                    vixa_products.append(
                        CmdProduct(
                            product_code=product_code,
                            contract_status=status,
                        )
                    )
                if role_type not in CMD_POLICY_ROLE_TYPES or not contract_number:
                    continue
                policy = CmdPolicy(
                    contract_number=contract_number,
                    contract_role_type=role_type,
                    contract_status=status,
                    product_code=product_code or None,
                    contract_source_system=source_system or None,
                )
                if cls._is_active_status(status):
                    active_policies.append(policy)
                elif is_vixa:
                    inactive_vixa_policies.append(policy)
            first_name = cls._child_text(party, "firstName")
            last_name = cls._child_text(party, "lastName")
            guid_values = [
                (element.text or "").strip()
                for element in party.iter()
                if cls._local_name(element.tag) == "rowidObject"
                and (element.text or "").strip()
            ]
            parsed.append(
                {
                    "guid": guid_values[0] if len(guid_values) == 1 else None,
                    "guid_count": len(guid_values),
                    "frid": frids[0] if len(frids) == 1 else None,
                    "frids": frids,
                    "frid_count": len(frids),
                    "full_name": " ".join(
                        value for value in (first_name, last_name) if value
                    )
                    or None,
                    "policies": active_policies,
                    "strata_policy_numbers": list(strata_policy_numbers),
                    "inactive_vixa_policies": inactive_vixa_policies,
                    "vixa_products": vixa_products,
                    "has_active_vixa": any(
                        cls._is_active_status(product.contract_status)
                        for product in vixa_products
                    ),
                }
            )
        return {
            "no_records": no_records,
            "parties": parsed,
        }

    @classmethod
    def _parse_cmd_beam_policies(
        cls, xml_text: str, expected_rowid: str
    ) -> list[str]:
        root = cls._parse_xml(xml_text, "CMDM Get Party")
        if any(cls._local_name(node.tag) == "Fault" for node in root.iter()):
            raise WorkflowError("CMDM Get Party returned a SOAP fault")
        responses = root.findall("./{*}Body/{*}getPartyResponse")
        if len(responses) != 1:
            raise WorkflowError(
                "CMDM Get Party did not return exactly one getPartyResponse"
            )
        response = responses[0]
        parameters = response.findall("./{*}ResponseParameters")
        if (
            len(parameters) != 1
            or cls._child_text(parameters[0], "messageCode") != "00-SUCCESS"
        ):
            raise WorkflowError(
                "CMDM Get Party did not return messageCode 00-SUCCESS"
            )
        if cls._child_text(parameters[0], "rowidObject") != expected_rowid:
            raise WorkflowError(
                "CMDM Get Party response rowidObject did not match GUID"
            )
        parties = response.findall("./{*}Party")
        if len(parties) != 1:
            raise WorkflowError(
                "CMDM Get Party did not return exactly one Party"
            )
        policy_numbers: list[str] = []
        for contract in parties[0].findall(
            "./{*}PartyContractRole/{*}Contract"
        ):
            brands = contract.findall("./{*}BrandUsage/{*}brandCode")
            if not any((brand.text or "").strip() == "BEAM" for brand in brands):
                continue
            number = cls._child_text(contract, "contractNumber")
            if not number:
                raise WorkflowError(
                    "CMDM Get Party BEAM contract did not contain contractNumber"
                )
            policy_numbers.append(number)
        return policy_numbers

    @classmethod
    def _parse_cdl_record(
        cls, response: httpx.Response, expected_frid: str
    ) -> dict[str, Any]:
        payload = cls._json_object(response, "CDL policy search")
        user_id = cls._required_string(
            payload.get("userId"),
            "CDL policy response did not contain userId",
        )
        if user_id != expected_frid:
            raise WorkflowError("CDL policy response userId did not match FRID")
        policies = payload.get("policies")
        if not isinstance(policies, list):
            raise WorkflowError(
                "CDL policy response did not contain a policies array"
            )
        policy_numbers: list[str] = []
        for policy in policies:
            if not isinstance(policy, dict):
                raise WorkflowError("CDL policies must be JSON objects")
            policy_number = cls._optional_string(policy.get("policyNumber"))
            if policy_number:
                policy_numbers.append(policy_number)
        return {
            "user_id": user_id,
            "policy_numbers": policy_numbers,
            "has_associations": bool(policies),
        }

    @classmethod
    def _xml_text(cls, xml_text: str, element_name: str) -> str | None:
        root = cls._parse_xml(xml_text, "CMDM deletion")
        values = [
            (element.text or "").strip()
            for element in root.iter()
            if cls._local_name(element.tag) == element_name
            and (element.text or "").strip()
        ]
        return values[0] if len(values) == 1 else None

    @staticmethod
    def _access_token_from(
        response: httpx.Response, operation: str
    ) -> str:
        payload = Orchestrator._json_object(response, operation)
        return Orchestrator._required_string(
            payload.get("access_token"),
            f"{operation} response did not contain access_token",
        )

    @staticmethod
    def _parse_xml(xml_text: str, operation: str) -> Any:
        try:
            return ElementTree.fromstring(xml_text)
        except (ElementTree.ParseError, DefusedXmlException) as exc:
            raise WorkflowError(f"{operation} returned invalid XML") from exc

    @staticmethod
    def _safe_response_payload(response: httpx.Response) -> Any:
        content_type = response.headers.get("content-type", "").lower()
        if "json" in content_type:
            try:
                return response.json()
            except json.JSONDecodeError:
                pass
        text = response.text
        return text[:10_000] if text else None

    @staticmethod
    def _json_object(
        response: httpx.Response, operation: str
    ) -> dict[str, Any]:
        try:
            payload = response.json()
        except json.JSONDecodeError as exc:
            raise WorkflowError(f"{operation} returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise WorkflowError(f"{operation} expected a JSON object")
        return payload

    @staticmethod
    def _require_success(
        response: httpx.Response, operation: str
    ) -> None:
        if not response.is_success:
            raise WorkflowError(
                f"{operation} failed with HTTP {response.status_code}"
            )

    @staticmethod
    def _forgerock_name(record: dict[str, Any]) -> str | None:
        first = Orchestrator._optional_string(record.get("givenName"))
        last = Orchestrator._optional_string(record.get("sn"))
        return " ".join(value for value in (first, last) if value) or None

    @staticmethod
    def _required_string(value: Any, message: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise WorkflowError(message)
        return value.strip()

    @staticmethod
    def _optional_string(value: Any) -> str | None:
        return value.strip() if isinstance(value, str) and value.strip() else None

    @staticmethod
    def _forgerock_display_value(
        record: dict[str, Any], field: str
    ) -> str:
        if field not in record:
            return "unavailable"
        return Orchestrator._optional_string(record[field]) or "null"

    @staticmethod
    def _is_active_status(value: str) -> bool:
        normalized = value.strip().casefold()
        return normalized == "active" or normalized.endswith("-active")

    @staticmethod
    def _child_text(element: Any, child_name: str) -> str:
        for child in element:
            if Orchestrator._local_name(child.tag) == child_name:
                return (child.text or "").strip()
        return ""

    @staticmethod
    def _local_name(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    @staticmethod
    def _url(base_url: str, path: str, **values: str) -> str:
        normalized_base = base_url.rstrip("/")
        encoded = {
            key: quote(str(value), safe="") for key, value in values.items()
        }
        try:
            rendered_path = path.format_map(encoded)
        except KeyError as exc:
            raise WorkflowError(
                f"Unknown path placeholder: {exc.args[0]}"
            ) from exc
        return f"{normalized_base}/{rendered_path.lstrip('/')}"

    @staticmethod
    def _display_url(url: str) -> str:
        return url.split("?", 1)[0]

    @staticmethod
    def _escape_query_value(value: str) -> str:
        return value.replace("\\", "\\\\").replace('"', '\\"')

    @staticmethod
    def _bearer_headers(token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    def _cdl_headers(self, token: str) -> dict[str, str]:
        return {
            **self._bearer_headers(token),
            self.config.cdl.tenant_header_name: (
                self._cdl_credentials.tenant_id
            ),
        }

    async def _verification_delay(self) -> None:
        if self.config.verify_delay_seconds:
            await asyncio.sleep(self.config.verify_delay_seconds)

    @staticmethod
    def _failed_outcome(
        system: str, response: httpx.Response
    ) -> SystemOutcome:
        return SystemOutcome(
            system=system,
            status="failed",
            deleted=False,
            verified=False,
            requires_manual_intervention=True,
            message=f"Deletion failed with HTTP {response.status_code}",
            delete_status=response.status_code,
        )

    @staticmethod
    def _skipped_outcome(
        system: str,
        message: str,
        *,
        verified: bool = False,
        delete_status: int | None = None,
    ) -> SystemOutcome:
        return SystemOutcome(
            system=system,
            status="skipped",
            deleted=False,
            verified=verified,
            requires_manual_intervention=False,
            message=message,
            delete_status=delete_status,
        )

    @staticmethod
    def _exception_message(exception: BaseException) -> str:
        if isinstance(exception, (WorkflowError, ValueError)):
            return str(exception)
        return f"{type(exception).__name__}: operation failed"
