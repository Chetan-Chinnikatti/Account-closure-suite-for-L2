from __future__ import annotations

from typing import Any, Literal

from pydantic import (
    BaseModel,
    Field,
    HttpUrl,
    field_validator,
)

DEFAULT_COMMENT_TEMPLATE = (
    'Hi,\n\nAs requested, online account on "XXXXEMAILXXXX" has been '
    "closed now. Please advise the customer to re-register."
)


class ForgeRockConfig(BaseModel):
    base_url: HttpUrl
    token_path: str = Field(default="/am/oauth2/access_token", min_length=1)
    lookup_path: str = Field(
        default="/openidm/managed/alpha_user/", min_length=1
    )
    delete_path: str = Field(
        default="/openidm/managed/alpha_user/{frid}", min_length=1
    )
    realm: str = "/"
    service_account_id: str = Field(min_length=1, repr=False)
    private_jwk: dict[str, Any] = Field(repr=False)
    client_id: str = Field(default="service-account", min_length=1)
    scope: str = Field(default="fr:am:* fr:idm:*", min_length=1)

    @field_validator("private_jwk")
    @classmethod
    def require_private_rsa_jwk(
        cls, value: dict[str, Any]
    ) -> dict[str, Any]:
        required = {"kty", "n", "e", "d", "p", "q", "dp", "dq", "qi"}
        missing = sorted(required.difference(value))
        if missing:
            raise ValueError(
                "Private JWK is missing: " + ", ".join(missing)
            )
        if value.get("kty") != "RSA":
            raise ValueError("ForgeRock private JWK must use RSA")
        return value


class CmdConfig(BaseModel):
    base_url: HttpUrl
    lookup_path: str = Field(min_length=1)
    delete_url: HttpUrl
    lookup_username: str = Field(min_length=1, repr=False)
    lookup_password: str = Field(min_length=1, repr=False)
    delete_username: str = Field(min_length=1, repr=False)
    delete_password: str = Field(min_length=1, repr=False)
    source_name: str = Field(default="PEGA", min_length=1)


class CdlConfig(BaseModel):
    base_url: HttpUrl
    lookup_path: str = Field(default="/api/v1/users/{frid}", min_length=1)
    policy_lookup_path: str = Field(default="/api/v1/policies", min_length=1)
    delete_path: str = Field(default="/api/v1/users/{frid}", min_length=1)
    token_url: HttpUrl
    client_id: str = Field(min_length=1, repr=False)
    client_secret: str = Field(min_length=1, repr=False)
    scope: str = ""
    tenant_header_name: str = Field(default="x-cdl-tenant-id", min_length=1)
    tenant_id: str = Field(min_length=1, repr=False)


class AppConfig(BaseModel):
    forgerock: ForgeRockConfig
    cmd: CmdConfig
    cdl: CdlConfig
    request_timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)
    verify_delay_seconds: float = Field(default=0.5, ge=0.0, le=10.0)
    comment_template: str = Field(
        default=DEFAULT_COMMENT_TEMPLATE,
        min_length=1,
    )

    @field_validator("comment_template")
    @classmethod
    def require_email_placeholder(cls, value: str) -> str:
        if "XXXXEMAILXXXX" not in value:
            raise ValueError(
                "Comment template must contain XXXXEMAILXXXX"
            )
        return value


class ForgeRockSettings(BaseModel):
    """ForgeRock values that are not secret and may be saved to disk."""

    base_url: HttpUrl
    token_path: str = Field(default="/am/oauth2/access_token", min_length=1)
    lookup_path: str = Field(
        default="/openidm/managed/alpha_user/", min_length=1
    )
    delete_path: str = Field(
        default="/openidm/managed/alpha_user/{frid}", min_length=1
    )
    realm: str = "/"
    client_id: str = Field(default="service-account", min_length=1)
    scope: str = Field(default="fr:am:* fr:idm:*", min_length=1)


class CmdSettings(BaseModel):
    """CMDM values that are not secret and may be saved to disk."""

    base_url: HttpUrl
    lookup_path: str = Field(min_length=1)
    delete_url: HttpUrl
    source_name: str = Field(default="PEGA", min_length=1)


class CdlSettings(BaseModel):
    """CDL values that are not secret and may be saved to disk."""

    base_url: HttpUrl
    lookup_path: str = Field(default="/api/v1/users/{frid}", min_length=1)
    policy_lookup_path: str = Field(default="/api/v1/policies", min_length=1)
    delete_path: str = Field(default="/api/v1/users/{frid}", min_length=1)
    token_url: HttpUrl
    scope: str = ""
    tenant_header_name: str = Field(default="x-cdl-tenant-id", min_length=1)


class AppSettings(BaseModel):
    """Persisted settings. Secret fields are deliberately absent.

    Building this from an ``AppConfig`` drops every credential because
    undeclared fields are ignored.
    """

    forgerock: ForgeRockSettings
    cmd: CmdSettings
    cdl: CdlSettings
    request_timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)
    verify_delay_seconds: float = Field(default=0.5, ge=0.0, le=10.0)
    comment_template: str = Field(
        default=DEFAULT_COMMENT_TEMPLATE,
        min_length=1,
    )

    @field_validator("comment_template")
    @classmethod
    def require_email_placeholder(cls, value: str) -> str:
        if "XXXXEMAILXXXX" not in value:
            raise ValueError(
                "Comment template must contain XXXXEMAILXXXX"
            )
        return value

    @classmethod
    def from_config(cls, config: AppConfig) -> AppSettings:
        return cls.model_validate(config.model_dump(mode="json"))


class SearchRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=320)

    @field_validator("identifier")
    @classmethod
    def normalize_identifier(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Customer email or login ID is required")
        return normalized


class ForgeRockReview(BaseModel):
    full_name: str | None = None
    username: str
    frid: str
    digital_id: str | None = None
    account_creation_date: str | None = None
    last_login: str | None = None
    fr_unindexed_string1: str | None = None


class CmdPolicy(BaseModel):
    contract_number: str
    contract_role_type: Literal["MPH", "NC", "VB", "ASSOCMBR", "ND", "JPH"]
    contract_status: str
    product_code: str | None = None
    contract_source_system: str | None = None


class CmdProduct(BaseModel):
    product_code: str
    contract_status: str


class CmdReview(BaseModel):
    status: Literal["found", "no_records", "error", "ambiguous"]
    guid: str | None = None
    full_name: str | None = None
    frid: str | None = None
    frids: list[str] = Field(default_factory=list)
    active_policies: list[CmdPolicy] = Field(default_factory=list)
    strata_policy_numbers: list[str] = Field(default_factory=list)
    beam_policy_numbers: list[str] = Field(default_factory=list)
    beam_lookup_error: str | None = None
    inactive_vixa_policies: list[CmdPolicy] = Field(default_factory=list)
    vixa_products: list[CmdProduct] = Field(default_factory=list)
    has_active_vixa: bool = False
    message: str | None = None


class CdlPolicyDetails(BaseModel):
    status: str
    product_identifier: Literal["BEAM"] | None = None


class CdlReview(BaseModel):
    status: Literal["found", "no_records", "error"]
    user_id: str | None = None
    policy_numbers: list[str] = Field(default_factory=list)
    policy_details: dict[str, CdlPolicyDetails] = Field(default_factory=dict)
    message: str | None = None


class CustomerReview(BaseModel):
    forgerock: ForgeRockReview
    cmd: CmdReview
    cdl: CdlReview
    deletion_mode: Literal["all", "cmd_cdl"] = "all"
    deletion_allowed: bool = True
    deletion_block_reason: str | None = None
    requires_confirmation: bool = False
    deletion_warning: str | None = None


class SearchResponse(BaseModel):
    session_id: str
    customer: CustomerReview


class DeleteRequest(BaseModel):
    session_id: str = Field(min_length=1)
    confirmed: bool = False


class SystemOutcome(BaseModel):
    system: str
    status: Literal["success", "failed", "skipped"]
    deleted: bool
    verified: bool
    requires_manual_intervention: bool
    message: str
    delete_status: int | None = None
    verification_status: int | None = None


class DeleteResponse(BaseModel):
    session_id: str
    completed_at: str
    outcomes: list[SystemOutcome]
    completion_comment: str | None = None


class ConsoleEvent(BaseModel):
    timestamp: str
    method: str
    endpoint: str
    status: int | str
    latency_ms: float
    request_payload: Any = None
    payload: Any = None


class ErrorResponse(BaseModel):
    detail: str
