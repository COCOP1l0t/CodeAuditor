"""Pydantic request schemas and validators for the CodeAuditor Web API."""

from __future__ import annotations

import re
from datetime import date
from typing import Literal
from urllib.parse import urlsplit

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..config import SandboxRuntime

_REPOSITORY_NAME_PATTERN = r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$"
_LOCAL_DIRECTORY_TOKEN_PATTERN = r"^[A-Za-z0-9_-]{20,128}$"
_VULN_ID_PATTERN = r"^[A-Za-z][A-Za-z0-9_-]{0,63}$"
_DEDUPE_KEY_PATTERN = r"^sha256:[0-9a-f]{64}$"
DisclosureStatus = Literal[
    "unreviewed",
    "reported",
    "confirmed",
    "rejected",
    "duplicated",
    "triage",
    "bug",
    "slop",
]
RunStatus = Literal["running", "done", "failed", "cancelled", "imported", "superseded"]
RunKind = Literal["audit", "maintenance"]


class StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

class AuditStartRequest(StrictRequest):
    repository: str | None = Field(
        default=None, min_length=1, max_length=512, pattern=_REPOSITORY_NAME_PATTERN
    )
    git_url: str | None = Field(default=None, min_length=1, max_length=2048)
    local_directory: str | None = Field(
        default=None,
        min_length=20,
        max_length=128,
        pattern=_LOCAL_DIRECTORY_TOKEN_PATTERN,
    )
    wiki: str | None = Field(
        default=None, min_length=1, max_length=512, pattern=_REPOSITORY_NAME_PATTERN
    )
    max_parallel: int = Field(default=1, ge=1, le=16)
    full_analysis: bool = False

    @field_validator("repository", "wiki")
    @classmethod
    def validate_repository_segments(cls, value: str | None) -> str | None:
        if value is not None and any(
            segment in {".", ".."} for segment in value.split("/")
        ):
            raise ValueError("selection cannot contain dot path segments")
        return value

class ReproductionStartRequest(StrictRequest):
    project: str | None = Field(
        default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$"
    )
    dedupe_key: str | None = Field(
        default=None, min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN
    )
    run_id: int | None = Field(default=None, ge=1, le=9_223_372_036_854_775_807)
    vuln_id: str | None = Field(
        default=None, min_length=1, max_length=64, pattern=_VULN_ID_PATTERN
    )

    @model_validator(mode="after")
    def validate_identity(self) -> ReproductionStartRequest:
        disclosure = bool(self.project and self.dedupe_key)
        legacy = bool(self.run_id is not None and self.vuln_id)
        has_disclosure_fields = self.project is not None or self.dedupe_key is not None
        has_legacy_fields = self.run_id is not None or self.vuln_id is not None
        if not (
            (disclosure and not has_legacy_fields)
            or (legacy and not has_disclosure_fields)
        ):
            raise ValueError(
                "select exactly one Disclosure identity or one legacy History identity"
            )
        return self

class AgentSettingsRequest(StrictRequest):
    backend: Literal["claude", "codex"]
    mode: Literal["local", "custom"]
    base_url: str = Field(default="", max_length=2048)
    model: str = Field(default="", max_length=256)
    api_key: str | None = Field(default=None, max_length=8192)
    clear_api_key: bool = False
    sandbox_mode: (
        Literal["docker-networked", "docker-isolated", "local-worktree"] | None
    ) = None
    sandbox_runtime: SandboxRuntime | None = None

class OutboxDecisionRequest(StrictRequest):
    decision: Literal["approved", "rejected"]
    reviewer: str = Field(min_length=1, max_length=120, pattern=r".*\S.*")
    note: str = Field(default="", max_length=1000)

def _validate_http_url(value: str) -> str:
    if not value:
        return value
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL must use http or https")
    return value

class ImportRequest(StrictRequest):
    output_dir: str = Field(min_length=1, max_length=4096)

class HistoryDisclosureLinkRequest(StrictRequest):
    run_id: int = Field(gt=0)
    vuln_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z][A-Za-z0-9_-]*$")

class DisclosureIdentityRequest(StrictRequest):
    project: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    dedupe_key: str = Field(min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN)

class DisclosurePurgeRequest(StrictRequest):
    entries: list[DisclosureIdentityRequest] = Field(min_length=1, max_length=4096)

class DisclosureStatusRequest(DisclosureIdentityRequest):
    status: DisclosureStatus

class DisclosureUpdateRequest(DisclosureIdentityRequest):
    title: str = Field(default="", max_length=512)
    location: str = Field(default="", max_length=4096)
    cwe: str = Field(default="", max_length=512)
    vulnerability_class: str = Field(default="", max_length=1024)
    trigger: str = Field(default="", max_length=8192)
    summary: str = Field(default="", max_length=16384)
    repo_url: str = Field(default="", max_length=2048)
    audited_commit: str = Field(default="", max_length=256)
    audit_finished_date: str = Field(
        default="", max_length=10, pattern=r"^(?:|[0-9]{4}-[0-9]{2}-[0-9]{2})$"
    )
    model_backend: str = Field(default="", max_length=256)
    cve_ids: list[str] | None = Field(default=None, max_length=32)

    @field_validator("repo_url")
    @classmethod
    def validate_repo_url(cls, value: str) -> str:
        return _validate_http_url(value)

    @field_validator("audit_finished_date")
    @classmethod
    def validate_audit_date(cls, value: str) -> str:
        if value:
            date.fromisoformat(value)
        return value

    @field_validator("cve_ids", mode="before")
    @classmethod
    def normalize_cve_ids(cls, values: object) -> object:
        if values is None or not isinstance(values, list):
            return values
        normalized = [
            value.strip().upper() if isinstance(value, str) else value
            for value in values
        ]
        if any(
            not isinstance(value, str)
            or re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", value) is None
            for value in normalized
        ):
            raise ValueError("invalid CVE ID")
        return list(dict.fromkeys(normalized))

class CveReferenceRequest(StrictRequest):
    label: str = Field(min_length=1, max_length=256)
    url: str = Field(min_length=1, max_length=2048)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _validate_http_url(value)

class CveImportRequest(StrictRequest):
    cve_id: str = Field(
        min_length=13, max_length=32, pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$"
    )
    dedupe_keys: list[str] = Field(min_length=1, max_length=32)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    severity: Literal["", "low", "medium", "high", "critical"] = ""
    cve_url: str = Field(default="", max_length=2048)
    project_url: str = Field(default="", max_length=2048)
    reference_label: str = Field(default="", max_length=256)
    reference_url: str = Field(default="", max_length=2048)
    references: list[CveReferenceRequest] = Field(default_factory=list, max_length=32)

    @field_validator("cve_id", mode="before")
    @classmethod
    def normalize_cve_id(cls, value: object) -> object:
        return value.strip().upper() if isinstance(value, str) else value

    @field_validator("dedupe_keys")
    @classmethod
    def validate_dedupe_keys(cls, values: list[str]) -> list[str]:
        if any(re.fullmatch(_DEDUPE_KEY_PATTERN, value) is None for value in values):
            raise ValueError("invalid vulnerability identity")
        return values

    @field_validator("cve_url", "project_url", "reference_url")
    @classmethod
    def validate_http_url(cls, value: str) -> str:
        return _validate_http_url(value)

def _cve_references(request: CveImportRequest) -> list[dict[str, str]]:
    """Normalize the current multi-reference form and legacy single reference."""
    has_legacy_reference = bool(request.reference_label or request.reference_url)
    if request.references and has_legacy_reference:
        raise HTTPException(
            status_code=400,
            detail="Use either references or the legacy reference fields, not both.",
        )
    if bool(request.reference_label) != bool(request.reference_url):
        raise HTTPException(
            status_code=400,
            detail="Reference label and URL must be provided together.",
        )
    if request.references:
        return [reference.model_dump() for reference in request.references]
    return (
        [{"label": request.reference_label, "url": request.reference_url}]
        if request.reference_url
        else []
    )
