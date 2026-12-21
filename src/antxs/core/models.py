"""Pydantic data models for ANTXS."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class Severity(StrEnum):
    """Normalized finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
        }
        return order[self]


class Confidence(StrEnum):
    """Normalized finding confidence levels."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class VerificationStatus(StrEnum):
    """Human/engine review status for a finding."""

    SUSPECTED = "suspected"
    POTENTIAL = "potential"
    NOT_VERIFIED = "not_verified"
    CONFIRMED = "confirmed"
    INFORMATIONAL = "informational"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    REMEDIATED = "remediated"


class ScanProfile(StrEnum):
    """Assessment intensity profiles."""

    QUICK = "quick"
    STANDARD = "standard"
    ADVANCED = "advanced"
    DEEP = "deep"


class ScanStatus(StrEnum):
    """Lifecycle status of a scan."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class TargetType(StrEnum):
    """Supported assessment target types."""

    DOMAIN = "domain"
    URL = "url"
    IP = "ip"
    CIDR = "cidr"
    API_SCHEMA = "api_schema"
    LOCAL_PATH = "local_path"


class ToolCategory(StrEnum):
    """Logical security domain for each tool or built-in engine."""

    BUILTIN = "builtin"
    RECON = "recon"
    WEB = "web"
    API = "api"
    NETWORK = "network"
    CODE = "code"
    DEPENDENCIES = "dependencies"
    SECRETS = "secrets"
    CLOUD = "cloud"
    SYSTEM = "system"
    EXTENDED = "extended"


class ToolStatus(StrEnum):
    """Runtime detection status of an external tool."""

    AVAILABLE = "available"
    BUILTIN = "builtin"
    MISSING = "missing"
    RESTRICTED = "restricted"
    WRONG_BINARY = "wrong_binary"
    EXCLUDED_POLICY = "excluded_policy"
    EXTENDED_STUB = "extended_stub"


class EnvironmentInfo(BaseModel):
    """Detected Kali Linux / Python runtime environment details."""

    model_config = ConfigDict(extra="forbid")

    os_name: str
    os_version: str
    os_codename: str
    is_kali: bool
    kernel: str
    architecture: str
    python_version: str
    python_executable: str
    in_virtualenv: bool
    sqlite_version: str
    package_managers: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class ScopeDefinition(BaseModel):
    """Explicit target scope definition and authorization record."""

    model_config = ConfigDict(extra="forbid")

    allowed_domains: list[str] = Field(default_factory=list)
    allowed_ips: list[str] = Field(default_factory=list)
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_urls: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    excluded_hosts: list[str] = Field(default_factory=list)
    allow_internal: bool = False
    authorization_granted: bool = False
    authorization_reference: str | None = None
    notes: str | None = None


class ResolvedTarget(BaseModel):
    """Validated target returned by ScopeManager."""

    model_config = ConfigDict(extra="forbid")

    raw_input: str
    normalized: str
    target_type: TargetType
    host: str | None = None
    port: int | None = None
    scheme: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    is_internal: bool = False
    in_scope: bool = True
    warnings: list[str] = Field(default_factory=list)


class ToolInfo(BaseModel):
    """Metadata and live detection status for a security tool or engine."""

    model_config = ConfigDict(extra="forbid")

    name: str
    display_name: str
    category: ToolCategory
    binary: str | None = None
    binary_path: str | None = None
    subcommand: str | None = None
    package_manager: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    version: str | None = None
    version_status: str = "unavailable"  # "verified", "placeholder", "unavailable", "timeout", "restricted", "missing", "builtin"
    version_source: str | None = None  # "binary", "builtin", "none"
    version_verified: bool = False
    raw_version_output: str | None = None
    status: ToolStatus
    supported_targets: list[TargetType] = Field(default_factory=list)
    supported_profiles: list[ScanProfile] = Field(default_factory=list)
    description: str
    output_format: str | None = None
    official_source: str | None = None
    license_name: str | None = None
    requires_root: bool = False
    is_builtin: bool = False
    status_reason: str | None = None
    install_hint: str | None = None


class Finding(BaseModel):
    """Unified normalized security finding."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    fingerprint: str
    scan_id: str | None = None
    title: str
    category: str = "general"
    context: str | None = None
    detection_method: str = "heuristic"
    affected_asset: str
    location: str
    discovery_tool: str
    discovery_tools: list[str] = Field(default_factory=list)
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    evidence: str = ""
    description: str
    impact: str
    remediation: str
    cve_ids: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_source: str | None = None
    epss_score: float | None = None
    kev_listed: bool = False
    owasp_top10: list[str] = Field(default_factory=list)
    owasp_asvs: list[str] = Field(default_factory=list)
    owasp_api: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    detected_at: datetime = Field(default_factory=utc_now)
    verification_status: VerificationStatus = VerificationStatus.SUSPECTED
    risk_score: float = 0.0
    correlation_group_id: str | None = None
    correlation_note: str | None = None
    review_note: str | None = None
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class ToolExecutionResult(BaseModel):
    """Result returned by a single tool adapter or built-in engine."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    tool_version: str | None = None
    success: bool
    skipped: bool = False
    duration_seconds: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    error_message: str | None = None
    warnings: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanConfig(BaseModel):
    """Validated parameters for executing an assessment."""

    model_config = ConfigDict(extra="forbid")

    target: str
    profile: ScanProfile = ScanProfile.QUICK
    scope: ScopeDefinition = Field(default_factory=ScopeDefinition)
    enabled_tools: list[str] | None = None
    timeout_seconds: int = Field(default=120, ge=5, le=3600)
    per_tool_timeout: int = Field(default=60, ge=5, le=1800)
    rate_limit_rps: float = Field(default=2.0, gt=0.0, le=20.0)
    max_crawl_depth: int = Field(default=2, ge=1, le=5)
    allow_internal: bool = False
    offline: bool = False
    authorize_deep: bool = False
    authorization_reference: str | None = None
    report_formats: list[str] = Field(default_factory=lambda: ["html", "json"])
    generate_reports: bool = True


class ScanRecord(BaseModel):
    """Persisted record of a completed, partial, failed, or cancelled scan."""

    model_config = ConfigDict(extra="forbid")

    scan_id: str
    target: str
    normalized_target: str
    target_type: TargetType
    profile: ScanProfile
    status: ScanStatus
    started_at: datetime
    finished_at: datetime | None = None
    duration_seconds: float = 0.0
    antxs_version: str
    scope_summary: dict[str, Any] = Field(default_factory=dict)
    authorization_recorded: bool = False
    authorization_reference: str | None = None
    tools_executed: list[dict[str, Any]] = Field(default_factory=list)
    tools_skipped: list[dict[str, Any]] = Field(default_factory=list)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    category_counts: dict[str, int] = Field(default_factory=dict)
    correlation_groups: list[dict[str, Any]] = Field(default_factory=list)
    total_findings: int = 0
    limitations: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    report_paths: dict[str, str] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)


class UpdateItemStatus(BaseModel):
    """Status entry for update checking (read-only, official sources only)."""

    model_config = ConfigDict(extra="forbid")

    component: str
    executable_name: str | None = None
    subcommand: str | None = None
    package_manager: str | None = None
    package_name: str | None = None
    category: str  # "application", "tool", "templates", "intelligence", "os_package"
    check_mode: str = (
        "local_inventory"  # "local_inventory", "online_check_not_performed", "online_check"
    )
    current_version: str | None = None
    package_version: str | None = None
    version_status: str = "unavailable"  # "verified", "placeholder", "unavailable", "timeout", "restricted", "missing", "present_unversioned"
    version_verified: bool = False
    latest_version: str | None = None
    latest_version_checked: bool = False
    status: str  # "local_only_not_checked", "version_unavailable", "version_placeholder", "version_timeout", "restricted", "wrong_binary", "missing", "templates_missing", "unmapped_package", "manual_required"
    official_source: str | None = None
    recommended_command: str | None = None
    checksum_verified: bool | None = None
    notes: str | None = None


class UpdateHistoryEntry(BaseModel):
    """Persisted record of an update check or approved local database update."""

    model_config = ConfigDict(extra="forbid")

    entry_id: str
    timestamp: datetime = Field(default_factory=utc_now)
    action: str
    component: str
    from_version: str | None = None
    to_version: str | None = None
    status: str
    details: str | None = None
