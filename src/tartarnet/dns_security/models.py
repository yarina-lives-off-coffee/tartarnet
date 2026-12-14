from dataclasses import dataclass
from enum import StrEnum


class SecurityStatus(StrEnum):
    SECURE = "Secure"
    VALID = "Valid"
    INSECURE = "Insecure"
    INVALID = "Invalid"
    ERROR = "Error"
    UNKNOWN = "Unknown"


class SPFPolicy(StrEnum):
    NONE = "none"
    NEUTRAL = "neutral"
    SOFTFAIL = "softfail"
    FAIL = "fail"
    PASS = "pass"


class SPFEvaluationStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"


class DMARCPolicy(StrEnum):
    NONE = "none"
    QUARANTINE = "quarantine"
    REJECT = "reject"


class DMARCReportType(StrEnum):
    AGGREGATE = "rua"
    FORENSIC = "ruf"


class DMARCAlignmentMode(StrEnum):
    RELAXED = "r"
    STRICT = "s"


class DMARCAlignmentMechanism(StrEnum):
    SPF = "spf"
    DKIM = "dkim"


class DMARCDisposition(StrEnum):
    NONE = "none"
    QUARANTINE = "quarantine"
    REJECT = "reject"


class DMARCAction(StrEnum):
    ACCEPT = "accept"
    MONITOR = "monitor"
    QUARANTINE = "quarantine"
    REJECT = "reject"


@dataclass(frozen=True)
class DNSLookupInfo:
    query: str
    record_type: str
    records: tuple[str, ...] = ()
    success: bool = False
    response_time_ms: float = 0.0
    error: str | None = None


@dataclass(frozen=True)
class SPFResult:
    domain: str
    success: bool
    status: SecurityStatus
    policy: SPFPolicy | None = None
    mechanisms: tuple[str, ...] = ()
    modifiers: tuple[str, ...] = ()
    dns_lookup_count: int = 0
    includes: tuple[str, ...] = ()
    redirect: str | None = None
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    raw_record: str | None = None


@dataclass(frozen=True)
class SPFEvaluationResult:
    domain: str
    ip_address: str
    sender: str
    helo: str
    success: bool
    result: SPFEvaluationStatus
    matched_mechanism: str | None = None
    qualifier: str | None = None
    explanation: str | None = None
    dns_lookup_count: int = 0
    response_time_ms: float = 0.0
    trace: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class DMARCResult:
    domain: str
    success: bool
    status: SecurityStatus
    policy: DMARCPolicy | None = None
    subdomain_policy: DMARCPolicy | None = None
    percentage: int | None = None
    alignment_spf: str | None = None
    alignment_dkim: str | None = None
    aggregate_reports: tuple[str, ...] = ()
    forensic_reports: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    raw_record: str | None = None


@dataclass(frozen=True)
class DMARCReportDestination:
    """Validation details for a single RUA or RUF destination."""

    report_type: DMARCReportType
    raw_uri: str
    scheme: str | None = None
    address: str | None = None
    domain: str | None = None
    is_valid: bool = False
    is_external: bool | None = None
    dns_valid: bool | None = None
    mx_records: tuple[str, ...] = ()
    external_authorized: bool | None = None
    authorization_record: str | None = None
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class DMARCReportValidationResult:
    """Validation results for all reporting destinations in a DMARC record."""

    domain: str
    success: bool
    rua: tuple[DMARCReportDestination, ...] = ()
    ruf: tuple[DMARCReportDestination, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class DMARCAlignmentResult:
    """Alignment result for one SPF or DKIM authentication identity."""

    mechanism: DMARCAlignmentMechanism
    header_from_domain: str
    authenticated_domain: str
    alignment_mode: DMARCAlignmentMode
    aligned: bool
    organizational_domain: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class DMARCMessageAuthentication:
    """Authentication data extracted from an individual email message."""

    header_from_domain: str
    spf_pass: bool
    spf_domain: str | None = None
    dkim_pass_domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class DMARCPolicyEvaluationResult:
    """DMARC outcome and recommended handling for an individual message."""

    domain: str
    header_from_domain: str
    success: bool
    dmarc_pass: bool
    policy: DMARCPolicy | None = None
    applied_policy: DMARCPolicy | None = None
    disposition: DMARCDisposition = DMARCDisposition.NONE
    action: DMARCAction = DMARCAction.MONITOR
    policy_applied: bool = False
    percentage: int = 100
    spf_alignment: DMARCAlignmentResult | None = None
    dkim_alignment: tuple[DMARCAlignmentResult, ...] = ()
    explanation: str | None = None
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class DKIMResult:
    domain: str
    selector: str
    success: bool
    status: SecurityStatus
    key_type: str | None = None
    public_key: str | None = None
    key_length: int | None = None
    service_types: tuple[str, ...] = ()
    flags: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    raw_record: str | None = None


@dataclass(frozen=True)
class DNSSECResult:
    domain: str
    success: bool
    status: SecurityStatus
    dnskey_records: tuple[str, ...] = ()
    ds_records: tuple[str, ...] = ()
    rrsig_records: tuple[str, ...] = ()
    chain_valid: bool | None = None
    signature_valid: bool | None = None
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class DNSSecurityReport:
    domain: str
    spf: SPFResult | None = None
    spf_evaluation: SPFEvaluationResult | None = None
    dmarc: DMARCResult | None = None
    dmarc_reports: DMARCReportValidationResult | None = None
    dmarc_policy_evaluation: DMARCPolicyEvaluationResult | None = None
    dkim: tuple[DKIMResult, ...] = ()
    dnssec: DNSSECResult | None = None
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()