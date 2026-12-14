import pytest

from tartarnet.dns_security.dmarc import DMARCAnalyzer
from tartarnet.dns_security.models import (
    DMARCPolicy,
    DNSLookupInfo,
    SecurityStatus,
)
from tests.helpers.dns import FakeDNSResolver


def dns_response(
    domain,
    records=(),
    success=True,
    error=None,
):
    return DNSLookupInfo(
        query=domain,
        record_type="TXT",
        records=tuple(records),
        success=success,
        error=error,
    )


def create_analyzer(records=None):
    domain = "_dmarc.example.com"

    resolver = FakeDNSResolver({
        (domain, "TXT"): dns_response(
            domain,
            records or (),
        ),
    })

    return DMARCAnalyzer(resolver=resolver), resolver


def test_valid_reject_policy():
    analyzer, resolver = create_analyzer([
        "v=DMARC1; p=reject",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.status == SecurityStatus.VALID
    assert result.policy == DMARCPolicy.REJECT
    assert result.percentage == 100
    assert result.alignment_spf == "r"
    assert result.alignment_dkim == "r"
    assert result.raw_record == "v=DMARC1; p=reject"
    assert resolver.calls == [("_dmarc.example.com", "TXT")]


def test_valid_quarantine_policy():
    analyzer, _ = create_analyzer([
        "v=DMARC1; p=quarantine",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.status == SecurityStatus.VALID
    assert result.policy == DMARCPolicy.QUARANTINE


def test_none_policy_is_reported_as_insecure():
    analyzer, _ = create_analyzer([
        "v=DMARC1; p=none",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.status == SecurityStatus.INSECURE
    assert result.policy == DMARCPolicy.NONE


def test_domain_is_normalized():
    analyzer, resolver = create_analyzer([
        "v=DMARC1; p=reject",
    ])

    result = analyzer.analyze(" EXAMPLE.COM. ")

    assert result.domain == "example.com"
    assert result.success is True
    assert resolver.calls == [("_dmarc.example.com", "TXT")]


def test_missing_dmarc_record_returns_unknown():
    analyzer, _ = create_analyzer()

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.status == SecurityStatus.UNKNOWN
    assert result.policy is None
    assert "No DMARC record found" in result.warnings


def test_non_dmarc_txt_records_are_ignored():
    analyzer, _ = create_analyzer([
        "google-site-verification=example",
        "v=spf1 -all",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.status == SecurityStatus.UNKNOWN


def test_multiple_dmarc_records_return_invalid():
    analyzer, _ = create_analyzer([
        "v=DMARC1; p=reject",
        "v=DMARC1; p=quarantine",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is False
    assert result.status == SecurityStatus.INVALID
    assert "Multiple DMARC records found" in result.errors


def test_dns_failure_returns_error():
    domain = "_dmarc.example.com"

    resolver = FakeDNSResolver({
        (domain, "TXT"): dns_response(
            domain,
            success=False,
            error="DNS query timed out",
        ),
    })

    analyzer = DMARCAnalyzer(resolver=resolver)

    result = analyzer.analyze("example.com")

    assert result.success is False
    assert result.status == SecurityStatus.ERROR
    assert "DNS query timed out" in result.errors


@pytest.mark.parametrize(
    "domain",
    [
        "",
        "invalid",
        "example..com",
        "-example.com",
        "example-.com",
        "example.com..",
    ],
)
def test_invalid_domain_returns_invalid(domain):
    analyzer, resolver = create_analyzer()

    result = analyzer.analyze(domain)

    assert result.success is False
    assert result.status == SecurityStatus.INVALID
    assert "Invalid or empty domain" in result.errors
    assert resolver.calls == []


@pytest.mark.parametrize(
    "record",
    [
        "p=reject; v=DMARC1",
        "v=DMARC1",
        "v=DMARC2; p=reject",
        "v=DMARC1; p=invalid",
        "v=DMARC1; p=reject; p=quarantine",
        "v=DMARC1; p=reject; sp=invalid",
        "v=DMARC1; p=reject; pct=101",
        "v=DMARC1; p=reject; pct=-1",
        "v=DMARC1; p=reject; pct=abc",
        "v=DMARC1; p=reject; adkim=strict",
        "v=DMARC1; p=reject; aspf=strict",
        "v=DMARC1; p=reject; malformed",
    ],
)
def test_invalid_dmarc_records(record):
    analyzer, _ = create_analyzer([record])

    result = analyzer.analyze("example.com")

    assert result.success is False
    assert result.status == SecurityStatus.INVALID
    assert result.errors


def test_subdomain_policy():
    analyzer, _ = create_analyzer([
        "v=DMARC1; p=reject; sp=quarantine",
    ])

    result = analyzer.analyze("example.com")

    assert result.policy == DMARCPolicy.REJECT
    assert result.subdomain_policy == DMARCPolicy.QUARANTINE


def test_percentage_is_parsed():
    analyzer, _ = create_analyzer([
        "v=DMARC1; p=quarantine; pct=25",
    ])

    result = analyzer.analyze("example.com")

    assert result.percentage == 25


@pytest.mark.parametrize(
    ("alignment", "expected"),
    [
        ("r", "r"),
        ("s", "s"),
    ],
)
def test_alignment_modes(alignment, expected):
    analyzer, _ = create_analyzer([
        (
            "v=DMARC1; p=reject; "
            f"adkim={alignment}; aspf={alignment}"
        ),
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.alignment_dkim == expected
    assert result.alignment_spf == expected


def test_report_uris_are_extracted():
    analyzer, _ = create_analyzer([
        (
            "v=DMARC1; p=reject; "
            "rua=mailto:dmarc@example.com,mailto:reports@example.net; "
            "ruf=mailto:forensic@example.com"
        ),
    ])

    result = analyzer.analyze("example.com")

    assert result.aggregate_reports == (
        "mailto:dmarc@example.com",
        "mailto:reports@example.net",
    )
    assert result.forensic_reports == (
        "mailto:forensic@example.com",
    )


def test_unknown_tags_generate_warning():
    analyzer, _ = create_analyzer([
        "v=DMARC1; p=reject; custom=value",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.status == SecurityStatus.VALID
    assert any(
        "Unknown DMARC tag ignored: custom" in warning
        for warning in result.warnings
    )


def test_empty_report_uris_are_ignored():
    analyzer, _ = create_analyzer([
        "v=DMARC1; p=reject; rua=; ruf=",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.aggregate_reports == ()
    assert result.forensic_reports == ()


def test_tag_names_are_case_insensitive():
    analyzer, _ = create_analyzer([
        "V=DMARC1; P=REJECT",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.policy == DMARCPolicy.REJECT


def test_whitespace_around_tags_is_accepted():
    analyzer, _ = create_analyzer([
        " v=DMARC1 ; p = reject ; pct = 50 ",
    ])

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.policy == DMARCPolicy.REJECT
    assert result.percentage == 50