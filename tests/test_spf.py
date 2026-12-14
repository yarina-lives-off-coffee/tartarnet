import pytest

from tartarnet.dns_security.models import (
    DNSLookupInfo,
    SecurityStatus,
    SPFPolicy,
)
from tartarnet.dns_security.spf import SPFAnalyzer
from tests.helpers.dns import FakeDNSResolver


def dns_response(domain, records=(), success=True, error=None):
    return DNSLookupInfo(
        query=domain,
        record_type="TXT",
        records=tuple(records),
        success=success,
        error=error,
    )


def create_analyzer(responses=None):
    resolver = FakeDNSResolver(responses)
    analyzer = SPFAnalyzer(resolver=resolver)

    return analyzer, resolver


def test_invalid_domain():
    analyzer, resolver = create_analyzer()

    result = analyzer.analyze("invalid..domain")

    assert result.success is False
    assert result.status == SecurityStatus.INVALID
    assert "Invalid domain name" in result.errors[0]
    assert resolver.calls == []


def test_domain_is_normalized():
    analyzer, resolver = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 -all"],
        ),
    })

    result = analyzer.analyze(" EXAMPLE.COM. ")

    assert result.domain == "example.com"
    assert result.status == SecurityStatus.VALID
    assert resolver.calls == [("example.com", "TXT")]


def test_no_spf_record():
    analyzer, _ = create_analyzer()

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.status == SecurityStatus.UNKNOWN
    assert result.raw_record is None
    assert any("No SPF record found" in warning for warning in result.warnings)


def test_nxdomain_returns_unknown():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            success=False,
            error="domain does not exist",
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.UNKNOWN
    assert result.success is True


def test_dns_failure_returns_error():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            success=False,
            error="DNS query timed out",
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.success is False
    assert result.status == SecurityStatus.ERROR
    assert result.errors


def test_multiple_spf_records_are_invalid():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            [
                "v=spf1 -all",
                "v=spf1 +all",
            ],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.INVALID
    assert any("Multiple SPF records" in error for error in result.errors)


def test_non_spf_txt_records_are_ignored():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            [
                "google-site-verification=abc123",
                "some-other-record",
            ],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.UNKNOWN


def test_valid_spf_record():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 ip4:192.0.2.0/24 -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.success is True
    assert result.status == SecurityStatus.VALID
    assert result.policy == SPFPolicy.FAIL
    assert result.mechanisms == (
        "ip4:192.0.2.0/24",
        "-all",
    )
    assert result.raw_record == "v=spf1 ip4:192.0.2.0/24 -all"


@pytest.mark.parametrize(
    ("qualifier", "expected_policy"),
    [
        ("+all", SPFPolicy.PASS),
        ("-all", SPFPolicy.FAIL),
        ("~all", SPFPolicy.SOFTFAIL),
        ("?all", SPFPolicy.NEUTRAL),
    ],
)
def test_all_qualifiers(qualifier, expected_policy):
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            [f"v=spf1 {qualifier}"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.policy == expected_policy


def test_implicit_neutral_policy():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 ip4:192.0.2.1"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.policy == SPFPolicy.NEUTRAL


def test_unknown_modifier_is_ignored():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 custom=value -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert any("Unknown SPF modifier" in warning for warning in result.warnings)
    assert result.modifiers == ()


@pytest.mark.parametrize(
    "mechanism",
    [
        "all",
        "ip4:192.0.2.1",
        "ip4:192.0.2.0/24",
        "ip6:2001:db8::1",
        "ip6:2001:db8::/32",
        "a",
        "a:mail.example.com",
        "a/24",
        "a//64",
        "a:mail.example.com/24//64",
        "mx",
        "mx:mail.example.com",
        "mx/24",
        "ptr",
        "ptr:mail.example.com",
        "exists:mail.example.com",
        "include:mail.example.com",
    ],
)
def test_valid_mechanisms(mechanism):
    responses = {
        ("example.com", "TXT"): dns_response(
            "example.com",
            [f"v=spf1 {mechanism} -all"],
        ),
    }

    if mechanism == "include:mail.example.com":
        responses[("mail.example.com", "TXT")] = dns_response(
            "mail.example.com",
            ["v=spf1 -all"],
        )

    analyzer, _ = create_analyzer(responses)

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID


@pytest.mark.parametrize(
    "mechanism",
    [
        "all:example.com",
        "ip4:2001:db8::1",
        "ip4:192.0.2.1/33",
        "ip6:192.0.2.1",
        "ip6:2001:db8::/129",
        "include",
        "include:",
        "exists",
        "exists:",
        "a/33",
        "mx//129",
        "ptr:mail.example.com/24",
        "unknown:example.com",
    ],
)
def test_invalid_mechanisms(mechanism):
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            [f"v=spf1 {mechanism} -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.INVALID
    assert result.errors


def test_redirect_modifier():
    analyzer, resolver = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 redirect=_spf.example.net"],
        ),
        ("_spf.example.net", "TXT"): dns_response(
            "_spf.example.net",
            ["v=spf1 ip4:192.0.2.1 -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.redirect == "_spf.example.net"
    assert result.dns_lookup_count == 1
    assert ("_spf.example.net", "TXT") in resolver.calls


def test_redirect_is_ignored_when_all_exists():
    analyzer, resolver = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 -all redirect=_spf.example.net"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.dns_lookup_count == 0
    assert ("_spf.example.net", "TXT") not in resolver.calls


@pytest.mark.parametrize(
    "record",
    [
        "v=spf1 redirect=one.example.com redirect=two.example.com",
        "v=spf1 exp=one.example.com exp=two.example.com",
        "v=spf1 redirect=",
        "v=spf1 exp=",
    ],
)
def test_invalid_modifiers(record):
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            [record],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.INVALID
    assert result.errors


def test_exp_modifier_accepts_expansion_macros():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 -all exp=explain.example.com"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert "exp=explain.example.com" in result.modifiers


def test_exp_modifier_accepts_exp_only_macros():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 -all exp=%{c}.example.com"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID


def test_redirect_rejects_exp_only_macros():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 redirect=%{c}.example.com"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.INVALID


@pytest.mark.parametrize(
    "domain_spec",
    [
        "mail.example.com",
        "%{d}.example.com",
        "spf.%{d2}.example.com",
        "%{i}._spf.example.com",
        "%%.example.com",
        "%_.example.com",
        "%-.example.com",
    ],
)
def test_valid_domain_specs(domain_spec):
    responses = {
        ("example.com", "TXT"): dns_response(
            "example.com",
            [f"v=spf1 include:{domain_spec} -all"],
        ),
    }

    if domain_spec == "mail.example.com":
        responses[("mail.example.com", "TXT")] = dns_response(
            "mail.example.com",
            ["v=spf1 -all"],
        )

    analyzer, _ = create_analyzer(responses)

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID


@pytest.mark.parametrize(
    "domain_spec",
    [
        "%",
        "%x.example.com",
        "%{invalid}.example.com",
        "%{d0}.example.com",
        "%{c}.example.com",
        "%{r}.example.com",
        "%{t}.example.com",
    ],
)
def test_invalid_domain_specs(domain_spec):
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            [f"v=spf1 include:{domain_spec} -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.INVALID


def test_macro_based_dependency_is_not_resolved_statically():
    analyzer, resolver = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 include:%{d}.spf.example.com -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert any(
        "Macro-based SPF dependency" in warning
        for warning in result.warnings
    )
    assert len(resolver.calls) == 1


def test_include_dependency():
    analyzer, resolver = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 include:_spf.example.net -all"],
        ),
        ("_spf.example.net", "TXT"): dns_response(
            "_spf.example.net",
            ["v=spf1 ip4:192.0.2.0/24 -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.includes == ("_spf.example.net",)
    assert result.dns_lookup_count == 1
    assert ("_spf.example.net", "TXT") in resolver.calls


def test_nested_include_dependencies():
    analyzer, resolver = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 include:spf1.example.net -all"],
        ),
        ("spf1.example.net", "TXT"): dns_response(
            "spf1.example.net",
            ["v=spf1 include:spf2.example.net -all"],
        ),
        ("spf2.example.net", "TXT"): dns_response(
            "spf2.example.net",
            ["v=spf1 ip4:192.0.2.1 -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.includes == (
        "spf1.example.net",
        "spf2.example.net",
    )
    assert result.dns_lookup_count == 2
    assert len(resolver.calls) == 3


def test_missing_include_record_is_invalid():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 include:missing.example.net -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.INVALID
    assert any(
        "No SPF record found for included domain" in error
        for error in result.errors
    )


def test_dependency_cycle_generates_warning():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 include:spf.example.net -all"],
        ),
        ("spf.example.net", "TXT"): dns_response(
            "spf.example.net",
            ["v=spf1 include:example.com -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert any(
        "cycle detected" in warning.lower()
        for warning in result.warnings
    )


def test_redirect_dependency():
    analyzer, resolver = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 redirect=spf.example.net"],
        ),
        ("spf.example.net", "TXT"): dns_response(
            "spf.example.net",
            ["v=spf1 -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.redirect == "spf.example.net"
    assert result.dns_lookup_count == 1
    assert ("spf.example.net", "TXT") in resolver.calls


def test_dns_lookup_count():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            [
                "v=spf1 "
                "a "
                "mx "
                "ptr "
                "exists:mail.example.com "
                "include:spf.example.net "
                "-all"
            ],
        ),
        ("spf.example.net", "TXT"): dns_response(
            "spf.example.net",
            ["v=spf1 -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.dns_lookup_count == 5


def test_dns_lookup_limit_warning():
    mechanisms = " ".join(
        f"exists:host{i}.example.com"
        for i in range(11)
    )

    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            [f"v=spf1 {mechanisms} -all"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.dns_lookup_count == 11
    assert any(
        "exceeds the RFC 7208 limit" in warning
        for warning in result.warnings
    )


def test_mechanisms_after_all_do_not_count_as_dns_lookups():
    analyzer, _ = create_analyzer({
        ("example.com", "TXT"): dns_response(
            "example.com",
            ["v=spf1 -all include:spf.example.net"],
        ),
    })

    result = analyzer.analyze("example.com")

    assert result.status == SecurityStatus.VALID
    assert result.dns_lookup_count == 0
    assert any(
        "appears after 'all'" in warning
        for warning in result.warnings
    )