import ipaddress

import pytest

from tartarnet.dns_security.models import (
    DNSLookupInfo,
    SPFEvaluationStatus,
)
from tartarnet.dns_security.spf_evaluator import SPFEvaluator
from tests.helpers.dns import FakeDNSResolver


def dns_response(
    domain,
    record_type,
    records=(),
    success=True,
    error=None,
):
    return DNSLookupInfo(
        query=domain,
        record_type=record_type,
        records=tuple(records),
        success=success,
        error=error,
    )


def create_evaluator(responses=None):
    resolver = FakeDNSResolver(responses)
    evaluator = SPFEvaluator(resolver=resolver)

    return evaluator, resolver


def spf_response(domain, record):
    return dns_response(
        domain,
        "TXT",
        [record],
    )


def evaluate(
    evaluator,
    ip_address="192.0.2.10",
    sender="user@example.com",
    helo="mail.example.com",
):
    return evaluator.evaluate(
        ip_address=ip_address,
        sender=sender,
        helo=helo,
    )


def test_invalid_ip_returns_permerror():
    evaluator, resolver = create_evaluator()

    result = evaluate(
        evaluator,
        ip_address="not-an-ip",
    )

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert result.success is False
    assert "Invalid IP address" in result.errors[0]
    assert resolver.calls == []


@pytest.mark.parametrize(
    "sender",
    [
        "invalid-sender",
        "@example.com",
        "user@",
        "user@invalid..domain",
    ],
)
def test_invalid_sender_returns_permerror(sender):
    evaluator, resolver = create_evaluator()

    result = evaluate(
        evaluator,
        sender=sender,
    )

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert result.success is False
    assert resolver.calls == []


def test_invalid_helo_with_null_sender_returns_permerror():
    evaluator, resolver = create_evaluator()

    result = evaluate(
        evaluator,
        sender="",
        helo="invalid..domain",
    )

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert "Invalid HELO domain" in result.errors[0]
    assert resolver.calls == []


def test_null_sender_uses_helo_domain():
    evaluator, resolver = create_evaluator({
        ("mail.example.com", "TXT"): spf_response(
            "mail.example.com",
            "v=spf1 -all",
        ),
    })

    result = evaluate(
        evaluator,
        sender="",
        helo="MAIL.EXAMPLE.COM.",
    )

    assert result.domain == "mail.example.com"
    assert result.sender == "postmaster@mail.example.com"
    assert result.result == SPFEvaluationStatus.FAIL
    assert ("mail.example.com", "TXT") in resolver.calls


def test_domain_and_sender_are_normalized():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 -all",
        ),
    })

    result = evaluate(
        evaluator,
        sender=" USER@EXAMPLE.COM ",
        helo=" MAIL.EXAMPLE.COM. ",
    )

    assert result.domain == "example.com"
    assert result.sender == "user@example.com"
    assert result.helo == "mail.example.com"


def test_no_spf_record_returns_none():
    evaluator, _ = create_evaluator()

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.NONE
    assert result.success is True
    assert result.matched_mechanism is None


def test_nxdomain_returns_none():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): dns_response(
            "example.com",
            "TXT",
            success=False,
            error="domain does not exist",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.NONE
    assert result.success is True


def test_dns_timeout_returns_temperror():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): dns_response(
            "example.com",
            "TXT",
            success=False,
            error="DNS query timed out",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.TEMPERROR
    assert result.success is False
    assert result.errors


def test_multiple_spf_records_return_permerror():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): dns_response(
            "example.com",
            "TXT",
            [
                "v=spf1 -all",
                "v=spf1 +all",
            ],
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert result.success is False


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ("v=spf1 +all", SPFEvaluationStatus.PASS),
        ("v=spf1 -all", SPFEvaluationStatus.FAIL),
        ("v=spf1 ~all", SPFEvaluationStatus.SOFTFAIL),
        ("v=spf1 ?all", SPFEvaluationStatus.NEUTRAL),
    ],
)
def test_all_qualifiers(record, expected):
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            record,
        ),
    })

    result = evaluate(evaluator)

    assert result.result == expected
    assert result.success is True
    assert result.matched_mechanism is not None


def test_implicit_neutral_result():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 ip4:198.51.100.0/24",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.NEUTRAL
    assert result.matched_mechanism is None


def test_ip4_mechanism_matches_client():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 ip4:192.0.2.0/24 -all",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PASS
    assert result.matched_mechanism == "+ip4:192.0.2.0/24"


def test_ip4_mechanism_does_not_match_client():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 ip4:198.51.100.0/24 -all",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.FAIL
    assert result.matched_mechanism == "-all"


def test_ip6_mechanism_matches_client():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 ip6:2001:db8::/32 -all",
        ),
    })

    result = evaluate(
        evaluator,
        ip_address="2001:db8::10",
    )

    assert result.result == SPFEvaluationStatus.PASS
    assert result.matched_mechanism == "+ip6:2001:db8::/32"


@pytest.mark.parametrize(
    "record",
    [
        "v=spf1 ip4:2001:db8::1 -all",
        "v=spf1 ip6:192.0.2.1 -all",
        "v=spf1 ip4:192.0.2.1/33 -all",
        "v=spf1 ip6:2001:db8::/129 -all",
        "v=spf1 unknown:example.com -all",
        "v=spf1 all:example.com",
    ],
)
def test_invalid_mechanism_syntax_returns_permerror(record):
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            record,
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert result.success is False


def test_invalid_mechanism_after_all_still_returns_permerror():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 -all ip4:invalid",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PERMERROR


def test_a_mechanism_matches_client():
    evaluator, resolver = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 a -all",
        ),
        ("example.com", "A"): dns_response(
            "example.com",
            "A",
            ["192.0.2.10"],
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PASS
    assert result.matched_mechanism == "+a"
    assert ("example.com", "A") in resolver.calls


def test_a_mechanism_does_not_match_client():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 a -all",
        ),
        ("example.com", "A"): dns_response(
            "example.com",
            "A",
            ["198.51.100.10"],
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.FAIL
    assert result.matched_mechanism == "-all"


def test_mx_mechanism_matches_client():
    evaluator, resolver = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 mx -all",
        ),
        ("example.com", "MX"): dns_response(
            "example.com",
            "MX",
            ["10 mail.example.com."],
        ),
        ("mail.example.com", "A"): dns_response(
            "mail.example.com",
            "A",
            ["192.0.2.10"],
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PASS
    assert result.matched_mechanism == "+mx"
    assert ("example.com", "MX") in resolver.calls
    assert ("mail.example.com", "A") in resolver.calls


def test_include_matches_when_included_policy_passes():
    evaluator, resolver = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 include:spf.example.net -all",
        ),
        ("spf.example.net", "TXT"): spf_response(
            "spf.example.net",
            "v=spf1 ip4:192.0.2.0/24 -all",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PASS
    assert result.matched_mechanism == "+include:spf.example.net"
    assert result.dns_lookup_count == 1
    assert ("spf.example.net", "TXT") in resolver.calls


def test_include_does_not_match_when_included_policy_fails():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 include:spf.example.net -all",
        ),
        ("spf.example.net", "TXT"): spf_response(
            "spf.example.net",
            "v=spf1 -all",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.FAIL
    assert result.matched_mechanism == "-all"


def test_missing_include_record_returns_permerror():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 include:missing.example.net -all",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert any(
        "No SPF record found for included domain" in error
        for error in result.errors
    )


def test_redirect_evaluates_target_policy():
    evaluator, resolver = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 redirect=spf.example.net",
        ),
        ("spf.example.net", "TXT"): spf_response(
            "spf.example.net",
            "v=spf1 -all",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.FAIL
    assert result.dns_lookup_count == 1
    assert ("spf.example.net", "TXT") in resolver.calls


def test_redirect_is_ignored_when_all_exists():
    evaluator, resolver = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 -all redirect=spf.example.net",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.FAIL
    assert result.dns_lookup_count == 0
    assert ("spf.example.net", "TXT") not in resolver.calls


def test_dependency_cycle_returns_permerror():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 include:spf.example.net -all",
        ),
        ("spf.example.net", "TXT"): spf_response(
            "spf.example.net",
            "v=spf1 include:example.com -all",
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert any(
        "cycle detected" in error.lower()
        for error in result.errors
    )


def test_dns_lookup_limit_returns_permerror():
    mechanisms = " ".join(
        f"a:host{i}.example.net"
        for i in range(11)
    )

    responses = {
        ("example.com", "TXT"): spf_response(
            "example.com",
            f"v=spf1 {mechanisms} -all",
        ),
    }

    for index in range(11):
        domain = f"host{index}.example.net"
        responses[(domain, "A")] = dns_response(
            domain,
            "A",
            ["198.51.100.10"],
        )

    evaluator, _ = create_evaluator(responses)

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert any(
        "DNS lookup limit exceeded" in error
        for error in result.errors
    )


def test_void_lookup_limit_returns_permerror():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            (
                "v=spf1 "
                "a:one.example.net "
                "a:two.example.net "
                "a:three.example.net "
                "-all"
            ),
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PERMERROR
    assert any(
        "void lookup limit exceeded" in error
        for error in result.errors
    )


def test_exists_mechanism_uses_a_record():
    evaluator, resolver = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 exists:check.example.net -all",
        ),
        ("check.example.net", "A"): dns_response(
            "check.example.net",
            "A",
            ["192.0.2.100"],
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PASS
    assert result.matched_mechanism == "+exists:check.example.net"
    assert ("check.example.net", "A") in resolver.calls


def test_macro_domain_expansion():
    evaluator, resolver = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 exists:%{d}.spf.example.net -all",
        ),
        ("example.com.spf.example.net", "A"): dns_response(
            "example.com.spf.example.net",
            "A",
            ["192.0.2.100"],
        ),
    })

    result = evaluate(evaluator)

    assert result.result == SPFEvaluationStatus.PASS
    assert (
        "example.com.spf.example.net",
        "A",
    ) in resolver.calls


def test_macro_ip_expansion_for_ipv4():
    evaluator = SPFEvaluator()

    address = evaluator._macro_ip(
        ipaddress.ip_address("192.0.2.10")
    )

    assert address == "192.0.2.10"


def test_macro_ip_expansion_for_ipv6():
    evaluator = SPFEvaluator()

    address = evaluator._macro_ip(
        ipaddress.ip_address("2001:db8::1")
    )

    assert address == ".".join(
        reversed("20010db8000000000000000000000001")
    )


def test_result_contains_trace_and_timing():
    evaluator, _ = create_evaluator({
        ("example.com", "TXT"): spf_response(
            "example.com",
            "v=spf1 -all",
        ),
    })

    result = evaluate(evaluator)

    assert result.trace
    assert result.response_time_ms >= 0
    assert result.explanation
    assert result.qualifier == "-"
