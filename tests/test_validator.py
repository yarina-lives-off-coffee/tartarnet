import pytest

from tartarnet.core.validator import (
    IPClassification,
    TargetType,
    validate_target,
)


@pytest.mark.parametrize(
    ("target", "expected_type", "expected_classification"),
    [
        ("8.8.8.8", TargetType.IPV4, IPClassification.PUBLIC),
        ("192.168.1.1", TargetType.IPV4, IPClassification.PRIVATE),
        ("127.0.0.1", TargetType.IPV4, IPClassification.LOOPBACK),
        ("169.254.1.1", TargetType.IPV4, IPClassification.LINK_LOCAL),
        ("224.0.0.1", TargetType.IPV4, IPClassification.MULTICAST),
        ("::1", TargetType.IPV6, IPClassification.LOOPBACK),
        ("2001:4860:4860::8888", TargetType.IPV6, IPClassification.PUBLIC),
    ],
)
def test_valid_ip_addresses(
    target,
    expected_type,
    expected_classification,
):
    result = validate_target(target)

    assert result.is_valid is True
    assert result.target_type == expected_type
    assert result.classification == expected_classification


@pytest.mark.parametrize(
    "target",
    [
        "google.com",
        "example.org",
        "subdomain.example.com",
        "xn--bcher-kva.de",
    ],
)
def test_valid_domains(target):
    result = validate_target(target)

    assert result.is_valid is True
    assert result.target_type == TargetType.DOMAIN


@pytest.mark.parametrize(
    "target",
    [
        "",
        " ",
        "invalid",
        "999.999.999.999",
        "example..com",
        "-example.com",
        "example.com-",
    ],
)
def test_invalid_targets(target):
    result = validate_target(target)

    assert result.is_valid is False
    assert result.target_type == TargetType.INVALID
    assert result.error is not None



@pytest.mark.parametrize(
    "target, expected_type",
    [
        ("0.0.0.0", "IPv4"),
        ("255.255.255.255", "IPv4"),
        ("::", "IPv6"),
        ("2001:db8::1", "IPv6"),
        ("fe80::1", "IPv6"),
    ],
)
def test_ip_boundary_addresses(target, expected_type):
    result = validate_target(target)

    assert result.is_valid is True
    assert result.target_type.value == expected_type


def test_unspecified_ipv4_classification():
    result = validate_target("0.0.0.0")

    assert result.is_valid is True
    assert result.classification == IPClassification.UNSPECIFIED



def test_domain_with_maximum_label_length():
    target = f"{'a' * 63}.com"

    result = validate_target(target)

    assert result.is_valid is True


def test_domain_with_excessive_label_length():
    target = f"{'a' * 64}.com"

    result = validate_target(target)

    assert result.is_valid is False


def test_domain_with_maximum_total_length():
    target = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])

    result = validate_target(target)

    assert len(target) == 253
    assert result.is_valid is True


def test_domain_exceeding_maximum_total_length():
    target = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62])

    result = validate_target(target)

    assert len(target) == 254
    assert result.is_valid is False



def test_target_with_surrounding_whitespace():
    result = validate_target("  google.com  ")

    assert result.is_valid is True
    assert result.target == "google.com"


def test_domain_with_trailing_dot():
    result = validate_target("example.com.")

    assert result.is_valid is True


def test_internationalized_domain():
    result = validate_target("bücher.de")

    assert result.is_valid is True