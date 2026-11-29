import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum

MAX_ASN = 4_294_967_295

ASN_PATTERN = re.compile(r"^AS(\d+)$", re.IGNORECASE)


class TargetType(StrEnum):

    IPV4 = "IPv4"
    IPV6 = "IPv6"
    DOMAIN = "Domain"
    ASN = "ASN"
    INVALID = "Invalid"


class IPClassification(StrEnum):

    PUBLIC = "Public"
    PRIVATE = "Private"
    LOOPBACK = "Loopback"
    LINK_LOCAL = "Link-local"
    MULTICAST = "Multicast"
    RESERVED = "Reserved"
    UNSPECIFIED = "Unspecified"


@dataclass(frozen=True)
class ValidationResult:

    target: str
    target_type: TargetType
    is_valid: bool
    classification: IPClassification | None = None
    error: str | None = None
    asn: int | None = None


def classify_ip(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> IPClassification:

    if address.is_unspecified:
        return IPClassification.UNSPECIFIED

    if address.is_loopback:
        return IPClassification.LOOPBACK

    if address.is_link_local:
        return IPClassification.LINK_LOCAL

    if address.is_multicast:
        return IPClassification.MULTICAST

    if address.is_private:
        return IPClassification.PRIVATE

    if address.is_reserved:
        return IPClassification.RESERVED

    return IPClassification.PUBLIC


def validate_ip(target: str) -> ValidationResult:

    try:
        address = ipaddress.ip_address(target)

    except ValueError:
        return ValidationResult(
            target=target,
            target_type=TargetType.INVALID,
            is_valid=False,
            error="Invalid IP address.",
        )

    target_type = (
        TargetType.IPV4
        if address.version == 4
        else TargetType.IPV6
    )

    return ValidationResult(
        target=str(address),
        target_type=target_type,
        is_valid=True,
        classification=classify_ip(address),
    )


def validate_asn(target: str) -> ValidationResult:

    match = ASN_PATTERN.fullmatch(target)

    if not match:
        return ValidationResult(
            target=target,
            target_type=TargetType.INVALID,
            is_valid=False,
            error="Invalid ASN format. Expected AS followed by a number.",
        )

    asn = int(match.group(1))

    if not 0 <= asn <= MAX_ASN:
        return ValidationResult(
            target=target,
            target_type=TargetType.INVALID,
            is_valid=False,
            error=f"ASN must be between 0 and {MAX_ASN}.",
        )

    return ValidationResult(
        target=f"AS{asn}",
        target_type=TargetType.ASN,
        is_valid=True,
        asn=asn,
    )


def validate_domain(target: str) -> ValidationResult:

    normalized_target = target.rstrip(".")

    try:
        ascii_domain = normalized_target.encode("idna").decode("ascii")

    except UnicodeError:
        return ValidationResult(
            target=target,
            target_type=TargetType.INVALID,
            is_valid=False,
            error="Invalid internationalized domain name.",
        )

    if len(ascii_domain) > 253:
        return ValidationResult(
            target=target,
            target_type=TargetType.INVALID,
            is_valid=False,
            error="Domain name exceeds 253 characters.",
        )

    labels = ascii_domain.split(".")

    if len(labels) < 2:
        return ValidationResult(
            target=target,
            target_type=TargetType.INVALID,
            is_valid=False,
            error="Domain must contain at least two labels.",
        )

    label_pattern = re.compile(
        r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
    )

    for label in labels:
        if not label_pattern.fullmatch(label):
            return ValidationResult(
                target=target,
                target_type=TargetType.INVALID,
                is_valid=False,
                error="Invalid domain label.",
            )

    return ValidationResult(
        target=ascii_domain.lower(),
        target_type=TargetType.DOMAIN,
        is_valid=True,
    )


def validate_target(target: str) -> ValidationResult:

    target = target.strip()

    if not target:
        return ValidationResult(
            target=target,
            target_type=TargetType.INVALID,
            is_valid=False,
            error="input cannot be empty",
        )

    # check if target is valid ip. had bug here 28/11 12:30pm
    #head hurts but i did it
    ip_result = validate_ip(target)

    if ip_result.is_valid:
        return ip_result

    # reject malformed ipv4 addresses. see bug
    if re.fullmatch(r"\d+(?:\.\d+){3}", target):
        return ValidationResult(
            target=target,
            target_type=TargetType.INVALID,
            is_valid=False,
            error="invalid ipv4 address",
        )

    if target.upper().startswith("AS") and "." not in target:
        return validate_asn(target.upper())

    return validate_domain(target)