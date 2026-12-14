from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field
from typing import NoReturn, Protocol
from urllib.parse import quote

import dns.reversename

from tartarnet.config import config
from tartarnet.dns.resolver import DNSResolver
from tartarnet.dns_security.models import (
    DNSLookupInfo,
    SPFEvaluationResult,
    SPFEvaluationStatus,
)

SPF_VERSION = "v=spf1"

MAX_DNS_LOOKUPS = 10
MAX_VOID_LOOKUPS = 2
MAX_MX_RECORDS = 10
MAX_PTR_RECORDS = 10
MAX_RECURSION_DEPTH = 10

DOMAIN_LABEL_PATTERN = re.compile(
    r"^[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$"
)

MECHANISM_PATTERN = re.compile(
    r"^(?P<qualifier>[+\-~?]?)"
    r"(?P<name>all|include|a|mx|ptr|ip4|ip6|exists)"
    r"(?P<argument>.*)$",
    re.IGNORECASE,
)

MACRO_PATTERN = re.compile(
    r"%\{([slodipvh])(\d*)(r?)([.\-+,/_=]*)}",
    re.IGNORECASE,
)

EXP_MACRO_PATTERN = re.compile(
    r"%\{([slodipvhcrt])(\d*)(r?)([.\-+,/_=]*)}",
    re.IGNORECASE,
)


class SPFResolver(Protocol):
    def resolve(
        self,
        domain: str,
        record_type: str,
    ) -> DNSLookupInfo:
        ...


class _SPFEvaluationError(Exception):
    def __init__(
        self,
        status: SPFEvaluationStatus,
        message: str,
    ) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class _EvaluationState:
    ip_address: ipaddress.IPv4Address | ipaddress.IPv6Address
    sender: str
    helo: str
    receiver: str | None = None

    dns_lookup_count: int = 0
    void_lookup_count: int = 0

    trace: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    visited: set[str] = field(default_factory=set)
    matched_mechanism: str | None = None


@dataclass(frozen=True)
class _ParsedMechanism:
    qualifier: str
    name: str
    argument: str


@dataclass(frozen=True)
class _ParsedRecord:
    mechanisms: tuple[_ParsedMechanism, ...]
    modifiers: dict[str, str]


class SPFEvaluator:
    def __init__(
        self,
        resolver: SPFResolver | None = None,
        timeout: float = 3.0,
    ) -> None:
        if timeout <= 0:
            raise ValueError("DNS timeout must be greater than zero")

        self.resolver = resolver or DNSResolver(config.dns)
        self.timeout = timeout

    def evaluate(
        self,
        ip_address: str,
        sender: str,
        helo: str,
        receiver: str | None = None,
    ) -> SPFEvaluationResult:
        start_time = time.perf_counter()

        try:
            client_ip = ipaddress.ip_address(ip_address)
        except ValueError:
            return self._failure(
                domain="",
                ip_address=ip_address,
                sender=sender,
                helo=helo,
                status=SPFEvaluationStatus.PERMERROR,
                error=f"Invalid IP address: {ip_address}",
                start_time=start_time,
            )

        normalized_helo = helo.strip().lower().rstrip(".")

        normalized_sender = sender.strip().lower()

        if normalized_sender:
            if "@" not in normalized_sender:
                return self._failure(
                    domain="",
                    ip_address=str(client_ip),
                    sender=sender,
                    helo=normalized_helo,
                    status=SPFEvaluationStatus.PERMERROR,
                    error="Invalid sender address",
                    start_time=start_time,
                )

            local_part, sender_domain = normalized_sender.rsplit("@", 1)

            if (
                not local_part
                or not self._valid_domain(sender_domain)
            ):
                return self._failure(
                    domain="",
                    ip_address=str(client_ip),
                    sender=sender,
                    helo=normalized_helo,
                    status=SPFEvaluationStatus.PERMERROR,
                    error="Invalid sender address",
                    start_time=start_time,
                )

        else:
            if not self._valid_domain(normalized_helo):
                return self._failure(
                    domain="",
                    ip_address=str(client_ip),
                    sender=sender,
                    helo=normalized_helo,
                    status=SPFEvaluationStatus.PERMERROR,
                    error="Invalid HELO domain",
                    start_time=start_time,
                )

            # RFC 7208: null reverse-path uses postmaster@HELO.
            normalized_sender = f"postmaster@{normalized_helo}"
            sender_domain = normalized_helo

        state = _EvaluationState(
            ip_address=client_ip,
            sender=normalized_sender,
            helo=normalized_helo,
            receiver=receiver.strip().lower().rstrip(".")
            if receiver
            else None,
        )

        try:
            result = self._check_host(
                sender_domain,
                state,
                depth=0,
            )

        except _SPFEvaluationError as exc:
            result = exc.status
            state.errors.append(str(exc))

        return SPFEvaluationResult(
            domain=sender_domain,
            ip_address=str(client_ip),
            sender=normalized_sender,
            helo=normalized_helo,
            success=result not in {
                SPFEvaluationStatus.TEMPERROR,
                SPFEvaluationStatus.PERMERROR,
            },
            result=result,
            matched_mechanism=state.matched_mechanism,
            qualifier=self._qualifier_for_result(result),
            explanation=self._explanation(result),
            dns_lookup_count=state.dns_lookup_count,
            response_time_ms=self._elapsed_ms(start_time),
            trace=tuple(state.trace),
            warnings=tuple(state.warnings),
            errors=tuple(state.errors),
        )

    def _check_host(
        self,
        domain: str,
        state: _EvaluationState,
        depth: int,
    ) -> SPFEvaluationStatus:
        domain = domain.lower().rstrip(".")

        if depth > MAX_RECURSION_DEPTH:
            raise _SPFEvaluationError(
                SPFEvaluationStatus.PERMERROR,
                "SPF recursion depth exceeded",
            )

        if domain in state.visited:
            raise _SPFEvaluationError(
                SPFEvaluationStatus.PERMERROR,
                f"SPF dependency cycle detected at {domain}",
            )

        state.visited.add(domain)

        try:
            record = self._get_spf_record(domain, state)

            if record is None:
                if depth == 0:
                    state.trace.append(
                        f"No SPF record found for {domain}"
                    )
                    return SPFEvaluationStatus.NONE

                raise _SPFEvaluationError(
                    SPFEvaluationStatus.PERMERROR,
                    f"No SPF record found for included domain {domain}",
                )

            parsed = self._parse_record(record)

            # Syntax validation happens before mechanism evaluation.
            # An invalid mechanism after "all" is still a PERMERROR.
            for mechanism in parsed.mechanisms:
                self._validate_mechanism_syntax(mechanism)

            redirect = parsed.modifiers.get("redirect")

            has_all = any(
                mechanism.name == "all"
                for mechanism in parsed.mechanisms
            )

            for mechanism in parsed.mechanisms:
                matched = self._evaluate_mechanism(
                    mechanism,
                    domain,
                    state,
                    depth,
                )

                if matched:
                    state.matched_mechanism = (
                        f"{mechanism.qualifier}{mechanism.name}"
                        f"{mechanism.argument}"
                    )

                    state.trace.append(
                        f"{domain}: {state.matched_mechanism}"
                    )

                    return self._qualifier_result(
                        mechanism.qualifier
                    )

            if redirect and not has_all:
                redirect_domain = self._expand_domain_spec(
                    redirect,
                    domain,
                    state,
                )

                self._validate_expanded_domain(redirect_domain)

                state.dns_lookup_count += 1
                self._check_dns_limit(state)

                state.trace.append(
                    f"{domain}: redirect={redirect_domain}"
                )

                return self._check_host(
                    redirect_domain,
                    state,
                    depth + 1,
                )

            state.trace.append(
                f"{domain}: implicit neutral"
            )

            return SPFEvaluationStatus.NEUTRAL

        finally:
            state.visited.remove(domain)

    def _parse_record(
        self,
        record: str,
    ) -> _ParsedRecord:
        tokens = record.split()

        if not tokens or tokens[0].lower() != SPF_VERSION:
            raise _SPFEvaluationError(
                SPFEvaluationStatus.PERMERROR,
                "Invalid SPF version",
            )

        mechanisms: list[_ParsedMechanism] = []
        modifiers: dict[str, str] = {}

        for token in tokens[1:]:
            if "=" in token:
                name, value = token.split("=", maxsplit=1)
                name = name.lower()

                if name not in {"redirect", "exp"}:
                    # RFC 7208: unknown modifiers MUST be ignored.
                    continue

                if name in modifiers:
                    raise _SPFEvaluationError(
                        SPFEvaluationStatus.PERMERROR,
                        f"Duplicate SPF modifier '{name}'",
                    )

                if not value:
                    raise _SPFEvaluationError(
                        SPFEvaluationStatus.PERMERROR,
                        f"Empty SPF modifier '{name}'",
                    )

                modifiers[name] = value
                continue

            match = MECHANISM_PATTERN.fullmatch(token)

            if not match:
                raise _SPFEvaluationError(
                    SPFEvaluationStatus.PERMERROR,
                    f"Invalid SPF mechanism: {token}",
                )

            mechanisms.append(
                _ParsedMechanism(
                    qualifier=match.group("qualifier") or "+",
                    name=match.group("name").lower(),
                    argument=match.group("argument"),
                )
            )

        if "redirect" in modifiers:
            if not self._valid_domain_spec(modifiers["redirect"]):
                raise _SPFEvaluationError(
                    SPFEvaluationStatus.PERMERROR,
                    "Invalid redirect domain-spec",
                )

        if "exp" in modifiers:
            if not self._valid_domain_spec(
                modifiers["exp"],
                allow_exp_macros=True,
            ):
                raise _SPFEvaluationError(
                    SPFEvaluationStatus.PERMERROR,
                    "Invalid exp domain-spec",
                )

        return _ParsedRecord(
            mechanisms=tuple(mechanisms),
            modifiers=modifiers,
        )

    def _validate_mechanism_syntax(
        self,
        mechanism: _ParsedMechanism,
    ) -> None:
        name = mechanism.name
        argument = mechanism.argument

        if name == "all":
            if argument:
                self._permanent_error("Invalid all mechanism")
            return

        if name in {"ip4", "ip6"}:
            if not argument.startswith(":"):
                self._permanent_error(
                    f"Missing address in {name} mechanism"
                )

            try:
                network = ipaddress.ip_network(
                    argument[1:],
                    strict=False,
                )
            except ValueError as exc:
                raise _SPFEvaluationError(
                    SPFEvaluationStatus.PERMERROR,
                    f"Invalid {name} network: {argument[1:]}",
                ) from exc

            expected_version = 4 if name == "ip4" else 6

            if network.version != expected_version:
                self._permanent_error(
                    f"Address family mismatch in {name} mechanism"
                )
            return

        if name in {"include", "exists"}:
            if not argument.startswith(":"):
                self._permanent_error(
                    f"Missing domain argument in {name} mechanism"
                )

            if not self._valid_domain_spec(argument[1:]):
                self._permanent_error(
                    f"Invalid domain-spec in {name} mechanism"
                )
            return

        if name == "ptr":
            if not argument:
                return

            if not argument.startswith(":"):
                self._permanent_error(
                    "Invalid ptr mechanism syntax"
                )

            if not self._valid_domain_spec(argument[1:]):
                self._permanent_error(
                    "Invalid ptr domain-spec"
                )
            return

        if name in {"a", "mx"}:
            self._validate_a_mx_argument(argument)
            return

        self._permanent_error(
            f"Unsupported SPF mechanism: {name}"
        )

    def _validate_a_mx_argument(
            self,
            argument: str,
    ) -> None:
        if not argument:
            return

        remainder = ""

        if argument.startswith("/"):
            remainder = argument

        elif argument.startswith(":"):
            remainder = argument[1:]

            match = re.fullmatch(
                r"([^/]+)?(?:/(\d{1,2}))?(?://(\d{1,3}))?",
                remainder,
            )

            if match is None:
                self._permanent_error(
                    f"Invalid a/mx mechanism argument: {argument}"
                )

            domain_spec, ipv4_value, ipv6_value = match.groups()

            if not domain_spec:
                self._permanent_error(
                    "Empty domain-spec in a/mx mechanism"
                )

            if not self._valid_domain_spec(domain_spec):
                self._permanent_error(
                    "Invalid domain-spec in a/mx mechanism"
                )

            self._validate_prefix_lengths(
                ipv4_value,
                ipv6_value,
            )
            return

        else:
            self._permanent_error(
                f"Invalid a/mx mechanism argument: {argument}"
            )

        match = re.fullmatch(
            r"/(\d{1,2})?(?://(\d{1,3}))?",
            remainder,
        )

        if match is None:
            self._permanent_error(
                f"Invalid CIDR argument: {argument}"
            )

        ipv4_value, ipv6_value = match.groups()

        self._validate_prefix_lengths(
            ipv4_value,
            ipv6_value,
        )

    def _validate_prefix_lengths(
        self,
        ipv4_value: str | None,
        ipv6_value: str | None,
    ) -> None:
        if ipv4_value is not None and int(ipv4_value) > 32:
            self._permanent_error("Invalid IPv4 CIDR prefix length")

        if ipv6_value is not None and int(ipv6_value) > 128:
            self._permanent_error("Invalid IPv6 CIDR prefix length")

    def _evaluate_mechanism(
        self,
        mechanism: _ParsedMechanism,
        domain: str,
        state: _EvaluationState,
        depth: int,
    ) -> bool:
        name = mechanism.name
        argument = mechanism.argument

        if name == "all":
            return True

        if name in {"ip4", "ip6"}:
            return self._match_ip_network(
                name,
                argument,
                state.ip_address,
            )

        if name == "include":
            target = self._parse_domain_argument(
                argument,
                domain,
                state,
            )

            self._consume_dns_lookup(state)

            result = self._check_host(
                target,
                state,
                depth + 1,
            )

            if result == SPFEvaluationStatus.PASS:
                return True

            if result in {
                SPFEvaluationStatus.TEMPERROR,
                SPFEvaluationStatus.PERMERROR,
            }:
                raise _SPFEvaluationError(
                    result,
                    f"SPF include evaluation failed for {target}",
                )

            return False

        if name in {"a", "mx"}:
            target, ipv4_prefix, ipv6_prefix = (
                self._parse_network_argument(
                    argument,
                    domain,
                    state,
                )
            )

            self._consume_dns_lookup(state)

            if name == "a":
                addresses = self._resolve_addresses(
                    target,
                    state,
                )
            else:
                addresses = self._resolve_mx_addresses(
                    target,
                    state,
                )

            for address in addresses:
                prefix = (
                    ipv4_prefix
                    if address.version == 4
                    else ipv6_prefix
                )

                network = ipaddress.ip_network(
                    f"{address}/{prefix}",
                    strict=False,
                )

                if state.ip_address in network:
                    return True

            return False

        if name == "exists":
            target = self._parse_domain_argument(
                argument,
                domain,
                state,
            )

            self._consume_dns_lookup(state)

            return bool(
                self._resolve_addresses(
                    target,
                    state,
                    ipv4_only=True,
                )
            )

        if name == "ptr":
            target = self._parse_ptr_argument(
                argument,
                domain,
                state,
            )

            self._consume_dns_lookup(state)

            return self._match_ptr(
                target,
                state,
            )

        self._permanent_error(
            f"Unsupported SPF mechanism: {name}"
        )

    @staticmethod
    def _match_ip_network(
        name: str,
        argument: str,
        client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> bool:
        try:
            network = ipaddress.ip_network(
                argument[1:],
                strict=False,
            )
        except ValueError as exc:
            raise _SPFEvaluationError(
                SPFEvaluationStatus.PERMERROR,
                f"Invalid {name} network",
            ) from exc

        expected_version = 4 if name == "ip4" else 6

        if network.version != expected_version:
            raise _SPFEvaluationError(
                SPFEvaluationStatus.PERMERROR,
                f"Address family mismatch in {name} mechanism",
            )

        return client_ip in network

    def _parse_domain_argument(
        self,
        argument: str,
        domain: str,
        state: _EvaluationState,
    ) -> str:
        target = self._expand_domain_spec(
            argument[1:],
            domain,
            state,
        )

        self._validate_expanded_domain(target)

        return target

    def _parse_ptr_argument(
        self,
        argument: str,
        domain: str,
        state: _EvaluationState,
    ) -> str:
        if not argument:
            return domain

        target = self._expand_domain_spec(
            argument[1:],
            domain,
            state,
        )

        self._validate_expanded_domain(target)

        return target

    def _parse_network_argument(
            self,
            argument: str,
            domain: str,
            state: _EvaluationState,
    ) -> tuple[str, int, int]:
        target = domain
        ipv4_prefix = 32
        ipv6_prefix = 128

        if argument.startswith(":"):
            match = re.fullmatch(
                r"([^/]+)(?:/(\d{1,2}))?(?://(\d{1,3}))?",
                argument[1:],
            )

            if match is None:
                self._permanent_error(
                    f"Invalid a/mx mechanism argument: {argument}"
                )

            domain_spec, ipv4_value, ipv6_value = match.groups()

            target = self._expand_domain_spec(
                domain_spec,
                domain,
                state,
            )

            if ipv4_value is not None:
                ipv4_prefix = int(ipv4_value)

            if ipv6_value is not None:
                ipv6_prefix = int(ipv6_value)

        elif argument.startswith("/"):
            match = re.fullmatch(
                r"/(\d{1,2})?(?://(\d{1,3}))?",
                argument,
            )

            if match is None:
                self._permanent_error(
                    f"Invalid CIDR argument: {argument}"
                )

            ipv4_value, ipv6_value = match.groups()

            if ipv4_value is not None:
                ipv4_prefix = int(ipv4_value)

            if ipv6_value is not None:
                ipv6_prefix = int(ipv6_value)

        self._validate_prefix_lengths(
            str(ipv4_prefix),
            str(ipv6_prefix),
        )

        self._validate_expanded_domain(target)

        return target, ipv4_prefix, ipv6_prefix

    def _get_spf_record(
        self,
        domain: str,
        state: _EvaluationState,
    ) -> str | None:
        result = self.resolver.resolve(domain, "TXT")

        if not result.success:
            error = result.error or "Unknown DNS error"

            if self._is_nxdomain(error):
                self._count_void_lookup(state)
                return None

            raise _SPFEvaluationError(
                SPFEvaluationStatus.TEMPERROR,
                f"DNS TXT lookup failed for {domain}: {error}",
            )

        records = [
            self._normalize_txt_record(record)
            for record in result.records
        ]

        spf_records = [
            record
            for record in records
            if record.split(maxsplit=1)
            and record.split(maxsplit=1)[0].lower() == SPF_VERSION
        ]

        if not spf_records:
            self._count_void_lookup(state)
            return None

        if len(spf_records) > 1:
            self._permanent_error(
                f"Multiple SPF records found for {domain}"
            )

        return spf_records[0]

    def _resolve_addresses(
        self,
        domain: str,
        state: _EvaluationState,
        ipv4_only: bool = False,
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        if state.ip_address.version == 4:
            record_types = ("A",)
        elif ipv4_only:
            record_types = ("A",)
        else:
            record_types = ("AAAA",)

        addresses = []

        for record_type in record_types:
            result = self.resolver.resolve(domain, record_type)

            if not result.success:
                error = result.error or "Unknown DNS error"

                if self._is_nxdomain(error) or self._is_no_answer(error):
                    self._count_void_lookup(state)
                    continue

                raise _SPFEvaluationError(
                    SPFEvaluationStatus.TEMPERROR,
                    f"DNS {record_type} lookup failed for {domain}: {error}",
                )

            if not result.records:
                self._count_void_lookup(state)
                continue

            for record in result.records:
                try:
                    address = ipaddress.ip_address(record.strip())
                except ValueError as exc:
                    raise _SPFEvaluationError(
                        SPFEvaluationStatus.PERMERROR,
                        f"Invalid address returned for {domain}: {record}",
                    ) from exc

                if address.version == state.ip_address.version:
                    addresses.append(address)

        return addresses

    def _resolve_mx_addresses(
        self,
        domain: str,
        state: _EvaluationState,
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        result = self.resolver.resolve(domain, "MX")

        if not result.success:
            error = result.error or "Unknown DNS error"

            if self._is_nxdomain(error) or self._is_no_answer(error):
                self._count_void_lookup(state)
                return []

            raise _SPFEvaluationError(
                SPFEvaluationStatus.TEMPERROR,
                f"DNS MX lookup failed for {domain}: {error}",
            )

        if not result.records:
            self._count_void_lookup(state)
            return []

        exchanges = []

        for record in result.records:
            parts = record.split()

            if not parts:
                continue

            exchange = parts[-1].rstrip(".")

            # RFC 7505 Null MX.
            if exchange == "":
                if len(result.records) == 1:
                    return []

                self._permanent_error(
                    f"Invalid mixed Null MX records for {domain}"
                )

            exchanges.append(exchange)

        if len(exchanges) > MAX_MX_RECORDS:
            self._permanent_error(
                f"MX record limit exceeded for {domain}"
            )

        addresses = []

        for exchange in exchanges:
            addresses.extend(
                self._resolve_addresses(
                    exchange,
                    state,
                )
            )

        return addresses

    def _match_ptr(
        self,
        target: str,
        state: _EvaluationState,
    ) -> bool:
        reverse_name = dns.reversename.from_address(
            str(state.ip_address)
        )

        result = self.resolver.resolve(
            str(reverse_name),
            "PTR",
        )

        if not result.success:
            error = result.error or "Unknown DNS error"

            if self._is_nxdomain(error) or self._is_no_answer(error):
                self._count_void_lookup(state)
                return False

            # PTR DNS errors result in a non-match.
            state.warnings.append(
                f"PTR lookup failed for {state.ip_address}: {error}"
            )
            return False

        ptr_names = [
            record.rstrip(".").lower()
            for record in result.records
        ]

        if not ptr_names:
            self._count_void_lookup(state)
            return False

        if len(ptr_names) > MAX_PTR_RECORDS:
            state.warnings.append(
                f"PTR results truncated to {MAX_PTR_RECORDS} records"
            )
            ptr_names = ptr_names[:MAX_PTR_RECORDS]

        for ptr_name in ptr_names:
            if not self._domain_matches(ptr_name, target):
                continue

            try:
                addresses = self._resolve_addresses(
                    ptr_name,
                    state,
                )
            except _SPFEvaluationError as exc:
                if exc.status == SPFEvaluationStatus.TEMPERROR:
                    state.warnings.append(
                        f"Forward lookup failed for PTR hostname {ptr_name}"
                    )
                    continue
                raise

            if state.ip_address in addresses:
                return True

        return False

    def _expand_domain_spec(
        self,
        value: str,
        current_domain: str,
        state: _EvaluationState,
    ) -> str:
        def replace_macro(match: re.Match[str]) -> str:
            letter = match.group(1)
            count = match.group(2)
            reverse = match.group(3)
            delimiters = match.group(4)

            macro_value = self._macro_value(
                letter.lower(),
                current_domain,
                state,
            )

            if delimiters:
                parts = re.split(
                    f"[{re.escape(delimiters)}]",
                    macro_value,
                )
            else:
                parts = macro_value.split(".")

            if reverse:
                parts.reverse()

            if count:
                number = int(count)

                if number == 0:
                    self._permanent_error(
                        "SPF macro transformer count cannot be zero"
                    )

                parts = parts[-number:]

            joined_value = ".".join(parts)

            if letter.isupper():
                return quote(
                    joined_value,
                    safe=".-_",
                )

            return joined_value

        value = value.replace("%%", "\0PERCENT\0")
        value = value.replace("%_", " ")
        value = value.replace("%-", "%20")

        expanded = MACRO_PATTERN.sub(
            replace_macro,
            value,
        )

        expanded = expanded.replace("\0PERCENT\0", "%")

        if "%" in expanded:
            self._permanent_error(
                f"Invalid or unsupported SPF macro: {value}"
            )

        expanded = expanded.lower().rstrip(".")

        if len(expanded) > 253:
            self._permanent_error(
                "Expanded SPF domain exceeds 253 characters"
            )

        return expanded

    def _macro_value(
        self,
        letter: str,
        current_domain: str,
        state: _EvaluationState,
    ) -> str:
        local_part, sender_domain = state.sender.rsplit("@", 1)

        values = {
            "s": state.sender,
            "l": local_part,
            "o": sender_domain,
            "d": current_domain,
            "i": self._macro_ip(state.ip_address),
            "v": "in-addr" if state.ip_address.version == 4 else "ip6",
            "h": state.helo,
        }

        if letter == "p":
            return self._validated_ptr_domain(state)

        if letter not in values:
            self._permanent_error(
                f"Unsupported SPF macro: {letter}"
            )

        return values[letter]

    def _validated_ptr_domain(
        self,
        state: _EvaluationState,
    ) -> str:
        reverse_name = dns.reversename.from_address(
            str(state.ip_address)
        )

        result = self.resolver.resolve(
            str(reverse_name),
            "PTR",
        )

        if not result.success:
            error = result.error or "Unknown DNS error"

            if self._is_nxdomain(error) or self._is_no_answer(error):
                self._count_void_lookup(state)
                return "unknown"

            state.warnings.append(
                f"Validated PTR lookup failed: {error}"
            )
            return "unknown"

        if not result.records:
            self._count_void_lookup(state)
            return "unknown"

        for record in result.records[:MAX_PTR_RECORDS]:
            hostname = record.rstrip(".").lower()

            try:
                addresses = self._resolve_addresses(
                    hostname,
                    state,
                )
            except _SPFEvaluationError as exc:
                if exc.status == SPFEvaluationStatus.TEMPERROR:
                    continue
                raise

            if state.ip_address in addresses:
                return hostname

        return "unknown"

    @staticmethod
    def _macro_ip(
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> str:
        if address.version == 4:
            return str(address)

        return ".".join(
            reversed(address.exploded.replace(":", ""))
        )

    @staticmethod
    def _valid_domain(value: str) -> bool:
        if not value or len(value) > 253:
            return False

        labels = value.rstrip(".").split(".")

        if not labels or any(not label for label in labels):
            return False

        return all(
            len(label) <= 63
            and DOMAIN_LABEL_PATTERN.fullmatch(label) is not None
            for label in labels
        )

    @staticmethod
    def _valid_domain_spec(
            value: str,
            allow_exp_macros: bool = False,
    ) -> bool:
        if not value:
            return False

        allowed = {"s", "l", "o", "d", "i", "p", "v", "h"}

        pattern = MACRO_PATTERN

        if allow_exp_macros:
            allowed.update({"c", "r", "t"})
            pattern = EXP_MACRO_PATTERN

        macros = list(pattern.finditer(value))
        stripped = pattern.sub("macro", value)

        if "%" in stripped:
            return False

        for match in macros:
            if match.group(1).lower() not in allowed:
                return False

            if match.group(2) == "0":
                return False

        if len(stripped) > 253:
            return False

        return True

    @staticmethod
    def _domain_matches(
        hostname: str,
        target: str,
    ) -> bool:
        return (
            hostname == target
            or hostname.endswith(f".{target}")
        )

    @staticmethod
    def _normalize_txt_record(record: str) -> str:
        return record.strip()

    @staticmethod
    def _is_nxdomain(error: str) -> bool:
        normalized = error.lower()
        return (
            "nxdomain" in normalized
            or "domain does not exist" in normalized
        )

    @staticmethod
    def _is_no_answer(error: str) -> bool:
        normalized = error.lower()
        return (
            "noanswer" in normalized
            or "no answer" in normalized
        )

    def _consume_dns_lookup(
        self,
        state: _EvaluationState,
    ) -> None:
        state.dns_lookup_count += 1
        self._check_dns_limit(state)

    @staticmethod
    def _count_void_lookup(
        state: _EvaluationState,
    ) -> None:
        state.void_lookup_count += 1

        if state.void_lookup_count > MAX_VOID_LOOKUPS:
            raise _SPFEvaluationError(
                SPFEvaluationStatus.PERMERROR,
                "SPF void lookup limit exceeded",
            )

    @staticmethod
    def _check_dns_limit(
        state: _EvaluationState,
    ) -> None:
        if state.dns_lookup_count > MAX_DNS_LOOKUPS:
            raise _SPFEvaluationError(
                SPFEvaluationStatus.PERMERROR,
                "SPF DNS lookup limit exceeded: "
                f"{state.dns_lookup_count}/{MAX_DNS_LOOKUPS}",
            )

    @staticmethod
    def _validate_expanded_domain(
        domain: str,
    ) -> None:
        if not SPFEvaluator._valid_domain(domain):
            raise _SPFEvaluationError(
                SPFEvaluationStatus.PERMERROR,
                f"Invalid expanded SPF domain: {domain}",
            )

    @staticmethod
    def _permanent_error(message: str) -> NoReturn:
        raise _SPFEvaluationError(
            SPFEvaluationStatus.PERMERROR,
            message,
        )

    @staticmethod
    def _qualifier_result(
        qualifier: str,
    ) -> SPFEvaluationStatus:
        return {
            "+": SPFEvaluationStatus.PASS,
            "-": SPFEvaluationStatus.FAIL,
            "~": SPFEvaluationStatus.SOFTFAIL,
            "?": SPFEvaluationStatus.NEUTRAL,
        }[qualifier]

    @staticmethod
    def _qualifier_for_result(
        result: SPFEvaluationStatus,
    ) -> str | None:
        return {
            SPFEvaluationStatus.PASS: "+",
            SPFEvaluationStatus.FAIL: "-",
            SPFEvaluationStatus.SOFTFAIL: "~",
            SPFEvaluationStatus.NEUTRAL: "?",
        }.get(result)

    @staticmethod
    def _explanation(
        result: SPFEvaluationStatus,
    ) -> str:
        return {
            SPFEvaluationStatus.PASS:
                "The sending IP is authorized.",
            SPFEvaluationStatus.FAIL:
                "The sending IP is explicitly unauthorized.",
            SPFEvaluationStatus.SOFTFAIL:
                "The sending IP is probably unauthorized.",
            SPFEvaluationStatus.NEUTRAL:
                "The domain makes no definitive SPF statement.",
            SPFEvaluationStatus.NONE:
                "No applicable SPF record was found.",
            SPFEvaluationStatus.TEMPERROR:
                "A temporary DNS or network error occurred.",
            SPFEvaluationStatus.PERMERROR:
                "The SPF policy contains a permanent error.",
        }[result]

    @staticmethod
    def _elapsed_ms(start_time: float) -> float:
        return round(
            (time.perf_counter() - start_time) * 1000,
            2,
        )

    def _failure(
        self,
        domain: str,
        ip_address: str,
        sender: str,
        helo: str,
        status: SPFEvaluationStatus,
        error: str,
        start_time: float,
    ) -> SPFEvaluationResult:
        return SPFEvaluationResult(
            domain=domain,
            ip_address=ip_address,
            sender=sender,
            helo=helo,
            success=False,
            result=status,
            explanation=self._explanation(status),
            response_time_ms=self._elapsed_ms(start_time),
            errors=(error,),
        )