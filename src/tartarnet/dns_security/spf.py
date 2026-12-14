from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Protocol

from tartarnet.config import config
from tartarnet.dns.resolver import DNSResolver
from tartarnet.dns_security.models import (
    DNSLookupInfo,
    SecurityStatus,
    SPFPolicy,
    SPFResult,
)

SPF_VERSION = "v=spf1"

MAX_DNS_LOOKUPS = 10
MAX_RECURSION_DEPTH = 10

DNS_LOOKUP_MECHANISMS = {
    "a",
    "mx",
    "ptr",
    "exists",
    "include",
}

SUPPORTED_MECHANISMS = {
    "all",
    "include",
    "a",
    "mx",
    "ptr",
    "ip4",
    "ip6",
    "exists",
}

KNOWN_MODIFIERS = {"redirect", "exp"}

DNS_QUALIFIERS = {"+", "-", "~", "?"}

MODIFIER_PATTERN = re.compile(
    r"^([a-z][a-z0-9_-]*)=(.*)$",
    re.IGNORECASE,
)

MECHANISM_PATTERN = re.compile(
    r"^([a-z][a-z0-9]*)(.*)$",
    re.IGNORECASE,
)

CIDR_PATTERN = re.compile(
    r"^(?:/(\d{1,3}))?(?://(\d{1,3}))?$"
)

MACRO_EXPRESSION_PATTERN = re.compile(
    r"([slodiphvcrt])([1-9][0-9]*)?(r?)([.\-+,/_=]*)",
    re.IGNORECASE,
)


@dataclass
class _SPFAnalysisState:
    dns_lookup_count: int = 0
    includes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    recursion_stack: set[str] = field(default_factory=set)
    dns_lookup_failed: bool = False


@dataclass(frozen=True)
class _ParsedRecord:
    mechanisms: tuple[str, ...]
    modifiers: tuple[str, ...]
    policy: SPFPolicy | None
    dependencies: tuple[tuple[str, str], ...]
    dns_lookup_count: int


class SPFResolver(Protocol):
    def resolve(self, domain: str, record_type: str) -> DNSLookupInfo:
        ...


class SPFAnalyzer:
    def __init__(
        self,
        resolver: SPFResolver | None = None
    ) -> None:
        self.resolver = resolver or DNSResolver(config.dns)

    def analyze(self, domain: str) -> SPFResult:
        normalized_domain = domain.strip().lower().rstrip(".")

        if not self._valid_dns_domain(normalized_domain):
            return self._failure(
                normalized_domain,
                "Invalid domain name",
                SecurityStatus.INVALID,
            )

        state = _SPFAnalysisState()

        root_record = self._get_spf_record(
            normalized_domain,
            state,
        )

        if root_record is None:
            if state.dns_lookup_failed:
                status = SecurityStatus.ERROR
            elif state.errors:
                status = SecurityStatus.INVALID
            else:
                status = SecurityStatus.UNKNOWN

            return SPFResult(
                domain=normalized_domain,
                success=not state.dns_lookup_failed,
                status=status,
                dns_lookup_count=state.dns_lookup_count,
                warnings=tuple(dict.fromkeys(state.warnings)),
                errors=tuple(dict.fromkeys(state.errors)),
            )

        parsed = self._parse_record(
            root_record,
            normalized_domain,
            state,
        )

        self._analyze_dependencies(
            parsed,
            normalized_domain,
            state,
            depth=0,
        )

        if state.dns_lookup_count > MAX_DNS_LOOKUPS:
            state.warnings.append(
                "Potential SPF DNS lookup count exceeds the RFC 7208 "
                f"limit: {state.dns_lookup_count}/{MAX_DNS_LOOKUPS}. "
                "This is a static estimate, not an actual evaluation count."
            )

        if state.dns_lookup_failed:
            status = SecurityStatus.ERROR
        elif state.errors:
            status = SecurityStatus.INVALID
        else:
            status = SecurityStatus.VALID

        return SPFResult(
            domain=normalized_domain,
            success=not state.dns_lookup_failed,
            status=status,
            policy=parsed.policy,
            mechanisms=parsed.mechanisms,
            modifiers=parsed.modifiers,
            dns_lookup_count=state.dns_lookup_count,
            includes=tuple(dict.fromkeys(state.includes)),
            redirect=self._get_redirect(root_record),
            warnings=tuple(dict.fromkeys(state.warnings)),
            errors=tuple(dict.fromkeys(state.errors)),
            raw_record=root_record,
        )

    def _get_spf_record(
        self,
        domain: str,
        state: _SPFAnalysisState,
        required: bool = False,
    ) -> str | None:
        result = self.resolver.resolve(domain, "TXT")

        if not result.success:
            error = result.error or "Unknown DNS error"

            if self._is_nxdomain(error):
                if required:
                    state.errors.append(
                        f"No SPF record found for included domain {domain}"
                    )
                else:
                    state.warnings.append(
                        f"No SPF record found for {domain}"
                    )

                return None

            state.dns_lookup_failed = True
            state.errors.append(
                f"DNS TXT lookup failed for {domain}: {error}"
            )
            return None

        normalized_records = [
            self._normalize_txt_record(record)
            for record in result.records
        ]

        spf_records = [
            record
            for record in normalized_records
            if record.split(maxsplit=1)
            and record.split(maxsplit=1)[0].lower() == SPF_VERSION
        ]

        if not spf_records:
            message = (
                f"No SPF record found for included domain {domain}"
                if required
                else f"No SPF record found for {domain}"
            )

            if required:
                state.errors.append(message)
            else:
                state.warnings.append(message)

            return None

        if len(spf_records) > 1:
            state.errors.append(
                f"Multiple SPF records found for {domain}"
            )
            return None

        return spf_records[0]

    @staticmethod
    def _normalize_txt_record(record: str) -> str:
        value = record.strip()

        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]

        return value

    def _parse_record(
        self,
        record: str,
        domain: str,
        state: _SPFAnalysisState,
    ) -> _ParsedRecord:
        tokens = record.split()

        if not tokens or tokens[0].lower() != SPF_VERSION:
            state.errors.append(
                f"Invalid SPF version for {domain}"
            )

            return _ParsedRecord((), (), None, (), 0)

        mechanisms: list[str] = []
        modifiers: list[str] = []
        dependencies: list[tuple[str, str]] = []

        seen_modifiers: set[str] = set()
        seen_all = False
        all_policy: SPFPolicy | None = None
        redirect_value: str | None = None
        lookup_count = 0

        for token in tokens[1:]:
            modifier_match = MODIFIER_PATTERN.fullmatch(token)

            if modifier_match:
                name, value = modifier_match.groups()
                name = name.lower()

                if name not in KNOWN_MODIFIERS:
                    state.warnings.append(
                        f"Unknown SPF modifier '{name}' ignored in {domain}"
                    )
                    continue

                if name in seen_modifiers:
                    state.errors.append(
                        f"Duplicate SPF modifier '{name}' in {domain}"
                    )
                    continue

                seen_modifiers.add(name)

                if not value:
                    state.errors.append(
                        f"Empty SPF modifier '{name}' in {domain}"
                    )
                    continue

                if not self._valid_domain_spec(
                    value,
                    allow_exp_macros=(name == "exp"),
                ):
                    state.errors.append(
                        f"Invalid SPF modifier value '{value}' in {domain}"
                    )
                    continue

                modifiers.append(token)

                if name == "redirect":
                    redirect_value = value

                continue

            qualifier = "+"

            if token[0] in DNS_QUALIFIERS:
                qualifier = token[0]
                mechanism_token = token[1:]
            else:
                mechanism_token = token

            match = MECHANISM_PATTERN.fullmatch(mechanism_token)

            if not match:
                state.errors.append(
                    f"Invalid SPF mechanism '{token}' in {domain}"
                )
                continue

            name, argument = match.groups()
            name = name.lower()

            if name not in SUPPORTED_MECHANISMS:
                state.errors.append(
                    f"Unknown SPF mechanism '{name}' in {domain}"
                )
                continue

            if not self._validate_mechanism(
                name,
                argument,
                domain,
                state,
            ):
                continue

            mechanisms.append(token)

            if seen_all:
                state.warnings.append(
                    f"Mechanism '{token}' appears after 'all' in {domain} "
                    "and will not be reached during SPF evaluation"
                )
                continue

            if name == "all":
                seen_all = True

                all_policy = {
                    "+": SPFPolicy.PASS,
                    "-": SPFPolicy.FAIL,
                    "~": SPFPolicy.SOFTFAIL,
                    "?": SPFPolicy.NEUTRAL,
                }[qualifier]

                continue

            if name in DNS_LOOKUP_MECHANISMS:
                lookup_count += 1

            if name == "include":
                target = argument[1:]
                dependencies.append((target, "include"))

        if not seen_all and redirect_value is not None:
            lookup_count += 1
            dependencies.append((redirect_value, "redirect"))

        policy = all_policy

        if not seen_all and redirect_value is None:
            policy = SPFPolicy.NEUTRAL

        return _ParsedRecord(
            mechanisms=tuple(mechanisms),
            modifiers=tuple(modifiers),
            policy=policy,
            dependencies=tuple(dependencies),
            dns_lookup_count=lookup_count,
        )

    def _validate_mechanism(
        self,
        name: str,
        argument: str,
        domain: str,
        state: _SPFAnalysisState,
    ) -> bool:
        if name == "all":
            if argument:
                state.errors.append(
                    f"Invalid 'all' mechanism in {domain}"
                )
                return False

            return True

        if name in {"ip4", "ip6"}:
            if not argument.startswith(":") or len(argument) == 1:
                state.errors.append(
                    f"Missing IP address in '{name}' for {domain}"
                )
                return False

            try:
                network = ipaddress.ip_network(
                    argument[1:],
                    strict=False,
                )
            except ValueError:
                state.errors.append(
                    f"Invalid IP network in '{name}' for {domain}"
                )
                return False

            expected_version = 4 if name == "ip4" else 6

            if network.version != expected_version:
                state.errors.append(
                    f"Address family mismatch in '{name}' for {domain}"
                )
                return False

            return True

        if name in {"include", "exists"}:
            if not argument.startswith(":") or len(argument) == 1:
                state.errors.append(
                    f"Missing domain argument in '{name}' for {domain}"
                )
                return False

            if not self._valid_domain_spec(argument[1:]):
                state.errors.append(
                    f"Invalid domain argument in '{name}' for {domain}"
                )
                return False

            return True

        if name == "ptr":
            if not argument:
                return True

            if not argument.startswith(":"):
                state.errors.append(
                    f"Invalid syntax in '{name}' for {domain}"
                )
                return False

            target = argument[1:]

            if not self._valid_domain_spec(target):
                state.errors.append(
                    f"Invalid domain argument in '{name}' for {domain}"
                )
                return False

            return True

        if name in {"a", "mx"}:
            if not argument:
                return True

            if argument.startswith(":"):
                domain_spec, cidr = self._split_domain_and_cidr(
                    argument[1:]
                )

                if domain_spec and not self._valid_domain_spec(domain_spec):
                    state.errors.append(
                        f"Invalid domain argument in '{name}' for {domain}"
                    )
                    return False

            elif argument.startswith("/"):
                cidr = argument

            else:
                state.errors.append(
                    f"Invalid syntax in '{name}' for {domain}"
                )
                return False

            return self._validate_cidr(cidr, name, domain, state)

        return False

    @staticmethod
    def _split_domain_and_cidr(
        value: str,
    ) -> tuple[str, str]:
        brace_depth = 0

        for index, character in enumerate(value):
            if character == "{":
                brace_depth += 1
            elif character == "}":
                brace_depth = max(0, brace_depth - 1)
            elif character == "/" and brace_depth == 0:
                return value[:index], value[index:]

        return value, ""

    @staticmethod
    def _validate_cidr(
        cidr: str,
        mechanism: str,
        domain: str,
        state: _SPFAnalysisState,
    ) -> bool:
        if not cidr:
            return True

        match = CIDR_PATTERN.fullmatch(cidr)

        if not match:
            state.errors.append(
                f"Invalid CIDR notation in '{mechanism}' for {domain}"
            )
            return False

        ipv4_prefix, ipv6_prefix = match.groups()

        if ipv4_prefix is not None and int(ipv4_prefix) > 32:
            state.errors.append(
                f"Invalid IPv4 prefix in '{mechanism}' for {domain}"
            )
            return False

        if ipv6_prefix is not None and int(ipv6_prefix) > 128:
            state.errors.append(
                f"Invalid IPv6 prefix in '{mechanism}' for {domain}"
            )
            return False

        return True

    @classmethod
    def _valid_domain_spec(
        cls,
        value: str,
        *,
        allow_exp_macros: bool = False,
    ) -> bool:
        if not value or len(value) > 253:
            return False

        index = 0
        contains_macro = False

        while index < len(value):
            character = value[index]

            if character.isspace() or not 33 <= ord(character) <= 126:
                return False

            if character != "%":
                index += 1
                continue

            contains_macro = True

            if index + 1 >= len(value):
                return False

            substitution = value[index + 1]

            if substitution in {"%", "_", "-"}:
                index += 2
                continue

            if substitution != "{":
                return False

            closing_index = value.find("}", index + 2)

            if closing_index == -1:
                return False

            expression = value[index + 2:closing_index]
            match = MACRO_EXPRESSION_PATTERN.fullmatch(expression)

            if not match:
                return False

            macro_letter = match.group(1).lower()

            if macro_letter in {"c", "r", "t"} and not allow_exp_macros:
                return False

            index = closing_index + 1

        if contains_macro:
            return True

        return cls._valid_dns_domain(value.rstrip("."))

    @staticmethod
    def _valid_dns_domain(domain: str) -> bool:
        if not domain or len(domain) > 253:
            return False

        try:
            ascii_domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            return False

        labels = ascii_domain.rstrip(".").split(".")

        if not labels or any(not label for label in labels):
            return False

        for label in labels:
            if len(label) > 63:
                return False

            if not re.fullmatch(
                r"[a-zA-Z0-9_-]+",
                label,
            ):
                return False

        return True

    def _analyze_dependencies(
        self,
        parsed: _ParsedRecord,
        domain: str,
        state: _SPFAnalysisState,
        depth: int,
    ) -> None:
        state.dns_lookup_count += parsed.dns_lookup_count

        if depth >= MAX_RECURSION_DEPTH and parsed.dependencies:
            state.warnings.append(
                f"Static dependency inspection depth limit reached "
                f"for {domain}"
            )
            return

        if domain in state.recursion_stack:
            state.warnings.append(
                f"Potential SPF dependency cycle detected at {domain}"
            )
            return

        state.recursion_stack.add(domain)

        try:
            for target, dependency_type in parsed.dependencies:
                target = target.strip().lower().rstrip(".")

                if not target:
                    state.errors.append(
                        f"Empty SPF dependency in {domain}"
                    )
                    continue

                if "%" in target:
                    state.warnings.append(
                        f"Macro-based SPF dependency cannot be resolved "
                        f"statically: {target}"
                    )
                    continue

                if not self._valid_dns_domain(target):
                    state.errors.append(
                        f"Invalid SPF dependency domain: {target}"
                    )
                    continue

                if dependency_type == "include":
                    state.includes.append(target)

                if target in state.recursion_stack:
                    state.warnings.append(
                        f"Potential SPF dependency cycle detected: "
                        f"{domain} -> {target}"
                    )
                    continue

                dependency_record = self._get_spf_record(
                    target,
                    state,
                    required=True,
                )

                if dependency_record is None:
                    continue

                dependency_parsed = self._parse_record(
                    dependency_record,
                    target,
                    state,
                )

                self._analyze_dependencies(
                    dependency_parsed,
                    target,
                    state,
                    depth + 1,
                )

        finally:
            state.recursion_stack.remove(domain)

    @staticmethod
    def _get_redirect(record: str) -> str | None:
        for token in record.split()[1:]:
            match = MODIFIER_PATTERN.fullmatch(token)

            if match and match.group(1).lower() == "redirect":
                return match.group(2)

        return None

    @staticmethod
    def _is_nxdomain(error: str) -> bool:
        normalized_error = error.lower()

        return (
            "nxdomain" in normalized_error
            or "does not exist" in normalized_error
        )

    @staticmethod
    def _failure(
        domain: str,
        error: str,
        status: SecurityStatus,
    ) -> SPFResult:
        return SPFResult(
            domain=domain,
            success=False,
            status=status,
            errors=(error,),
        )