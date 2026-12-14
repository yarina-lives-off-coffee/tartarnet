from __future__ import annotations

import re
from typing import Protocol

from tartarnet.dns_security.models import (
    DMARCPolicy,
    DMARCResult,
    SecurityStatus,
)

DMARC_VERSION = "DMARC1"
DMARC_RECORD_PREFIX = "v=DMARC1"

VALID_ALIGNMENTS = {"r", "s"}
VALID_FAILURE_OPTIONS = {"0", "1", "d", "s"}
VALID_REPORT_FORMATS = {"afrf"}
VALID_BOOLEAN_VALUES = {"y", "n"}

VALID_POLICIES = {
    policy.value for policy in DMARCPolicy
}

TAG_PATTERN = re.compile(
    r"^([a-z][a-z0-9_]*)\s*=\s*(.*?)$",
    re.IGNORECASE,
)

DMARC_VERSION_PATTERN = re.compile(
    r"^v\s*=\s*DMARC1$",
    re.IGNORECASE,
)

DOMAIN_LABEL_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)


class DMARCResponse(Protocol):
    records: tuple[str, ...]
    success: bool
    error: str | None


class DMARCResolver(Protocol):
    def resolve(
        self,
        domain: str,
        record_type: str,
    ) -> DMARCResponse:
        ...


class DMARCAnalyzer:
    def __init__(
        self,
        resolver: DMARCResolver,
    ) -> None:
        self.resolver = resolver

    def analyze(self, domain: str) -> DMARCResult:
        normalized_domain = self._normalize_domain(domain)

        if not normalized_domain:
            return self._failure(
                domain,
                "Invalid or empty domain",
            )

        query = f"_dmarc.{normalized_domain}"

        response = self.resolver.resolve(query, "TXT")

        if not response.success:
            return DMARCResult(
                domain=normalized_domain,
                success=False,
                status=SecurityStatus.ERROR,
                errors=(
                    response.error or "DNS query failed",
                ),
            )

        records = self._find_dmarc_records(response.records)

        if not records:
            return DMARCResult(
                domain=normalized_domain,
                success=True,
                status=SecurityStatus.UNKNOWN,
                warnings=("No DMARC record found",),
            )

        if len(records) > 1:
            return self._failure(
                normalized_domain,
                "Multiple DMARC records found",
                raw_record=" | ".join(records),
            )

        return self._parse_record(
            normalized_domain,
            records[0],
        )

    def _parse_record(
        self,
        domain: str,
        record: str,
    ) -> DMARCResult:
        tags, errors = self._parse_tags(record)

        if errors:
            return self._failure(
                domain,
                *errors,
                raw_record=record,
            )

        tag_names = list(tags)

        if not tag_names or tag_names[0] != "v":
            return self._failure(
                domain,
                "DMARC version tag must be first",
                raw_record=record,
            )

        if tags["v"] != DMARC_VERSION:
            return self._failure(
                domain,
                "Unsupported DMARC version",
                raw_record=record,
            )

        if len(tag_names) < 2 or tag_names[1] != "p":
            return self._failure(
                domain,
                "DMARC policy tag must be second",
                raw_record=record,
            )

        policy_value = tags.get("p", "").lower()

        if policy_value not in VALID_POLICIES:
            return self._failure(
                domain,
                "Invalid or missing DMARC policy",
                raw_record=record,
            )

        subdomain_policy = tags.get("sp")

        if subdomain_policy is not None:
            subdomain_policy = subdomain_policy.lower()

            if subdomain_policy not in VALID_POLICIES:
                return self._failure(
                    domain,
                    "Invalid DMARC subdomain policy",
                    raw_record=record,
                )

        percentage = self._parse_percentage(tags.get("pct"))

        if percentage is None:
            return self._failure(
                domain,
                "DMARC percentage must be an integer between 0 and 100",
                raw_record=record,
            )

        alignment_spf = tags.get("aspf", "r").lower()
        alignment_dkim = tags.get("adkim", "r").lower()

        if alignment_spf not in VALID_ALIGNMENTS:
            return self._failure(
                domain,
                "Invalid SPF alignment mode",
                raw_record=record,
            )

        if alignment_dkim not in VALID_ALIGNMENTS:
            return self._failure(
                domain,
                "Invalid DKIM alignment mode",
                raw_record=record,
            )

        aggregate_reports = self._parse_report_uris(
            tags.get("rua"),
        )

        forensic_reports = self._parse_report_uris(
            tags.get("ruf"),
        )

        warnings = self._validate_unknown_tags(tags)

        failure_options = tags.get("fo")

        if failure_options is not None:
            options = failure_options.split(":")

            if (
                not options
                or any(
                    option not in VALID_FAILURE_OPTIONS
                    for option in options
                )
            ):
                warnings.append(
                    "Unknown or invalid DMARC fo option"
                )

        report_formats = tags.get("rf")

        if report_formats is not None:
            formats = {
                item.strip().lower()
                for item in report_formats.split(",")
            }

            if not formats or not formats.issubset(
                VALID_REPORT_FORMATS
            ):
                warnings.append(
                    "Unknown or unsupported DMARC report format"
                )

        report_interval = tags.get("ri")

        if report_interval is not None:
            if (
                not report_interval.isascii()
                or not report_interval.isdigit()
                or int(report_interval) <= 0
            ):
                return self._failure(
                    domain,
                    "Invalid DMARC report interval",
                    raw_record=record,
                )

        psd = tags.get("psd")

        if psd is not None and psd.lower() not in VALID_BOOLEAN_VALUES:
            return self._failure(
                domain,
                "Invalid DMARC psd value",
                raw_record=record,
            )

        policy = DMARCPolicy(policy_value)

        status = (
            SecurityStatus.INSECURE
            if policy == DMARCPolicy.NONE
            else SecurityStatus.VALID
        )

        return DMARCResult(
            domain=domain,
            success=True,
            status=status,
            policy=policy,
            subdomain_policy=(
                DMARCPolicy(subdomain_policy)
                if subdomain_policy is not None
                else None
            ),
            percentage=percentage,
            alignment_spf=alignment_spf,
            alignment_dkim=alignment_dkim,
            aggregate_reports=aggregate_reports,
            forensic_reports=forensic_reports,
            warnings=tuple(warnings),
            raw_record=record,
        )

    @staticmethod
    def _parse_tags(
        record: str,
    ) -> tuple[dict[str, str], list[str]]:
        tags: dict[str, str] = {}
        errors: list[str] = []

        for item in record.split(";"):
            item = item.strip()

            if not item:
                continue

            match = TAG_PATTERN.fullmatch(item)

            if match is None:
                errors.append(
                    f"Malformed DMARC tag: {item}"
                )
                continue

            name = match.group(1).lower()
            value = match.group(2).strip()

            if name in tags:
                errors.append(
                    f"Duplicate DMARC tag: {name}"
                )
                continue

            tags[name] = value

        return tags, errors


    @staticmethod
    def _find_dmarc_records(
            records: tuple[str, ...],
    ) -> list[str]:
        matching_records = []

        for record in records:
            normalized_record = record.strip()

            if not normalized_record:
                continue

            tags = normalized_record.split(";")

            for item in tags:
                match = TAG_PATTERN.fullmatch(item.strip())

                if match is None:
                    continue

                name = match.group(1).lower()
                value = match.group(2).strip()

                if (
                        name == "v"
                        and value.upper().startswith("DMARC")
                ):
                    matching_records.append(normalized_record)
                    break

        return matching_records

    @staticmethod
    def _parse_percentage(
        value: str | None,
    ) -> int | None:
        if value is None:
            return 100

        if not value.isascii() or not value.isdigit():
            return None

        percentage = int(value)

        if not 0 <= percentage <= 100:
            return None

        return percentage

    @staticmethod
    def _parse_report_uris(
        value: str | None,
    ) -> tuple[str, ...]:
        if not value:
            return ()

        return tuple(
            uri.strip()
            for uri in value.split(",")
            if uri.strip()
        )

    @staticmethod
    def _validate_unknown_tags(
        tags: dict[str, str],
    ) -> list[str]:
        known_tags = {
            "v",
            "p",
            "sp",
            "pct",
            "rua",
            "ruf",
            "adkim",
            "aspf",
            "fo",
            "rf",
            "ri",
            "psd",
        }

        return [
            f"Unknown DMARC tag ignored: {name}"
            for name in tags
            if name not in known_tags
        ]

    @staticmethod
    def _normalize_domain(domain: str) -> str:
        normalized = domain.strip().lower()

        # Accept a single trailing dot for fully qualified domains.
        if normalized.endswith("."):
            normalized = normalized[:-1]

        if not normalized or len(normalized) > 253:
            return ""

        labels = normalized.split(".")

        if len(labels) < 2:
            return ""

        if any(
                len(label) > 63
                or not DOMAIN_LABEL_PATTERN.fullmatch(label)
                for label in labels
        ):
            return ""

        return normalized

    @staticmethod
    def _failure(
        domain: str,
        *errors: str,
        raw_record: str | None = None,
    ) -> DMARCResult:
        return DMARCResult(
            domain=domain,
            success=False,
            status=SecurityStatus.INVALID,
            errors=tuple(errors),
            raw_record=raw_record,
        )