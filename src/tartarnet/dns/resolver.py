from dataclasses import dataclass
from time import perf_counter

import dns.exception
import dns.resolver

from tartarnet.config import DNSConfig

SUPPORTED_RECORD_TYPES = (
    "A",
    "AAAA",
    "MX",
    "NS",
    "TXT",
    "CNAME",
    "PTR",
)


@dataclass(frozen=True)
class DNSResult:
    domain: str
    record_type: str
    records: tuple[str, ...]
    success: bool
    response_time_ms: float
    error: str | None = None


class DNSResolver:
    def __init__(
        self,
        config: DNSConfig | None = None,
        *,
        timeout: float | None = None,
        nameservers: list[str] | None = None,
        resolver: dns.resolver.Resolver | None = None,
    ) -> None:
        dns_config = config or DNSConfig()

        effective_timeout = (
            dns_config.timeout if timeout is None else timeout
        )

        effective_nameservers = (
            nameservers
            if nameservers is not None
            else dns_config.nameservers
        )

        if effective_timeout <= 0:
            raise ValueError("timeout must be greater than zero")

        if not effective_nameservers:
            raise ValueError("At least one DNS nameserver is required")

        self.record_types = dns_config.record_types

        if resolver is not None:
            self.resolver = resolver
        else:
            self.resolver = dns.resolver.Resolver(configure=False)
            self.resolver.timeout = effective_timeout
            self.resolver.lifetime = effective_timeout
            self.resolver.nameservers = list(effective_nameservers)

    def resolve(
        self,
        domain: str,
        record_type: str,
    ) -> DNSResult:
        normalized_domain = domain.strip().rstrip(".").lower()
        normalized_type = record_type.strip().upper()

        if not normalized_domain:
            return self._failure(
                domain,
                normalized_type,
                "domain cannot be empty",
            )

        if normalized_type not in SUPPORTED_RECORD_TYPES:
            return self._failure(
                normalized_domain,
                normalized_type,
                f"unsupported DNS record type: {normalized_type}",
            )

        start_time = perf_counter()

        try:
            answer = self.resolver.resolve(
                normalized_domain,
                normalized_type,
            )

            records = tuple(
                self._format_record(record, normalized_type)
                for record in answer
            )

            return DNSResult(
                domain=normalized_domain,
                record_type=normalized_type,
                records=records,
                success=True,
                response_time_ms=self._elapsed_ms(start_time),
            )

        except dns.resolver.NoAnswer:
            return DNSResult(
                domain=normalized_domain,
                record_type=normalized_type,
                records=(),
                success=True,
                response_time_ms=self._elapsed_ms(start_time),
            )

        except dns.resolver.NXDOMAIN:
            error = "domain does not exist"

        except dns.resolver.NoNameservers:
            error = "no nameservers available"

        except dns.exception.Timeout:
            error = "DNS query timed out"

        except dns.exception.DNSException as exc:
            error = f"DNS error: {exc}"

        except OSError as exc:
            error = f"network error: {exc}"

        return DNSResult(
            domain=normalized_domain,
            record_type=normalized_type,
            records=(),
            success=False,
            response_time_ms=self._elapsed_ms(start_time),
            error=error,
        )

    @staticmethod
    def _format_record(
            record: dns.rdtypes.ANY.TXT.TXT,
            record_type: str,
    ) -> str:
        if record_type == "TXT":
            strings = getattr(record, "strings", None)

            if strings is not None:
                return b"".join(strings).decode(
                    "utf-8",
                    errors="replace",
                )

        return record.to_text()

    def resolve_all(
        self,
        domain: str,
    ) -> dict[str, DNSResult]:
        return {
            record_type: self.resolve(domain, record_type)
            for record_type in self.record_types
        }

    @staticmethod
    def _elapsed_ms(start_time: float) -> float:
        return round(
            (perf_counter() - start_time) * 1000,
            2,
        )

    @staticmethod
    def _failure(
        domain: str,
        record_type: str,
        error: str,
    ) -> DNSResult:
        return DNSResult(
            domain=domain,
            record_type=record_type,
            records=(),
            success=False,
            response_time_ms=0.0,
            error=error,
        )