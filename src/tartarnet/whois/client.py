import socket
import time
from collections.abc import Callable
from dataclasses import dataclass

from tartarnet.core.validator import validate_domain

IANA_WHOIS_SERVER = "whois.iana.org"
WHOIS_PORT = 43
DEFAULT_TIMEOUT = 5.0
BUFFER_SIZE = 4096
MAX_RESPONSE_SIZE = 2_000_000


@dataclass(frozen=True)
class WHOISResult:
    query: str
    success: bool
    server: str | None = None
    raw_response: str | None = None
    response_time_ms: float = 0.0
    error: str | None = None

    @property
    def fields(self) -> dict[str, list[str]]:
        if not self.raw_response:
            return {}

        parsed: dict[str, list[str]] = {}

        for line in self.raw_response.splitlines():
            line = line.strip()

            if not line or line.startswith("%") or line.startswith("#"):
                continue

            if ":" not in line:
                continue

            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()

            if key and value:
                parsed.setdefault(key, []).append(value)

        return parsed


class WHOISClient:

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        socket_factory: Callable = socket.create_connection,
    ) -> None:
        if timeout <= 0:
            raise ValueError("WHOIS timeout must be greater than zero")

        self.timeout = timeout
        self.socket_factory = socket_factory

    def __enter__(self) -> "WHOISClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        return None

    def lookup(self, domain: str) -> WHOISResult:
        validation = validate_domain(domain)

        if not validation.is_valid:
            return WHOISResult(
                query=domain,
                success=False,
                error=validation.error or "Invalid domain",
            )

        normalized_domain = validation.target.lower()
        start_time = time.perf_counter()

        try:
            iana_response = self._query_server(
                IANA_WHOIS_SERVER,
                normalized_domain.split(".")[-1],
            )

            server = self._extract_whois_server(iana_response)

            if not server:
                return self._failure(
                    query=normalized_domain,
                    error="IANA did not provide a WHOIS server",
                    start_time=start_time,
                    server=IANA_WHOIS_SERVER,
                )

            response = self._query_server(server, normalized_domain)

            return WHOISResult(
                query=normalized_domain,
                success=True,
                server=server,
                raw_response=response,
                response_time_ms=self._elapsed_ms(start_time),
            )

        except (OSError, ValueError) as exc:
            return self._failure(
                query=normalized_domain,
                error=str(exc),
                start_time=start_time,
            )

    def _query_server(self, server: str, query: str) -> str:
        with self.socket_factory(
            (server, WHOIS_PORT),
            timeout=self.timeout,
        ) as connection:
            connection.sendall(f"{query}\r\n".encode("ascii"))

            chunks = []
            total_size = 0

            while True:
                chunk = connection.recv(BUFFER_SIZE)

                if not chunk:
                    break

                total_size += len(chunk)

                if total_size > MAX_RESPONSE_SIZE:
                    raise ValueError("WHOIS response exceeded maximum size")

                chunks.append(chunk)

        return b"".join(chunks).decode("utf-8", errors="replace")

    @staticmethod
    def _extract_whois_server(response: str) -> str | None:
        for line in response.splitlines():
            if ":" not in line:
                continue

            key, value = line.split(":", 1)

            if key.strip().lower() == "whois":
                server = value.strip().rstrip(".")

                if server:
                    return server

        return None

    def _failure(
        self,
        query: str,
        error: str,
        start_time: float,
        server: str | None = None,
    ) -> WHOISResult:
        return WHOISResult(
            query=query,
            success=False,
            server=server,
            response_time_ms=self._elapsed_ms(start_time),
            error=error,
        )

    @staticmethod
    def _elapsed_ms(start_time: float) -> float:
        return (time.perf_counter() - start_time) * 1000
