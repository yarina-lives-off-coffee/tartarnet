from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

IANA_ASN_BOOTSTRAP_URL = "https://data.iana.org/rdap/asn.json"

USER_AGENT = "Tartarnet/0.1.0"
MAX_ASN = 4_294_967_295


@dataclass(frozen=True)
class ASNResult:
    query: str
    asn: int | None
    success: bool
    data: dict[str, Any] | None = None
    rdap_server: str | None = None
    status_code: int | None = None
    response_time_ms: float | None = None
    error: str | None = None

    @property
    def name(self) -> str | None:
        if self.data is None:
            return None

        name = self.data.get("name")
        return name if isinstance(name, str) else None

    @property
    def country(self) -> str | None:
        if self.data is None:
            return None

        country = self.data.get("country")
        return country if isinstance(country, str) else None

    @property
    def start_autnum(self) -> int | None:
        if self.data is None:
            return None

        value = self.data.get("startAutnum")
        return value if isinstance(value, int) else None

    @property
    def end_autnum(self) -> int | None:
        if self.data is None:
            return None

        value = self.data.get("endAutnum")
        return value if isinstance(value, int) else None


class ASNLookup:
    def __init__(
        self,
        timeout: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("ASN lookup timeout must be greater than zero")

        self.timeout = timeout
        self._owns_client = client is None

        self._client = client or httpx.Client(
            timeout=timeout,
            headers={
                "Accept": "application/rdap+json, application/json",
                "User-Agent": USER_AGENT,
            },
            follow_redirects=True,
        )

        self._bootstrap_cache: dict[str, Any] | None = None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> ASNLookup:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def lookup(self, target: str | int) -> ASNResult:
        start_time = time.perf_counter()
        asn = self._normalize_asn(target)

        if asn is None:
            return ASNResult(
                query=str(target),
                asn=None,
                success=False,
                error="Invalid ASN. Expected AS number between 0 and 4294967295",
            )

        try:
            servers = self._find_rdap_servers(asn)
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            return ASNResult(
                query=f"AS{asn}",
                asn=asn,
                success=False,
                response_time_ms=self._elapsed_ms(start_time),
                error=f"ASN bootstrap lookup failed: {exc}",
            )

        if not servers:
            return ASNResult(
                query=f"AS{asn}",
                asn=asn,
                success=False,
                response_time_ms=self._elapsed_ms(start_time),
                error="No RDAP server found for this ASN",
            )

        last_error: str | None = None
        last_status_code: int | None = None

        for server in servers:
            url = f"{server.rstrip('/')}/autnum/{quote(str(asn))}"

            try:
                response = self._client.get(url)
                last_status_code = response.status_code
                response.raise_for_status()

                data = response.json()

                if not isinstance(data, dict):
                    raise ValueError("RDAP response must be a JSON object")

                return ASNResult(
                    query=f"AS{asn}",
                    asn=asn,
                    success=True,
                    data=data,
                    rdap_server=server,
                    status_code=response.status_code,
                    response_time_ms=self._elapsed_ms(start_time),
                )

            except (httpx.HTTPError, ValueError) as exc:
                last_error = str(exc)

        return ASNResult(
            query=f"AS{asn}",
            asn=asn,
            success=False,
            rdap_server=servers[-1],
            status_code=last_status_code,
            response_time_ms=self._elapsed_ms(start_time),
            error=f"ASN RDAP request failed: {last_error}",
        )

    @staticmethod
    def _normalize_asn(target: object) -> int | None:
        if isinstance(target, bool):
            return None

        if isinstance(target, int):
            asn = target
        elif isinstance(target, str):
            value = target.strip().upper()

            if value.startswith("AS"):
                value = value[2:].strip()

            if not value or not value.isdecimal():
                return None

            asn = int(value)
        else:
            return None

        if not 0 <= asn <= MAX_ASN:
            return None

        return asn

    def _find_rdap_servers(self, asn: int) -> list[str]:
        bootstrap = self._get_bootstrap()
        matching_entries: list[tuple[int, list[str]]] = []

        for entry in bootstrap["services"]:
            if not isinstance(entry, list) or len(entry) != 2:
                continue

            ranges, servers = entry

            if not isinstance(ranges, list) or not isinstance(servers, list):
                continue

            ranges, servers = entry

            valid_servers = [
                server
                for server in servers
                if isinstance(server, str)
                and server.startswith("https://")
            ]

            if not valid_servers:
                continue

            for asn_range in ranges:
                parsed_range = self._parse_asn_range(asn_range)

                if parsed_range is None:
                    continue

                start, end = parsed_range

                if start <= asn <= end:
                    matching_entries.append(
                        (end - start, valid_servers)
                    )

        if not matching_entries:
            return []

        smallest_range = min(
            range_size
            for range_size, _ in matching_entries
        )

        return [
            server
            for range_size, servers in matching_entries
            if range_size == smallest_range
            for server in servers
        ]

    @staticmethod
    def _parse_asn_range(value: Any) -> tuple[int, int] | None:
        if not isinstance(value, str):
            return None

        parts = value.split("-", maxsplit=1)

        try:
            if len(parts) == 1:
                start = end = int(parts[0])
            else:
                start = int(parts[0])
                end = int(parts[1])
        except ValueError:
            return None

        if not 0 <= start <= end <= MAX_ASN:
            return None

        return start, end

    def _get_bootstrap(self) -> dict[str, Any]:
        if self._bootstrap_cache is not None:
            return self._bootstrap_cache

        response = self._client.get(IANA_ASN_BOOTSTRAP_URL)
        response.raise_for_status()

        data = response.json()

        if not isinstance(data, dict):
            raise ValueError("IANA bootstrap response must be a JSON object")

        services = data.get("services")

        if not isinstance(services, list):
            raise ValueError("Invalid IANA bootstrap: missing services list")

        self._bootstrap_cache = data
        return data

    @staticmethod
    def _elapsed_ms(start_time: float) -> float:
        return round((time.perf_counter() - start_time) * 1000, 2)
