
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

IANA_BOOTSTRAP_URLS = {
    4: "https://data.iana.org/rdap/ipv4.json",
    6: "https://data.iana.org/rdap/ipv6.json",
}

USER_AGENT = "Tartarnet/0.1.0"


@dataclass(frozen=True)
class RDAPResult:
    query: str
    success: bool
    data: dict[str, Any] | None = None
    rdap_server: str | None = None
    status_code: int | None = None
    response_time_ms: float | None = None
    error: str | None = None


class RDAPClient:
    def __init__(
        self,
        timeout: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("RDAP timeout must be greater than zero")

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

        self._bootstrap_cache: dict[int, dict[str, Any]] = {}

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> RDAPClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def lookup(self, target: str) -> RDAPResult:
        start_time = time.perf_counter()

        try:
            address = ipaddress.ip_address(target.strip())
        except ValueError:
            return RDAPResult(
                query=target,
                success=False,
                error="Invalid IPv4 or IPv6 address",
            )

        try:
            servers = self._find_rdap_servers(address)
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            return RDAPResult(
                query=str(address),
                success=False,
                response_time_ms=self._elapsed_ms(start_time),
                error=f"RDAP bootstrap lookup failed: {exc}",
            )

        if not servers:
            return RDAPResult(
                query=str(address),
                success=False,
                response_time_ms=self._elapsed_ms(start_time),
                error="No RDAP server found for this IP address",
            )

        last_error: str | None = None
        last_status_code: int | None = None

        for server in servers:
            url = f"{server.rstrip('/')}/ip/{quote(str(address), safe=':')}"

            try:
                response = self._client.get(url)
                last_status_code = response.status_code
                response.raise_for_status()

                data = response.json()

                if not isinstance(data, dict):
                    raise ValueError("RDAP response must be a JSON object")

                return RDAPResult(
                    query=str(address),
                    success=True,
                    data=data,
                    rdap_server=server,
                    status_code=response.status_code,
                    response_time_ms=self._elapsed_ms(start_time),
                )

            except (httpx.HTTPError, ValueError) as exc:
                last_error = str(exc)

        return RDAPResult(
            query=str(address),
            success=False,
            rdap_server=servers[-1],
            status_code=last_status_code,
            response_time_ms=self._elapsed_ms(start_time),
            error=f"RDAP request failed: {last_error}",
        )

    def _find_rdap_servers(
        self,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> list[str]:
        bootstrap = self._get_bootstrap(address.version)
        matching_entries: list[
            tuple[int, list[str]]
        ] = []

        for entry in bootstrap["services"]:
            if (
                not isinstance(entry, list)
                or len(entry) != 2
                or not isinstance(entry[0], list)
                or not isinstance(entry[1], list)
            ):
                continue

            prefixes, servers = entry

            valid_servers = [
                server
                for server in servers
                if isinstance(server, str)
                and server.startswith("https://")
            ]

            if not valid_servers:
                continue

            for prefix in prefixes:
                try:
                    network = ipaddress.ip_network(prefix)
                except ValueError:
                    continue

                if (
                    network.version == address.version
                    and address in network
                ):
                    matching_entries.append(
                        (network.prefixlen, valid_servers)
                    )

        if not matching_entries:
            return []

        longest_prefix = max(
            prefix_length
            for prefix_length, _ in matching_entries
        )

        return [
            server
            for prefix_length, servers in matching_entries
            if prefix_length == longest_prefix
            for server in servers
        ]

    def _get_bootstrap(self, ip_version: int) -> dict[str, Any]:
        if ip_version not in IANA_BOOTSTRAP_URLS:
            raise ValueError(f"Unsupported IP version: {ip_version}")

        if ip_version in self._bootstrap_cache:
            return self._bootstrap_cache[ip_version]

        url = IANA_BOOTSTRAP_URLS[ip_version]
        response = self._client.get(url)
        response.raise_for_status()

        data = response.json()

        if not isinstance(data, dict):
            raise ValueError("IANA bootstrap response must be a JSON object")

        services = data.get("services")

        if not isinstance(services, list):
            raise ValueError("Invalid IANA bootstrap: missing services list")

        self._bootstrap_cache[ip_version] = data
        return data

    @staticmethod
    def _elapsed_ms(start_time: float) -> float:
        return round((time.perf_counter() - start_time) * 1000, 2)
