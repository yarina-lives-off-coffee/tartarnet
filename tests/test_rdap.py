from typing import Any

import httpx
import pytest

from tartarnet.rdap.client import (
    IANA_BOOTSTRAP_URLS,
    RDAPClient,
)


def create_bootstrap(
    services: list[list[Any]],
) -> dict[str, Any]:
    return {
        "version": "1.0",
        "publication": "2026-01-01T00:00:00Z",
        "description": "RDAP Bootstrap",
        "services": services,
    }


def create_http_client(
    handler: Any,
) -> httpx.Client:
    return httpx.Client(
        transport=httpx.MockTransport(handler),
    )


def test_lookup_ipv4_success() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["8.0.0.0/8"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    rdap_data = {
        "objectClassName": "ip network",
        "handle": "EXAMPLE-NET",
        "startAddress": "8.8.8.0",
        "endAddress": "8.8.8.255",
        "name": "Example Network",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_BOOTSTRAP_URLS[4]:
            return httpx.Response(200, json=bootstrap)

        if str(request.url) == "https://rdap.example.com/ip/8.8.8.8":
            return httpx.Response(200, json=rdap_data)

        return httpx.Response(404)

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("8.8.8.8")

    assert result.success is True
    assert result.query == "8.8.8.8"
    assert result.data == rdap_data
    assert result.rdap_server == "https://rdap.example.com"
    assert result.status_code == 200
    assert result.response_time_ms is not None
    assert result.error is None


def test_lookup_ipv6_success() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["2001:4860::/32"],
                ["https://rdap.ipv6.example.com"],
            ]
        ]
    )

    rdap_data = {
        "objectClassName": "ip network",
        "handle": "EXAMPLE-IPV6",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_BOOTSTRAP_URLS[6]:
            return httpx.Response(200, json=bootstrap)

        if str(request.url) == (
            "https://rdap.ipv6.example.com/ip/2001:4860::8888"
        ):
            return httpx.Response(200, json=rdap_data)

        return httpx.Response(404)

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("2001:4860::8888")

    assert result.success is True
    assert result.query == "2001:4860::8888"
    assert result.data == rdap_data


@pytest.mark.parametrize(
    "target",
    [
        "",
        "invalid",
        "999.999.999.999",
        "example.com",
        "192.168.1.999",
    ],
)
def test_lookup_invalid_ip(target: str) -> None:
    with create_http_client(
        lambda request: httpx.Response(200)
    ) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup(target)

    assert result.success is False
    assert result.error == "Invalid IPv4 or IPv6 address"


def test_lookup_uses_longest_prefix_match() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["8.0.0.0/8"],
                ["https://rdap.general.example.com"],
            ],
            [
                ["8.8.8.0/24"],
                ["https://rdap.specific.example.com"],
            ],
        ]
    )

    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))

        if str(request.url) == IANA_BOOTSTRAP_URLS[4]:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(
            200,
            json={"handle": "SPECIFIC-NETWORK"},
        )

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("8.8.8.8")

    assert result.success is True
    assert result.rdap_server == "https://rdap.specific.example.com"
    assert (
        "https://rdap.specific.example.com/ip/8.8.8.8"
        in requested_urls
    )
    assert (
        "https://rdap.general.example.com/ip/8.8.8.8"
        not in requested_urls
    )


def test_lookup_no_matching_server() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["8.0.0.0/8"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=bootstrap)

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "No RDAP server found for this IP address"


def test_bootstrap_is_cached() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["8.0.0.0/8"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    bootstrap_requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal bootstrap_requests

        if str(request.url) == IANA_BOOTSTRAP_URLS[4]:
            bootstrap_requests += 1
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, json={"handle": "TEST-NET"})

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)

        first_result = client.lookup("8.8.8.8")
        second_result = client.lookup("8.8.4.4")

    assert first_result.success is True
    assert second_result.success is True
    assert bootstrap_requests == 1


def test_lookup_bootstrap_http_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("8.8.8.8")

    assert result.success is False
    assert result.error is not None
    assert "RDAP bootstrap lookup failed" in result.error


def test_lookup_rdap_http_error() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["8.0.0.0/8"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_BOOTSTRAP_URLS[4]:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(500)

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("8.8.8.8")

    assert result.success is False
    assert result.status_code == 500
    assert result.error is not None
    assert "RDAP request failed" in result.error


def test_lookup_retries_next_server() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["8.0.0.0/8"],
                [
                    "https://rdap.first.example.com",
                    "https://rdap.second.example.com",
                ],
            ]
        ]
    )

    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))

        if str(request.url) == IANA_BOOTSTRAP_URLS[4]:
            return httpx.Response(200, json=bootstrap)

        if "first.example.com" in str(request.url):
            return httpx.Response(503)

        return httpx.Response(200, json={"handle": "SUCCESS"})

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("8.8.8.8")

    assert result.success is True
    assert result.rdap_server == "https://rdap.second.example.com"
    assert result.data == {"handle": "SUCCESS"}
    assert len(requested_urls) == 3


def test_lookup_invalid_json_response() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["8.0.0.0/8"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_BOOTSTRAP_URLS[4]:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, text="not valid json")

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("8.8.8.8")

    assert result.success is False
    assert result.error is not None
    assert "RDAP request failed" in result.error


def test_lookup_rejects_non_object_response() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["8.0.0.0/8"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_BOOTSTRAP_URLS[4]:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, json=["unexpected", "list"])

    with create_http_client(handler) as http_client:
        client = RDAPClient(client=http_client)
        result = client.lookup("8.8.8.8")

    assert result.success is False
    assert result.error is not None
    assert "RDAP response must be a JSON object" in result.error


@pytest.mark.parametrize("timeout", [0, -1, -5.0])
def test_invalid_timeout(timeout: float) -> None:
    with pytest.raises(
        ValueError,
        match="RDAP timeout must be greater than zero",
    ):
        RDAPClient(timeout=timeout)


def test_unsupported_bootstrap_ip_version() -> None:
    with pytest.raises(
        ValueError,
        match="Unsupported IP version",
    ):
        with create_http_client(
            lambda request: httpx.Response(200)
        ) as http_client:
            client = RDAPClient(client=http_client)
            client._get_bootstrap(5)