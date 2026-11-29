from typing import Any

import httpx
import pytest

from tartarnet.asn.lookup import (
    IANA_ASN_BOOTSTRAP_URL,
    ASNLookup,
)


def create_bootstrap(
    services: list[list[Any]],
) -> dict[str, Any]:
    return {
        "version": "1.0",
        "publication": "2026-01-01T00:00:00Z",
        "description": "ASN RDAP Bootstrap",
        "services": services,
    }


def create_http_client(
    handler: Any,
) -> httpx.Client:
    return httpx.Client(
        transport=httpx.MockTransport(handler),
    )


def test_lookup_asn_success() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15169-15169"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    rdap_data = {
        "objectClassName": "autnum",
        "handle": "AS15169",
        "name": "GOOGLE",
        "country": "US",
        "startAutnum": 15169,
        "endAutnum": 15169,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        if str(request.url) == (
            "https://rdap.example.com/autnum/15169"
        ):
            return httpx.Response(200, json=rdap_data)

        return httpx.Response(404)

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup("AS15169")

    assert result.success is True
    assert result.query == "AS15169"
    assert result.asn == 15169
    assert result.data == rdap_data
    assert result.rdap_server == "https://rdap.example.com"
    assert result.status_code == 200
    assert result.response_time_ms is not None
    assert result.error is None


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("AS15169", 15169),
        ("as15169", 15169),
        ("15169", 15169),
        ("  AS15169  ", 15169),
        (15169, 15169),
        ("AS0", 0),
        (0, 0),
        ("AS4294967295", 4294967295),
        (4294967295, 4294967295),
    ],
)
def test_normalize_asn_valid(
    target: object,
    expected: int,
) -> None:
    assert ASNLookup._normalize_asn(target) == expected


@pytest.mark.parametrize(
    "target",
    [
        "",
        "AS",
        "ASABC",
        "ABC15169",
        "15169.5",
        "-1",
        "-15169",
        "4294967296",
        4294967296,
        -1,
        True,
        False,
        None,
        15.5,
        [],
    ],
)
def test_normalize_asn_invalid(target: object) -> None:
    assert ASNLookup._normalize_asn(target) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("15169", (15169, 15169)),
        ("15169-15170", (15169, 15170)),
        ("0-4294967295", (0, 4294967295)),
    ],
)
def test_parse_asn_range_valid(
    value: str,
    expected: tuple[int, int],
) -> None:
    assert ASNLookup._parse_asn_range(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "invalid",
        "15169-",
        "-15169",
        "15170-15169",
        "-1",
        "4294967296",
        "15169-4294967296",
        None,
        15169,
    ],
)
def test_parse_asn_range_invalid(value: Any) -> None:
    assert ASNLookup._parse_asn_range(value) is None


def test_lookup_accepts_integer_asn() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15169-15169"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, json={"name": "GOOGLE"})

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is True
    assert result.query == "AS15169"
    assert result.asn == 15169


def test_lookup_uses_smallest_matching_range() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15000-16000"],
                ["https://rdap.general.example.com"],
            ],
            [
                ["15169-15169"],
                ["https://rdap.specific.example.com"],
            ],
        ]
    )

    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))

        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, json={"name": "SPECIFIC"})

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is True
    assert result.rdap_server == "https://rdap.specific.example.com"
    assert (
        "https://rdap.specific.example.com/autnum/15169"
        in requested_urls
    )
    assert (
        "https://rdap.general.example.com/autnum/15169"
        not in requested_urls
    )


def test_lookup_no_matching_server() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["100-200"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=bootstrap)

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is False
    assert result.error == "No RDAP server found for this ASN"


def test_bootstrap_is_cached() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15000-16000"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    bootstrap_requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal bootstrap_requests

        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            bootstrap_requests += 1
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, json={"name": "TEST-AS"})

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)

        first_result = client.lookup(15169)
        second_result = client.lookup(15170)

    assert first_result.success is True
    assert second_result.success is True
    assert bootstrap_requests == 1


def test_lookup_bootstrap_http_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is False
    assert result.error is not None
    assert "ASN bootstrap lookup failed" in result.error


def test_lookup_invalid_bootstrap_structure() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"invalid": "structure"})

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is False
    assert result.error is not None
    assert "ASN bootstrap lookup failed" in result.error


def test_lookup_rdap_http_error() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15169-15169"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(500)

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is False
    assert result.status_code == 500
    assert result.error is not None
    assert "ASN RDAP request failed" in result.error


def test_lookup_retries_next_server() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15169-15169"],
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

        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        if "first.example.com" in str(request.url):
            return httpx.Response(503)

        return httpx.Response(200, json={"name": "SUCCESS"})

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is True
    assert result.rdap_server == "https://rdap.second.example.com"
    assert result.data == {"name": "SUCCESS"}
    assert len(requested_urls) == 3


def test_lookup_invalid_json_response() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15169-15169"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, text="not valid json")

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is False
    assert result.error is not None
    assert "ASN RDAP request failed" in result.error


def test_lookup_rejects_non_object_response() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15169-15169"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, json=["unexpected", "list"])

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is False
    assert result.error is not None
    assert "RDAP response must be a JSON object" in result.error


def test_lookup_timeout() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15169-15169"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        raise httpx.ReadTimeout("Request timed out", request=request)

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.success is False
    assert result.error is not None
    assert "ASN RDAP request failed" in result.error


@pytest.mark.parametrize("timeout", [0, -1, -5.0])
def test_invalid_timeout(timeout: float) -> None:
    with pytest.raises(
        ValueError,
        match="ASN lookup timeout must be greater than zero",
    ):
        ASNLookup(timeout=timeout)


def test_result_properties() -> None:
    bootstrap = create_bootstrap(
        [
            [
                ["15169-15169"],
                ["https://rdap.example.com"],
            ]
        ]
    )

    rdap_data = {
        "name": "GOOGLE",
        "country": "US",
        "startAutnum": 15169,
        "endAutnum": 15169,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == IANA_ASN_BOOTSTRAP_URL:
            return httpx.Response(200, json=bootstrap)

        return httpx.Response(200, json=rdap_data)

    with create_http_client(handler) as http_client:
        client = ASNLookup(client=http_client)
        result = client.lookup(15169)

    assert result.name == "GOOGLE"
    assert result.country == "US"
    assert result.start_autnum == 15169
    assert result.end_autnum == 15169


def test_result_properties_without_data() -> None:
    from tartarnet.asn.lookup import ASNResult

    result = ASNResult(
        query="AS15169",
        asn=15169,
        success=False,
    )

    assert result.name is None
    assert result.country is None
    assert result.start_autnum is None
    assert result.end_autnum is None


def test_context_manager() -> None:
    with ASNLookup() as client:
        assert isinstance(client, ASNLookup)
