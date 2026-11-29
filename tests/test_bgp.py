import httpx
import pytest

from tartarnet.bgp.lookup import BGPLookup

RIPESTAT_URL = (
    "https://stat.ripe.net/data/network-info/data.json"
)


def create_lookup(handler):
    transport = httpx.MockTransport(handler)
    client = httpx.Client(transport=transport)

    return BGPLookup(client=client), client


def successful_response(
    prefix: str | None = "1.1.1.0/24",
    asns: list | None = None,
) -> dict:
    if asns is None:
        asns = [{"asn": 13335}]

    return {
        "status": "ok",
        "data": {
            "prefix": prefix,
            "asns": asns,
        },
    }


def test_ipv4_lookup_success():
    def handler(request):
        assert request.url.host == "stat.ripe.net"
        assert request.url.path.endswith("network-info/data.json")
        assert request.url.params["resource"] == "1.1.1.1"

        return httpx.Response(
            200,
            json=successful_response(),
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is True
    assert result.query == "1.1.1.1"
    assert result.prefix == "1.1.1.0/24"
    assert result.asns == (13335,)
    assert result.status_code == 200
    assert result.error is None
    assert result.response_time_ms >= 0

    client.close()


def test_ipv6_lookup_success():
    def handler(request):
        assert request.url.params["resource"] == "2001:4860:4860::8888"

        return httpx.Response(
            200,
            json=successful_response(
                prefix="2001:4860::/32",
                asns=[{"asn": 15169}],
            ),
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("2001:4860:4860::8888")

    assert result.success is True
    assert result.query == "2001:4860:4860::8888"
    assert result.prefix == "2001:4860::/32"
    assert result.asns == (15169,)

    client.close()


def test_lookup_normalizes_ip():
    def handler(request):
        assert request.url.params["resource"] == "1.1.1.1"

        return httpx.Response(
            200,
            json=successful_response(),
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("  1.1.1.1  ")

    assert result.success is True
    assert result.query == "1.1.1.1"

    client.close()


def test_lookup_multiple_asns():
    def handler(request):
        return httpx.Response(
            200,
            json=successful_response(
                asns=[
                    {"asn": 13335},
                    {"asn": 15169},
                    {"asn": 3356},
                ],
            ),
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is True
    assert result.asns == (13335, 15169, 3356)

    client.close()


def test_lookup_without_prefix():
    def handler(request):
        return httpx.Response(
            200,
            json=successful_response(prefix=None),
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is True
    assert result.prefix is None

    client.close()


def test_lookup_without_asns():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "data": {
                    "prefix": "1.1.1.0/24",
                },
            },
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is True
    assert result.asns == ()

    client.close()


def test_lookup_invalid_ip():
    def handler(request):
        pytest.fail("HTTP request should not be performed.")

    lookup, client = create_lookup(handler)

    result = lookup.lookup("999.999.999.999")

    assert result.success is False
    assert result.prefix is None
    assert result.asns == ()
    assert result.error == "Invalid IP address."

    client.close()


def test_lookup_http_error():
    def handler(request):
        return httpx.Response(503)

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.status_code == 503
    assert result.error == "HTTP error: 503"

    client.close()


def test_lookup_timeout():
    def handler(request):
        raise httpx.ReadTimeout("Request timed out.")

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "RIPEstat request timed out."
    assert result.status_code is None

    client.close()


def test_lookup_request_error():
    def handler(request):
        raise httpx.ConnectError("Connection failed.")

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error.startswith("HTTP request failed:")
    assert result.status_code is None

    client.close()


def test_lookup_invalid_json():
    def handler(request):
        return httpx.Response(
            200,
            content=b"not valid json",
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error is not None

    client.close()


def test_lookup_non_dictionary_response():
    def handler(request):
        return httpx.Response(
            200,
            json=["unexpected", "response"],
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "Invalid RIPEstat response format."

    client.close()


def test_lookup_api_error_status():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "status": "error",
                "errormsg": "Resource not found.",
            },
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "Resource not found."
    assert result.status_code == 200

    client.close()


def test_lookup_invalid_data_structure():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "data": [],
            },
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "Missing or invalid response data."

    client.close()


def test_lookup_invalid_prefix_type():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "data": {
                    "prefix": 12345,
                    "asns": [],
                },
            },
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "Invalid BGP prefix in response."

    client.close()


@pytest.mark.parametrize(
    "raw_asns",
    [
        "13335",
        None,
        13335,
        {"asn": 13335},
    ],
)
def test_lookup_invalid_asn_collection(raw_asns):
    def handler(request):
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "data": {
                    "prefix": "1.1.1.0/24",
                    "asns": raw_asns,
                },
            },
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "Invalid ASN data in RIPEstat response."

    client.close()


@pytest.mark.parametrize(
    "raw_asn",
    [
        None,
        True,
        False,
        "invalid",
        "",
        [],
        {},
    ],
)
def test_lookup_invalid_asn_value(raw_asn):
    def handler(request):
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "data": {
                    "prefix": "1.1.1.0/24",
                    "asns": [raw_asn],
                },
            },
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "Invalid ASN value in RIPEstat response."

    client.close()


@pytest.mark.parametrize(
    "raw_asn",
    [
        -1,
        4_294_967_296,
    ],
)
def test_lookup_asn_out_of_range(raw_asn):
    def handler(request):
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "data": {
                    "prefix": "1.1.1.0/24",
                    "asns": [{"asn": raw_asn}],
                },
            },
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is False
    assert result.error == "ASN value is outside the valid range."

    client.close()


def test_lookup_asn_string_value():
    def handler(request):
        return httpx.Response(
            200,
            json=successful_response(
                asns=[{"asn": "13335"}],
            ),
        )

    lookup, client = create_lookup(handler)

    result = lookup.lookup("1.1.1.1")

    assert result.success is True
    assert result.asns == (13335,)

    client.close()


def test_invalid_timeout():
    with pytest.raises(ValueError, match="Timeout must be greater than zero."):
        BGPLookup(timeout=0)


def test_negative_timeout():
    with pytest.raises(ValueError, match="Timeout must be greater than zero."):
        BGPLookup(timeout=-1)


def test_context_manager_closes_owned_client():
    lookup = BGPLookup()

    with lookup as client:
        assert client is lookup
        assert lookup.client.is_closed is False

    assert lookup.client.is_closed is True


def test_injected_client_is_not_closed_by_context_manager():
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200)
    )
    client = httpx.Client(transport=transport)

    with BGPLookup(client=client):
        pass

    assert client.is_closed is False

    client.close()