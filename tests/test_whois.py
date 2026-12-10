import pytest

from tartarnet.whois.client import (
    IANA_WHOIS_SERVER,
    WHOIS_PORT,
    WHOISClient,
    WHOISResult,
)


class FakeSocket:

    def __init__(self, response: bytes) -> None:
        self.response = response
        self.sent_data: list[bytes] = []
        self.closed = False

    def __enter__(self) -> "FakeSocket":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.closed = True
        return None

    def sendall(self, data: bytes) -> None:
        self.sent_data.append(data)

    def recv(self, buffer_size: int) -> bytes:
        chunk = self.response[:buffer_size]
        self.response = self.response[buffer_size:]
        return chunk


def create_socket_factory(
    responses: list[bytes],
    calls: list[tuple[tuple[str, int], float]] | None = None,
):
    recorded_calls = [] if calls is None else calls

    sockets = []

    def socket_factory(address, timeout):
        recorded_calls.append((address, timeout))

        response = responses.pop(0)
        connection = FakeSocket(response)
        sockets.append(connection)

        return connection

    return socket_factory, recorded_calls, sockets


def successful_iana_response(
    server: str = "whois.verisign-grs.com",
) -> bytes:
    return f"domain: COM\nwhois: {server}\n".encode()


def successful_registry_response() -> bytes:
    return (
        b"Domain Name: EXAMPLE.COM\n"
        b"Registrar: Example Registrar\n"
        b"Creation Date: 1995-08-14T04:00:00Z\n"
        b"Registry Expiry Date: 2027-08-13T04:00:00Z\n"
        b"Name Server: NS1.EXAMPLE.COM\n"
        b"Name Server: NS2.EXAMPLE.COM\n"
        b"Updated Date: 2025-01-01T00:00:00Z\n"
    )


def test_successful_whois_lookup():
    responses = [
        successful_iana_response(),
        successful_registry_response(),
    ]

    socket_factory, calls, sockets = create_socket_factory(responses)

    with WHOISClient(socket_factory=socket_factory) as client:
        result = client.lookup("EXAMPLE.COM")

    assert result.success is True
    assert result.query == "example.com"
    assert result.server == "whois.verisign-grs.com"
    assert result.raw_response is not None
    assert "Domain Name: EXAMPLE.COM" in result.raw_response
    assert result.response_time_ms >= 0
    assert result.error is None

    assert calls == [
        ((IANA_WHOIS_SERVER, WHOIS_PORT), 5.0),
        (("whois.verisign-grs.com", WHOIS_PORT), 5.0),
    ]

    assert sockets[0].sent_data == [b"com\r\n"]
    assert sockets[1].sent_data == [b"example.com\r\n"]

    assert all(connection.closed for connection in sockets)


def test_lookup_normalizes_domain():
    responses = [
        successful_iana_response(),
        successful_registry_response(),
    ]

    socket_factory, _, sockets = create_socket_factory(responses)

    client = WHOISClient(socket_factory=socket_factory)
    result = client.lookup("ExAmPlE.CoM")

    assert result.success is True
    assert result.query == "example.com"
    assert sockets[1].sent_data == [b"example.com\r\n"]


def test_lookup_rejects_invalid_domain():
    socket_factory, calls, _ = create_socket_factory([])

    client = WHOISClient(socket_factory=socket_factory)
    result = client.lookup("invalid_domain")

    assert result.success is False
    assert result.server is None
    assert result.error is not None
    assert calls == []


def test_lookup_fails_when_iana_does_not_provide_server():
    responses = [
        b"domain: COM\nstatus: ACTIVE\n",
    ]

    socket_factory, _, _ = create_socket_factory(responses)

    client = WHOISClient(socket_factory=socket_factory)
    result = client.lookup("example.com")

    assert result.success is False
    assert result.server == IANA_WHOIS_SERVER
    assert result.error == "IANA did not provide a WHOIS server"


def test_lookup_handles_connection_error():
    def socket_factory(_address, **_kwargs):
        raise OSError("Connection refused")

    client = WHOISClient(socket_factory=socket_factory)
    result = client.lookup("example.com")

    assert result.success is False
    assert result.error == "Connection refused"
    assert result.response_time_ms >= 0


def test_lookup_handles_timeout():
    responses = [successful_iana_response()]
    socket_factory, calls, _ = create_socket_factory(responses)

    def failing_factory(address, timeout):
        if len(calls) == 1:
            calls.append((address, timeout))
            raise TimeoutError("Connection timed out")

        return socket_factory(address, timeout)

    client = WHOISClient(socket_factory=failing_factory)
    result = client.lookup("example.com")

    assert result.success is False
    assert result.error == "Connection timed out"
    assert len(calls) == 2


def test_lookup_handles_registry_connection_error():
    responses = [successful_iana_response()]
    socket_factory, calls, _ = create_socket_factory(responses)

    def failing_registry_factory(address, timeout):
        if address[0] == "whois.verisign-grs.com":
            raise OSError("Registry unavailable")

        return socket_factory(address, timeout)

    client = WHOISClient(socket_factory=failing_registry_factory)
    result = client.lookup("example.com")

    assert result.success is False
    assert result.error == "Registry unavailable"
    assert result.query == "example.com"


def test_lookup_handles_oversized_response(monkeypatch):
    from tartarnet.whois import client as whois_module

    monkeypatch.setattr(whois_module, "MAX_RESPONSE_SIZE", 10)

    responses = [
        b"domain: COM\nwhois: whois.verisign-grs.com\n",
    ]

    socket_factory, _, _ = create_socket_factory(responses)

    client = WHOISClient(socket_factory=socket_factory)
    result = client.lookup("example.com")

    assert result.success is False
    assert result.error == "WHOIS response exceeded maximum size"


def test_extract_whois_server():
    response = (
        "domain: COM\n"
        "whois: whois.verisign-grs.com\n"
        "status: ACTIVE\n"
    )

    server = WHOISClient._extract_whois_server(response)

    assert server == "whois.verisign-grs.com"


def test_extract_whois_server_returns_none():
    response = "domain: COM\nstatus: ACTIVE\n"

    server = WHOISClient._extract_whois_server(response)

    assert server is None


def test_extract_whois_server_removes_trailing_dot():
    response = "whois: whois.example.com.\n"

    server = WHOISClient._extract_whois_server(response)

    assert server == "whois.example.com"


def test_whois_result_parses_fields():
    response = (
        "Domain Name: EXAMPLE.COM\n"
        "Registrar: Example Registrar\n"
        "Name Server: NS1.EXAMPLE.COM\n"
        "Name Server: NS2.EXAMPLE.COM\n"
        "% This is a comment\n"
        "# Another comment\n"
        "\n"
        "Invalid line without separator\n"
    )

    result = WHOISResult(
        query="example.com",
        success=True,
        raw_response=response,
    )

    assert result.fields["domain name"] == ["EXAMPLE.COM"]
    assert result.fields["registrar"] == ["Example Registrar"]
    assert result.fields["name server"] == [
        "NS1.EXAMPLE.COM",
        "NS2.EXAMPLE.COM",
    ]
    assert "%" not in result.fields
    assert "#" not in result.fields


def test_whois_result_preserves_values_with_colons():
    response = "Creation Date: 2025-01-01T10:30:00Z\n"

    result = WHOISResult(
        query="example.com",
        success=True,
        raw_response=response,
    )

    assert result.fields["creation date"] == [
        "2025-01-01T10:30:00Z"
    ]


def test_whois_result_empty_fields_without_response():
    result = WHOISResult(
        query="example.com",
        success=False,
        error="Lookup failed",
    )

    assert result.fields == {}


@pytest.mark.parametrize("timeout", [0, -1, -5.0])
def test_invalid_timeout(timeout):
    with pytest.raises(ValueError, match="WHOIS timeout"):
        WHOISClient(timeout=timeout)


def test_default_timeout():
    client = WHOISClient()

    assert client.timeout == 5.0


def test_context_manager():
    responses = [
        successful_iana_response(),
        successful_registry_response(),
    ]

    socket_factory, _, sockets = create_socket_factory(responses)

    with WHOISClient(socket_factory=socket_factory) as client:
        result = client.lookup("example.com")

    assert result.success is True
    assert all(connection.closed for connection in sockets)


def test_whois_client_does_not_require_external_connection():
    responses = [
        successful_iana_response(),
        successful_registry_response(),
    ]

    socket_factory, _, _ = create_socket_factory(responses)

    client = WHOISClient(socket_factory=socket_factory)
    result = client.lookup("example.com")

    assert result.success is True
