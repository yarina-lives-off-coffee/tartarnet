import dns.resolver
import pytest

from tartarnet.dns.resolver import DNSResolver, DNSResult


def test_resolve_returns_records(monkeypatch):
    resolver = DNSResolver()
    fake_answer = [
        type("FakeRecord", (), {"to_text": lambda self: "93.184.216.34"})()
    ]

    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        lambda domain, record_type: fake_answer,
    )

    result = resolver.resolve("example.com", "A")

    assert result.success is True
    assert result.domain == "example.com"
    assert result.record_type == "A"
    assert result.records == ("93.184.216.34",)
    assert result.error is None
    assert result.response_time_ms >= 0


def test_resolve_normalizes_input(monkeypatch):
    resolver = DNSResolver()
    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        lambda domain, record_type: [],
    )

    result = resolver.resolve("  EXAMPLE.COM.  ", " a ")

    assert result.domain == "example.com"
    assert result.record_type == "A"
    assert result.success is True


def test_resolve_no_answer(monkeypatch):
    resolver = DNSResolver()

    def raise_no_answer(domain, record_type):
        raise dns.resolver.NoAnswer()

    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        raise_no_answer,
    )

    result = resolver.resolve("example.com", "MX")

    assert result.success is True
    assert result.records == ()
    assert result.error is None


def test_resolve_nxdomain(monkeypatch):
    resolver = DNSResolver()

    def raise_nxdomain(domain, record_type):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        raise_nxdomain,
    )

    result = resolver.resolve("does-not-exist.example", "A")

    assert result.success is False
    assert result.records == ()
    assert result.error == "domain does not exist"


def test_unsupported_record_type():
    resolver = DNSResolver()

    result = resolver.resolve("example.com", "SOA")

    assert result.success is False
    assert result.records == ()
    assert result.error == "unsupported DNS record type: SOA"


def test_empty_domain():
    resolver = DNSResolver()

    result = resolver.resolve("   ", "A")

    assert result.success is False
    assert result.error == "domain cannot be empty"


def test_invalid_timeout():
    with pytest.raises(ValueError, match="timeout must be greater than zero"):
        DNSResolver(timeout=0)


@pytest.mark.parametrize(
    "record_type",
    ["A", "AAAA", "MX", "NS", "TXT", "CNAME"],
)
def test_supported_record_types(record_type, monkeypatch):
    resolver = DNSResolver()
    received_queries = []

    fake_answer = [
        type(
            "FakeRecord",
            (),
            {"to_text": lambda self: "test-record"},
        )()
    ]

    def fake_resolve(domain, query_type):
        received_queries.append((domain, query_type))
        return fake_answer

    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        fake_resolve,
    )

    result = resolver.resolve("example.com", record_type)

    assert result.success is True
    assert result.record_type == record_type
    assert result.records == ("test-record",)
    assert received_queries == [("example.com", record_type)]



def test_resolve_no_nameservers(monkeypatch):
    resolver = DNSResolver()

    def raise_no_nameservers(_domain, _record_type):
        raise dns.resolver.NoNameservers()

    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        raise_no_nameservers,
    )

    result = resolver.resolve("example.com", "A")

    assert result.success is False
    assert result.records == ()
    assert result.error == "no nameservers available"



def test_resolve_timeout(monkeypatch):
    resolver = DNSResolver()

    def raise_timeout(_domain, _record_type):
        raise dns.resolver.LifetimeTimeout(
            timeout=1.0,
            errors=[],
        )

    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        raise_timeout,
    )

    result = resolver.resolve("example.com", "A")

    assert result.success is False
    assert result.records == ()
    assert result.error == "DNS query timed out"



def test_resolve_generic_dns_error(monkeypatch):
    resolver = DNSResolver()

    def raise_dns_error(_domain, _record_type):
        raise dns.exception.DNSException("unexpected DNS failure")

    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        raise_dns_error,
    )

    result = resolver.resolve("example.com", "A")

    assert result.success is False
    assert result.records == ()
    assert result.error == "DNS error: unexpected DNS failure"



def test_resolve_network_error(monkeypatch):
    resolver = DNSResolver()

    def raise_network_error(_domain, _record_type):
        raise OSError("network unavailable")

    monkeypatch.setattr(
        resolver.resolver,
        "resolve",
        raise_network_error,
    )

    result = resolver.resolve("example.com", "A")

    assert result.success is False
    assert result.records == ()
    assert result.error == "network error: network unavailable"



def test_resolve_all_queries_supported_records(monkeypatch):
    resolver = DNSResolver()
    received_queries = []

    def fake_resolve(domain, record_type):
        received_queries.append((domain, record_type))

        return DNSResult(
            domain=domain,
            record_type=record_type,
            records=(f"test-{record_type}",),
            success=True,
            response_time_ms=1.0,
        )

    monkeypatch.setattr(resolver, "resolve", fake_resolve)

    results = resolver.resolve_all("example.com")

    expected_types = [
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT",
        "CNAME",
    ]

    assert list(results.keys()) == expected_types
    assert len(results) == 6
    assert all(result.success for result in results.values())
    assert len(received_queries) == 6


def test_resolve_all_preserves_individual_failures(monkeypatch):
    resolver = DNSResolver()

    def fake_resolve(domain, record_type):
        if record_type == "MX":
            return DNSResult(
                domain=domain,
                record_type=record_type,
                records=(),
                success=False,
                response_time_ms=1.0,
                error="DNS query failed",
            )

        return DNSResult(
            domain=domain,
            record_type=record_type,
            records=("test-record",),
            success=True,
            response_time_ms=1.0,
        )

    monkeypatch.setattr(resolver, "resolve", fake_resolve)

    results = resolver.resolve_all("example.com")

    assert results["A"].success is True
    assert results["MX"].success is False
    assert results["MX"].error == "DNS query failed"
    assert results["NS"].success is True
