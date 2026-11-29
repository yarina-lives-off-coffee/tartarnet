
from dataclasses import FrozenInstanceError

import pytest

from tartarnet.config import DNSConfig, TartarnetConfig, config


def test_dns_config_default_values() -> None:
    dns_config = DNSConfig()

    assert dns_config.nameservers == ("1.1.1.1", "8.8.8.8")
    assert dns_config.timeout == 3.0
    assert dns_config.record_types == (
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT",
        "CNAME",
    )


def test_tartarnet_config_uses_default_dns_config() -> None:
    app_config = TartarnetConfig()

    assert isinstance(app_config.dns, DNSConfig)
    assert app_config.dns == DNSConfig()


def test_global_config_is_tartarnet_config() -> None:
    assert isinstance(config, TartarnetConfig)
    assert isinstance(config.dns, DNSConfig)


def test_dns_config_accepts_custom_values() -> None:
    dns_config = DNSConfig(
        nameservers=("192.168.1.1", "192.168.1.2"),
        timeout=5.0,
        record_types=("A", "MX", "TXT"),
    )

    assert dns_config.nameservers == (
        "192.168.1.1",
        "192.168.1.2",
    )
    assert dns_config.timeout == 5.0
    assert dns_config.record_types == ("A", "MX", "TXT")


@pytest.mark.parametrize("timeout", [0, -1, -5.0])
def test_dns_config_rejects_invalid_timeout(
    timeout: float,
) -> None:
    with pytest.raises(
        ValueError,
        match="DNS timeout must be greater than zero",
    ):
        DNSConfig(timeout=timeout)


def test_dns_config_rejects_empty_nameservers() -> None:
    with pytest.raises(
        ValueError,
        match="At least one DNS nameserver is required",
    ):
        DNSConfig(nameservers=())


def test_dns_config_rejects_empty_record_types() -> None:
    with pytest.raises(
        ValueError,
        match="At least one DNS record type is required",
    ):
        DNSConfig(record_types=())


def test_dns_config_is_immutable() -> None:
    dns_config = DNSConfig()

    with pytest.raises(FrozenInstanceError):
        setattr(dns_config, "timeout", 5.0)


def test_tartarnet_config_is_immutable() -> None:
    app_config = TartarnetConfig()

    with pytest.raises(FrozenInstanceError):
        setattr(app_config, "dns", DNSConfig(timeout=5.0))
