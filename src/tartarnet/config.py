from dataclasses import dataclass, field


@dataclass(frozen=True)
class DNSConfig:
    """DNS resolver configuration."""

    nameservers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")
    timeout: float = 3.0
    record_types: tuple[str, ...] = (
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT",
        "CNAME",
    )

    def __post_init__(self) -> None:
        if self.timeout <= 0:
            raise ValueError("DNS timeout must be greater than zero")

        if not self.nameservers:
            raise ValueError("At least one DNS nameserver is required")

        if not self.record_types:
            raise ValueError("At least one DNS record type is required")


@dataclass(frozen=True)
class TartarnetConfig:
    """Main application configuration."""

    dns: DNSConfig = field(default_factory=DNSConfig)


config = TartarnetConfig()