from tartarnet.dns_security.models import DNSLookupInfo


class FakeDNSResolver:
    def __init__(self, responses=None):
        self.responses = responses or {}
        self.calls = []

    def resolve(self, domain, record_type):
        domain = domain.lower().rstrip(".")
        record_type = record_type.upper()

        self.calls.append((domain, record_type))

        return self.responses.get(
            (domain, record_type),
            DNSLookupInfo(
                query=domain,
                record_type=record_type,
                records=(),
                success=True,
            ),
        )