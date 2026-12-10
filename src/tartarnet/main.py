from tartarnet.asn.lookup import ASNLookup
from tartarnet.bgp import BGPLookup
from tartarnet.cli.banner import display_banner
from tartarnet.config import config
from tartarnet.core.validator import (
    IPClassification,
    TargetType,
    validate_target,
)
from tartarnet.dns.resolver import DNSResolver
from tartarnet.rdap.client import RDAPClient
from tartarnet.whois import WHOISClient


def display_validation_result(result) -> None:
    print("\n" + "=" * 50)
    print("TARGET VALIDATION")
    print("=" * 50)

    print(f"Target: {result.target}")
    print(f"Type: {result.target_type.value}")
    print(f"Valid: {result.is_valid}")

    if result.classification:
        print(f"Classification: {result.classification.value}")

    if result.asn is not None:
        print(f"ASN: AS{result.asn}")

    if result.error:
        print(f"Error: {result.error}")


def display_dns_results(results: dict) -> None:
    print("\n" + "=" * 50)
    print("DNS INTELLIGENCE")
    print("=" * 50)

    for record_type, result in results.items():
        print(f"\n[{record_type}]")

        if not result.success:
            print(f"  Error: {result.error}")
            continue

        if not result.records:
            print("  No records found")
            continue

        for record in result.records:
            print(f"  {record}")

        print(f"  Response time: {result.response_time_ms:.2f} ms")


def display_whois_result(result) -> None:
    print("\n" + "=" * 50)
    print("WHOIS DOMAIN INTELLIGENCE")
    print("=" * 50)

    if not result.success:
        print(f"Lookup failed: {result.error}")
        return

    print(f"Domain: {result.query}")
    print(f"WHOIS server: {result.server or 'Not available'}")

    fields = result.fields

    field_mapping = {
        "Registrar": ["registrar"],
        "Creation date": [
            "creation date",
            "created",
            "created on",
            "registration time",
        ],
        "Expiration date": [
            "registry expiry date",
            "expiration date",
            "expiry date",
            "paid-till",
        ],
        "Updated date": [
            "updated date",
            "last updated on",
            "last modified",
        ],
        "Registrant country": [
            "registrant country",
        ],
        "Domain status": [
            "domain status",
        ],
        "Name server": [
            "name server",
            "nserver",
        ],
    }

    for label, keys in field_mapping.items():
        values = []

        for key in keys:
            values.extend(fields.get(key, []))

        if values:
            print(f"\n{label}:")

            for value in dict.fromkeys(values):
                print(f"  {value}")

    print(f"\nResponse time: {result.response_time_ms:.2f} ms")


def display_rdap_result(result) -> None:
    print("\n" + "=" * 50)
    print("IP REGISTRATION INTELLIGENCE")
    print("=" * 50)

    if not result.success:
        print(f"Lookup failed: {result.error}")
        return

    data = result.data or {}

    print(f"Query: {result.query}")
    print(f"RDAP server: {result.rdap_server}")
    print(f"HTTP status: {result.status_code}")

    fields = {
        "Network name": "name",
        "Handle": "handle",
        "IP version": "ipVersion",
        "Start address": "startAddress",
        "End address": "endAddress",
        "Country": "country",
        "Parent handle": "parentHandle",
    }

    for label, key in fields.items():
        value = data.get(key)

        if value is not None:
            print(f"{label}: {value}")

    print(f"Response time: {result.response_time_ms:.2f} ms")


def display_bgp_result(result) -> None:
    print("\n" + "=" * 50)
    print("BGP ROUTING INTELLIGENCE")
    print("=" * 50)

    if not result.success:
        print(f"Lookup failed: {result.error}")
        return

    print(f"IP address: {result.query}")
    print(f"BGP prefix: {result.prefix or 'Not available'}")

    if result.asns:
        print("Origin ASN(s):")

        for asn in result.asns:
            print(f"  AS{asn}")
    else:
        print("Origin ASN(s): Not available")

    print(f"HTTP status: {result.status_code}")
    print(f"Response time: {result.response_time_ms:.2f} ms")


def display_asn_result(result) -> None:
    print("\n" + "=" * 50)
    print("ASN INTELLIGENCE")
    print("=" * 50)

    if not result.success:
        print(f"Lookup failed: {result.error}")
        return

    print(f"ASN: AS{result.asn}")
    print(f"Network name: {result.name or 'Not available'}")
    print(f"Country: {result.country or 'Not available'}")
    print(f"Start ASN: {result.start_autnum or 'Not available'}")
    print(f"End ASN: {result.end_autnum or 'Not available'}")
    print(f"RDAP server: {result.rdap_server}")
    print(f"HTTP status: {result.status_code}")
    print(f"Response time: {result.response_time_ms:.2f} ms")


def main() -> None:
    display_banner()

    target = input(
        "\nEnter an IP address, domain or ASN: "
    ).strip()

    result = validate_target(target)

    display_validation_result(result)

    if not result.is_valid:
        print("\n[!] Invalid target. Analysis aborted.")
        return

    if result.target_type == TargetType.DOMAIN:
        print("\n[*] Starting DNS analysis...")

        resolver = DNSResolver(config.dns)
        dns_results = resolver.resolve_all(result.target)

        display_dns_results(dns_results)

        print("\n[*] Starting WHOIS analysis...")

        with WHOISClient() as client:
            whois_result = client.lookup(result.target)

        display_whois_result(whois_result)

        print("\n[*] Domain analysis completed.")

    elif result.target_type in (TargetType.IPV4, TargetType.IPV6):
        if result.classification == IPClassification.PUBLIC:
            print("\n[*] Starting IP RDAP analysis...")

            with RDAPClient() as client:
                rdap_result = client.lookup(result.target)

            display_rdap_result(rdap_result)

            print("\n[*] Starting BGP analysis...")

            with BGPLookup() as client:
                bgp_result = client.lookup(result.target)

            display_bgp_result(bgp_result)

            if bgp_result.success and bgp_result.asns:
                print("\n[*] Starting origin ASN analysis...")

                with ASNLookup() as client:
                    for asn in bgp_result.asns:
                        asn_result = client.lookup(asn)
                        display_asn_result(asn_result)

            else:
                print(
                    "\n[*] ASN analysis skipped: "
                    "no origin ASN information available."
                )

        else:
            print(
                "\n[*] RDAP and BGP analysis skipped: "
                "IP address is not publicly routable."
            )


    elif result.target_type == TargetType.ASN:
        if result.asn is not None:
            print("\n[*] Starting ASN RDAP analysis...")

            with ASNLookup() as client:
                asn_result = client.lookup(result.asn)

            display_asn_result(asn_result)

        else:
            print("\n[!] ASN analysis aborted: ASN value is unavailable.")

    print("\n" + "=" * 50)
    print("TARTARNET ANALYSIS COMPLETED")
    print("=" * 50)


if __name__ == "__main__":
    main()
