from tartarnet.cli.banner import display_banner
from tartarnet.config import config
from tartarnet.core.validator import TargetType, validate_target
from tartarnet.dns.resolver import DNSResolver


def display_validation_result(result) -> None:
    print("\n" + "=" * 50)
    print("TARGET VALIDATION")
    print("=" * 50)

    print(f"Target: {result.target}")
    print(f"Type: {result.target_type.value}")
    print(f"Valid: {result.is_valid}")

    if result.classification:
        print(f"Classification: {result.classification.value}")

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


def main() -> None:
    display_banner()

    target = input(
        "\nEnter an IP address or domain: "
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

        print("\n[*] DNS analysis completed.")

    else:
        print("\n[*] DNS analysis skipped: target is an IP address.")

    print("\n" + "=" * 50)
    print("TARTARNET ANALYSIS COMPLETED")
    print("=" * 50)


if __name__ == "__main__":
    main()