# **tartarnet**

tartarnet is a network intelligence and infrastructure analysis platform designed to collect, validate, and analyze network-related information through DNS, RDAP, and external network intelligence APIs.

i'm just a girl and i like building things myself and learning by doing.

the project integrates RDAP services for IP address and ASN registration data, and the RIPEstat REST API for BGP routing information, providing insights into IP addresses, domains, network infrastructure, and routing relationships through a modular and extensible architecture.

## **current features**

### *target validation and classification*

ipv4 and ipv6 address validation, domain name validation, ip address classification (public, private, loopback, link-local, multicast, reserved, unspecified), input normalization, validation error handling, target type detection, cli validation results.

### *dns intelligence*

A, AAAA, MX, NS, TXT and CNAME record resolution, bulk dns lookups, configurable query timeout, response time measurement, dns error and network exception handling, individual record results and resolution status.

### *rdap intelligence*

ipv4 and ipv6 registration lookup, iana rdap bootstrap discovery, longest-prefix registry server selection, registry data retrieval, server fallback, response status and timing, bootstrap caching.

### *asn intelligence*

asn registration lookup, iana asn bootstrap discovery, as-number normalization, registry server selection, asn range matching, registration data retrieval, caching and fallback handling.

### *bgp intelligence*

bgp prefix lookup through ripestat, ipv4 and ipv6 prefix discovery, origin asn identification, routing information retrieval, http response status and error handling.

### *command-line interface*

interactive target input, target validation before analysis, automatic dns analysis for valid domain names, automatic rdap and bgp analysis for public ip addresses, ip address classification, skipping external lookups for non-public addresses, structured analysis output, response time and error reporting.

## **requirements**

- python 3.11 or newer
- pip
- pycharm (recommended. i like it :D)

## **installation**

clone the repository:

```bash
git clone https://github.com/yarina-lives-off-coffee/tartarnet.git
cd tartarnet
```

install the project and development dependencies:

```bash
python -m pip install -e ".[dev]"
```

## **usage**

run tartarnet from the project directory:

```bash
python -m tartarnet.main
```

enter an ip address or domain name when prompted.

tartarnet validates the input and determines the target type before starting the analysis.

- ip addresses are validated and classified. public IP addresses are analyzed through RDAP for registration information and RIPEstat for BGP prefix and origin ASN data.
- domain names are validated and passed to DNS analysis.
- invalid targets are rejected before analysis.

external lookups use RDAP services discovered through IANA bootstrap data and the RIPEstat REST API for BGP information.

## **testing**

run the test suite with:

```bash
python -m pytest -v
```

run code quality checks with:

```bash
ruff check .
```

current test status:

- 156 tests passed
- ruff ok
- debugged ok

## **development roadmap**

- [x] ipv4 and ipv6 validation
- [x] domain name validation
- [x] ip address classification
- [x] input normalization and validation error handling
- [x] dns resolution
- [x] support for A, AAAA, MX, NS, TXT and CNAME records
- [x] bulk dns resolution
- [x] dns timeout and error handling
- [x] dns response time measurement
- [x] rdap lookup for ip addresses
- [x] rdap bootstrap discovery and registry selection
- [x] asn registration lookup through rdap
- [x] bgp prefix and origin asn lookup through ripestat
- [x] interactive command-line interface
- [x] configuration and automated tests
- [ ] geolocation intelligence
- [ ] threat intelligence integrations
- [ ] json export and structured reporting
- [ ] query history
- [ ] api development
- [ ] database integration
- [ ] reporting and visualization
- [ ] make it pretty-looking

## **project goals**

tartarnet is being developed as a modular platform with an emphasis on network intelligence, infrastructure visibility, automation, security analysis, api integrations, and scalable backend architecture.

## **license**

tartarnet is licensed under the MIT License. see [LICENSE](LICENSE) for details.