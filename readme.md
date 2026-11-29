# **tartarnet**

tartarnet is a network intelligence and infrastructure analysis platform designed to collect, validate, and analyze network-related information.

i'm just a girl and i like building things myself and learning by doing.

the project aims to provide useful insights into ip addresses, domains, network infrastructure, and potential security threats through a modular and extensible architecture.

## **current features**

### *target validation and classification*

ipv4 and ipv6 address validation, domain name validation, ip address classification (public, private, loopback, link-local, multicast, reserved, unspecified), input normalization, validation error handling, target type detection, cli validation results.

### *dns intelligence*

A, AAAA, MX, NS, TXT and CNAME record resolution, bulk dns lookups, configurable query timeout, response time measurement, dns error and network exception handling, individual record results and resolution status.

### *rdap intelligence*

ip address registration lookup, rdap bootstrap discovery, registry server selection, registration data retrieval.

### *command-line interface*

interactive target input, target validation before analysis, automatic dns analysis for valid domain names, ip address classification, structured analysis output, response time and error reporting.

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

tartarnet validates the input and determines the target type.

- ip addresses are validated and classified.
- domain names are validated and passed to dns analysis.
- invalid targets are rejected before analysis.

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

- 80 tests passed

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
- [x] rdap lookup
- [x] rdap bootstrap discovery
- [x] interactive command-line interface
- [x] configuration and automated tests
- [ ] asn and network information
- [ ] geolocation intelligence
- [ ] threat intelligence integrations
- [ ] json export and structured reporting
- [ ] query history
- [ ] api development
- [ ] database integration
- [ ] reporting and visualization

## **project goals**

tartarnet is being developed as a modular platform with an emphasis on network intelligence, infrastructure visibility, automation, security analysis, api integrations, and scalable backend architecture.

## **license**

license to be determined.