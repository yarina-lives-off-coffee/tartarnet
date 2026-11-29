# *tartarnet*

tartarnet is a network intelligence and infrastructure analysis platform designed to collect, validate, and analyze network-related information.

i'm just a girl and i like building things myself and learning by doing.

the project aims to provide useful insights into ip addresses, domains, network infrastructure, and potential security threats through a modular and extensible architecture.

## *current features*

### target validation and classification

- ipv4 and ipv6 address validation
- domain name validation
- ip address classification:
  - public
  - private
  - loopback
  - link-local
  - multicast
  - reserved
  - unspecified
- input normalization and validation error handling
- target type detection (ip address or domain)
- validation results displayed through the cli

### dns intelligence

- dns record resolution:
  - A (ipv4 addresses)
  - AAAA (ipv6 addresses)
  - MX (mail exchange records)
  - NS (nameserver records)
  - TXT (text records)
  - CNAME (canonical name records)
- bulk dns record resolution
- configurable query timeout
- dns response time measurement
- dns error and network exception handling
- individual record results and resolution status

### command-line interface

- interactive target input
- target validation before analysis
- automatic dns analysis for valid domain names
- ip address classification without unnecessary dns queries
- structured dns analysis output
- response time and error reporting

## *requirements*

- python 3.11 or newer
- pip
- pycharm (recommended. i like it :D)

## *installation*

clone the repository:

```bash
git clone https://github.com/yarina-lives-off-coffee/tartarnet.git
cd tartarnet
```

install the project and development dependencies:

```bash
python -m pip install -e ".[dev]"
```

## *usage*

run tartarnet from the project directory:

```bash
python -m tartarnet.main
```

enter an ip address or domain name when prompted.

tartarnet validates the input and determines the target type.

- ip addresses are validated and classified.
- domain names are validated and passed to dns analysis.
- invalid targets are rejected before analysis.

## *testing*

run the test suite with:

```bash
python -m pytest -v
```

run code quality checks with:

```bash
ruff check .
```

current test status:

- 50 tests passed
- ruff checks passed

## *development roadmap*

- [x] ipv4 and ipv6 validation
- [x] domain name validation
- [x] ip address classification
- [x] input normalization and validation error handling
- [x] dns resolution
- [x] support for A, AAAA, MX, NS, TXT and CNAME records
- [x] bulk dns resolution
- [x] dns timeout and error handling
- [x] dns response time measurement
- [x] interactive command-line interface
- [x] configuration and automated tests
- [ ] rdap and whois integration
- [ ] asn and network information
- [ ] geolocation intelligence
- [ ] threat intelligence integrations
- [ ] json export and structured reporting
- [ ] query history
- [ ] api development
- [ ] database integration
- [ ] reporting and visualization

## *project goals*

tartarnet is being developed as a modular platform with an emphasis on:

- network intelligence
- infrastructure visibility
- automation
- security analysis
- api integrations
- scalable backend architecture

## *license*

license to be determined. idk man.