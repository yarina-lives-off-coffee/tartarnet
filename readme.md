# tartarnet

tartarnet is a network intelligence and infrastructure analysis platform designed to collect, validate, and analyze network-related information.

the project aims to provide useful insights into ip addresses, domains, network infrastructure, and potential security threats through a modular and extensible architecture.

## current features

- ip address validation (ipv4 and ipv6)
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

## project structure

```text
tartarnet/
├── src/
│   └── tartarnet/
│       ├── cli/
│       ├── core/
│       │   └── validator.py
│       ├── __init__.py
│       ├── config.py
│       └── main.py
├── tests/
│   └── test_validator.py
├── .gitignore
├── pyproject.toml
└── README.md
```

## requirements

- python 3.11 or newer
- pip
- pycharm (recommended for development)

## installation

clone the repository:

```bash
git clone <repository-url>
cd tartarnet
```

install the project and development dependencies:

```bash
python -m pip install -e ".[dev]"
```

## usage

run tartarnet from the project directory:

```bash
python -m tartarnet.main
```

enter an ip address or domain name when prompted.

## testing

run the test suite with:

```bash
python -m pytest -v
```

## development roadmap

- [x] ip address validation
- [x] domain name validation
- [x] ip address classification
- [ ] dns resolution
- [ ] rdap and whois integration
- [ ] asn and network information
- [ ] geolocation intelligence
- [ ] threat intelligence integrations
- [ ] api development
- [ ] database integration
- [ ] reporting and visualization

## project goals

tartarnet is being developed as a modular platform with an emphasis on:

- network intelligence
- infrastructure visibility
- automation
- security analysis
- api integrations
- scalable backend architecture

## license

license to be determined.