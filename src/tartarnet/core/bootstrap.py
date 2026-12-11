from typing import Any

import httpx


def fetch_bootstrap_document(
    client: httpx.Client,
    url: str,
) -> dict[str, Any]:
    response = client.get(url)
    response.raise_for_status()

    data = response.json()

    if not isinstance(data, dict):
        raise ValueError("IANA bootstrap response must be a JSON object")

    services = data.get("services")

    if not isinstance(services, list):
        raise ValueError("Invalid IANA bootstrap: missing services list")

    return data
