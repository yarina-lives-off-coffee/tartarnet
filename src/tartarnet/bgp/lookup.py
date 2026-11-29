
import ipaddress
import time
from dataclasses import dataclass

import httpx

RIPESTAT_API_URL = "https://stat.ripe.net/data/network-info/data.json"


@dataclass(frozen=True)
class BGPResult:
    query: str
    prefix: str | None
    asns: tuple[int, ...]
    success: bool
    response_time_ms: float
    status_code: int | None = None
    error: str | None = None


class BGPLookup:

    def __init__(
        self,
        timeout: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("Timeout must be greater than zero.")

        self.timeout = timeout
        self._owns_client = client is None
        self.client = client or httpx.Client(timeout=timeout)

    def __enter__(self) -> "BGPLookup":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def lookup(self, target: str) -> BGPResult:
        try:
            address = ipaddress.ip_address(target.strip())
        except ValueError:
            return self._failure(
                target=target,
                error="Invalid IP address.",
            )

        normalized_target = str(address)
        start_time = time.perf_counter()
        status_code: int | None = None

        try:
            response = self.client.get(
                RIPESTAT_API_URL,
                params={
                    "resource": normalized_target,
                    "sourceapp": "tartarnet",
                },
                timeout=self.timeout,
            )

            status_code = response.status_code

            response.raise_for_status()
            payload = response.json()

            if not isinstance(payload, dict):
                raise ValueError("Invalid RIPEstat response format.")

            if payload.get("status") != "ok":
                raise ValueError(
                    payload.get("errormsg", "RIPEstat API request failed.")
                )

            data = payload.get("data")

            if not isinstance(data, dict):
                raise ValueError("Missing or invalid response data.")

            prefix = data.get("prefix")

            if prefix is not None and not isinstance(prefix, str):
                raise ValueError("Invalid BGP prefix in response.")

            asns = self._parse_asns(data.get("asns", []))

            return BGPResult(
                query=normalized_target,
                prefix=prefix,
                asns=asns,
                success=True,
                response_time_ms=self._elapsed_ms(start_time),
                status_code=response.status_code,
            )

        except httpx.HTTPStatusError as exc:
            return self._failure(
                target=normalized_target,
                error=f"HTTP error: {exc.response.status_code}",
                status_code=exc.response.status_code,
                start_time=start_time,
            )

        except httpx.TimeoutException:
            return self._failure(
                target=normalized_target,
                error="RIPEstat request timed out.",
                start_time=start_time,
            )

        except httpx.RequestError as exc:
            return self._failure(
                target=normalized_target,
                error=f"HTTP request failed: {exc}",
                start_time=start_time,
            )


        except (ValueError, TypeError) as exc:

            return self._failure(
                target=normalized_target,
                error=str(exc),
                status_code=status_code,
                start_time=start_time,
            )

    @staticmethod
    def _parse_asns(raw_asns: object) -> tuple[int, ...]:
        if not isinstance(raw_asns, list):
            raise ValueError("Invalid ASN data in RIPEstat response.")

        parsed_asns = []

        for item in raw_asns:
            if isinstance(item, dict):
                item = item.get("asn")

            if isinstance(item, bool) or not isinstance(item, (str, int)):
                raise ValueError("Invalid ASN value in RIPEstat response.")

            try:
                asn = int(item)
            except ValueError:
                raise ValueError(
                    "Invalid ASN value in RIPEstat response."
                ) from None

            if not 0 <= asn <= 4_294_967_295:
                raise ValueError("ASN value is outside the valid range.")

            parsed_asns.append(asn)

        return tuple(parsed_asns)

    @staticmethod
    def _elapsed_ms(start_time: float) -> float:
        return (time.perf_counter() - start_time) * 1000

    def _failure(
        self,
        target: str,
        error: str,
        status_code: int | None = None,
        start_time: float | None = None,
    ) -> BGPResult:
        response_time = (
            self._elapsed_ms(start_time)
            if start_time is not None
            else 0.0
        )

        return BGPResult(
            query=target,
            prefix=None,
            asns=(),
            success=False,
            response_time_ms=response_time,
            status_code=status_code,
            error=error,
        )