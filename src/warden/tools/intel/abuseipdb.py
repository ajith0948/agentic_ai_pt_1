"""AbuseIPDB lookups: the confidence score, report count, country and Tor flag for one address.

The key goes only in the ``Key`` header. The reply is read into a private model that keeps the
numbers and the country code and ignores the rest, so the ISP, usage type and other provider text
never reach a result.
"""

from __future__ import annotations

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from warden.models.tools import AbuseIPDBResult
from warden.tools.intel.base import IP_KINDS, IntelError, checked_ioc, status_message

ABUSEIPDB_BASE_URL = "https://api.abuseipdb.com/api/v2"
TIMEOUT_S = 8.0  # under the Tool Broker's 10 s limit, as for VirusTotal


class _Data(BaseModel):
    model_config = ConfigDict(extra="ignore")

    abuse_confidence: int = Field(ge=0, le=100, alias="abuseConfidenceScore")
    total_reports: int = Field(ge=0, alias="totalReports")
    country: str | None = Field(default=None, alias="countryCode")
    is_tor: bool = Field(alias="isTor")


class _Reply(BaseModel):
    model_config = ConfigDict(extra="ignore")

    data: _Data


class AbuseIPDBClient:
    """One key and one connection pool. Use it as a context manager, or call :meth:`close`."""

    def __init__(
        self, api_key: str, *, base_url: str = ABUSEIPDB_BASE_URL, timeout_s: float = TIMEOUT_S
    ) -> None:
        self._http = httpx.Client(
            base_url=base_url,
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=timeout_s,
        )

    def __enter__(self) -> AbuseIPDBClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def check(self, value: str) -> AbuseIPDBResult:
        address = checked_ioc(value, IP_KINDS)
        try:
            response = self._http.get("/check", params={"ipAddress": address})
        except httpx.HTTPError as exc:
            raise IntelError("AbuseIPDB did not answer") from exc
        if response.status_code != 200:
            raise IntelError(status_message("AbuseIPDB", response.status_code))
        try:
            data = _Reply.model_validate_json(response.content).data
            return AbuseIPDBResult(
                abuse_confidence=data.abuse_confidence,
                total_reports=data.total_reports,
                country=data.country,
                is_tor=data.is_tor,
            )
        except ValidationError as exc:
            raise IntelError("AbuseIPDB sent a reply it could not read") from exc
