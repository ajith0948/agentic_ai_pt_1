"""VirusTotal v3 lookups: a report for a file hash, an IP address or a domain (TASKS T5.4).

The key goes only in the ``x-apikey`` header, never in a URL. The reply is read into a private model
that keeps the detection counts and the scan date and ignores everything else, so tags, names and
other provider text never reach a result.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from warden.models.tools import VirusTotalResult
from warden.tools.intel.base import (
    DOMAIN_KINDS,
    HASH_KINDS,
    IP_KINDS,
    IntelError,
    checked_ioc,
    status_message,
)

VT_BASE_URL = "https://www.virustotal.com/api/v3"
# Under the Tool Broker's 10 s limit, so a slow provider is reported by this client, not timed out.
TIMEOUT_S = 8.0
VTKind = Literal["file", "ip", "domain"]


class _Stats(BaseModel):
    model_config = ConfigDict(extra="ignore")

    malicious: int = Field(ge=0)
    suspicious: int = Field(ge=0)
    undetected: int = Field(ge=0)
    harmless: int = Field(ge=0)


class _Attributes(BaseModel):
    model_config = ConfigDict(extra="ignore")

    last_analysis_stats: _Stats
    last_analysis_date: int | None = None  # Unix seconds, UTC


class _Data(BaseModel):
    model_config = ConfigDict(extra="ignore")

    attributes: _Attributes


class _Reply(BaseModel):
    model_config = ConfigDict(extra="ignore")

    data: _Data


def _when(epoch: int | None) -> datetime | None:
    return None if epoch is None else datetime.fromtimestamp(epoch, tz=UTC)


class VirusTotalClient:
    """One key and one connection pool. Use it as a context manager, or call :meth:`close`."""

    def __init__(
        self, api_key: str, *, base_url: str = VT_BASE_URL, timeout_s: float = TIMEOUT_S
    ) -> None:
        self._http = httpx.Client(
            base_url=base_url, headers={"x-apikey": api_key}, timeout=timeout_s
        )

    def __enter__(self) -> VirusTotalClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def file(self, value: str) -> VirusTotalResult:
        return self._report("file", "files", checked_ioc(value, HASH_KINDS))

    def ip(self, value: str) -> VirusTotalResult:
        return self._report("ip", "ip_addresses", checked_ioc(value, IP_KINDS))

    def domain(self, value: str) -> VirusTotalResult:
        return self._report("domain", "domains", checked_ioc(value, DOMAIN_KINDS))

    def _report(self, kind: VTKind, endpoint: str, value: str) -> VirusTotalResult:
        try:
            response = self._http.get(f"/{endpoint}/{value}")
        except httpx.HTTPError as exc:
            raise IntelError("VirusTotal did not answer") from exc
        if response.status_code == 404:
            return VirusTotalResult(
                kind=kind,
                found=False,
                malicious=0,
                suspicious=0,
                harmless=0,
                undetected=0,
                last_analysis_date=None,
            )
        if response.status_code != 200:
            raise IntelError(status_message("VirusTotal", response.status_code))
        try:
            attributes = _Reply.model_validate_json(response.content).data.attributes
            stats = attributes.last_analysis_stats
            return VirusTotalResult(
                kind=kind,
                found=True,
                malicious=stats.malicious,
                suspicious=stats.suspicious,
                harmless=stats.harmless,
                undetected=stats.undetected,
                last_analysis_date=_when(attributes.last_analysis_date),
            )
        except ValidationError as exc:
            raise IntelError("VirusTotal sent a reply without statistics") from exc
