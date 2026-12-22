"""Dataset manifest models (TASKS T1.1, TECH_DECISIONS ADR-008, NFR-13).

Every source is pinned to one commit, and every file URL must contain that commit. A file therefore
cannot drift to another revision without the manifest changing. Local paths stay under the source's
own folder, so a manifest entry cannot write outside ``data/raw``.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SOURCE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")


class DatasetFile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    local: str = Field(min_length=1)  # relative to data/raw/<source>/
    url: str = Field(min_length=12)  # https only, and must contain the source commit
    size_bytes: int = Field(gt=0)  # a download larger than this is refused
    sha256: str | None = None  # null until pinned; `warden data download` prints the value
    minimal: bool = False  # part of the `--minimal` slice
    ingest: Literal["evtx", "json", "apache", "ssh"] | None = None  # the loader that reads it
    year: int | None = Field(default=None, ge=1970, le=2100)  # ssh logs carry no year

    @model_validator(mode="after")
    def _check(self) -> DatasetFile:
        path = PurePosixPath(self.local)
        if "\\" in self.local or path.is_absolute() or ".." in path.parts:
            raise ValueError(f"local path must stay under its source folder: {self.local!r}")
        if not self.url.startswith("https://"):
            raise ValueError(f"dataset URLs must use https: {self.url!r}")
        if self.sha256 is not None and not SHA256.fullmatch(self.sha256):
            raise ValueError(f"sha256 must be 64 lowercase hex digits for {self.local!r}")
        if self.ingest == "ssh" and self.year is None:
            raise ValueError(f"{self.local!r}: ssh logs need a year")
        if self.ingest != "ssh" and self.year is not None:
            raise ValueError(f"{self.local!r}: year is only used for ssh logs")
        return self


class DatasetSource(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(pattern=SOURCE_NAME.pattern)
    repo: str = Field(min_length=3)  # owner/name, for the record
    commit: str
    licence: str = Field(min_length=2)
    files: list[DatasetFile] = Field(min_length=1)

    @model_validator(mode="after")
    def _check(self) -> DatasetSource:
        if not COMMIT.fullmatch(self.commit):
            raise ValueError(f"{self.name}: commit must be a full 40-character SHA")
        for file in self.files:
            if self.commit not in file.url:
                raise ValueError(f"{self.name}: {file.local!r} is not pinned to {self.commit}")
        locals_ = [file.local for file in self.files]
        if len(set(locals_)) != len(locals_):
            raise ValueError(f"{self.name}: duplicate local paths")
        return self


class DatasetManifest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    minimal_budget_bytes: int = Field(gt=0)
    sources: list[DatasetSource] = Field(min_length=1)

    @model_validator(mode="after")
    def _check(self) -> DatasetManifest:
        names = [source.name for source in self.sources]
        if len(set(names)) != len(names):
            raise ValueError("duplicate source names")
        minimal_total = sum(
            file.size_bytes for source in self.sources for file in source.files if file.minimal
        )
        if minimal_total >= self.minimal_budget_bytes:
            raise ValueError(
                f"the minimal slice is {minimal_total} bytes, over its budget of "
                f"{self.minimal_budget_bytes}"
            )
        return self
