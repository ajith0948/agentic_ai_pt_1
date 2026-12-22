"""Model bake-off result (TASKS V4.1, ARCHITECTURE §17.6). ``CandidateRoute`` sits beside
``ModelRoute`` in ``config_models``, which validates it as part of ``models.yaml``."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class BakeoffRow(BaseModel):
    """One candidate's measurements on the v1 adjudicator call."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    # share of alerts whose single reply passed the schema and the output guard
    schema_valid_rate: float = Field(ge=0.0, le=1.0)
    median_s: float = Field(ge=0.0)  # over every call, failed ones included
    p95_s: float = Field(ge=0.0)  # nearest rank
    vram_mb: int | None  # None: could not be measured
    errors: int = Field(ge=0)  # calls that returned no reply
