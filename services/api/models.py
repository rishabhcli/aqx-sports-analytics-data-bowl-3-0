"""Versioned public contracts for health and current repository state."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictContract(BaseModel):
    """Base contract that rejects silent provider or server schema drift."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class LivenessResponse(StrictContract):
    """Process liveness only; does not claim dependencies are ready."""

    schema_version: Literal["1.0.0"] = "1.0.0"
    service: Literal["artifact-api"] = "artifact-api"
    status: Literal["alive"] = "alive"
    port: int = Field(ge=4130, le=4139)
    instance_id: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9-]+$")


class ReadinessResponse(StrictContract):
    """Ability to serve the currently supported artifact surface."""

    schema_version: Literal["1.0.0"] = "1.0.0"
    service: Literal["artifact-api"] = "artifact-api"
    status: Literal["ready"] = "ready"
    artifact_store: Literal["readable"] = "readable"
    port: int = Field(ge=4130, le=4139)
    instance_id: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9-]+$")


class RepositoryStatusResponse(StrictContract):
    """Only state supported before the immutable artifact contract exists."""

    schema_version: Literal["1.0.0"] = "1.0.0"
    service: Literal["artifact-api"] = "artifact-api"
    production_status: Literal["not_yet_in_production"] = "not_yet_in_production"
    artifact_state: Literal["empty"] = "empty"
    analysis_artifact_count: Literal[0] = 0
    detail: Literal["No versioned analysis artifacts have been published."] = (
        "No versioned analysis artifacts have been published."
    )


class ErrorBody(StrictContract):
    """Stable, safe error envelope for designed API failures."""

    schema_version: Literal["1.0.0"] = "1.0.0"
    code: str = Field(pattern=r"^[A-Z][A-Z0-9_]{2,63}$")
    message: str = Field(min_length=1, max_length=240)
    retryable: bool


class ErrorResponse(StrictContract):
    """Top-level error response."""

    error: ErrorBody
