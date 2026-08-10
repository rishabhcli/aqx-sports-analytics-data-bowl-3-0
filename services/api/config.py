"""Typed runtime configuration for the artifact API."""

from __future__ import annotations

import re
from enum import StrEnum
from ipaddress import IPv4Address
from pathlib import Path
from typing import Final, Literal
from uuid import uuid4

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPOSITORY_ROOT: Final = Path(__file__).resolve().parents[2]
PRIVATE_ARTIFACT_ROOT: Final = Path(".dev/artifacts")
CANONICAL_PORT_PATTERN: Final = re.compile(r"\A(?:0|[1-9][0-9]{0,4})\Z", re.ASCII)


def _expected_artifact_root() -> Path:
    """Return the one repository-private artifact path admitted at Tier 0."""
    return REPOSITORY_ROOT / PRIVATE_ARTIFACT_ROOT


class RuntimeEnvironment(StrEnum):
    """Declared runtime environment; behavior does not branch on Git state."""

    LOCAL = "local"
    TEST = "test"
    STAGING = "staging"
    PRODUCTION = "production"


class ApiSettings(BaseSettings):
    """Fail-closed API configuration loaded from the AQX_ environment namespace."""

    model_config = SettingsConfigDict(
        env_prefix="AQX_",
        extra="forbid",
        frozen=True,
        populate_by_name=True,
        validate_default=True,
    )

    schema_version: Literal["1.0.0"] = "1.0.0"
    service_name: Literal["artifact-api"] = "artifact-api"
    environment: RuntimeEnvironment = RuntimeEnvironment.LOCAL
    bind_host: IPv4Address = IPv4Address("127.0.0.1")
    port: Literal[4130] = 4130
    instance_id: str = Field(
        default_factory=lambda: uuid4().hex,
        min_length=8,
        max_length=64,
        pattern=r"^[A-Za-z0-9-]+$",
        validation_alias="AQX_DEV_INSTANCE_ID",
    )
    artifact_root: Path = Field(default_factory=_expected_artifact_root)

    @field_validator("port", mode="before")
    @classmethod
    def parse_canonical_port(cls, value: object) -> object:
        """Read the port from its environment string without widening the exact-port rule.

        The process environment can only carry text, so the supervisor hands this
        setting `"4130"`. Parsing happens here and nowhere else: a canonical
        unsigned decimal becomes an integer, everything else is refused, and the
        `Literal[4130]` annotation still decides which single port is admitted.
        """
        if not isinstance(value, str):
            return value
        if CANONICAL_PORT_PATTERN.match(value) is None:
            msg = "port must be a canonical unsigned decimal integer without padding or signs"
            raise ValueError(msg)
        return int(value)

    @field_validator("artifact_root", mode="before")
    @classmethod
    def enforce_private_artifact_root(cls, value: object) -> object:
        """Canonicalize only the literal repository-private artifact root."""
        if not isinstance(value, (str, Path)):
            return value
        configured = Path(value)
        expected = _expected_artifact_root()
        if configured not in {PRIVATE_ARTIFACT_ROOT, expected}:
            msg = "artifact_root must be the repository-private .dev/artifacts directory"
            raise ValueError(msg)
        return expected

    @model_validator(mode="after")
    def enforce_unimplemented_public_boundary(self) -> ApiSettings:
        """Permit only the loopback local/test boundary admitted by ADR-0002."""
        if self.environment not in {RuntimeEnvironment.LOCAL, RuntimeEnvironment.TEST}:
            msg = "staging and production API environments are not implemented"
            raise ValueError(msg)
        if self.bind_host != IPv4Address("127.0.0.1"):
            msg = "the artifact API must bind to 127.0.0.1"
            raise ValueError(msg)
        return self
