"""Metric definition, context filter, and report identity contracts.

Invariant I4 lives here. A report pins the exact metric definition and context
filter that produced it, and its identity is the digest of those pins. Editing
any pin changes the identity, so a report cannot be silently reinterpreted under
a later definition, and two reports carrying the same identity carry the same
meaning.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from types import MappingProxyType

from packages.data.contracts.pitch import CANONICAL_PITCH_LENGTH_M

SEMANTIC_VERSION_PATTERN: Final = re.compile(
    r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z"
)
PARAMETER_NAME_PATTERN: Final = re.compile(r"\A[a-z][a-z0-9_]{2,63}\Z")
DIGEST_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")
METRIC_ID: Final = "signed_back_line_deviation_m"
MAXIMUM_PARAMETERS: Final = 32

ParameterValue = bool | int | float | str


class VersioningContractError(ValueError):
    """A metric definition, context filter, or report identity is invalid."""


def _canonical_digest(payload: object) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def _validated_parameters(
    parameters: MappingProxyType[str, ParameterValue],
) -> dict[str, ParameterValue]:
    if len(parameters) > MAXIMUM_PARAMETERS:
        msg = f"a metric definition admits at most {MAXIMUM_PARAMETERS} parameters"
        raise VersioningContractError(msg)
    validated: dict[str, ParameterValue] = {}
    for name, value in parameters.items():
        if PARAMETER_NAME_PATTERN.match(name) is None:
            msg = f"metric parameter name is not a stable slug: {name!r}"
            raise VersioningContractError(msg)
        if isinstance(value, float) and not math.isfinite(value):
            msg = f"metric parameter {name} must be finite"
            raise VersioningContractError(msg)
        validated[name] = value
    return validated


@dataclass(frozen=True, slots=True)
class MetricDefinition:
    """One immutable, digest-addressed definition of the published metric."""

    semantic_version: str
    parameters: MappingProxyType[str, ParameterValue]
    metric_id: str = METRIC_ID

    def __post_init__(self) -> None:
        """Refuse a definition that cannot be pinned exactly."""
        if self.metric_id != METRIC_ID:
            msg = f"this repository defines exactly one metric: {METRIC_ID}"
            raise VersioningContractError(msg)
        if SEMANTIC_VERSION_PATTERN.match(self.semantic_version) is None:
            msg = f"metric version must be MAJOR.MINOR.PATCH: {self.semantic_version!r}"
            raise VersioningContractError(msg)
        _validated_parameters(self.parameters)

    def digest(self) -> str:
        """Return the identity of this exact definition and its exact parameters."""
        return _canonical_digest(
            {
                "metric_id": self.metric_id,
                "semantic_version": self.semantic_version,
                "parameters": _validated_parameters(self.parameters),
            }
        )


@dataclass(frozen=True, slots=True)
class ContextFilter:
    """The comparability window a summary is computed over.

    Aggregating across incomparable contexts is how a positional metric turns
    into a ranking of roles, so the window is part of the report identity rather
    than a presentation choice.
    """

    minimum_ball_x_m: float
    maximum_ball_x_m: float
    phase_labels: tuple[str, ...]

    def __post_init__(self) -> None:
        """Refuse a window that cannot select frames."""
        for label, value in (
            ("minimum_ball_x_m", self.minimum_ball_x_m),
            ("maximum_ball_x_m", self.maximum_ball_x_m),
        ):
            if not math.isfinite(value) or not (0.0 <= value <= CANONICAL_PITCH_LENGTH_M):
                msg = f"{label} must lie on the pitch: {value}"
                raise VersioningContractError(msg)
        if self.minimum_ball_x_m >= self.maximum_ball_x_m:
            msg = "the context window must select a non-empty range of ball positions"
            raise VersioningContractError(msg)
        if not self.phase_labels:
            msg = "a context filter must name at least one admitted phase"
            raise VersioningContractError(msg)
        if len(set(self.phase_labels)) != len(self.phase_labels):
            msg = "a context filter must not repeat a phase label"
            raise VersioningContractError(msg)

    def digest(self) -> str:
        """Return the identity of this exact comparability window."""
        return _canonical_digest(
            {
                "minimum_ball_x_m": self.minimum_ball_x_m,
                "maximum_ball_x_m": self.maximum_ball_x_m,
                "phase_labels": sorted(self.phase_labels),
            }
        )


@dataclass(frozen=True, slots=True)
class ReportIdentity:
    """The content address of one report: its pins, its inputs, and its seed.

    ``report_id`` is not assigned; it is computed. A report whose declared
    identity does not equal the digest of its own pins cannot be constructed, so
    a definition cannot be edited after the fact while keeping the identity.
    """

    report_id: str
    metric: MetricDefinition
    context: ContextFilter
    input_manifest_digest: str
    random_seed: int

    def __post_init__(self) -> None:
        """Refuse a report whose identity does not match the pins it carries."""
        if DIGEST_PATTERN.match(self.input_manifest_digest) is None:
            msg = "the input manifest digest must be a lowercase SHA-256 hex digest"
            raise VersioningContractError(msg)
        if self.random_seed < 0:
            msg = "the recorded seed must be a non-negative integer"
            raise VersioningContractError(msg)
        expected = self.expected_report_id()
        if self.report_id != expected:
            msg = f"report identity does not match its pins: {self.report_id!r} != {expected!r}"
            raise VersioningContractError(msg)

    def expected_report_id(self) -> str:
        """Return the identity these exact pins imply."""
        return _canonical_digest(
            {
                "metric": self.metric.digest(),
                "context": self.context.digest(),
                "input_manifest_digest": self.input_manifest_digest,
                "random_seed": self.random_seed,
            }
        )


def build_report_identity(
    *,
    metric: MetricDefinition,
    context: ContextFilter,
    input_manifest_digest: str,
    random_seed: int,
) -> ReportIdentity:
    """Compute the content address of a report from its pins."""
    if DIGEST_PATTERN.match(input_manifest_digest) is None:
        msg = "the input manifest digest must be a lowercase SHA-256 hex digest"
        raise VersioningContractError(msg)
    if random_seed < 0:
        msg = "the recorded seed must be a non-negative integer"
        raise VersioningContractError(msg)
    report_id = _canonical_digest(
        {
            "metric": metric.digest(),
            "context": context.digest(),
            "input_manifest_digest": input_manifest_digest,
            "random_seed": random_seed,
        }
    )
    return ReportIdentity(
        report_id=report_id,
        metric=metric,
        context=context,
        input_manifest_digest=input_manifest_digest,
        random_seed=random_seed,
    )
