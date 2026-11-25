"""Player role and observation-state contracts.

Invariants I3 and I7 live here. A goalkeeper is a declared role rather than a
flag callers may forget to read, and a defender the camera did not show is a
different *type* from one it did. Nothing downstream can average over an
unobserved defender by accident, and an imputed position cannot be constructed
without a named evaluated model and a positive uncertainty.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from packages.data.contracts.pitch import CanonicalPitchPoint

MODEL_REFERENCE_PATTERN: Final = re.compile(r"\A[a-z][a-z0-9-]{2,63}\Z")
EVIDENCE_ARTIFACT_PATTERN: Final = re.compile(r"\A[a-z0-9][a-z0-9./-]{2,127}\Z")


class RoleContractError(ValueError):
    """A role or observation state was constructed outside its declared rules."""


class PlayerRole(StrEnum):
    """The declared role of one player in one frame.

    ``DEFENSIVE_LINE_CANDIDATE`` is the only role the back-line estimator reads.
    Every other role is excluded explicitly, so a goalkeeper stepping into the
    outfield or a midfielder dropping deep cannot silently join the line.
    """

    GOALKEEPER = "goalkeeper"
    DEFENSIVE_LINE_CANDIDATE = "defensive_line_candidate"
    NON_LINE_DEFENDER = "non_line_defender"
    ATTACKING_PLAYER = "attacking_player"
    BALL_CARRIER = "ball_carrier"


class LineExclusionReason(StrEnum):
    """Machine-readable reason one player is not a back-line candidate."""

    GOALKEEPER_ROLE = "goalkeeper_role"
    NOT_REARMOST_GROUP = "not_rearmost_group"
    ATTACKING_TEAM_MEMBER = "attacking_team_member"
    BALL_CARRIER_ROLE = "ball_carrier_role"


class CensoringReason(StrEnum):
    """Machine-readable reason one defender has no observed position."""

    OUTSIDE_VISIBLE_AREA = "outside_visible_area"
    ABSENT_FROM_PROVIDER_FRAME = "absent_from_provider_frame"


@dataclass(frozen=True, slots=True)
class EvaluatedModelReference:
    """A model with an evaluated, regenerable error characterisation.

    Invariant I7 turns on this type existing. An imputed defender position may
    only be built with one, and one may only be built with a held-out error
    figure and the evidence artifact that regenerates it.
    """

    model_id: str
    evidence_artifact: str
    held_out_absolute_error_m: float

    def __post_init__(self) -> None:
        """Refuse a model reference that cannot be traced to evaluated evidence."""
        if MODEL_REFERENCE_PATTERN.match(self.model_id) is None:
            msg = f"model identifier is not a stable slug: {self.model_id!r}"
            raise RoleContractError(msg)
        if EVIDENCE_ARTIFACT_PATTERN.match(self.evidence_artifact) is None:
            msg = "an imputation model must name the evidence artifact that evaluated it"
            raise RoleContractError(msg)
        if (
            not math.isfinite(self.held_out_absolute_error_m)
            or self.held_out_absolute_error_m <= 0.0
        ):
            msg = "held-out imputation error must be finite and greater than zero"
            raise RoleContractError(msg)


@dataclass(frozen=True, slots=True)
class ObservedDefender:
    """A defender the provider frame actually placed on the pitch."""

    player_slot: int
    role: PlayerRole
    position: CanonicalPitchPoint

    def __post_init__(self) -> None:
        """Refuse an observation whose role cannot belong to the defending team."""
        if self.player_slot < 0:
            msg = "a player slot must be a non-negative index"
            raise RoleContractError(msg)
        if self.role in {PlayerRole.ATTACKING_PLAYER, PlayerRole.BALL_CARRIER}:
            msg = f"an attacking role cannot be a defender observation: {self.role}"
            raise RoleContractError(msg)


@dataclass(frozen=True, slots=True)
class UnobservedDefender:
    """A defender with no position, carrying why and how likely that was."""

    player_slot: int
    reason: CensoringReason
    censoring_probability: float | None = None

    def __post_init__(self) -> None:
        """Refuse a censoring record whose probability is not a probability."""
        if self.player_slot < 0:
            msg = "a player slot must be a non-negative index"
            raise RoleContractError(msg)
        probability = self.censoring_probability
        if probability is None:
            return
        if not math.isfinite(probability) or not (0.0 <= probability <= 1.0):
            msg = f"censoring probability must lie in 0..1: {probability}"
            raise RoleContractError(msg)


@dataclass(frozen=True, slots=True)
class ImputedDefender:
    """A modelled defender position, inseparable from its evaluated uncertainty."""

    player_slot: int
    position: CanonicalPitchPoint
    uncertainty_m: float
    model: EvaluatedModelReference

    def __post_init__(self) -> None:
        """Refuse an imputation that would present itself as an observation."""
        if self.player_slot < 0:
            msg = "a player slot must be a non-negative index"
            raise RoleContractError(msg)
        if not math.isfinite(self.uncertainty_m) or self.uncertainty_m <= 0.0:
            msg = "an imputed position must carry a finite positive uncertainty"
            raise RoleContractError(msg)


DefenderState = ObservedDefender | UnobservedDefender | ImputedDefender
"""Every way one defender can appear in one frame. There is no fourth state."""


def observed_positions(states: tuple[DefenderState, ...]) -> tuple[CanonicalPitchPoint, ...]:
    """Return only the positions the provider actually observed.

    Imputed states are deliberately excluded here. A caller that wants modelled
    positions must ask for them by name and therefore must handle their
    uncertainty; there is no call that silently mixes the two.
    """
    return tuple(state.position for state in states if isinstance(state, ObservedDefender))
