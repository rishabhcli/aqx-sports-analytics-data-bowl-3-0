"""Canonical pitch geometry contracts.

Invariant I1 lives here. Provider positions arrive in a declared frame whose
attacking direction, lateral axis and unit scale are all provider-specific.
Geometry is only ever computed on :class:`CanonicalPitchPoint`, a distinct type
meaning "metres, oriented so the team in possession attacks toward +x". The only
public way to obtain one is :func:`normalize_point`, and an architecture test
refuses direct construction outside this module, so a position that skipped
normalization cannot reach a line fit.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

# UEFA-standard match pitch. Provider grids are dimensionless, so converting to
# metres requires a declared physical pitch; this is that declaration.
CANONICAL_PITCH_LENGTH_M: Final = 105.0
CANONICAL_PITCH_WIDTH_M: Final = 68.0
CANONICAL_HALFWAY_X_M: Final = CANONICAL_PITCH_LENGTH_M / 2.0

# Freeze-frame positions may sit slightly outside the touchline. A position
# beyond this margin is a provider defect rather than a player.
OFF_PITCH_TOLERANCE_M: Final = 5.0

MINIMUM_X_M: Final = -OFF_PITCH_TOLERANCE_M
MAXIMUM_X_M: Final = CANONICAL_PITCH_LENGTH_M + OFF_PITCH_TOLERANCE_M
MINIMUM_Y_M: Final = -OFF_PITCH_TOLERANCE_M
MAXIMUM_Y_M: Final = CANONICAL_PITCH_WIDTH_M + OFF_PITCH_TOLERANCE_M


class CoordinateBoundaryError(ValueError):
    """A provider position cannot be expressed in canonical pitch metres."""


class AttackingDirection(StrEnum):
    """Which way the team in possession attacks within a provider frame."""

    TOWARD_POSITIVE_X = "toward_positive_x"
    TOWARD_NEGATIVE_X = "toward_negative_x"


class LateralAxisOrientation(StrEnum):
    """Which touchline a provider's lateral axis originates from."""

    ORIGIN_AT_LEFT_TOUCHLINE = "origin_at_left_touchline"
    ORIGIN_AT_RIGHT_TOUCHLINE = "origin_at_right_touchline"


@dataclass(frozen=True, slots=True)
class ProviderPitchFrame:
    """The declared coordinate frame of one provider feed.

    Every field is required. A provider whose frame is unknown cannot be
    normalized, which is the intended outcome: guessing an attacking direction
    silently mirrors the sign of every deviation the metric reports.
    """

    provider_id: str
    grid_length: float
    grid_width: float
    attacking_direction: AttackingDirection
    lateral_axis: LateralAxisOrientation

    def __post_init__(self) -> None:
        """Refuse a frame that cannot define a finite, positive-area pitch."""
        if not self.provider_id:
            msg = "a provider frame must name its provider"
            raise CoordinateBoundaryError(msg)
        for label, extent in (("length", self.grid_length), ("width", self.grid_width)):
            if not math.isfinite(extent) or extent <= 0.0:
                msg = f"provider grid {label} must be finite and positive"
                raise CoordinateBoundaryError(msg)


@dataclass(frozen=True, slots=True)
class ProviderPitchPoint:
    """One position exactly as the provider expressed it, with no interpretation."""

    grid_x: float
    grid_y: float

    def __post_init__(self) -> None:
        """Refuse a non-finite provider position at the ingestion boundary."""
        if not (math.isfinite(self.grid_x) and math.isfinite(self.grid_y)):
            msg = "a provider position must be finite"
            raise CoordinateBoundaryError(msg)


@dataclass(frozen=True, slots=True)
class CanonicalPitchPoint:
    """A pitch position in metres, oriented so the attacking team plays toward +x.

    Obtain one only through :func:`normalize_point`. This type carries invariant
    I1: a function accepting it is guaranteed by the type checker to have
    received a normalized position, and one accepting
    :class:`ProviderPitchPoint` is guaranteed not to have.
    """

    x_m: float
    y_m: float

    def __post_init__(self) -> None:
        """Assert the canonical range at the boundary of every geometry call."""
        if not (math.isfinite(self.x_m) and math.isfinite(self.y_m)):
            msg = "a canonical position must be finite"
            raise CoordinateBoundaryError(msg)
        if not (MINIMUM_X_M <= self.x_m <= MAXIMUM_X_M):
            msg = f"canonical x must lie within {MINIMUM_X_M}..{MAXIMUM_X_M} m: {self.x_m}"
            raise CoordinateBoundaryError(msg)
        if not (MINIMUM_Y_M <= self.y_m <= MAXIMUM_Y_M):
            msg = f"canonical y must lie within {MINIMUM_Y_M}..{MAXIMUM_Y_M} m: {self.y_m}"
            raise CoordinateBoundaryError(msg)

    def metres_to_defended_goal_line(self) -> float:
        """Return metres from this position to the goal line under attack."""
        return CANONICAL_PITCH_LENGTH_M - self.x_m


def normalize_point(frame: ProviderPitchFrame, point: ProviderPitchPoint) -> CanonicalPitchPoint:
    """Translate one provider position into canonical attacking-direction metres.

    A provider that records the other attacking direction has the pitch rotated
    by half a turn, not reflected: reflecting only the long axis would swap the
    left and right touchlines and turn a left-back into a right-back. The
    lateral axis is then corrected separately because that choice is
    independent of direction.
    """
    x_m = point.grid_x * (CANONICAL_PITCH_LENGTH_M / frame.grid_length)
    y_m = point.grid_y * (CANONICAL_PITCH_WIDTH_M / frame.grid_width)
    if frame.attacking_direction is AttackingDirection.TOWARD_NEGATIVE_X:
        x_m = CANONICAL_PITCH_LENGTH_M - x_m
        y_m = CANONICAL_PITCH_WIDTH_M - y_m
    if frame.lateral_axis is LateralAxisOrientation.ORIGIN_AT_RIGHT_TOUCHLINE:
        y_m = CANONICAL_PITCH_WIDTH_M - y_m
    return CanonicalPitchPoint(x_m=x_m, y_m=y_m)
