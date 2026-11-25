"""Camera-visibility contracts.

Invariant I2 lives here. A provider frame carries the polygon the broadcast
camera actually showed. A defender who is deep is systematically more likely to
fall outside it, because the camera follows the ball, so fitting a line on
whoever happens to be visible biases the line goalward and makes every defender
look disciplined. Each frame therefore carries an explicit verdict, and a
back-line estimate can only be built from a frame whose verdict is
:class:`VisibilitySupported`.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from packages.data.contracts.pitch import (
    CANONICAL_PITCH_LENGTH_M,
    CanonicalPitchPoint,
)

MINIMUM_POLYGON_VERTICES: Final = 3
MAXIMUM_POLYGON_VERTICES: Final = 64
COLLINEAR_TOLERANCE_M2: Final = 1e-9

# How far goalward of the candidate line the camera must have seen before the
# line is treated as supported. Two metres is the declared Epoch-1 threshold; it
# is versioned with the metric definition and is only ever tightened.
DEFAULT_VISIBILITY_MARGIN_M: Final = 2.0


class VisibilityContractError(ValueError):
    """A visible-area polygon or verdict was constructed outside its rules."""


class VisibilityRefusalCode(StrEnum):
    """Machine-readable reason one frame cannot support a back-line claim."""

    POLYGON_EXCLUDES_LINE_MARGIN = "visibility_polygon_excludes_line_margin"
    TOO_FEW_VISIBLE_LINE_CANDIDATES = "visibility_too_few_visible_line_candidates"
    POLYGON_UNAVAILABLE = "visibility_polygon_unavailable"


def _point_is_on_segment(
    point: CanonicalPitchPoint,
    start: CanonicalPitchPoint,
    end: CanonicalPitchPoint,
) -> bool:
    cross = (end.x_m - start.x_m) * (point.y_m - start.y_m) - (end.y_m - start.y_m) * (
        point.x_m - start.x_m
    )
    if abs(cross) > COLLINEAR_TOLERANCE_M2:
        return False
    dot = (point.x_m - start.x_m) * (end.x_m - start.x_m) + (point.y_m - start.y_m) * (
        end.y_m - start.y_m
    )
    if dot < 0.0:
        return False
    return dot <= (end.x_m - start.x_m) ** 2 + (end.y_m - start.y_m) ** 2


@dataclass(frozen=True, slots=True)
class VisibleArea:
    """The pitch polygon the broadcast camera showed for one frame."""

    vertices: tuple[CanonicalPitchPoint, ...]

    def __post_init__(self) -> None:
        """Refuse a polygon that cannot bound an area."""
        count = len(self.vertices)
        if not (MINIMUM_POLYGON_VERTICES <= count <= MAXIMUM_POLYGON_VERTICES):
            msg = (
                f"a visible area needs {MINIMUM_POLYGON_VERTICES}-{MAXIMUM_POLYGON_VERTICES}"
                f" vertices; got {count}"
            )
            raise VisibilityContractError(msg)
        if self.vertices[0] == self.vertices[-1]:
            msg = "a visible area must not repeat its closing vertex"
            raise VisibilityContractError(msg)
        if abs(self.signed_area_m2()) <= COLLINEAR_TOLERANCE_M2:
            msg = "a visible area must enclose a positive area"
            raise VisibilityContractError(msg)

    def signed_area_m2(self) -> float:
        """Return the shoelace signed area; its sign carries the vertex winding."""
        total = 0.0
        count = len(self.vertices)
        for index in range(count):
            current = self.vertices[index]
            following = self.vertices[(index + 1) % count]
            total += current.x_m * following.y_m - following.x_m * current.y_m
        return total / 2.0

    def contains(self, point: CanonicalPitchPoint) -> bool:
        """Return whether the camera showed this position, boundary included."""
        count = len(self.vertices)
        inside = False
        for index in range(count):
            current = self.vertices[index]
            following = self.vertices[(index + 1) % count]
            if _point_is_on_segment(point, current, following):
                return True
            if (current.y_m > point.y_m) != (following.y_m > point.y_m):
                ratio = (point.y_m - current.y_m) / (following.y_m - current.y_m)
                if point.x_m < current.x_m + ratio * (following.x_m - current.x_m):
                    inside = not inside
        return inside


@dataclass(frozen=True, slots=True)
class VisibilitySupported:
    """The camera covered the claimed line by at least the declared margin."""

    margin_m: float
    probe: CanonicalPitchPoint

    def __post_init__(self) -> None:
        """Refuse a support claim that does not state a positive margin."""
        if not math.isfinite(self.margin_m) or self.margin_m <= 0.0:
            msg = "a visibility support claim must state a positive margin"
            raise VisibilityContractError(msg)


@dataclass(frozen=True, slots=True)
class VisibilityInsufficient:
    """The camera could not support the claimed line, so the frame is excluded."""

    code: VisibilityRefusalCode
    margin_m: float


VisibilityVerdict = VisibilitySupported | VisibilityInsufficient
"""Every visibility outcome. There is no third, implicitly admitted state."""


@dataclass(frozen=True, slots=True)
class LineVisibilityQuery:
    """The one frame-level question the visibility rule answers."""

    line_x_m: float
    lateral_y_m: float
    visible_line_candidates: int
    minimum_line_candidates: int
    margin_m: float = DEFAULT_VISIBILITY_MARGIN_M


def assess_line_visibility(
    area: VisibleArea | None,
    query: LineVisibilityQuery,
) -> VisibilityVerdict:
    """Decide whether one frame may support a back-line claim.

    The probe sits ``margin_m`` goalward of the candidate line at the lateral
    position the claim is about. If the camera did not show that position, a
    defender could be sitting behind the fitted line unobserved, which makes the
    line unknowable rather than merely uncertain.
    """
    if not math.isfinite(query.margin_m) or query.margin_m <= 0.0:
        msg = "the visibility margin must be finite and positive"
        raise VisibilityContractError(msg)
    if query.visible_line_candidates < query.minimum_line_candidates:
        return VisibilityInsufficient(
            code=VisibilityRefusalCode.TOO_FEW_VISIBLE_LINE_CANDIDATES,
            margin_m=query.margin_m,
        )
    if area is None:
        return VisibilityInsufficient(
            code=VisibilityRefusalCode.POLYGON_UNAVAILABLE,
            margin_m=query.margin_m,
        )
    probe = CanonicalPitchPoint(
        x_m=min(query.line_x_m + query.margin_m, CANONICAL_PITCH_LENGTH_M),
        y_m=query.lateral_y_m,
    )
    if not area.contains(probe):
        return VisibilityInsufficient(
            code=VisibilityRefusalCode.POLYGON_EXCLUDES_LINE_MARGIN,
            margin_m=query.margin_m,
        )
    return VisibilitySupported(margin_m=query.margin_m, probe=probe)
