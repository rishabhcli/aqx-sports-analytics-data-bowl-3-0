"""Player and team summary contracts.

Invariant I5 lives here. A per-defender rate estimated on a handful of frames is
a number, not a measurement, and publishing it as a leaderboard is the specific
way this metric becomes misleading. A rankable summary is therefore a distinct
type that cannot be constructed below the declared sample threshold or without
an interval, and the unrankable case carries the reason so the interface can
explain the absence instead of hiding the player.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

# Declared Epoch-1 thresholds. They are part of the metric definition's
# parameters, are recorded in every report, and are only ever raised.
MINIMUM_RANKING_FRAMES: Final = 50
MAXIMUM_RANKING_INTERVAL_WIDTH_M: Final = 4.0
DEFAULT_CONFIDENCE_LEVEL: Final = 0.95


class AggregationContractError(ValueError):
    """A summary was constructed outside its declared publication rules."""


class RankingRefusalCode(StrEnum):
    """Machine-readable reason one player cannot be ranked."""

    BELOW_MINIMUM_SAMPLE = "ranking_below_minimum_sample"
    INTERVAL_TOO_WIDE = "ranking_interval_too_wide"
    NO_ADMITTED_FRAMES = "ranking_no_admitted_frames"


@dataclass(frozen=True, slots=True)
class ConfidenceInterval:
    """A point estimate that cannot be separated from its uncertainty."""

    lower_m: float
    point_m: float
    upper_m: float
    level: float = DEFAULT_CONFIDENCE_LEVEL

    def __post_init__(self) -> None:
        """Refuse an interval that does not bracket its own point estimate."""
        values = (self.lower_m, self.point_m, self.upper_m, self.level)
        if not all(math.isfinite(value) for value in values):
            msg = "a confidence interval must be finite"
            raise AggregationContractError(msg)
        if not (self.lower_m <= self.point_m <= self.upper_m):
            msg = (
                "a confidence interval must satisfy lower <= point <= upper: "
                f"{self.lower_m}, {self.point_m}, {self.upper_m}"
            )
            raise AggregationContractError(msg)
        if not (0.0 < self.level < 1.0):
            msg = f"a confidence level must lie strictly within 0..1: {self.level}"
            raise AggregationContractError(msg)

    def width_m(self) -> float:
        """Return how wide the published uncertainty is, in metres."""
        return self.upper_m - self.lower_m

    def excludes_zero(self) -> bool:
        """Return whether the interval separates this player from the line."""
        return self.lower_m > 0.0 or self.upper_m < 0.0


@dataclass(frozen=True, slots=True)
class RankablePlayerSummary:
    """A summary the interface is permitted to place in an ordered list."""

    player_key: str
    admitted_frames: int
    deviation_m: ConfidenceInterval

    def __post_init__(self) -> None:
        """Refuse a rank that the sample or the interval cannot support."""
        if not self.player_key:
            msg = "a summary must identify its player"
            raise AggregationContractError(msg)
        if self.admitted_frames < MINIMUM_RANKING_FRAMES:
            msg = (
                f"a rankable summary needs at least {MINIMUM_RANKING_FRAMES} admitted frames; "
                f"got {self.admitted_frames}"
            )
            raise AggregationContractError(msg)
        if self.deviation_m.width_m() > MAXIMUM_RANKING_INTERVAL_WIDTH_M:
            msg = (
                "a rankable summary needs an interval no wider than "
                f"{MAXIMUM_RANKING_INTERVAL_WIDTH_M} m; got {self.deviation_m.width_m()}"
            )
            raise AggregationContractError(msg)


@dataclass(frozen=True, slots=True)
class UnrankablePlayerSummary:
    """A player who was measured but may not be ranked, and why."""

    player_key: str
    admitted_frames: int
    reason: RankingRefusalCode
    deviation_m: ConfidenceInterval | None = None

    def __post_init__(self) -> None:
        """Refuse a refusal record that does not identify its player."""
        if not self.player_key:
            msg = "a summary must identify its player"
            raise AggregationContractError(msg)
        if self.admitted_frames < 0:
            msg = "an admitted-frame count cannot be negative"
            raise AggregationContractError(msg)


PlayerSummary = RankablePlayerSummary | UnrankablePlayerSummary
"""Every publishable per-player outcome. Silence is not one of them."""


def summarize_player(
    player_key: str,
    admitted_frames: int,
    deviation_m: ConfidenceInterval | None,
) -> PlayerSummary:
    """Return the one publishable summary this evidence supports.

    The refusal branches are ordered so the reported reason is the first thing
    the reader would need to fix: too little evidence outranks too much spread.
    """
    if admitted_frames <= 0 or deviation_m is None:
        return UnrankablePlayerSummary(
            player_key=player_key,
            admitted_frames=max(admitted_frames, 0),
            reason=RankingRefusalCode.NO_ADMITTED_FRAMES,
        )
    if admitted_frames < MINIMUM_RANKING_FRAMES:
        return UnrankablePlayerSummary(
            player_key=player_key,
            admitted_frames=admitted_frames,
            reason=RankingRefusalCode.BELOW_MINIMUM_SAMPLE,
            deviation_m=deviation_m,
        )
    if deviation_m.width_m() > MAXIMUM_RANKING_INTERVAL_WIDTH_M:
        return UnrankablePlayerSummary(
            player_key=player_key,
            admitted_frames=admitted_frames,
            reason=RankingRefusalCode.INTERVAL_TOO_WIDE,
            deviation_m=deviation_m,
        )
    return RankablePlayerSummary(
        player_key=player_key,
        admitted_frames=admitted_frames,
        deviation_m=deviation_m,
    )
