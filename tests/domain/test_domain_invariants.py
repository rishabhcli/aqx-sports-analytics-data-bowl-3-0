"""Property tests that attack each domain invariant declared in AGENTS.md.

Every test here names the invariant it attacks and declares its case count, so
the Tier-1 evidence table can point at a specific encoding and a specific
adversary rather than at a convention.
"""

from __future__ import annotations

import math
from types import MappingProxyType
from typing import Final

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from packages.aggregation.contracts import (
    MAXIMUM_RANKING_INTERVAL_WIDTH_M,
    MINIMUM_RANKING_FRAMES,
    AggregationContractError,
    ConfidenceInterval,
    RankablePlayerSummary,
    RankingRefusalCode,
    UnrankablePlayerSummary,
    summarize_player,
)
from packages.data.contracts.pitch import (
    CANONICAL_PITCH_LENGTH_M,
    CANONICAL_PITCH_WIDTH_M,
    AttackingDirection,
    CanonicalPitchPoint,
    CoordinateBoundaryError,
    LateralAxisOrientation,
    ProviderPitchFrame,
    ProviderPitchPoint,
    normalize_point,
)
from packages.data.contracts.roles import (
    CensoringReason,
    EvaluatedModelReference,
    ImputedDefender,
    ObservedDefender,
    PlayerRole,
    RoleContractError,
    UnobservedDefender,
    observed_positions,
)
from packages.data.contracts.versioning import (
    ContextFilter,
    MetricDefinition,
    ReportIdentity,
    VersioningContractError,
    build_report_identity,
)
from packages.data.contracts.visibility import (
    LineVisibilityQuery,
    VisibilityInsufficient,
    VisibilityRefusalCode,
    VisibilitySupported,
    VisibleArea,
    assess_line_visibility,
)
from packages.validation.contracts import (
    MINIMUM_HELD_OUT_OUTCOMES,
    EvaluationSplitError,
    assign_by_digest,
    build_split,
    development_corpus,
    held_out_corpus,
)

# Declared case counts. These are the Epoch-1 ratchet values and are only raised.
COORDINATE_CASES: Final = 1_000
STRUCTURAL_CASES: Final = 400
SPLIT_CASES: Final = 200

STRICT = settings(
    max_examples=STRUCTURAL_CASES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)

grid_coordinates = st.tuples(
    st.floats(min_value=0.0, max_value=120.0, allow_nan=False, allow_infinity=False),
    st.floats(min_value=0.0, max_value=80.0, allow_nan=False, allow_infinity=False),
)
event_ids = st.uuids(version=4).map(str)


def _statsbomb_frame(
    direction: AttackingDirection = AttackingDirection.TOWARD_POSITIVE_X,
    lateral: LateralAxisOrientation = LateralAxisOrientation.ORIGIN_AT_LEFT_TOUCHLINE,
) -> ProviderPitchFrame:
    return ProviderPitchFrame(
        provider_id="statsbomb-360",
        grid_length=120.0,
        grid_width=80.0,
        attacking_direction=direction,
        lateral_axis=lateral,
    )


# --------------------------------------------------------------------------- I1


@settings(max_examples=COORDINATE_CASES, deadline=None)
@given(grid_coordinates)
def test_i1_normalization_is_invariant_to_the_providers_declared_direction(
    coordinates: tuple[float, float],
) -> None:
    """A half-turn of the provider's pitch must not move a player on ours.

    Attacks packages/data/contracts/pitch.py::normalize_point with 1000 cases.
    """
    grid_x, grid_y = coordinates
    forward = normalize_point(
        _statsbomb_frame(AttackingDirection.TOWARD_POSITIVE_X),
        ProviderPitchPoint(grid_x=grid_x, grid_y=grid_y),
    )
    mirrored = normalize_point(
        _statsbomb_frame(AttackingDirection.TOWARD_NEGATIVE_X),
        ProviderPitchPoint(grid_x=120.0 - grid_x, grid_y=80.0 - grid_y),
    )

    assert math.isclose(forward.x_m, mirrored.x_m, abs_tol=1e-9)
    assert math.isclose(forward.y_m, mirrored.y_m, abs_tol=1e-9)


@settings(max_examples=COORDINATE_CASES, deadline=None)
@given(grid_coordinates)
def test_i1_normalization_is_invariant_to_the_providers_lateral_axis(
    coordinates: tuple[float, float],
) -> None:
    """Reflecting only the lateral axis must not turn a left-back into a right-back.

    Attacks packages/data/contracts/pitch.py::normalize_point with 1000 cases.
    """
    grid_x, grid_y = coordinates
    left_origin = normalize_point(
        _statsbomb_frame(lateral=LateralAxisOrientation.ORIGIN_AT_LEFT_TOUCHLINE),
        ProviderPitchPoint(grid_x=grid_x, grid_y=grid_y),
    )
    right_origin = normalize_point(
        _statsbomb_frame(lateral=LateralAxisOrientation.ORIGIN_AT_RIGHT_TOUCHLINE),
        ProviderPitchPoint(grid_x=grid_x, grid_y=80.0 - grid_y),
    )

    assert math.isclose(left_origin.x_m, right_origin.x_m, abs_tol=1e-9)
    assert math.isclose(left_origin.y_m, right_origin.y_m, abs_tol=1e-9)


@settings(max_examples=COORDINATE_CASES, deadline=None)
@given(grid_coordinates)
def test_i1_every_admitted_provider_position_lands_on_the_canonical_pitch(
    coordinates: tuple[float, float],
) -> None:
    """Normalization never produces a position the geometry types would refuse.

    Attacks packages/data/contracts/pitch.py::CanonicalPitchPoint with 1000 cases.
    """
    grid_x, grid_y = coordinates
    for direction in AttackingDirection:
        for lateral in LateralAxisOrientation:
            point = normalize_point(
                _statsbomb_frame(direction, lateral),
                ProviderPitchPoint(grid_x=grid_x, grid_y=grid_y),
            )
            assert 0.0 <= point.x_m <= CANONICAL_PITCH_LENGTH_M + 1e-9
            assert 0.0 <= point.y_m <= CANONICAL_PITCH_WIDTH_M + 1e-9


@pytest.mark.parametrize(
    ("x_m", "y_m"),
    [
        (math.nan, 30.0),
        (math.inf, 30.0),
        (50.0, math.nan),
        (-10.0, 30.0),
        (200.0, 30.0),
        (50.0, -10.0),
        (50.0, 200.0),
    ],
)
def test_i1_a_position_outside_the_canonical_pitch_is_refused(x_m: float, y_m: float) -> None:
    """The boundary assertion refuses a malformed position rather than clamping it."""
    with pytest.raises(CoordinateBoundaryError):
        CanonicalPitchPoint(x_m=x_m, y_m=y_m)


# --------------------------------------------------------------------------- I2


@STRICT
@given(
    line_x_m=st.floats(min_value=40.0, max_value=100.0),
    lateral_y_m=st.floats(min_value=1.0, max_value=67.0),
    margin_m=st.floats(min_value=0.5, max_value=8.0),
)
def test_i2_a_frame_whose_camera_stops_short_of_the_line_is_excluded(
    line_x_m: float,
    lateral_y_m: float,
    margin_m: float,
) -> None:
    """If the polygon ends before the probe, the verdict must be insufficient.

    Attacks packages/data/contracts/visibility.py::assess_line_visibility with
    400 cases.
    """
    # A camera window that stops exactly at the candidate line: the band behind
    # it, where a deep defender would be, was never shown.
    area = VisibleArea(
        vertices=(
            CanonicalPitchPoint(x_m=0.0, y_m=0.0),
            CanonicalPitchPoint(x_m=line_x_m, y_m=0.0),
            CanonicalPitchPoint(x_m=line_x_m, y_m=CANONICAL_PITCH_WIDTH_M),
            CanonicalPitchPoint(x_m=0.0, y_m=CANONICAL_PITCH_WIDTH_M),
        )
    )

    verdict = assess_line_visibility(
        area,
        LineVisibilityQuery(
            line_x_m=line_x_m,
            lateral_y_m=lateral_y_m,
            visible_line_candidates=4,
            minimum_line_candidates=3,
            margin_m=margin_m,
        ),
    )

    assert isinstance(verdict, VisibilityInsufficient)
    assert verdict.code is VisibilityRefusalCode.POLYGON_EXCLUDES_LINE_MARGIN


@STRICT
@given(
    line_x_m=st.floats(min_value=40.0, max_value=90.0),
    lateral_y_m=st.floats(min_value=1.0, max_value=67.0),
)
def test_i2_a_frame_the_camera_fully_covered_is_admitted(
    line_x_m: float,
    lateral_y_m: float,
) -> None:
    """Full-pitch visibility must admit the frame, so the rule is not vacuous."""
    area = VisibleArea(
        vertices=(
            CanonicalPitchPoint(x_m=0.0, y_m=0.0),
            CanonicalPitchPoint(x_m=CANONICAL_PITCH_LENGTH_M, y_m=0.0),
            CanonicalPitchPoint(x_m=CANONICAL_PITCH_LENGTH_M, y_m=CANONICAL_PITCH_WIDTH_M),
            CanonicalPitchPoint(x_m=0.0, y_m=CANONICAL_PITCH_WIDTH_M),
        )
    )

    verdict = assess_line_visibility(
        area,
        LineVisibilityQuery(
            line_x_m=line_x_m,
            lateral_y_m=lateral_y_m,
            visible_line_candidates=4,
            minimum_line_candidates=3,
        ),
    )

    assert isinstance(verdict, VisibilitySupported)


def test_i2_a_missing_polygon_and_a_thin_line_are_both_refusals() -> None:
    """Absent visibility evidence is a refusal, never an implicit admission."""
    thin = assess_line_visibility(
        None,
        LineVisibilityQuery(
            line_x_m=80.0,
            lateral_y_m=34.0,
            visible_line_candidates=2,
            minimum_line_candidates=3,
        ),
    )
    absent = assess_line_visibility(
        None,
        LineVisibilityQuery(
            line_x_m=80.0,
            lateral_y_m=34.0,
            visible_line_candidates=4,
            minimum_line_candidates=3,
        ),
    )

    assert isinstance(thin, VisibilityInsufficient)
    assert thin.code is VisibilityRefusalCode.TOO_FEW_VISIBLE_LINE_CANDIDATES
    assert isinstance(absent, VisibilityInsufficient)
    assert absent.code is VisibilityRefusalCode.POLYGON_UNAVAILABLE


# --------------------------------------------------------------------------- I3


@pytest.mark.parametrize("role", [PlayerRole.ATTACKING_PLAYER, PlayerRole.BALL_CARRIER])
def test_i3_an_attacking_role_cannot_be_recorded_as_a_defender(role: PlayerRole) -> None:
    """The role rule is a construction-time refusal, not a downstream filter."""
    with pytest.raises(RoleContractError):
        ObservedDefender(
            player_slot=1,
            role=role,
            position=CanonicalPitchPoint(x_m=90.0, y_m=30.0),
        )


@STRICT
@given(
    goalkeeper_x=st.floats(min_value=95.0, max_value=104.0),
    defender_x=st.floats(min_value=70.0, max_value=94.0),
)
def test_i3_a_goalkeeper_is_a_declared_role_rather_than_a_deep_defender(
    goalkeeper_x: float,
    defender_x: float,
) -> None:
    """A keeper is separable by role even when position alone would not separate.

    Attacks packages/data/contracts/roles.py::PlayerRole with 400 cases.
    """
    keeper = ObservedDefender(
        player_slot=0,
        role=PlayerRole.GOALKEEPER,
        position=CanonicalPitchPoint(x_m=goalkeeper_x, y_m=34.0),
    )
    defender = ObservedDefender(
        player_slot=1,
        role=PlayerRole.DEFENSIVE_LINE_CANDIDATE,
        position=CanonicalPitchPoint(x_m=defender_x, y_m=30.0),
    )
    line_candidates = [
        state
        for state in (keeper, defender)
        if state.role is PlayerRole.DEFENSIVE_LINE_CANDIDATE
    ]

    assert line_candidates == [defender]


# --------------------------------------------------------------------------- I4


@STRICT
@given(
    version=st.from_regex(r"\A[1-9]\.[0-9]\.[0-9]\Z"),
    margin=st.floats(min_value=0.5, max_value=8.0, allow_nan=False),
    seed=st.integers(min_value=0, max_value=2**31 - 1),
)
def test_i4_editing_any_pin_changes_the_report_identity(
    version: str,
    margin: float,
    seed: int,
) -> None:
    """A report cannot be reinterpreted under a different definition.

    Attacks packages/data/contracts/versioning.py::build_report_identity with
    400 cases.
    """
    context = ContextFilter(
        minimum_ball_x_m=0.0,
        maximum_ball_x_m=CANONICAL_PITCH_LENGTH_M,
        phase_labels=("settled_block",),
    )
    digest = "0" * 64
    original = build_report_identity(
        metric=MetricDefinition(
            semantic_version=version,
            parameters=MappingProxyType({"visibility_margin_m": margin}),
        ),
        context=context,
        input_manifest_digest=digest,
        random_seed=seed,
    )
    widened = build_report_identity(
        metric=MetricDefinition(
            semantic_version=version,
            parameters=MappingProxyType({"visibility_margin_m": margin + 1.0}),
        ),
        context=context,
        input_manifest_digest=digest,
        random_seed=seed,
    )

    assert original.report_id != widened.report_id


def test_i4_a_report_cannot_carry_an_identity_that_does_not_match_its_pins() -> None:
    """Swapping the definition under a fixed identity is refused at construction."""
    identity = build_report_identity(
        metric=MetricDefinition(
            semantic_version="1.0.0",
            parameters=MappingProxyType({"visibility_margin_m": 2.0}),
        ),
        context=ContextFilter(
            minimum_ball_x_m=0.0,
            maximum_ball_x_m=CANONICAL_PITCH_LENGTH_M,
            phase_labels=("settled_block",),
        ),
        input_manifest_digest="0" * 64,
        random_seed=20260809,
    )

    with pytest.raises(VersioningContractError, match="does not match its pins"):
        ReportIdentity(
            report_id=identity.report_id,
            metric=MetricDefinition(
                semantic_version="2.0.0",
                parameters=MappingProxyType({"visibility_margin_m": 2.0}),
            ),
            context=identity.context,
            input_manifest_digest=identity.input_manifest_digest,
            random_seed=identity.random_seed,
        )


# --------------------------------------------------------------------------- I5


@settings(max_examples=STRUCTURAL_CASES, deadline=None)
@given(
    frames=st.integers(min_value=-5, max_value=400),
    lower=st.floats(min_value=-6.0, max_value=0.0, allow_nan=False),
    upper=st.floats(min_value=0.0, max_value=6.0, allow_nan=False),
)
def test_i5_no_summary_is_rankable_below_the_declared_sample_or_precision(
    frames: int,
    lower: float,
    upper: float,
) -> None:
    """A rank must imply enough frames and a narrow enough interval, always.

    Attacks packages/aggregation/contracts.py::summarize_player with 400 cases.
    """
    interval = ConfidenceInterval(lower_m=lower, point_m=(lower + upper) / 2.0, upper_m=upper)

    summary = summarize_player("player-1", frames, interval)

    if isinstance(summary, RankablePlayerSummary):
        assert summary.admitted_frames >= MINIMUM_RANKING_FRAMES
        assert summary.deviation_m.width_m() <= MAXIMUM_RANKING_INTERVAL_WIDTH_M
    else:
        assert isinstance(summary, UnrankablePlayerSummary)
        assert summary.reason in set(RankingRefusalCode)


def test_i5_a_rankable_summary_cannot_be_constructed_below_the_threshold() -> None:
    """The threshold is a type constraint, not only a branch in one function."""
    interval = ConfidenceInterval(lower_m=-1.0, point_m=0.0, upper_m=1.0)

    with pytest.raises(AggregationContractError, match="admitted frames"):
        RankablePlayerSummary(
            player_key="player-1",
            admitted_frames=MINIMUM_RANKING_FRAMES - 1,
            deviation_m=interval,
        )
    with pytest.raises(AggregationContractError, match="interval no wider"):
        RankablePlayerSummary(
            player_key="player-1",
            admitted_frames=MINIMUM_RANKING_FRAMES,
            deviation_m=ConfidenceInterval(lower_m=-5.0, point_m=0.0, upper_m=5.0),
        )


# --------------------------------------------------------------------------- I6


@settings(max_examples=SPLIT_CASES, deadline=None)
@given(
    identifiers=st.frozensets(event_ids, min_size=60, max_size=200),
    fraction=st.floats(min_value=0.2, max_value=0.6),
)
def test_i6_a_deterministic_split_never_places_an_outcome_on_both_sides(
    identifiers: frozenset[str],
    fraction: float,
) -> None:
    """Held-out outcomes must be unusable for tuning, by membership not by promise.

    Attacks packages/validation/contracts.py::assign_by_digest with 200 cases.
    """
    try:
        manifest = assign_by_digest(identifiers, held_out_fraction=fraction, salt="epoch-1")
    except EvaluationSplitError:
        # A split too small to report on is refused; that is the invariant too.
        return

    development = development_corpus(manifest)
    held_out = held_out_corpus(manifest)

    assert not (development.event_ids & held_out.event_ids)
    assert development.event_ids | held_out.event_ids == identifiers
    assert len(held_out.event_ids) >= MINIMUM_HELD_OUT_OUTCOMES
    assert (
        assign_by_digest(identifiers, held_out_fraction=fraction, salt="epoch-1").manifest_digest
        == manifest.manifest_digest
    )


def test_i6_an_overlapping_split_is_refused() -> None:
    """A leaked outcome is a construction-time failure, not a warning."""
    shared = "00000000-0000-4000-8000-000000000001"
    others = {f"00000000-0000-4000-8000-{index:012d}" for index in range(2, 40)}

    with pytest.raises(EvaluationSplitError, match="both sides"):
        build_split(frozenset({shared, *others}), frozenset({shared, *others}))


# --------------------------------------------------------------------------- I7


def test_i7_an_unobserved_defender_carries_no_position_at_all() -> None:
    """There is no field on the censored state that a caller could read as a position."""
    unobserved = UnobservedDefender(
        player_slot=3,
        reason=CensoringReason.OUTSIDE_VISIBLE_AREA,
        censoring_probability=0.4,
    )

    assert not hasattr(unobserved, "position")
    assert observed_positions((unobserved,)) == ()


@settings(max_examples=STRUCTURAL_CASES, deadline=None)
@given(uncertainty=st.floats(min_value=-10.0, max_value=10.0, allow_nan=False))
def test_i7_an_imputed_defender_requires_a_positive_evaluated_uncertainty(
    uncertainty: float,
) -> None:
    """An imputation without stated error cannot exist, so it cannot be published.

    Attacks packages/data/contracts/roles.py::ImputedDefender with 400 cases.
    """
    model = EvaluatedModelReference(
        model_id="occlusion-linear-v1",
        evidence_artifact="tier-2/occlusion-model.json",
        held_out_absolute_error_m=1.25,
    )
    build = lambda: ImputedDefender(  # noqa: E731 - the call itself is under test.
        player_slot=2,
        position=CanonicalPitchPoint(x_m=90.0, y_m=30.0),
        uncertainty_m=uncertainty,
        model=model,
    )

    if uncertainty > 0.0:
        assert build().uncertainty_m == uncertainty
    else:
        with pytest.raises(RoleContractError, match="positive uncertainty"):
            build()


@pytest.mark.parametrize(
    ("model_id", "artifact", "error_m"),
    [
        ("occlusion-linear-v1", "tier-2/occlusion-model.json", 0.0),
        ("occlusion-linear-v1", "tier-2/occlusion-model.json", -1.0),
        ("occlusion-linear-v1", "", 1.0),
        ("", "tier-2/occlusion-model.json", 1.0),
    ],
)
def test_i7_an_imputation_model_without_held_out_evidence_is_refused(
    model_id: str,
    artifact: str,
    error_m: float,
) -> None:
    """Imputation is admitted only behind a model that has actually been evaluated."""
    with pytest.raises(RoleContractError):
        EvaluatedModelReference(
            model_id=model_id,
            evidence_artifact=artifact,
            held_out_absolute_error_m=error_m,
        )
