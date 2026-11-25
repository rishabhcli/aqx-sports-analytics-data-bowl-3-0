"""Evaluation split contracts.

Invariant I6 lives here. The whole claim of this project is that a geometric
estimate reproduces officiating decisions it never saw, so the outcomes used to
choose or tune the metric and the outcomes used to report its accuracy must be
different outcomes. The split is an immutable, digest-addressed manifest, and
the two corpora are different *types*: a tuning routine cannot accept a held-out
corpus, and an evaluation routine cannot accept a development one.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Final

EVENT_ID_PATTERN: Final = re.compile(
    r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
DIGEST_PATTERN: Final = re.compile(r"\A[0-9a-f]{64}\Z")
MINIMUM_HELD_OUT_OUTCOMES: Final = 20


class EvaluationSplitError(ValueError):
    """A split manifest or corpus was constructed outside its declared rules."""


def _digest_of(development: frozenset[str], held_out: frozenset[str]) -> str:
    payload = json.dumps(
        {"development": sorted(development), "held_out": sorted(held_out)},
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True, slots=True)
class EvaluationSplitManifest:
    """The immutable assignment of every labelled outcome to exactly one side."""

    manifest_digest: str
    development_event_ids: frozenset[str]
    held_out_event_ids: frozenset[str]

    def __post_init__(self) -> None:
        """Refuse a split that leaks, is empty, or misstates its own digest."""
        for label, identifiers in (
            ("development", self.development_event_ids),
            ("held_out", self.held_out_event_ids),
        ):
            if not identifiers:
                msg = f"the {label} side of a split must not be empty"
                raise EvaluationSplitError(msg)
            for identifier in identifiers:
                if EVENT_ID_PATTERN.match(identifier) is None:
                    msg = f"{label} outcome identifier is not a provider event UUID: {identifier!r}"
                    raise EvaluationSplitError(msg)
        leaked = self.development_event_ids & self.held_out_event_ids
        if leaked:
            msg = f"{len(leaked)} outcome(s) appear on both sides of the split"
            raise EvaluationSplitError(msg)
        if len(self.held_out_event_ids) < MINIMUM_HELD_OUT_OUTCOMES:
            msg = (
                f"a reportable split needs at least {MINIMUM_HELD_OUT_OUTCOMES} held-out "
                f"outcomes; got {len(self.held_out_event_ids)}"
            )
            raise EvaluationSplitError(msg)
        expected = _digest_of(self.development_event_ids, self.held_out_event_ids)
        if self.manifest_digest != expected:
            msg = "the split manifest digest does not match its own membership"
            raise EvaluationSplitError(msg)


@dataclass(frozen=True, slots=True)
class DevelopmentCorpus:
    """Outcomes the metric may be chosen, tuned, or thresholded against."""

    manifest_digest: str
    event_ids: frozenset[str]


@dataclass(frozen=True, slots=True)
class HeldOutCorpus:
    """Outcomes reserved for reporting accuracy, never for choosing a method."""

    manifest_digest: str
    event_ids: frozenset[str]


def build_split(
    development_event_ids: frozenset[str],
    held_out_event_ids: frozenset[str],
) -> EvaluationSplitManifest:
    """Compute the content address of a split from its membership."""
    return EvaluationSplitManifest(
        manifest_digest=_digest_of(development_event_ids, held_out_event_ids),
        development_event_ids=development_event_ids,
        held_out_event_ids=held_out_event_ids,
    )


def development_corpus(manifest: EvaluationSplitManifest) -> DevelopmentCorpus:
    """Return the tuning side of a split as its own type."""
    return DevelopmentCorpus(
        manifest_digest=manifest.manifest_digest,
        event_ids=manifest.development_event_ids,
    )


def held_out_corpus(manifest: EvaluationSplitManifest) -> HeldOutCorpus:
    """Return the reporting side of a split as its own type."""
    return HeldOutCorpus(
        manifest_digest=manifest.manifest_digest,
        event_ids=manifest.held_out_event_ids,
    )


def assign_by_digest(
    event_ids: frozenset[str],
    *,
    held_out_fraction: float,
    salt: str,
) -> EvaluationSplitManifest:
    """Split outcomes deterministically by a salted digest of the outcome identity.

    Assignment depends only on the outcome identifier and the recorded salt, so
    it is reproducible from the manifest alone and cannot drift with iteration
    order, insertion order, or a global random seed set elsewhere.
    """
    if not (0.0 < held_out_fraction < 1.0):
        msg = f"the held-out fraction must lie strictly within 0..1: {held_out_fraction}"
        raise EvaluationSplitError(msg)
    if not salt:
        msg = "a reproducible split must record the salt that produced it"
        raise EvaluationSplitError(msg)
    threshold = int(held_out_fraction * (1 << 32))
    development: set[str] = set()
    held_out: set[str] = set()
    for event_id in event_ids:
        digest = hashlib.sha256(f"{salt}:{event_id}".encode()).digest()
        bucket = int.from_bytes(digest[:4], "big")
        (held_out if bucket < threshold else development).add(event_id)
    return build_split(frozenset(development), frozenset(held_out))
