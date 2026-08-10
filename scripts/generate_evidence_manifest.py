#!/usr/bin/env python3
"""Generate the deterministic digest manifest consumed by the evidence server."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final, Never, cast
from urllib.parse import quote

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts import evidence_server  # noqa: E402

EVIDENCE_ROOT = REPOSITORY_ROOT / "evidence"
MANIFEST_PATH = EVIDENCE_ROOT / evidence_server.MANIFEST_NAME
EVIDENCE_METADATA_SCHEMA: Final = "evidence-metadata/v1"
MAX_METADATA_BYTES: Final = 256 * 1024
MAX_CLAIM_IDS: Final = 64
MAX_METADATA_INPUTS: Final = 128
MAX_METADATA_INPUT_REFERENCES: Final = 4_096
MAX_METADATA_UNIQUE_INPUTS: Final = 256
MAX_METADATA_TOTAL_INPUT_BYTES: Final = 64 * 1024 * 1024
MAX_SOURCE_REVISIONS: Final = 32
MAX_DISCOVERY_DIRECTORIES: Final = 512
MAX_DISCOVERY_NODES: Final = 2_048
SIDECAR_SUFFIX: Final = ".meta.json"
SOURCE_COMMIT_PATTERN: Final = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN: Final = re.compile(r"^[0-9a-f]{64}$")
CLAIM_ID_PATTERN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
SAFE_TEXT_PATTERN: Final = re.compile(r"^[^\x00-\x1f\x7f]+$")
TOOL_VERSION_PATTERN: Final = re.compile(
    r"^(?:not-used|[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.-]+)?)$"
)
MEDIA_TYPES_BY_SUFFIX: Final = MappingProxyType(
    {
        ".csv": "text/csv",
        ".gz": "application/gzip",
        ".html": "text/html",
        ".jpeg": "image/jpeg",
        ".jpg": "image/jpeg",
        ".json": "application/json",
        ".md": "text/markdown",
        ".mp4": "video/mp4",
        ".parquet": "application/vnd.apache.parquet",
        ".pdf": "application/pdf",
        ".png": "image/png",
        ".sha256": "text/plain",
        ".svg": "image/svg+xml",
        ".txt": "text/plain",
        ".webm": "video/webm",
        ".yaml": "application/yaml",
        ".yml": "application/yaml",
        ".zip": "application/zip",
    }
)


class ManifestGenerationError(RuntimeError):
    """A safe reason the evidence tree cannot be admitted."""


@dataclass(frozen=True)
class EvidenceInput:
    """One repository-relative immutable input and its verified digest."""

    path: str
    sha256: str


@dataclass(frozen=True)
class EvidenceOutput:
    """One primary artifact cryptographically bound by its metadata sidecar."""

    path: str
    media_type: str
    sha256: str
    bytes: int


@dataclass(frozen=True)
class EvidenceMetadata:
    """The strict evidence-metadata/v1 record admitted by generation."""

    schema_version: str
    claim_ids: tuple[str, ...]
    producer_command: str
    producer_exit_code: int
    source_commit: str
    source_tree: str
    generated_at_utc: str
    support_matrix_id: str
    operating_system: str
    architecture: str
    python_version: str
    uv_version: str
    node_version: str
    pnpm_version: str
    seed_value: int | str
    seed_reason_if_none: str | None
    inputs: tuple[EvidenceInput, ...]
    outputs: tuple[EvidenceOutput, ...]
    threshold_or_oracle: str
    sanitization_command: str
    sanitization_result: str


@dataclass
class _DiscoveryBudget:
    """Deterministic filesystem work accounting, including empty directories."""

    directories: int = 1
    nodes: int = 0


@dataclass
class _InputValidationBudget:
    """Bound and cache repository input hashing across all sidecars."""

    references: int = 0
    total_bytes: int = 0
    digests: dict[str, str] = field(default_factory=dict)


def _fail(message: str, *, cause: BaseException | None = None) -> Never:
    error = ManifestGenerationError(message)
    if cause is None:
        raise error
    raise error from cause


def _open_generation_root(root: Path, *, create: bool = True) -> int:
    """Open the generation root as a no-follow directory descriptor."""
    if create:
        try:
            root.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            _fail("evidence root cannot be created", cause=exc)
    if root.is_symlink():
        _fail("evidence root must not be a symlink")
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        root_fd = os.open(root, flags)
    except OSError as exc:
        _fail("evidence root cannot be opened safely", cause=exc)
    root_stat = os.fstat(root_fd)
    if not stat.S_ISDIR(root_stat.st_mode):
        os.close(root_fd)
        _fail("evidence root is not a directory")
    return root_fd


def _validated_relative(raw_path: str, *, artifact: bool) -> PurePosixPath:
    """Apply the server's path canonicalization and filename contract exactly."""
    try:
        relative = evidence_server._safe_relative_path(raw_path)  # noqa: SLF001
    except evidence_server.EvidenceManifestError as exc:
        _fail("evidence path is not a safe relative path", cause=exc)
    if relative.as_posix() != raw_path:
        _fail("evidence path is not canonically encoded")
    if artifact and evidence_server.SAFE_FILENAME_PATTERN.fullmatch(relative.name) is None:
        _fail("evidence artifact filename is unsafe")
    request_path = f"/artifacts/{quote(raw_path, safe='/')}"
    if artifact and len(request_path) > evidence_server.MAX_REQUEST_PATH_CHARS:
        _fail("evidence artifact path exceeds the request path limit")
    return relative


def _open_child_directory(directory_fd: int, name: str) -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        child_fd = os.open(name, flags, dir_fd=directory_fd)
    except OSError as exc:
        _fail("evidence directory cannot be opened safely", cause=exc)
    child_stat = os.fstat(child_fd)
    if not stat.S_ISDIR(child_stat.st_mode):
        os.close(child_fd)
        _fail("evidence directory changed during generation")
    return child_fd


def _directory_names(directory_fd: int, budget: _DiscoveryBudget) -> list[str]:
    try:
        names: list[str] = []
        with os.scandir(directory_fd) as entries:
            for entry in entries:
                budget.nodes += 1
                if budget.nodes > MAX_DISCOVERY_NODES:
                    _fail("evidence discovery exceeds the deterministic work budget")
                names.append(entry.name)
        return sorted(names)
    except OSError as exc:
        _fail("evidence directory cannot be enumerated", cause=exc)


def _visit_directory(
    directory_fd: int,
    parent: PurePosixPath,
    paths: list[PurePosixPath],
    budget: _DiscoveryBudget,
) -> None:
    for name in _directory_names(directory_fd, budget):
        relative = _validated_relative((parent / name).as_posix(), artifact=False)
        canonical = relative.as_posix()
        try:
            path_stat = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except OSError as exc:
            _fail(f"evidence path cannot be inspected safely: {canonical}", cause=exc)
        if stat.S_ISLNK(path_stat.st_mode):
            _fail(f"evidence path must not be a symlink: {canonical}")
        if stat.S_ISDIR(path_stat.st_mode):
            if canonical == evidence_server.MANIFEST_NAME:
                _fail("reserved manifest path must be a regular file")
            budget.directories += 1
            if budget.directories > MAX_DISCOVERY_DIRECTORIES:
                _fail("evidence directory count exceeds the discovery limit")
            child_fd = _open_child_directory(directory_fd, name)
            try:
                _visit_directory(child_fd, relative, paths, budget)
            finally:
                os.close(child_fd)
            continue
        if not stat.S_ISREG(path_stat.st_mode):
            _fail(f"evidence path is not an admissible regular file: {canonical}")
        if canonical == evidence_server.MANIFEST_NAME:
            continue
        paths.append(_validated_relative(canonical, artifact=True))
        if len(paths) > evidence_server.MAX_MANIFEST_ENTRIES:
            _fail("evidence artifact count exceeds the manifest limit")


def _discover_paths(root_fd: int) -> tuple[PurePosixPath, ...]:
    """Enumerate a no-follow tree and return globally sorted artifact paths."""
    paths: list[PurePosixPath] = []
    _visit_directory(root_fd, PurePosixPath(), paths, _DiscoveryBudget())
    paths.sort(key=PurePosixPath.as_posix)
    return tuple(paths)


def _read_regular(
    root_fd: int,
    relative: PurePosixPath,
    *,
    byte_limit: int = evidence_server.MAX_ARTIFACT_BYTES,
) -> bytes:
    """Read one bounded file through the server's descriptor-relative helpers."""
    try:
        file_fd = evidence_server._open_relative_regular(root_fd, relative)  # noqa: SLF001
    except evidence_server.EvidenceManifestError as exc:
        _fail(f"evidence artifact cannot be opened safely: {relative.as_posix()}", cause=exc)
    try:
        try:
            return evidence_server._read_bounded(  # noqa: SLF001
                file_fd, byte_limit
            )
        except evidence_server.EvidenceManifestError as exc:
            _fail(f"evidence artifact exceeds its size boundary: {relative.as_posix()}", cause=exc)
    finally:
        os.close(file_fd)


def _strict_object(value: object, fields: frozenset[str], label: str) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != fields:
        _fail(f"evidence metadata {label} fields do not match the schema")
    return cast("dict[str, object]", value)


def _safe_text(value: object, label: str, *, max_chars: int = 2_048) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= max_chars
        or value != value.strip()
        or SAFE_TEXT_PATTERN.fullmatch(value) is None
    ):
        _fail(f"evidence metadata {label} is invalid")
    return value


def _metadata_path(value: object, label: str, *, evidence_path: bool) -> str:
    raw_path = _safe_text(value, label, max_chars=evidence_server.MAX_EVIDENCE_PATH_CHARS)
    if evidence_path:
        try:
            relative = evidence_server._safe_relative_path(raw_path)  # noqa: SLF001
        except evidence_server.EvidenceManifestError as exc:
            _fail(f"evidence metadata {label} is invalid", cause=exc)
    else:
        relative = PurePosixPath(raw_path)
        if (
            "\\" in raw_path
            or relative.is_absolute()
            or not relative.parts
            or len(relative.parts) > evidence_server.MAX_EVIDENCE_PATH_COMPONENTS
            or any(part in {"", ".", ".."} for part in relative.parts)
            or relative.parts[0] in {".dev", ".git", "evidence"}
        ):
            _fail(f"evidence metadata {label} is invalid")
    if relative.as_posix() != raw_path:
        _fail(f"evidence metadata {label} is not canonical")
    return raw_path


def _parse_claim_ids(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_CLAIM_IDS:
        _fail("evidence metadata claim IDs are invalid")
    claim_ids: list[str] = []
    for claim_id in value:
        if not isinstance(claim_id, str) or CLAIM_ID_PATTERN.fullmatch(claim_id) is None:
            _fail("evidence metadata claim IDs are invalid")
        claim_ids.append(claim_id)
    if len(set(claim_ids)) != len(claim_ids):
        _fail("evidence metadata claim IDs are duplicated")
    return tuple(claim_ids)


def _parse_generated_at(value: object) -> str:
    generated_at = _safe_text(value, "generated_at_utc", max_chars=20)
    try:
        parsed = datetime.strptime(generated_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        _fail("evidence metadata generated_at_utc is not canonical UTC", cause=exc)
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != generated_at:
        _fail("evidence metadata generated_at_utc is not canonical UTC")
    return generated_at


def _parse_environment(value: object) -> tuple[str, str, str]:
    environment = _strict_object(
        value,
        frozenset({"support_matrix_id", "os", "architecture"}),
        "environment",
    )
    return (
        _safe_text(
            environment["support_matrix_id"], "environment.support_matrix_id", max_chars=128
        ),
        _safe_text(environment["os"], "environment.os", max_chars=128),
        _safe_text(environment["architecture"], "environment.architecture", max_chars=64),
    )


def _parse_toolchain(value: object) -> tuple[str, str, str, str]:
    toolchain = _strict_object(
        value,
        frozenset({"python", "uv", "node", "pnpm"}),
        "toolchain",
    )
    versions: list[str] = []
    for name in ("python", "uv", "node", "pnpm"):
        version = _safe_text(toolchain[name], f"toolchain.{name}", max_chars=64)
        if TOOL_VERSION_PATTERN.fullmatch(version) is None:
            _fail(f"evidence metadata toolchain.{name} is invalid")
        versions.append(version)
    return versions[0], versions[1], versions[2], versions[3]


def _parse_seed(value: object) -> tuple[int | str, str | None]:
    seed = _strict_object(value, frozenset({"value", "reason_if_none"}), "seed")
    seed_value = seed["value"]
    reason = seed["reason_if_none"]
    if seed_value == "none":
        return "none", _safe_text(reason, "seed.reason_if_none", max_chars=512)
    if type(seed_value) is not int or seed_value < 0 or reason is not None:
        _fail("evidence metadata seed is invalid")
    return seed_value, None


def _parse_inputs(value: object) -> tuple[EvidenceInput, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_METADATA_INPUTS:
        _fail("evidence metadata inputs are invalid")
    inputs: list[EvidenceInput] = []
    for index, item in enumerate(value):
        input_metadata = _strict_object(
            item,
            frozenset({"path", "sha256"}),
            f"inputs[{index}]",
        )
        path = _metadata_path(
            input_metadata["path"],
            f"inputs[{index}].path",
            evidence_path=False,
        )
        digest = input_metadata["sha256"]
        if not isinstance(digest, str) or SHA256_PATTERN.fullmatch(digest) is None:
            _fail("evidence metadata input digest is invalid")
        inputs.append(EvidenceInput(path=path, sha256=digest))
    paths = [item.path for item in inputs]
    if len(set(paths)) != len(paths) or paths != sorted(paths):
        _fail("evidence metadata inputs must be unique and canonically sorted")
    return tuple(inputs)


def _parse_outputs(value: object) -> tuple[EvidenceOutput, ...]:
    if not isinstance(value, list) or len(value) != 1:
        _fail("evidence metadata outputs must bind exactly one artifact")
    output = _strict_object(
        value[0],
        frozenset({"path", "media_type", "sha256", "bytes"}),
        "output",
    )
    path = _metadata_path(output["path"], "output.path", evidence_path=True)
    media_type = output["media_type"]
    digest = output["sha256"]
    byte_count = output["bytes"]
    if (
        not isinstance(media_type, str)
        or evidence_server.MEDIA_TYPE_PATTERN.fullmatch(media_type) is None
        or not isinstance(digest, str)
        or SHA256_PATTERN.fullmatch(digest) is None
        or type(byte_count) is not int
        or not 0 <= byte_count <= evidence_server.MAX_ARTIFACT_BYTES
    ):
        _fail("evidence metadata output binding is invalid")
    return (
        EvidenceOutput(
            path=path,
            media_type=media_type,
            sha256=digest,
            bytes=byte_count,
        ),
    )


def _parse_sanitization(value: object) -> tuple[str, str]:
    sanitization = _strict_object(value, frozenset({"command", "result"}), "sanitization")
    command = _safe_text(sanitization["command"], "sanitization.command")
    result = sanitization["result"]
    if result != "passed":
        _fail("evidence metadata sanitization result must be passed")
    return command, "passed"


def _parse_metadata_payload(payload: bytes) -> EvidenceMetadata:
    try:
        raw: object = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=evidence_server.reject_duplicate_json_keys,
        )
    except evidence_server.DuplicateJsonKeyError as exc:
        _fail("evidence metadata sidecar contains duplicate JSON keys", cause=exc)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        _fail("evidence metadata sidecar is not valid UTF-8 JSON", cause=exc)
    metadata = _strict_object(
        raw,
        frozenset(
            {
                "schema_version",
                "claim_ids",
                "producer_command",
                "producer_exit_code",
                "source_commit",
                "source_tree",
                "generated_at_utc",
                "environment",
                "toolchain",
                "seed",
                "inputs",
                "outputs",
                "threshold_or_oracle",
                "sanitization",
            }
        ),
        "top-level",
    )
    if metadata["schema_version"] != EVIDENCE_METADATA_SCHEMA:
        _fail("evidence metadata schema version is unsupported")
    producer_command = _safe_text(metadata["producer_command"], "producer_command")
    if type(metadata["producer_exit_code"]) is not int or metadata["producer_exit_code"] != 0:
        _fail("evidence metadata producer exit status must be zero")
    source_commit = metadata["source_commit"]
    if not isinstance(source_commit, str) or SOURCE_COMMIT_PATTERN.fullmatch(source_commit) is None:
        _fail("evidence metadata source revision is invalid")
    if metadata["source_tree"] != "clean":
        _fail("evidence metadata source tree must be clean")
    support_matrix_id, operating_system, architecture = _parse_environment(metadata["environment"])
    python_version, uv_version, node_version, pnpm_version = _parse_toolchain(metadata["toolchain"])
    seed_value, seed_reason = _parse_seed(metadata["seed"])
    inputs = _parse_inputs(metadata["inputs"])
    sanitization_command, sanitization_result = _parse_sanitization(metadata["sanitization"])
    return EvidenceMetadata(
        schema_version=EVIDENCE_METADATA_SCHEMA,
        claim_ids=_parse_claim_ids(metadata["claim_ids"]),
        producer_command=producer_command,
        producer_exit_code=0,
        source_commit=source_commit,
        source_tree="clean",
        generated_at_utc=_parse_generated_at(metadata["generated_at_utc"]),
        support_matrix_id=support_matrix_id,
        operating_system=operating_system,
        architecture=architecture,
        python_version=python_version,
        uv_version=uv_version,
        node_version=node_version,
        pnpm_version=pnpm_version,
        seed_value=seed_value,
        seed_reason_if_none=seed_reason,
        inputs=inputs,
        outputs=_parse_outputs(metadata["outputs"]),
        threshold_or_oracle=_safe_text(metadata["threshold_or_oracle"], "threshold_or_oracle"),
        sanitization_command=sanitization_command,
        sanitization_result=sanitization_result,
    )


def _sidecar_target(relative: PurePosixPath) -> PurePosixPath:
    if not relative.name.endswith(SIDECAR_SUFFIX):
        _fail("evidence metadata sidecar name is invalid")
    target_name = relative.name.removesuffix(SIDECAR_SUFFIX)
    if not target_name or target_name.endswith(SIDECAR_SUFFIX):
        _fail("evidence metadata sidecar target is invalid")
    return _validated_relative(relative.with_name(target_name).as_posix(), artifact=True)


def _open_repository_root() -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        return os.open(REPOSITORY_ROOT, flags)
    except OSError as exc:
        _fail("repository root cannot be opened safely", cause=exc)


def _git_output(arguments: tuple[str, ...]) -> bytes:
    executable = shutil.which("git")
    if executable is None:
        _fail("Git is required to verify evidence source provenance")
    try:
        resolved = Path(executable).resolve(strict=True)
    except OSError as exc:
        _fail("Git executable cannot be resolved safely", cause=exc)
    try:
        result = subprocess.run(  # noqa: S603 - resolved executable; fixed argv; no shell.
            (str(resolved), *arguments),
            cwd=REPOSITORY_ROOT,
            check=False,
            capture_output=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _fail("Git provenance verification could not run", cause=exc)
    if result.returncode != 0:
        _fail("Git provenance verification failed")
    return result.stdout


def _source_revision_is_current(source_commit: str, input_paths: tuple[str, ...]) -> bool:
    """Report whether an artifact's declared inputs still match its recorded revision.

    The scope is the inputs the artifact itself names, not the whole tree. An
    artifact is stale when one of its own inputs has uncommitted changes or has
    changed since the recorded revision; unrelated source changes elsewhere do
    not invalidate it, and an artifact that declares no inputs is refused rather
    than trusted.
    """
    if not input_paths:
        return False
    status = _git_output(
        ("status", "--porcelain=v1", "-z", "--untracked-files=all", "--", *input_paths)
    )
    if status:
        return False
    changed_source = _git_output(("diff", "--name-only", "-z", source_commit, "--", *input_paths))
    return not changed_source


def _validate_source_provenance(
    metadata: EvidenceMetadata,
    *,
    source_revision_current: bool,
) -> None:
    if metadata.source_tree != "clean":
        _fail(f"evidence metadata does not claim a clean source tree: {metadata.source_commit}")
    if not source_revision_current:
        _fail(
            "evidence metadata inputs are stale for their recorded revision: "
            f"{metadata.source_commit}"
        )


def _validate_input_digests(
    repository_fd: int,
    metadata: EvidenceMetadata,
    budget: _InputValidationBudget,
) -> None:
    budget.references += len(metadata.inputs)
    if budget.references > MAX_METADATA_INPUT_REFERENCES:
        _fail("evidence metadata input references exceed the work budget")
    for metadata_input in metadata.inputs:
        actual_digest = budget.digests.get(metadata_input.path)
        if actual_digest is None:
            if len(budget.digests) >= MAX_METADATA_UNIQUE_INPUTS:
                _fail("evidence metadata unique inputs exceed the work budget")
            relative = PurePosixPath(metadata_input.path)
            try:
                payload = _read_regular(repository_fd, relative)
            except ManifestGenerationError as exc:
                _fail("evidence metadata input cannot be verified", cause=exc)
            budget.total_bytes += len(payload)
            if budget.total_bytes > MAX_METADATA_TOTAL_INPUT_BYTES:
                _fail("evidence metadata input bytes exceed the work budget")
            actual_digest = hashlib.sha256(payload).hexdigest()
            budget.digests[metadata_input.path] = actual_digest
        if actual_digest != metadata_input.sha256:
            _fail(f"evidence metadata input digest does not match: {metadata_input.path}")


def _collect_artifact_facts(
    root_fd: int, paths: tuple[PurePosixPath, ...]
) -> tuple[EvidenceOutput, ...]:
    facts: list[EvidenceOutput] = []
    seen: set[str] = set()
    total_artifact_bytes = 0
    for relative in paths:
        canonical = relative.as_posix()
        if canonical in seen:
            _fail(f"duplicate evidence artifact path: {canonical}")
        seen.add(canonical)
        payload = _read_regular(root_fd, relative)
        total_artifact_bytes += len(payload)
        if total_artifact_bytes > evidence_server.MAX_TOTAL_ARTIFACT_BYTES:
            _fail("evidence artifacts exceed the total artifact-byte limit")
        media_type = _guess_media_type(relative.name)
        if evidence_server.MEDIA_TYPE_PATTERN.fullmatch(media_type) is None:
            _fail(f"evidence artifact media type is unsafe: {canonical}")
        facts.append(
            EvidenceOutput(
                path=canonical,
                sha256=hashlib.sha256(payload).hexdigest(),
                bytes=len(payload),
                media_type=media_type,
            )
        )
    return tuple(facts)


def _validate_metadata_sidecars(root_fd: int, facts: tuple[EvidenceOutput, ...]) -> None:
    by_path = {fact.path: fact for fact in facts}
    primary_paths = {path for path in by_path if not path.endswith(SIDECAR_SUFFIX)}
    sidecar_paths = sorted(path for path in by_path if path.endswith(SIDECAR_SUFFIX))
    if not sidecar_paths:
        if primary_paths:
            _fail(f"evidence artifact is missing its strict metadata sidecar: {min(primary_paths)}")
        return
    covered_paths: set[str] = set()
    source_revisions: dict[tuple[str, tuple[str, ...]], bool] = {}
    input_budget = _InputValidationBudget()
    repository_fd = _open_repository_root()
    try:
        for sidecar_path in sidecar_paths:
            sidecar = PurePosixPath(sidecar_path)
            target = _sidecar_target(sidecar).as_posix()
            target_fact = by_path.get(target)
            if target_fact is None or target.endswith(SIDECAR_SUFFIX):
                _fail(f"evidence metadata sidecar is orphaned: {sidecar_path}")
            payload = _read_regular(root_fd, sidecar, byte_limit=MAX_METADATA_BYTES)
            metadata = _parse_metadata_payload(payload)
            if metadata.outputs != (target_fact,):
                _fail(f"evidence metadata output binding does not match: {target}")
            revision_key = (
                metadata.source_commit,
                tuple(sorted(metadata_input.path for metadata_input in metadata.inputs)),
            )
            if revision_key not in source_revisions:
                if len(source_revisions) >= MAX_SOURCE_REVISIONS:
                    _fail("evidence metadata source revisions exceed the work budget")
                source_revisions[revision_key] = _source_revision_is_current(*revision_key)
            _validate_source_provenance(
                metadata,
                source_revision_current=source_revisions[revision_key],
            )
            _validate_input_digests(repository_fd, metadata, input_budget)
            covered_paths.add(target)
    finally:
        os.close(repository_fd)
    missing = sorted(primary_paths - covered_paths)
    if missing:
        _fail(f"evidence artifact is missing its strict metadata sidecar: {missing[0]}")


def _build_manifest_from_root(root_fd: int) -> dict[str, object]:
    paths = _discover_paths(root_fd)
    if len(paths) > evidence_server.MAX_MANIFEST_ENTRIES:
        _fail("evidence artifact count exceeds the manifest limit")
    facts = _collect_artifact_facts(root_fd, paths)
    _validate_metadata_sidecars(root_fd, facts)
    return {
        "schema_version": evidence_server.MANIFEST_SCHEMA,
        "producer_command": "make evidence-manifest",
        "seed": "none",
        "artifacts": [
            {
                "path": fact.path,
                "sha256": fact.sha256,
                "bytes": fact.bytes,
                "media_type": fact.media_type,
            }
            for fact in facts
        ],
    }


def _guess_media_type(filename: str) -> str:
    return MEDIA_TYPES_BY_SUFFIX.get(
        PurePosixPath(filename).suffix.lower(), "application/octet-stream"
    )


def build_manifest(root: Path = EVIDENCE_ROOT) -> dict[str, object]:
    """Hash every admitted regular file without following links."""
    root_fd = _open_generation_root(root)
    try:
        return _build_manifest_from_root(root_fd)
    finally:
        os.close(root_fd)


def _encode_manifest(manifest: dict[str, object]) -> bytes:
    encoded = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    if len(encoded) > evidence_server.MAX_MANIFEST_BYTES:
        _fail("generated evidence manifest exceeds its size boundary")
    return encoded


def write_manifest(root: Path = EVIDENCE_ROOT) -> None:
    """Atomically replace the generated manifest inside one bound root descriptor."""
    root_fd = _open_generation_root(root)
    temporary_name = f".manifest.{uuid.uuid4().hex}.tmp"
    try:
        encoded = _encode_manifest(_build_manifest_from_root(root_fd))
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(temporary_name, flags, 0o600, dir_fd=root_fd)
        except OSError as exc:
            _fail("temporary evidence manifest cannot be created", cause=exc)
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(encoded)
            destination.flush()
            os.fsync(destination.fileno())
        try:
            os.replace(
                temporary_name,
                evidence_server.MANIFEST_NAME,
                src_dir_fd=root_fd,
                dst_dir_fd=root_fd,
            )
            os.fsync(root_fd)
        except OSError as exc:
            _fail("evidence manifest cannot be atomically replaced", cause=exc)
    finally:
        try:
            os.unlink(temporary_name, dir_fd=root_fd)
        except FileNotFoundError:
            pass
        finally:
            os.close(root_fd)


def check_manifest(root: Path = EVIDENCE_ROOT) -> None:
    """Recompute and byte-compare the manifest without mutating evidence."""
    root_fd = _open_generation_root(root, create=False)
    try:
        expected = _encode_manifest(_build_manifest_from_root(root_fd))
        try:
            actual = _read_regular(
                root_fd,
                PurePosixPath(evidence_server.MANIFEST_NAME),
                byte_limit=evidence_server.MAX_MANIFEST_BYTES,
            )
        except ManifestGenerationError as exc:
            _fail("evidence manifest is missing or cannot be checked", cause=exc)
        if actual != expected:
            _fail("evidence manifest is handwritten, stale, or drifted")
    finally:
        os.close(root_fd)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse the deterministic write-or-check command contract."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate metadata and compare the committed manifest without writing",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Generate or non-mutatingly verify the repository evidence manifest."""
    args = parse_args(argv)
    relative_manifest = MANIFEST_PATH.relative_to(REPOSITORY_ROOT)
    if args.check:
        check_manifest()
        sys.stdout.write(f"[ok] evidence manifest checked: {relative_manifest}\n")
        return
    write_manifest()
    sys.stdout.write(f"[ok] evidence manifest: {relative_manifest}\n")


if __name__ == "__main__":
    main()
