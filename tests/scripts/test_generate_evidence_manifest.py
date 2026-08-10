"""Contract tests for deterministic, server-admissible evidence manifests."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

import pytest

from scripts import evidence_server, generate_evidence_manifest

if TYPE_CHECKING:
    from pathlib import Path

_DISCOVERED_GIT = shutil.which("git")
assert _DISCOVERED_GIT is not None, "Git is required for evidence provenance tests"
GIT_EXECUTABLE: str = _DISCOVERED_GIT

# Captured before the autouse fixture stubs it, so the provenance rule itself can
# be measured against a real repository rather than against the stub.
source_revision_is_current = generate_evidence_manifest._source_revision_is_current  # noqa: SLF001


def _artifact_payload(value: str = "verified") -> bytes:
    return json.dumps(
        {"value": value},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _media_type(relative: str) -> str:
    suffix = PurePosixPath(relative).suffix
    return {
        ".json": "application/json",
        ".md": "text/markdown",
        ".txt": "text/plain",
    }.get(suffix, "application/octet-stream")


def _metadata_document(
    relative: str,
    payload: bytes,
    *,
    media_type: str | None = None,
) -> dict[str, object]:
    input_payload = (generate_evidence_manifest.REPOSITORY_ROOT / "uv.lock").read_bytes()
    return {
        "schema_version": generate_evidence_manifest.EVIDENCE_METADATA_SCHEMA,
        "claim_ids": ["TEST-CLAIM-001"],
        "producer_command": "test producer --deterministic",
        "producer_exit_code": 0,
        "source_commit": "a" * 40,
        "source_tree": "clean",
        "generated_at_utc": "2026-08-09T00:00:00Z",
        "environment": {
            "support_matrix_id": "SUPPORT-TEST-001",
            "os": "macos-15.6",
            "architecture": "arm64",
        },
        "toolchain": {
            "python": "3.13.7",
            "uv": "0.12.3",
            "node": "24.5.0",
            "pnpm": "11.9.0",
        },
        "seed": {
            "value": "none",
            "reason_if_none": "the fixture producer is deterministic",
        },
        "inputs": [
            {
                "path": "uv.lock",
                "sha256": hashlib.sha256(input_payload).hexdigest(),
            }
        ],
        "outputs": [
            {
                "path": relative,
                "media_type": media_type or _media_type(relative),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "bytes": len(payload),
            }
        ],
        "threshold_or_oracle": "the deterministic fixture bytes equal the expected bytes",
        "sanitization": {
            "command": "test sanitizer --check",
            "result": "passed",
        },
    }


def _write_artifact(
    root: Path,
    relative: str,
    payload: bytes,
    *,
    media_type: str | None = None,
) -> Path:
    artifact = root / relative
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_bytes(payload)
    sidecar = artifact.with_name(f"{artifact.name}{generate_evidence_manifest.SIDECAR_SUFFIX}")
    sidecar.write_text(
        json.dumps(
            _metadata_document(relative, payload, media_type=media_type),
            sort_keys=True,
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    return artifact


def _approve_root(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    monkeypatch.setattr(evidence_server, "EXPECTED_EVIDENCE_ROOT", root.resolve())


@pytest.fixture(autouse=True)
def _stable_repository_provenance(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        generate_evidence_manifest,
        "_source_revision_is_current",
        lambda source_commit, _input_paths: source_commit == "a" * 40,
    )


def test_generated_manifest_round_trips_through_server_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every successfully generated entry is immediately server-admissible."""
    _write_artifact(tmp_path, "tier-0/status.json", _artifact_payload())
    _approve_root(monkeypatch, tmp_path)

    generate_evidence_manifest.write_manifest(tmp_path)
    manifest = evidence_server.validate_manifest(tmp_path)

    assert [entry.path for entry in manifest.artifacts] == [
        "tier-0/status.json",
        "tier-0/status.json.meta.json",
    ]
    assert manifest.artifacts[0].media_type == "application/json"


def test_empty_tree_generates_the_canonical_zero_entry_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty evidence tree remains an explicit, valid zero-artifact state."""
    _approve_root(monkeypatch, tmp_path)

    generate_evidence_manifest.write_manifest(tmp_path)

    assert json.loads((tmp_path / evidence_server.MANIFEST_NAME).read_bytes()) == {
        "artifacts": [],
        "producer_command": "make evidence-manifest",
        "schema_version": evidence_server.MANIFEST_SCHEMA,
        "seed": "none",
    }
    assert evidence_server.validate_manifest(tmp_path).artifacts == ()


@pytest.mark.parametrize(
    "relative",
    [
        ".hidden.json",
        "tier-0/.hidden.json",
        "unsafe name.json",
        "résumé.json",
        "encoded%20name.json",
        "%2e%2e/report.json",
        f"{'a' * 128}.json",
    ],
)
def test_generator_refuses_paths_the_server_cannot_safely_serve(
    relative: str, tmp_path: Path
) -> None:
    """Dot, encoded, Unicode, spaced, and oversized basenames fail closed."""
    artifact = tmp_path / relative
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_bytes(_artifact_payload())

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match=r"path|filename"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_discovery_counts_empty_directories_against_directory_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Empty directories consume the same bounded traversal budget as populated ones."""
    (tmp_path / "empty-a").mkdir()
    (tmp_path / "empty-b").mkdir()
    monkeypatch.setattr(generate_evidence_manifest, "MAX_DISCOVERY_DIRECTORIES", 2)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="directory count"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_discovery_refuses_nesting_beyond_server_path_component_limit(tmp_path: Path) -> None:
    """Recursive traversal stops at the same finite component depth accepted by serving."""
    nested = tmp_path
    for index in range(evidence_server.MAX_EVIDENCE_PATH_COMPONENTS + 1):
        nested /= f"level-{index}"
    nested.mkdir(parents=True)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="safe relative"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_discovery_refuses_total_relative_path_length_over_budget(tmp_path: Path) -> None:
    """Multiple individually legal components cannot create an overlong evidence path."""
    first = "a" * 200
    second = "b" * 200
    third = "c" * 120
    (tmp_path / first / second / third).mkdir(parents=True)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="safe relative"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_discovery_refuses_deterministic_node_work_over_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Enumeration stops after a deterministic number of filesystem nodes."""
    for name in ("a", "b", "c"):
        (tmp_path / name).write_bytes(b"")
    monkeypatch.setattr(generate_evidence_manifest, "MAX_DISCOVERY_NODES", 2)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="work budget"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_more_than_the_server_entry_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The generator cannot emit an artifact array rejected by readiness."""

    def too_many_paths(root_fd: int) -> tuple[PurePosixPath, ...]:
        del root_fd
        return tuple(
            PurePosixPath(f"report-{index}.json")
            for index in range(evidence_server.MAX_MANIFEST_ENTRIES + 1)
        )

    monkeypatch.setattr(generate_evidence_manifest, "_discover_paths", too_many_paths)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="count"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_duplicate_canonical_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even a raced or substituted discovery result cannot create duplicates."""
    relative = PurePosixPath("report.json")
    (tmp_path / relative).write_bytes(_artifact_payload())

    def duplicate_paths(root_fd: int) -> tuple[PurePosixPath, ...]:
        del root_fd
        return (relative, relative)

    monkeypatch.setattr(generate_evidence_manifest, "_discover_paths", duplicate_paths)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="duplicate"):
        generate_evidence_manifest.build_manifest(tmp_path)


@pytest.mark.parametrize(("relative", "payload"), [("report.json", b"{}"), ("report.txt", b"x")])
def test_generator_refuses_missing_metadata(relative: str, payload: bytes, tmp_path: Path) -> None:
    """Neither JSON nor non-JSON bytes are evidence without producer metadata."""
    (tmp_path / relative).write_bytes(payload)

    with pytest.raises(
        generate_evidence_manifest.ManifestGenerationError, match="strict metadata sidecar"
    ):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_binary_artifact_with_metadata_sidecar_round_trips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unknown binary suffixes use a deterministic type and a bound sidecar."""
    _write_artifact(tmp_path, "frame.bin", b"\x00\x01")
    _approve_root(monkeypatch, tmp_path)

    generate_evidence_manifest.write_manifest(tmp_path)
    manifest = evidence_server.validate_manifest(tmp_path)

    assert [(entry.path, entry.media_type) for entry in manifest.artifacts] == [
        ("frame.bin", "application/octet-stream"),
        ("frame.bin.meta.json", "application/json"),
    ]


@pytest.mark.parametrize(
    ("field", "replacement", "message"),
    [
        ("schema_version", "evidence-metadata/v0", "schema version"),
        ("producer_command", " test producer", "producer_command"),
        ("producer_exit_code", 1, "exit status"),
        ("source_commit", None, "top-level"),
        ("source_commit", "b" * 40, "stale"),
        ("source_tree", "dirty", "source tree"),
        ("claim_ids", None, "top-level"),
        ("claim_ids", [], "claim IDs"),
        ("threshold_or_oracle", None, "top-level"),
        ("threshold_or_oracle", "", "threshold_or_oracle"),
        ("sanitization", None, "top-level"),
        (
            "sanitization",
            {"command": "test sanitizer --check", "result": "failed"},
            "sanitization result",
        ),
    ],
)
def test_generator_refuses_missing_or_invalid_required_metadata(
    field: str,
    replacement: object,
    message: str,
    tmp_path: Path,
) -> None:
    """Source, claims, oracle, and sanitization cannot be omitted or weakened."""
    payload = _artifact_payload()
    artifact = _write_artifact(tmp_path, "report.json", payload)
    sidecar = artifact.with_name(f"{artifact.name}{generate_evidence_manifest.SIDECAR_SUFFIX}")
    document: dict[str, object] = json.loads(sidecar.read_bytes())
    if replacement is None:
        document.pop(field)
    else:
        document[field] = replacement
    sidecar.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match=message):
        generate_evidence_manifest.build_manifest(tmp_path)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("path", "different.json"),
        ("sha256", "0" * 64),
        ("bytes", 1_000_000),
    ],
)
def test_generator_refuses_sidecar_not_bound_to_exact_artifact(
    field: str,
    replacement: object,
    tmp_path: Path,
) -> None:
    """A parsed sidecar must bind the target path, size, and full-file digest."""
    payload = _artifact_payload()
    artifact = _write_artifact(tmp_path, "report.json", payload)
    sidecar = artifact.with_name(f"{artifact.name}{generate_evidence_manifest.SIDECAR_SUFFIX}")
    document: dict[str, object] = json.loads(sidecar.read_bytes())
    outputs = document["outputs"]
    assert isinstance(outputs, list)
    output = outputs[0]
    assert isinstance(output, dict)
    output[field] = replacement
    sidecar.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="output binding"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_merely_readable_metadata_sidecar(tmp_path: Path) -> None:
    """Sidecar existence is insufficient without the complete typed protocol record."""
    (tmp_path / "report.txt").write_text("result", encoding="utf-8")
    (tmp_path / "report.txt.meta.json").write_text("{}", encoding="utf-8")

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="top-level"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_duplicate_metadata_json_keys(tmp_path: Path) -> None:
    """Metadata never inherits JSON's otherwise ambiguous last-key-wins behavior."""
    payload = _artifact_payload()
    artifact = _write_artifact(tmp_path, "report.json", payload)
    sidecar = artifact.with_name(f"{artifact.name}{generate_evidence_manifest.SIDECAR_SUFFIX}")
    encoded = sidecar.read_text(encoding="utf-8")
    duplicate = encoded.replace(
        '"source_tree":"clean"',
        '"source_tree":"dirty","source_tree":"clean"',
        1,
    )
    assert duplicate != encoded
    sidecar.write_text(duplicate, encoding="utf-8")

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="duplicate JSON"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_metadata_with_unverified_input_digest(tmp_path: Path) -> None:
    """An input digest must match the immutable repository input named by metadata."""
    payload = _artifact_payload()
    artifact = _write_artifact(tmp_path, "report.json", payload)
    sidecar = artifact.with_name(f"{artifact.name}{generate_evidence_manifest.SIDECAR_SUFFIX}")
    document: dict[str, object] = json.loads(sidecar.read_bytes())
    inputs = document["inputs"]
    assert isinstance(inputs, list)
    metadata_input = inputs[0]
    assert isinstance(metadata_input, dict)
    metadata_input["sha256"] = "0" * 64
    sidecar.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="input digest"):
        generate_evidence_manifest.build_manifest(tmp_path)


@pytest.mark.parametrize("input_path", [".dev/cache/input.json", ".git/config", "evidence/a.json"])
def test_generator_refuses_mutable_or_generated_input_roots(
    input_path: str, tmp_path: Path
) -> None:
    """Runtime state, Git administration, and generated evidence are not immutable inputs."""
    payload = _artifact_payload()
    artifact = _write_artifact(tmp_path, "report.json", payload)
    sidecar = artifact.with_name(f"{artifact.name}{generate_evidence_manifest.SIDECAR_SUFFIX}")
    document: dict[str, object] = json.loads(sidecar.read_bytes())
    inputs = document["inputs"]
    assert isinstance(inputs, list)
    metadata_input = inputs[0]
    assert isinstance(metadata_input, dict)
    metadata_input["path"] = input_path
    sidecar.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="path is invalid"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_unsorted_or_duplicate_metadata_inputs(tmp_path: Path) -> None:
    """Input coverage is canonical and cannot hide duplicates through ordering."""
    payload = _artifact_payload()
    artifact = _write_artifact(tmp_path, "report.json", payload)
    sidecar = artifact.with_name(f"{artifact.name}{generate_evidence_manifest.SIDECAR_SUFFIX}")
    document: dict[str, object] = json.loads(sidecar.read_bytes())
    inputs = document["inputs"]
    assert isinstance(inputs, list)
    inputs.append(dict(inputs[0]))
    sidecar.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="unique"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_bounds_total_verified_input_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Typed input lists cannot cause unbounded repository hashing work."""
    _write_artifact(tmp_path, "report.json", _artifact_payload())
    input_bytes = (generate_evidence_manifest.REPOSITORY_ROOT / "uv.lock").stat().st_size
    monkeypatch.setattr(
        generate_evidence_manifest,
        "MAX_METADATA_TOTAL_INPUT_BYTES",
        input_bytes - 1,
    )

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="input bytes"):
        generate_evidence_manifest.build_manifest(tmp_path)


def _git(repository: Path, *arguments: str) -> str:
    completed = subprocess.run(  # noqa: S603 - fixed executable and argument list.
        (
            GIT_EXECUTABLE,
            "-C",
            str(repository),
            "-c",
            "user.name=Evidence Provenance Fixture",
            "-c",
            "user.email=evidence@example.invalid",
            *arguments,
        ),
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


@pytest.fixture
def provenance_repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Build a two-file repository the provenance check can be measured against."""
    repository = tmp_path / "provenance"
    repository.mkdir()
    _git(repository, "init", "--quiet")
    (repository / "declared-input.txt").write_text("declared\n", encoding="utf-8")
    (repository / "unrelated-source.txt").write_text("unrelated\n", encoding="utf-8")
    _git(repository, "add", "--all")
    _git(repository, "commit", "--quiet", "--message=fixture")
    monkeypatch.setattr(generate_evidence_manifest, "REPOSITORY_ROOT", repository)
    return repository


def test_provenance_is_scoped_to_the_artifacts_declared_inputs(
    provenance_repository: Path,
) -> None:
    """An unrelated source change must not invalidate an artifact it cannot affect."""
    recorded = _git(provenance_repository, "rev-parse", "HEAD")

    assert source_revision_is_current(recorded, ("declared-input.txt",))

    (provenance_repository / "unrelated-source.txt").write_text("changed\n", encoding="utf-8")
    _git(provenance_repository, "add", "--all")
    _git(provenance_repository, "commit", "--quiet", "--message=unrelated change")

    assert source_revision_is_current(recorded, ("declared-input.txt",))


@pytest.mark.parametrize("commit_the_change", [False, True])
def test_changing_a_declared_input_makes_the_artifact_stale(
    provenance_repository: Path,
    *,
    commit_the_change: bool,
) -> None:
    """Both an uncommitted and a committed input change must invalidate the artifact."""
    recorded = _git(provenance_repository, "rev-parse", "HEAD")
    (provenance_repository / "declared-input.txt").write_text("mutated\n", encoding="utf-8")
    if commit_the_change:
        _git(provenance_repository, "add", "--all")
        _git(provenance_repository, "commit", "--quiet", "--message=input change")

    assert not source_revision_is_current(recorded, ("declared-input.txt",))


def test_an_artifact_declaring_no_inputs_is_never_current(
    provenance_repository: Path,
) -> None:
    """An artifact with nothing to compare cannot be trusted by default."""
    recorded = _git(provenance_repository, "rev-parse", "HEAD")

    assert not source_revision_is_current(recorded, ())


def test_generator_refuses_false_clean_tree_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A typed clean marker cannot override a dirty repository provenance check."""
    _write_artifact(tmp_path, "report.json", _artifact_payload())
    monkeypatch.setattr(
        generate_evidence_manifest,
        "_source_revision_is_current",
        lambda _source_commit, _input_paths: False,
    )

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="stale"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_artifact_over_server_size_limit(tmp_path: Path) -> None:
    """An oversized sparse file is rejected from its opened descriptor before hashing."""
    artifact = tmp_path / "report.json"
    with artifact.open("wb") as oversized:
        oversized.truncate(evidence_server.MAX_ARTIFACT_BYTES + 1)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="size boundary"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_total_artifact_bytes_over_server_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Generation fails before emitting an allowlist for an oversized evidence corpus."""
    first = _artifact_payload("first")
    second = _artifact_payload("second")
    _write_artifact(tmp_path, "a.json", first)
    _write_artifact(tmp_path, "b.json", second)
    total_bytes = sum(path.stat().st_size for path in tmp_path.iterdir())
    monkeypatch.setattr(
        evidence_server,
        "MAX_TOTAL_ARTIFACT_BYTES",
        total_bytes - 1,
    )

    with pytest.raises(
        generate_evidence_manifest.ManifestGenerationError,
        match="total artifact-byte",
    ):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_generator_refuses_symlinked_artifact(tmp_path: Path) -> None:
    """Static symlinks are rejected before any artifact bytes are read."""
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    target = tmp_path / "target.json"
    target.write_bytes(_artifact_payload())
    (evidence_root / "report.json").symlink_to(target)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="symlink"):
        generate_evidence_manifest.build_manifest(evidence_root)


def test_generator_does_not_follow_symlink_swapped_after_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The opened descriptor, not a stale path stat, controls hashing."""
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()
    artifact = evidence_root / "report.json"
    artifact.write_bytes(_artifact_payload("original"))
    outside = tmp_path / "outside.json"
    outside.write_bytes(_artifact_payload("substituted"))
    original_open = evidence_server._open_relative_regular  # noqa: SLF001
    swapped = False

    def swap_then_open(root_fd: int, relative: PurePosixPath) -> int:
        nonlocal swapped
        if not swapped:
            artifact.unlink()
            artifact.symlink_to(outside)
            swapped = True
        return original_open(root_fd, relative)

    monkeypatch.setattr(evidence_server, "_open_relative_regular", swap_then_open)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="opened safely"):
        generate_evidence_manifest.build_manifest(evidence_root)


def test_generator_refuses_media_type_outside_server_pattern(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Generated response metadata must satisfy the server's header-safe grammar."""
    _write_artifact(tmp_path, "report.json", _artifact_payload())
    monkeypatch.setattr(
        generate_evidence_manifest,
        "_guess_media_type",
        lambda _name: "application/json\r\nX-Injected: yes",
    )

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="media type"):
        generate_evidence_manifest.build_manifest(tmp_path)


def test_repeated_generation_writes_identical_sorted_bytes(tmp_path: Path) -> None:
    """Random temporary names and filesystem creation order never affect output."""
    _write_artifact(tmp_path, "z.json", _artifact_payload("last"))
    _write_artifact(tmp_path, "a.json", _artifact_payload("first"))

    generate_evidence_manifest.write_manifest(tmp_path)
    first = (tmp_path / evidence_server.MANIFEST_NAME).read_bytes()
    generate_evidence_manifest.write_manifest(tmp_path)
    second = (tmp_path / evidence_server.MANIFEST_NAME).read_bytes()

    assert first == second
    assert [entry["path"] for entry in json.loads(second)["artifacts"]] == [
        "a.json",
        "a.json.meta.json",
        "z.json",
        "z.json.meta.json",
    ]


def test_check_recomputes_and_accepts_exact_generated_manifest(tmp_path: Path) -> None:
    """Check mode validates strict metadata and accepts byte-identical generated state."""
    _write_artifact(tmp_path, "report.json", _artifact_payload())
    generate_evidence_manifest.write_manifest(tmp_path)
    before = (tmp_path / evidence_server.MANIFEST_NAME).read_bytes()

    generate_evidence_manifest.check_manifest(tmp_path)

    assert (tmp_path / evidence_server.MANIFEST_NAME).read_bytes() == before


def test_check_refuses_handwritten_manifest_without_mutating_it(tmp_path: Path) -> None:
    """A schema-shaped handwritten allowlist cannot bypass deterministic recomputation."""
    _write_artifact(tmp_path, "report.json", _artifact_payload())
    generate_evidence_manifest.write_manifest(tmp_path)
    manifest_path = tmp_path / evidence_server.MANIFEST_NAME
    document: dict[str, object] = json.loads(manifest_path.read_bytes())
    document["producer_command"] = "handwritten success"
    handwritten = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    manifest_path.write_bytes(handwritten)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="handwritten"):
        generate_evidence_manifest.check_manifest(tmp_path)

    assert manifest_path.read_bytes() == handwritten


def test_atomic_replace_failure_preserves_previous_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed promotion leaves the prior manifest intact and removes its temporary file."""
    generate_evidence_manifest.write_manifest(tmp_path)
    previous = (tmp_path / evidence_server.MANIFEST_NAME).read_bytes()
    _write_artifact(tmp_path, "report.json", _artifact_payload())

    def refuse_replace(
        source: str,
        destination: str,
        *,
        src_dir_fd: int,
        dst_dir_fd: int,
    ) -> None:
        del source, destination, src_dir_fd, dst_dir_fd
        error = OSError("injected replace failure")
        raise error

    monkeypatch.setattr("scripts.generate_evidence_manifest.os.replace", refuse_replace)

    with pytest.raises(generate_evidence_manifest.ManifestGenerationError, match="atomically"):
        generate_evidence_manifest.write_manifest(tmp_path)

    assert (tmp_path / evidence_server.MANIFEST_NAME).read_bytes() == previous
    assert list(tmp_path.glob(".manifest.*.tmp")) == []
