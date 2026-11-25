"""Unit tests for the deterministic direct-dependency inventory contract."""

from __future__ import annotations

import base64
import hashlib
import json
import platform
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from scripts import dependency_audit, generate_evidence_manifest

ACTION_SHA = "1" * 40
SECOND_ACTION_SHA = "2" * 40
DOCKER_DIGEST = "sha256:" + ("3" * 64)
UV_ARTIFACT_HASH = "sha256:" + ("4" * 64)
PNPM_PACKAGE_INTEGRITY = "sha512-" + base64.b64encode(b"y" * 64).decode()
COREPACK_PNPM_11_9_0_HASH = (
    "bd682d5d03fe525ef7c9fd6780c6884d1e756ac4c9c9fe00c538782824310dcf"
    "90e3ddc4f53835f06dfaebd5085e41855e0bcbb3b60de2ac5bbab89e5036f03b"
)
EXPECTED_ENTRY_COUNT = 14
EXPECTED_ACTION_OWNER_COUNT = 2
REGISTER_MODE = 0o640
SHA256_HEX_LENGTH = 64
SECOND_CALL = 2
THIRD_CALL = 3
CLEAR_EXACT_SECURITY = (
    "clear: sources=https://example.invalid/advisories; "
    "assessment_snapshot_utc=2026-08-09T00:00:00Z; advisories=no-findings; "
    "note=fixture exact-version advisory scan"
)
AFFECTED_HIGH_SECURITY = (
    "affected: sources=https://example.invalid/advisories; "
    "assessment_snapshot_utc=2026-08-09T00:00:00Z; advisories=CVE-2099-0001; "
    "severity=high; exploitable=yes; remediation=upgrade immediately"
)
_DISCOVERED_GIT = shutil.which("git")
assert _DISCOVERED_GIT is not None, "Git is required for source-binding tests"
GIT_EXECUTABLE: str = _DISCOVERED_GIT


class _InjectedWriteError(OSError):
    """A deterministic transaction fault used only by failure-path tests."""


def _write(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(payload, encoding="utf-8")


def _replace(path: Path, old: str, new: str) -> None:
    payload = path.read_text(encoding="utf-8")
    assert old in payload
    path.write_text(payload.replace(old, new, 1), encoding="utf-8")


def _commit_repository(root: Path) -> None:
    if not (root / ".git").exists():
        subprocess.run(  # noqa: S603
            (GIT_EXECUTABLE, "init", "--quiet", root), check=True
        )
    subprocess.run(  # noqa: S603
        (GIT_EXECUTABLE, "-C", root, "add", "--all"), check=True
    )
    subprocess.run(  # noqa: S603
        (
            GIT_EXECUTABLE,
            "-C",
            root,
            "-c",
            "user.name=Dependency Audit Fixture",
            "-c",
            "user.email=dependency-audit@example.invalid",
            "commit",
            "--quiet",
            "--allow-empty",
            "--message=fixture source",
        ),
        check=True,
    )


def _git_head(root: Path) -> str:
    completed: subprocess.CompletedProcess[str] = subprocess.run(  # noqa: S603
        (GIT_EXECUTABLE, "-C", root, "rev-parse", "HEAD"),
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    return completed.stdout.strip()


def _base_repository(tmp_path: Path) -> Path:
    root = tmp_path / "repository"
    root.mkdir()
    _write(
        root / "pyproject.toml",
        """\
[project]
name = "fixture-project"
version = "0.1.0"
requires-python = "==3.13.*"
dependencies = ["alpha==1.2.3"]

[dependency-groups]
build = ["hatchling==1.31.0"]
dev = ["pytest==9.1.1"]

[tool.uv]
required-version = "==0.12.3"

[build-system]
requires = ["hatchling==1.31.0"]
build-backend = "hatchling.build"
""",
    )
    uv_lock = """\
version = 1
revision = 3
requires-python = "==3.13.*"

[[package]]
name = "fixture-project"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "alpha" }]

[package.dev-dependencies]
build = [{ name = "hatchling" }]
dev = [{ name = "pytest" }]

[package.metadata]
requires-dist = [{ name = "alpha", specifier = "==1.2.3" }]

[package.metadata.requires-dev]
build = [{ name = "hatchling", specifier = "==1.31.0" }]
dev = [{ name = "pytest", specifier = "==9.1.1" }]

[[package]]
name = "alpha"
version = "1.2.3"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/alpha.tar.gz", hash = "LOCK_HASH" }
wheels = [{ url = "https://files.pythonhosted.org/alpha.whl", hash = "LOCK_HASH" }]

[[package]]
name = "hatchling"
version = "1.31.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/hatchling.tar.gz", hash = "LOCK_HASH" }
wheels = [{ url = "https://files.pythonhosted.org/hatchling.whl", hash = "LOCK_HASH" }]

[[package]]
name = "pytest"
version = "9.1.1"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/pytest.tar.gz", hash = "LOCK_HASH" }
wheels = [{ url = "https://files.pythonhosted.org/pytest.whl", hash = "LOCK_HASH" }]
""".replace("LOCK_HASH", UV_ARTIFACT_HASH)
    _write(
        root / "uv.lock",
        uv_lock,
    )
    web_package = {
        "name": "@fixture/web",
        "private": True,
        "version": "0.1.0",
        "engines": {"node": "24.19.0"},
        "dependencies": {"react": "19.2.8"},
        "devDependencies": {"typescript": "6.0.3"},
    }
    _write(
        root / "apps/web/package.json",
        json.dumps(web_package, indent=2, sort_keys=True) + "\n",
    )
    root_package = {
        "name": "fixture-project",
        "private": True,
        "version": "0.1.0",
        "packageManager": f"pnpm@11.9.0+sha512.{COREPACK_PNPM_11_9_0_HASH}",
        "engines": {"node": "24.19.0", "pnpm": "11.9.0"},
    }
    _write(root / "package.json", json.dumps(root_package, indent=2, sort_keys=True) + "\n")
    pnpm_lock = """\
lockfileVersion: '9.0'

importers:
  .: {}
  apps/web:
    dependencies:
      react:
        specifier: 19.2.8
        version: 19.2.8
    devDependencies:
      typescript:
        specifier: 6.0.3
        version: 6.0.3

packages:
  playwright-core@1.62.1:
    resolution: {integrity: PACKAGE_INTEGRITY}
  react@19.2.8:
    resolution: {integrity: PACKAGE_INTEGRITY}
  typescript@6.0.3:
    resolution: {integrity: PACKAGE_INTEGRITY}

snapshots:
  playwright-core@1.62.1: {}
  react@19.2.8:
    dependencies:
      playwright-core: 1.62.1
  typescript@6.0.3: {}
""".replace("PACKAGE_INTEGRITY", PNPM_PACKAGE_INTEGRITY)
    _write(
        root / "pnpm-lock.yaml",
        pnpm_lock,
    )
    _write(root / ".python-version", "3.13.15\n")
    _write(root / ".node-version", "24.19.0\n")
    _write(
        root / ".npmrc",
        "engine-strict=true\n"
        "save-exact=true\n"
        "strict-peer-dependencies=true\n"
        "verify-store-integrity=true\n"
        "store-dir=.dev/cache/pnpm-store\n"
        "virtual-store-dir=.dev/cache/pnpm-virtual-store\n",
    )
    _write(root / "pnpm-workspace.yaml", 'packages:\n  - "apps/*"\n')
    browser_lock = {
        "schema_version": "playwright-browser-lock/v1",
        "package": {
            "name": "playwright-core",
            "version": "1.62.1",
            "integrity": PNPM_PACKAGE_INTEGRITY,
        },
        "install_command": dependency_audit.PLAYWRIGHT_INSTALL_COMMAND,
        "artifacts": [
            {
                "name": name,
                "revision": revision,
                "version": version,
                "platform": platform_name,
                "url": dependency_audit._PLAYWRIGHT_ARTIFACT_TRUST[  # noqa: SLF001
                    ("1.62.1", name, platform_name)
                ][0],
                "sha256": dependency_audit._PLAYWRIGHT_ARTIFACT_TRUST[  # noqa: SLF001
                    ("1.62.1", name, platform_name)
                ][1],
                "bytes": dependency_audit._PLAYWRIGHT_ARTIFACT_TRUST[  # noqa: SLF001
                    ("1.62.1", name, platform_name)
                ][2],
            }
            for name, revision, version in (
                ("chromium", "1234", "151.0.7922.34"),
                ("ffmpeg", "1011", "not-applicable"),
            )
            for platform_name in ("macos-arm64", "ubuntu-24.04-x86_64")
        ],
    }
    _write(
        root / dependency_audit.PLAYWRIGHT_BROWSER_LOCK_PATH,
        json.dumps(browser_lock, indent=2, sort_keys=False) + "\n",
    )
    _write(
        root / "SUPPORT_MATRIX.md",
        "# Fixture support matrix\n\n- `SM-DEPS-001`\n- GNU-Make-3.81-compatible root `Makefile`\n",
    )
    _write(
        root / "adr/ADR-0001-python-fastapi-react-toolchain.md",
        "GNU Make compatible with macOS GNU Make `3.81`\n",
    )
    _write(root / "Makefile", "verify-all:\n\t@true\n")
    source_script = Path(dependency_audit.__file__).read_text(encoding="utf-8")
    _write(root / "scripts/dependency_audit.py", source_script)
    _write(
        root / dependency_audit.PLAYWRIGHT_INSTALLER_PATH,
        "#!/usr/bin/env python3\n# Fixture installer source bound by the audit.\n",
    )
    _write(root / "scripts/toolchain.sh", "#!/bin/sh\nset -eu\n")
    _write(
        root / ".github/workflows/verify.yml",
        f"""\
---
name: Verify
on: [push]
jobs:
  verify:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{ACTION_SHA} # immutable fixture
""",
    )
    return root


def _manual_review_row(root: Path, entry: dependency_audit.InventoryEntry) -> str:
    del root
    evidence = (
        f"command={dependency_audit.PRODUCER_COMMAND}; "
        f"report={dependency_audit.DEPENDENCY_EVIDENCE_JSON.as_posix()}"
    )
    values = (
        f"`{entry.record_id}`",
        f"`{entry.name}`",
        f"`{entry.resolved_version}`",
        "2020-01-01",
        "fixture-reviewer",
        "2099-12-31",
        "Fixture-only capability used to exercise the audit contract",
        (
            "manifests=pyproject.toml; integrity=fixture lock integrity checked; "
            "sources=https://example.invalid/package-source"
        ),
        evidence,
        (
            "SPDX=MIT; source=https://example.invalid/licence; "
            "obligations=retain fixture notice; compatibility=conditional"
        ),
        "watch",
        CLEAR_EXACT_SECURITY,
        (
            "none-known: sources=https://example.invalid/advisories; assessed=2020-01-01; "
            "advisories=no-findings; note=fixture historical advisory review"
        ),
        "none: fixture declares no native payload",
        "measured: duration_ms=1; bytes=2; note=fixture clean install measurement",
        "not-applicable: reason=fixture is not loaded at runtime",
        "not-applicable: reason=fixture is not shipped in a browser bundle",
        (
            "install_targets=no-targets; runtime_targets=no-targets; telemetry=no; "
            "writes=fixture cache only; subprocesses=no-subprocesses; env_reads=no-env-reads"
        ),
        "owner=pyproject.toml; contract=fixture manifest boundary and replacement test",
        "stdlib=fixture standard-library assessment; maintained=fixture maintained alternative",
        "conditional",
        "fixture review conditions remain bounded through the expiry date",
        evidence,
    )
    return "| " + " | ".join(values) + " |"


def _write_reviewed_register(root: Path) -> tuple[dependency_audit.InventoryEntry, ...]:
    entries = dependency_audit.build_inventory(root)
    manual_rows = "\n".join(_manual_review_row(root, entry) for entry in entries)
    manual_header = "| " + " | ".join(dependency_audit._MANUAL_REVIEW_HEADERS) + " |"  # noqa: SLF001
    manual_divider = (
        "| "
        + " | ".join(
            "---"
            for _header in dependency_audit._MANUAL_REVIEW_HEADERS  # noqa: SLF001
        )
        + " |"
    )
    _write(
        root / dependency_audit.REGISTER_RELATIVE_PATH,
        "# Dependency register\n\n"
        "## Manual reviews\n\n"
        f"{manual_header}\n"
        f"{manual_divider}\n"
        f"{manual_rows}\n\n"
        f"{dependency_audit.render_inventory(entries)}\n\n"
        "## Policy\n\nHuman-authored policy remains unchanged.\n",
    )
    return entries


def _admitted_repository(tmp_path: Path) -> Path:
    root = _base_repository(tmp_path)
    _write_reviewed_register(root)
    _commit_repository(root)
    return root


def _complete_repository(tmp_path: Path) -> Path:
    root = _admitted_repository(tmp_path)
    dependency_audit.update_register(root)
    return root


def _outside_generated_block(payload: bytes) -> tuple[bytes, bytes]:
    begin = dependency_audit.BEGIN_MARKER.encode()
    end = dependency_audit.END_MARKER.encode()
    start = payload.index(begin)
    finish = payload.index(end) + len(end)
    return payload[:start], payload[finish:]


def test_inventory_covers_every_direct_scope_and_merges_build_backend(tmp_path: Path) -> None:
    """Runtime, dev, build, tools, and actions all produce stable direct records."""
    root = _base_repository(tmp_path)

    entries = dependency_audit.build_inventory(root)

    assert len(entries) == EXPECTED_ENTRY_COUNT
    assert {entry.record_id for entry in entries} == {
        "DEP-PYTHON-alpha",
        "DEP-PYTHON-hatchling",
        "DEP-PYTHON-pytest",
        "DEP-JAVASCRIPT-react",
        "DEP-JAVASCRIPT-typescript",
        "DEP-TOOL-python",
        "DEP-TOOL-uv",
        "DEP-TOOL-node-js",
        "DEP-TOOL-pnpm",
        "DEP-SYSTEM-gnu-make-grammar",
        "DEP-SYSTEM-gnu-make-runtime-matrix",
        "DEP-BROWSER-playwright-chromium",
        "DEP-BROWSER-playwright-ffmpeg",
        "DEP-GITHUB-actions-checkout",
    }
    hatchling = next(entry for entry in entries if entry.record_id == "DEP-PYTHON-hatchling")
    assert hatchling.scopes == ("build", "build-system")
    assert hatchling.owners == (
        "pyproject.toml [build-system].requires",
        "pyproject.toml [dependency-groups].build",
    )


def test_rendering_is_deterministic_and_does_not_invent_review_facts(tmp_path: Path) -> None:
    """The generated block is stable and contains pins, not guessed licence claims."""
    entries = dependency_audit.build_inventory(_base_repository(tmp_path))

    first = dependency_audit.render_inventory(entries)
    second = dependency_audit.render_inventory(tuple(reversed(tuple(reversed(entries)))))

    assert first == second
    assert first.startswith(dependency_audit.BEGIN_MARKER)
    assert first.endswith(dependency_audit.END_MARKER)
    assert "alpha==1.2.3" in first
    assert "license" not in first.casefold()


def test_check_is_nonmutating_when_register_matches(tmp_path: Path) -> None:
    """Check mode verifies exact bytes without rewriting the reviewed register."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    before = register.read_bytes()

    entries = dependency_audit.check_register(root)

    assert len(entries) == EXPECTED_ENTRY_COUNT
    assert register.read_bytes() == before


def test_admitting_generated_evidence_leaves_check_green(tmp_path: Path) -> None:
    """The gate must be reachable: committing the evidence cannot invalidate it.

    Recording HEAD would make the field self-contradicting, because the commit
    that admits the evidence is not the commit the evidence was generated at.
    """
    root = _complete_repository(tmp_path)
    generated = {
        path: (root / path).read_bytes()
        for path in (
            dependency_audit.DEPENDENCY_EVIDENCE_JSON,
            dependency_audit.DEPENDENCY_EVIDENCE_MARKDOWN,
            dependency_audit.DEPENDENCY_EVIDENCE_DIGESTS,
            dependency_audit.DEPENDENCY_EVIDENCE_JSON_METADATA,
        )
    }
    source_commit_at_generation = _git_head(root)

    _commit_repository(root)

    assert _git_head(root) != source_commit_at_generation
    assert len(dependency_audit.check_register(root)) == EXPECTED_ENTRY_COUNT
    assert {path: (root / path).read_bytes() for path in generated} == generated


def test_changing_a_recorded_source_input_invalidates_admitted_evidence(
    tmp_path: Path,
) -> None:
    """Source-input provenance must still move when an audited input changes."""
    root = _complete_repository(tmp_path)
    _commit_repository(root)
    admitted = (root / dependency_audit.DEPENDENCY_EVIDENCE_JSON).read_bytes()
    _replace(root / "Makefile", "verify-all", "verify-all # audited change")
    _commit_repository(root)

    with pytest.raises(dependency_audit.DependencyAuditError, match="stale or altered"):
        dependency_audit.check_register(root)

    assert (root / dependency_audit.DEPENDENCY_EVIDENCE_JSON).read_bytes() == admitted


def test_generated_evidence_is_byte_identical_on_every_admitted_platform(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A committed artifact cannot describe the host that happened to write it.

    The development host and the release runner are different platforms, so any
    host-specific byte in this evidence would make the gate pass on exactly one
    machine and fail on the other.
    """
    root = _complete_repository(tmp_path)
    produced_here = {
        path: (root / path).read_bytes()
        for path in (
            dependency_audit.DEPENDENCY_EVIDENCE_JSON,
            dependency_audit.DEPENDENCY_EVIDENCE_MARKDOWN,
            dependency_audit.DEPENDENCY_EVIDENCE_DIGESTS,
            dependency_audit.DEPENDENCY_EVIDENCE_JSON_METADATA,
        )
    }
    other_platform = next(
        key
        for key in dependency_audit._GNU_MAKE_RUNTIME_BY_PLATFORM  # noqa: SLF001
        if key != (platform.system(), platform.machine())
    )
    monkeypatch.setattr("scripts.dependency_audit.platform.system", lambda: other_platform[0])
    monkeypatch.setattr("scripts.dependency_audit.platform.machine", lambda: other_platform[1])
    monkeypatch.setattr(
        dependency_audit,
        "_probe_gnu_make_version",
        lambda: dependency_audit._GNU_MAKE_RUNTIME_BY_PLATFORM[other_platform],  # noqa: SLF001
    )

    dependency_audit.update_register(root)

    assert {path: (root / path).read_bytes() for path in produced_here} == produced_here


def test_check_rejects_stale_generated_block_without_mutation(tmp_path: Path) -> None:
    """A stale checked-in block is a failure and check mode never repairs it."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(
        register,
        f"**Audit state:** {EXPECTED_ENTRY_COUNT}",
        "**Audit state:** stale",
    )
    stale = register.read_bytes()

    with pytest.raises(dependency_audit.DependencyAuditError, match="inventory is stale"):
        dependency_audit.check_register(root)

    assert register.read_bytes() == stale


def test_update_atomically_replaces_only_generated_block(tmp_path: Path) -> None:
    """Explicit update preserves both human-authored byte ranges and file mode."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(
        register,
        f"**Audit state:** {EXPECTED_ENTRY_COUNT}",
        "**Audit state:** stale",
    )
    register.chmod(REGISTER_MODE)
    before = register.read_bytes()
    before_prefix, before_suffix = _outside_generated_block(before)

    dependency_audit.update_register(root)

    after = register.read_bytes()
    after_prefix, after_suffix = _outside_generated_block(after)
    assert (after_prefix, after_suffix) == (before_prefix, before_suffix)
    assert stat.S_IMODE(register.stat().st_mode) == REGISTER_MODE
    assert dependency_audit.check_register(root)


def test_update_emits_deterministic_typed_json_markdown_and_digests(tmp_path: Path) -> None:
    """Producer mode binds reviews, closure, locks, and source revision in stable files."""
    root = _complete_repository(tmp_path)
    output_paths = (
        dependency_audit.DEPENDENCY_EVIDENCE_JSON,
        dependency_audit.DEPENDENCY_EVIDENCE_MARKDOWN,
        dependency_audit.DEPENDENCY_EVIDENCE_DIGESTS,
        dependency_audit.DEPENDENCY_EVIDENCE_JSON_METADATA,
        dependency_audit.DEPENDENCY_EVIDENCE_MARKDOWN_METADATA,
        dependency_audit.DEPENDENCY_EVIDENCE_DIGESTS_METADATA,
    )
    before = {path: (root / path).read_bytes() for path in output_paths}
    report = json.loads(before[dependency_audit.DEPENDENCY_EVIDENCE_JSON])

    dependency_audit.update_register(root)

    assert {path: (root / path).read_bytes() for path in output_paths} == before
    assert report["source"]["commit"] == _git_head(root)
    assert len(report["source"]["tree_sha256"]) == SHA256_HEX_LENGTH
    assert report["source"]["lockfiles"]
    assert report["closure"]["nodes"]
    assert report["closure"]["edges"]
    assert report["reviews"][0]["advisory_results"]
    assert report["reviews"][0]["cost_measurements"]
    assert report["oracle"]["result"] == "conditional-local-bootstrap"
    assert report["oracle"]["release_admitted"] is False
    assert report["oracle"]["conditional_records"] == EXPECTED_ENTRY_COUNT


def test_generated_evidence_round_trips_through_strict_manifest_protocol(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All three primaries have universal v1 sidecars accepted by the real generator."""
    root = _complete_repository(tmp_path)
    monkeypatch.setattr(generate_evidence_manifest, "REPOSITORY_ROOT", root)

    generate_evidence_manifest.write_manifest(root / "evidence")
    generate_evidence_manifest.check_manifest(root / "evidence")
    manifest = json.loads((root / "evidence/manifest.json").read_bytes())

    artifact_paths = {artifact["path"] for artifact in manifest["artifacts"]}
    assert artifact_paths == {
        "dependencies/dependency-audit.json",
        "dependencies/dependency-audit.json.meta.json",
        "dependencies/dependency-audit.md",
        "dependencies/dependency-audit.md.meta.json",
        "dependencies/dependency-audit.sha256",
        "dependencies/dependency-audit.sha256.meta.json",
    }
    for metadata_path in (
        dependency_audit.DEPENDENCY_EVIDENCE_JSON_METADATA,
        dependency_audit.DEPENDENCY_EVIDENCE_MARKDOWN_METADATA,
        dependency_audit.DEPENDENCY_EVIDENCE_DIGESTS_METADATA,
    ):
        metadata = json.loads((root / metadata_path).read_bytes())
        assert set(metadata) == {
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
        assert metadata["schema_version"] == "evidence-metadata/v1"
        assert metadata["claim_ids"] == ["SM-DEPS-001"]
        assert metadata["source_commit"] == _git_head(root)
        assert metadata["source_tree"] == "clean"
        assert metadata["generated_at_utc"] == "2026-08-09T00:00:00Z"
        input_paths = [item["path"] for item in metadata["inputs"]]
        assert input_paths == sorted(set(input_paths))
        assert "docs/DEPENDENCY_REGISTER.md" in input_paths
        assert len(metadata["outputs"]) == 1


@pytest.mark.parametrize(
    "relative",
    [
        dependency_audit.DEPENDENCY_EVIDENCE_JSON,
        dependency_audit.DEPENDENCY_EVIDENCE_MARKDOWN,
        dependency_audit.DEPENDENCY_EVIDENCE_DIGESTS,
        dependency_audit.DEPENDENCY_EVIDENCE_JSON_METADATA,
        dependency_audit.DEPENDENCY_EVIDENCE_MARKDOWN_METADATA,
        dependency_audit.DEPENDENCY_EVIDENCE_DIGESTS_METADATA,
    ],
)
def test_check_rejects_each_missing_generated_evidence_output(
    relative: Path,
    tmp_path: Path,
) -> None:
    """Check mode requires every generated report and digest output."""
    root = _complete_repository(tmp_path)
    (root / relative).unlink()

    with pytest.raises(dependency_audit.DependencyAuditError, match="absent"):
        dependency_audit.check_register(root)


def test_evidence_generation_rejects_dirty_non_evidence_source(tmp_path: Path) -> None:
    """A sidecar cannot claim source_tree=clean while uncommitted source exists."""
    root = _complete_repository(tmp_path)
    _write(root / "uncommitted-source.py", "print('dirty')\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="clean source tree"):
        dependency_audit.check_register(root)

    with pytest.raises(dependency_audit.DependencyAuditError, match="clean source tree"):
        dependency_audit.update_register(root)


def test_evidence_generation_rejects_uncommitted_valid_manual_review(tmp_path: Path) -> None:
    """Valid review prose is not source-revision-bound until it is committed."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(
        register,
        "fixture review conditions remain bounded through the expiry date",
        "fixture review conditions remain bounded and independently rechecked",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="committed manual reviews"):
        dependency_audit.update_register(root)


@pytest.mark.parametrize("mutation", ["closure", "advisory", "measurement"])
def test_check_rejects_omitted_or_altered_typed_evidence_results(
    mutation: str,
    tmp_path: Path,
) -> None:
    """Recomputed evidence detects closure, advisory, and measurement tampering."""
    root = _complete_repository(tmp_path)
    report_path = root / dependency_audit.DEPENDENCY_EVIDENCE_JSON
    parsed: object = json.loads(report_path.read_bytes())
    assert isinstance(parsed, dict)
    if mutation == "closure":
        closure = parsed["closure"]
        assert isinstance(closure, dict)
        del closure["edges"]
    elif mutation == "advisory":
        reviews = parsed["reviews"]
        assert isinstance(reviews, list)
        assert reviews
        assert isinstance(reviews[0], dict)
        advisory = reviews[0]["advisory_results"]
        assert isinstance(advisory, dict)
        del advisory["exact_version"]
    else:
        reviews = parsed["reviews"]
        assert isinstance(reviews, list)
        assert reviews
        assert isinstance(reviews[0], dict)
        costs = reviews[0]["cost_measurements"]
        assert isinstance(costs, dict)
        build_cost = costs["build_install"]
        assert isinstance(build_cost, dict)
        build_cost["duration_ms"] = 999
    tampered = (
        json.dumps(parsed, ensure_ascii=False, indent=2, sort_keys=True, separators=(",", ": "))
        + "\n"
    ).encode()
    report_path.write_bytes(tampered)
    digest_path = root / dependency_audit.DEPENDENCY_EVIDENCE_DIGESTS
    digest_lines = digest_path.read_text(encoding="utf-8").splitlines()
    digest_lines[0] = (
        f"{hashlib.sha256(tampered).hexdigest()}  {dependency_audit.DEPENDENCY_EVIDENCE_JSON.name}"
    )
    digest_path.write_text("\n".join(digest_lines) + "\n", encoding="utf-8")

    with pytest.raises(dependency_audit.DependencyAuditError, match="stale or altered"):
        dependency_audit.check_register(root)


def test_missing_manual_review_blocks_check_and_update(tmp_path: Path) -> None:
    """Generated rows never substitute for a human-authored review record."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    alpha = next(
        entry
        for entry in dependency_audit.build_inventory(root)
        if entry.record_id == "DEP-PYTHON-alpha"
    )
    alpha_row = _manual_review_row(root, alpha)
    _replace(
        register,
        f"{alpha_row}\n",
        f"{alpha_row.replace('DEP-PYTHON-alpha', 'DEP-PYTHON-alpha-extra', 1)}\n",
    )
    before = register.read_bytes()

    with pytest.raises(dependency_audit.DependencyAuditError, match="DEP-PYTHON-alpha"):
        dependency_audit.check_register(root)
    with pytest.raises(dependency_audit.DependencyAuditError, match="DEP-PYTHON-alpha"):
        dependency_audit.update_register(root)

    assert register.read_bytes() == before


def test_two_column_id_only_rows_are_not_manual_reviews(tmp_path: Path) -> None:
    """Mentioning IDs in a two-column table cannot create a false reviewed state."""
    root = _base_repository(tmp_path)
    entries = dependency_audit.build_inventory(root)
    rows = "\n".join(f"| `{entry.record_id}` | mentioned |" for entry in entries)
    _write(
        root / dependency_audit.REGISTER_RELATIVE_PATH,
        "# Dependency register\n\n"
        "| Record ID | Note |\n"
        "|---|---|\n"
        f"{rows}\n\n"
        f"{dependency_audit.render_inventory(entries)}\n",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="incomplete schema"):
        dependency_audit.check_register(root)


def test_duplicate_manual_review_record_is_rejected(tmp_path: Path) -> None:
    """A second row cannot shadow or override the first review decision."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    alpha = next(
        entry
        for entry in dependency_audit.build_inventory(root)
        if entry.record_id == "DEP-PYTHON-alpha"
    )
    alpha_row = _manual_review_row(root, alpha)
    _replace(register, f"{alpha_row}\n", f"{alpha_row}\n{alpha_row}\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="repeats record"):
        dependency_audit.check_register(root)


def test_rejected_installed_dependency_blocks_audit(tmp_path: Path) -> None:
    """A known rejected dependency cannot remain installed behind a valid enum value."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(
        register,
        " | conditional | fixture review conditions remain",
        " | rejected | fixture review conditions remain",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="rejects an installed"):
        dependency_audit.check_register(root)


def test_incompatible_licence_blocks_audit(tmp_path: Path) -> None:
    """Syntactically valid but incompatible licensing is a blocking finding."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(register, "compatibility=conditional", "compatibility=incompatible")

    with pytest.raises(dependency_audit.DependencyAuditError, match="incompatible licence"):
        dependency_audit.check_register(root)


def test_maintenance_replace_state_blocks_audit(tmp_path: Path) -> None:
    """A dependency marked for replacement cannot pass merely because the enum is valid."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(register, " | watch | ", " | replace | ")

    with pytest.raises(
        dependency_audit.DependencyAuditError, match="requires dependency replacement"
    ):
        dependency_audit.check_register(root)


def test_exploitable_high_severity_exact_advisory_blocks_audit(tmp_path: Path) -> None:
    """High exploitable exact-version findings cannot be conditionally admitted."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(register, CLEAR_EXACT_SECURITY, AFFECTED_HIGH_SECURITY)

    with pytest.raises(dependency_audit.DependencyAuditError, match="blocking exploitable"):
        dependency_audit.check_register(root)


def test_affected_security_requires_severity_exploitability_and_remediation(
    tmp_path: Path,
) -> None:
    """An affected result without complete triage cannot become typed evidence."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    incomplete = (
        "affected: sources=https://example.invalid/advisories; "
        "assessment_snapshot_utc=2026-08-09T00:00:00Z; advisories=CVE-2099-0001; "
        "severity=low; exploitable=no"
    )
    _replace(register, CLEAR_EXACT_SECURITY, incomplete)

    with pytest.raises(dependency_audit.DependencyAuditError, match="missing required fields"):
        dependency_audit.check_register(root)


def test_conditional_admission_requires_nonempty_conditions(tmp_path: Path) -> None:
    """Conditional admission has an explicit bounded condition, never Conditions=none."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(
        register,
        "fixture review conditions remain bounded through the expiry date",
        "none",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="placeholder"):
        dependency_audit.check_register(root)


def test_accepted_admission_cannot_hide_conditional_findings(tmp_path: Path) -> None:
    """Accepted requires compatible, healthy, clear inputs rather than conditions."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(
        register,
        " | conditional | fixture review conditions remain bounded through the expiry date |",
        " | accepted | none |",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="cannot accept unresolved"):
        dependency_audit.check_register(root)


def test_fully_accepted_review_state_can_regenerate_evidence(tmp_path: Path) -> None:
    """Compatible, healthy, clear reviews with no conditions are admissible."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    payload = register.read_text(encoding="utf-8")
    payload = payload.replace("compatibility=conditional", "compatibility=compatible")
    payload = payload.replace(" | watch | ", " | healthy | ")
    payload = payload.replace(
        " | conditional | fixture review conditions remain bounded through the expiry date |",
        " | accepted | none |",
    )
    register.write_text(payload, encoding="utf-8")
    _commit_repository(root)

    dependency_audit.update_register(root)

    assert dependency_audit.check_register(root)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("2020-01-01", "2020-02-31", "real ISO"),
        ("watch", "unknown-state", "maintenance state"),
        ("clear: sources=", "unknown: sources=", "allowed states"),
        (
            " | conditional | fixture review conditions remain bounded through the expiry date |",
            " | maybe | fixture review conditions remain bounded through the expiry date |",
            "admission decision",
        ),
        (
            "manifests=pyproject.toml",
            "manifests=../outside.toml",
            "canonical repository-relative path",
        ),
    ],
)
def test_manual_review_rejects_invalid_dates_enums_and_paths(
    old: str,
    new: str,
    message: str,
    tmp_path: Path,
) -> None:
    """Structured review fields fail closed instead of accepting arbitrary prose."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(register, old, new)

    with pytest.raises(dependency_audit.DependencyAuditError, match=message):
        dependency_audit.check_register(root)


@pytest.mark.parametrize("lock_name", ["uv.lock", "pnpm-lock.yaml"])
def test_missing_lockfile_fails_closed(lock_name: str, tmp_path: Path) -> None:
    """Neither ecosystem may be inventoried without its root frozen lockfile."""
    root = _base_repository(tmp_path)
    (root / lock_name).unlink()

    with pytest.raises(dependency_audit.DependencyAuditError, match="absent"):
        dependency_audit.build_inventory(root)


@pytest.mark.parametrize(
    "requirement",
    [
        "alpha>=1.2.3",
        "alpha~=1.2.3",
        "alpha==1.2.*",
        "alpha @ https://example.invalid/alpha.whl",
        "alpha==1.2.3; python_version > '3.12'",
    ],
)
def test_python_dependencies_must_use_one_unconditional_exact_pin(
    requirement: str,
    tmp_path: Path,
) -> None:
    """Ranges, wildcards, URLs, and conditional direct requirements are rejected."""
    root = _base_repository(tmp_path)
    _replace(root / "pyproject.toml", "alpha==1.2.3", requirement)

    with pytest.raises(dependency_audit.DependencyAuditError, match="exact"):
        dependency_audit.build_inventory(root)


def test_python_optional_dependency_groups_fail_closed(tmp_path: Path) -> None:
    """Optional direct pins cannot bypass the admitted project/group inventory scopes."""
    root = _base_repository(tmp_path)
    with (root / "pyproject.toml").open("a", encoding="utf-8") as stream:
        stream.write('\n[project.optional-dependencies]\nextra = ["hidden==1.0.0"]\n')

    with pytest.raises(dependency_audit.DependencyAuditError, match="optional dependency groups"):
        dependency_audit.build_inventory(root)


def test_python_dynamic_dependencies_fail_closed(tmp_path: Path) -> None:
    """Build-backend supplied dependency lists cannot evade exact manifest parsing."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pyproject.toml",
        'dependencies = ["alpha==1.2.3"]',
        'dependencies = ["alpha==1.2.3"]\ndynamic = ["optional-dependencies"]',
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="must not be dynamic"):
        dependency_audit.build_inventory(root)


@pytest.mark.parametrize("version", ["^19.2.8", "~19.2.8", "latest", "workspace:*"])
def test_javascript_dependencies_must_use_exact_registry_versions(
    version: str,
    tmp_path: Path,
) -> None:
    """Mutable npm ranges, tags, and workspace protocols fail before lock comparison."""
    root = _base_repository(tmp_path)
    _replace(root / "apps/web/package.json", '"react": "19.2.8"', f'"react": "{version}"')

    with pytest.raises(dependency_audit.DependencyAuditError, match="exact registry version"):
        dependency_audit.build_inventory(root)


def test_duplicate_normalized_python_names_are_rejected(tmp_path: Path) -> None:
    """PEP 503-equivalent names cannot hide a second direct declaration."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pyproject.toml",
        'dependencies = ["alpha==1.2.3"]',
        'dependencies = ["Foo_Bar==1.0.0", "foo-bar==1.0.0"]',
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="duplicate normalized"):
        dependency_audit.build_inventory(root)


def test_duplicate_python_name_across_runtime_and_dev_is_rejected(tmp_path: Path) -> None:
    """Only the deliberate build-group/build-system mirror may repeat a name."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pyproject.toml",
        'dev = ["pytest==9.1.1"]',
        'dev = ["pytest==9.1.1", "alpha==1.2.3"]',
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="duplicate normalized"):
        dependency_audit.build_inventory(root)


def test_conflicting_build_backend_mirror_is_rejected(tmp_path: Path) -> None:
    """Build-system and locked build-group declarations must remain byte-exact peers."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pyproject.toml",
        'requires = ["hatchling==1.31.0"]',
        'requires = ["hatchling==1.30.0"]',
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="conflicting exact specs"):
        dependency_audit.build_inventory(root)


def test_build_backend_mirror_compares_normalized_name_and_version(tmp_path: Path) -> None:
    """Equivalent build-backend spelling is merged by normalized distribution name."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pyproject.toml",
        'requires = ["hatchling==1.31.0"]',
        'requires = ["Hatchling==1.31.0"]',
    )

    entries = dependency_audit.build_inventory(root)

    assert sum(entry.record_id == "DEP-PYTHON-hatchling" for entry in entries) == 1


def test_unlocked_build_system_requirement_is_rejected(tmp_path: Path) -> None:
    """An isolated-build requirement must also exist in the locked build group."""
    root = _base_repository(tmp_path)
    _replace(root / "pyproject.toml", 'build = ["hatchling==1.31.0"]', "build = []")

    with pytest.raises(dependency_audit.DependencyAuditError, match="mirrored exactly"):
        dependency_audit.build_inventory(root)


def test_uv_locked_version_drift_is_rejected(tmp_path: Path) -> None:
    """A matching name in uv.lock cannot conceal a different resolved version."""
    root = _base_repository(tmp_path)
    _replace(
        root / "uv.lock", 'name = "alpha"\nversion = "1.2.3"', 'name = "alpha"\nversion = "1.2.2"'
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="does not resolve"):
        dependency_audit.build_inventory(root)


def test_uv_root_metadata_drift_is_rejected(tmp_path: Path) -> None:
    """The lock's direct-spec metadata must equal the checked-out manifest."""
    root = _base_repository(tmp_path)
    _replace(root / "uv.lock", 'specifier = "==1.2.3"', 'specifier = "==1.2.2"')

    with pytest.raises(dependency_audit.DependencyAuditError, match="specifier"):
        dependency_audit.build_inventory(root)


@pytest.mark.parametrize(
    "mutable_source",
    [
        'source = { path = "../alpha" }',
        f'source = {{ git = "https://example.invalid/alpha.git", rev = "{ACTION_SHA}" }}',
        'source = { url = "https://example.invalid/alpha.whl" }',
    ],
)
def test_uv_mutable_path_vcs_and_unregistered_sources_are_rejected(
    mutable_source: str,
    tmp_path: Path,
) -> None:
    """Every non-root Python lock package must resolve through a registry."""
    root = _base_repository(tmp_path)
    _replace(
        root / "uv.lock",
        'source = { registry = "https://pypi.org/simple" }',
        mutable_source,
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="mutable or unregistered"):
        dependency_audit.build_inventory(root)


def test_uv_sdist_missing_hash_is_rejected(tmp_path: Path) -> None:
    """A registry source archive without its immutable digest fails the graph audit."""
    root = _base_repository(tmp_path)
    _replace(
        root / "uv.lock",
        f', hash = "{UV_ARTIFACT_HASH}" }}',
        " }",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="hash"):
        dependency_audit.build_inventory(root)


def test_uv_wheel_malformed_hash_is_rejected(tmp_path: Path) -> None:
    """A present but malformed wheel digest is not accepted as integrity."""
    root = _base_repository(tmp_path)
    _replace(
        root / "uv.lock",
        f'hash = "{UV_ARTIFACT_HASH}" }}]',
        'hash = "sha256:1234" }]',
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="SHA-256 hash"):
        dependency_audit.build_inventory(root)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("specifier: 19.2.8", "specifier: 19.2.7", "specifier"),
        ("version: 19.2.8", "version: 19.2.7", "resolution"),
    ],
)
def test_pnpm_direct_importer_drift_is_rejected(
    old: str,
    new: str,
    message: str,
    tmp_path: Path,
) -> None:
    """Both the pnpm importer specifier and selected version are checked."""
    root = _base_repository(tmp_path)
    _replace(root / "pnpm-lock.yaml", old, new)

    with pytest.raises(dependency_audit.DependencyAuditError, match=message):
        dependency_audit.build_inventory(root)


def test_pnpm_extra_direct_importer_entry_is_rejected(tmp_path: Path) -> None:
    """A stale direct lock entry is as much drift as a missing one."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pnpm-lock.yaml",
        "    devDependencies:\n",
        "      stale-package:\n"
        "        specifier: 1.0.0\n"
        "        version: 1.0.0\n"
        "    devDependencies:\n",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="importer entries drift"):
        dependency_audit.build_inventory(root)


def test_uninventoried_javascript_dependency_field_is_rejected(tmp_path: Path) -> None:
    """Optional or peer declarations cannot hide outside the admitted runtime/dev scopes."""
    root = _base_repository(tmp_path)
    manifest_path = root / "apps/web/package.json"
    manifest = json.loads(manifest_path.read_bytes())
    manifest["optionalDependencies"] = {"hidden-package": "1.0.0"}
    _write(manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="unsupported direct"):
        dependency_audit.build_inventory(root)


def test_pnpm_root_importer_dependency_is_rejected(tmp_path: Path) -> None:
    """The dependency-free root manifest cannot have an unregistered lock-only direct pin."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pnpm-lock.yaml",
        "  .: {}",
        "  .:\n"
        "    dependencies:\n"
        "      hidden-package:\n"
        "        specifier: 1.0.0\n"
        "        version: 1.0.0",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="root importer"):
        dependency_audit.build_inventory(root)


def test_pnpm_unadmitted_workspace_importer_is_rejected(tmp_path: Path) -> None:
    """A new workspace cannot add dependencies without entering the reviewed ownership graph."""
    root = _base_repository(tmp_path)
    _replace(root / "pnpm-lock.yaml", "  apps/web:\n", "  apps/hidden: {}\n  apps/web:\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="importer set drifts"):
        dependency_audit.build_inventory(root)


def test_pnpm_package_snapshot_missing_integrity_is_rejected(tmp_path: Path) -> None:
    """Every pnpm package snapshot must retain registry integrity metadata."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pnpm-lock.yaml",
        f"resolution: {{integrity: {PNPM_PACKAGE_INTEGRITY}}}",
        "resolution: {}",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="lacks integrity"):
        dependency_audit.build_inventory(root)


@pytest.mark.parametrize("integrity", ["sha512-not-base64!", "sha512-eA==", "sha256-deadbeef"])
def test_pnpm_package_snapshot_malformed_integrity_is_rejected(
    integrity: str,
    tmp_path: Path,
) -> None:
    """Wrong algorithms, malformed base64, and truncated digests fail closed."""
    root = _base_repository(tmp_path)
    _replace(root / "pnpm-lock.yaml", PNPM_PACKAGE_INTEGRITY, integrity)

    with pytest.raises(dependency_audit.DependencyAuditError, match="SHA-512"):
        dependency_audit.build_inventory(root)


@pytest.mark.parametrize(
    "mutable_ref",
    [
        "actions/checkout@v4",
        "actions/checkout@main",
        "actions/checkout@${{ github.ref }}",
        "docker://alpine:3.20",
    ],
)
def test_mutable_workflow_uses_references_are_rejected(
    mutable_ref: str,
    tmp_path: Path,
) -> None:
    """Tags, branches, expressions, and Docker tags cannot enter the CI graph."""
    root = _base_repository(tmp_path)
    _replace(root / ".github/workflows/verify.yml", f"actions/checkout@{ACTION_SHA}", mutable_ref)

    with pytest.raises(dependency_audit.DependencyAuditError, match=r"mutable|one SHA"):
        dependency_audit.build_inventory(root)


def test_flow_style_workflow_uses_cannot_evade_immutable_ref_parser(tmp_path: Path) -> None:
    """Unsupported YAML spelling fails closed instead of hiding a mutable action tag."""
    root = _base_repository(tmp_path)
    workflow = root / ".github/workflows/verify.yml"
    with workflow.open("a", encoding="utf-8") as stream:
        stream.write("      - {uses: actions/setup-node@v4}\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="unsupported uses syntax"):
        dependency_audit.build_inventory(root)


def test_local_action_is_ignored_and_digested_docker_action_is_inventoried(
    tmp_path: Path,
) -> None:
    """Repository-local source needs no ref; external Docker actions require a digest."""
    root = _base_repository(tmp_path)
    workflow = root / ".github/workflows/verify.yml"
    with workflow.open("a", encoding="utf-8") as stream:
        stream.write(f"      - uses: docker://ghcr.io/example/check@{DOCKER_DIGEST}\n")
        stream.write("      - uses: ./.github/actions/local-check\n")

    entries = dependency_audit.build_inventory(root)

    assert any(entry.name == "docker://ghcr.io/example/check" for entry in entries)
    assert not any("local-check" in entry.name for entry in entries)


def test_conflicting_immutable_action_refs_are_rejected(tmp_path: Path) -> None:
    """One external action cannot silently resolve to two commits."""
    root = _base_repository(tmp_path)
    workflow = root / ".github/workflows/verify.yml"
    with workflow.open("a", encoding="utf-8") as stream:
        stream.write(f"      - uses: actions/checkout@{SECOND_ACTION_SHA}\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="conflicting immutable refs"):
        dependency_audit.build_inventory(root)


def test_identical_action_reuse_is_consolidated_with_all_owners(tmp_path: Path) -> None:
    """Repeated use of one immutable action remains one direct dependency record."""
    root = _base_repository(tmp_path)
    workflow = root / ".github/workflows/verify.yml"
    with workflow.open("a", encoding="utf-8") as stream:
        stream.write(f"      - uses: actions/checkout@{ACTION_SHA}\n")

    entries = dependency_audit.build_inventory(root)
    checkout = next(entry for entry in entries if entry.record_id == "DEP-GITHUB-actions-checkout")

    assert len(checkout.owners) == EXPECTED_ACTION_OWNER_COUNT


def test_node_pin_drift_is_rejected(tmp_path: Path) -> None:
    """Version files and both Node engine declarations are one exact toolchain pin."""
    root = _base_repository(tmp_path)
    _write(root / ".node-version", "24.18.0\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match=r"Node\.js pins drift"):
        dependency_audit.build_inventory(root)


def test_npmrc_must_fail_closed_on_engine_and_integrity_policy_drift(tmp_path: Path) -> None:
    """Exact engines are enforceable only with strict install and integrity settings."""
    root = _base_repository(tmp_path)
    _replace(root / ".npmrc", "engine-strict=true", "engine-strict=false")

    with pytest.raises(dependency_audit.DependencyAuditError, match="engine-strict=true"):
        dependency_audit.build_inventory(root)


def test_npmrc_rejects_registry_credentials(tmp_path: Path) -> None:
    """Dependency evidence never admits credential-bearing package-manager config."""
    root = _base_repository(tmp_path)
    with (root / ".npmrc").open("a", encoding="utf-8") as stream:
        stream.write("//registry.npmjs.org/:_authToken=not-a-real-token\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="registry credentials"):
        dependency_audit.build_inventory(root)


def test_package_manager_integrity_must_match_reviewed_registry_digest(tmp_path: Path) -> None:
    """A different but valid-length Corepack digest cannot authenticate pnpm."""
    root = _base_repository(tmp_path)
    package = root / "package.json"
    parsed = json.loads(package.read_text(encoding="utf-8"))
    changed_digest = "a" + COREPACK_PNPM_11_9_0_HASH[1:]
    parsed["packageManager"] = f"pnpm@11.9.0+sha512.{changed_digest}"
    _write(package, json.dumps(parsed, indent=2, sort_keys=True) + "\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="reviewed pnpm registry"):
        dependency_audit.build_inventory(root)


def test_duplicate_json_manifest_keys_are_rejected(tmp_path: Path) -> None:
    """A parser cannot silently choose one of two same-name manifest fields."""
    root = _base_repository(tmp_path)
    _write(
        root / "apps/web/package.json",
        """\
{
  "engines": {"node": "24.19.0"},
  "dependencies": {"react": "19.2.8", "react": "19.2.8"},
  "devDependencies": {"typescript": "6.0.3"}
}
""",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="repeats key"):
        dependency_audit.build_inventory(root)


@pytest.mark.parametrize(
    "register_payload",
    [
        "# Missing both markers\n",
        f"{dependency_audit.BEGIN_MARKER}\nmissing end\n",
        (
            f"{dependency_audit.BEGIN_MARKER}\n{dependency_audit.END_MARKER}\n"
            f"{dependency_audit.BEGIN_MARKER}\n{dependency_audit.END_MARKER}\n"
        ),
    ],
)
def test_register_requires_exactly_one_marker_pair(
    register_payload: str,
    tmp_path: Path,
) -> None:
    """Ambiguous or absent ownership boundaries prevent all block replacement."""
    root = _base_repository(tmp_path)
    _write(root / dependency_audit.REGISTER_RELATIVE_PATH, register_payload)

    with pytest.raises(dependency_audit.DependencyAuditError, match="marker pair"):
        dependency_audit.check_register(root)


def test_cli_check_reports_success_without_mutation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The command entry point exposes a safe, testable non-mutating check mode."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    before = register.read_bytes()

    result = dependency_audit.main(["--check", "--root", str(root)])

    assert result == 0
    assert f"{EXPECTED_ENTRY_COUNT} direct pins verified" in capsys.readouterr().out
    assert register.read_bytes() == before


def test_cli_update_is_explicit_and_repairs_only_the_owned_block(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Update mode must be named explicitly before the command performs a write."""
    root = _complete_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(
        register,
        f"**Audit state:** {EXPECTED_ENTRY_COUNT}",
        "**Audit state:** stale",
    )

    result = dependency_audit.main(["--update", "--root", str(root)])

    assert result == 0
    assert f"{EXPECTED_ENTRY_COUNT} direct pins updated" in capsys.readouterr().out
    assert dependency_audit.check_register(root)


def test_preflight_validates_inventory_and_complete_closure_without_reviews(
    tmp_path: Path,
) -> None:
    """The pre-install gate validates locks and graph without requiring generated evidence."""
    root = _admitted_repository(tmp_path)

    entries = dependency_audit.preflight(root)

    assert len(entries) == EXPECTED_ENTRY_COUNT
    assert not (root / dependency_audit.DEPENDENCY_EVIDENCE_JSON).exists()


def test_preflight_rejects_incomplete_or_rejected_manual_admission(
    tmp_path: Path,
) -> None:
    """The pre-install gate never executes an unreviewed or rejected direct pin."""
    root = _admitted_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    alpha = next(
        entry
        for entry in dependency_audit.build_inventory(root)
        if entry.record_id == "DEP-PYTHON-alpha"
    )
    alpha_row = _manual_review_row(root, alpha)
    _replace(register, f"{alpha_row}\n", "")
    with pytest.raises(dependency_audit.DependencyAuditError, match="DEP-PYTHON-alpha"):
        dependency_audit.preflight(root)

    _write_reviewed_register(root)
    _replace(
        register,
        " | conditional | fixture review conditions remain",
        " | rejected | fixture review conditions remain",
    )
    with pytest.raises(dependency_audit.DependencyAuditError, match="rejects an installed"):
        dependency_audit.preflight(root)


def test_unmeasured_cost_cannot_be_hidden_behind_accepted_admission(
    tmp_path: Path,
) -> None:
    """Typed unmeasured evidence is truthful but necessarily conditional."""
    root = _admitted_repository(tmp_path)
    register = root / dependency_audit.REGISTER_RELATIVE_PATH
    _replace(register, "compatibility=conditional", "compatibility=compatible")
    _replace(register, " | watch |", " | healthy |")
    _replace(
        register,
        "measured: duration_ms=1; bytes=2; note=fixture clean install measurement",
        "unmeasured: reason=clean committed measurement remains pending",
    )
    _replace(
        register,
        " | conditional | fixture review conditions remain bounded through the expiry date |",
        " | accepted | none |",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="cannot accept unresolved"):
        dependency_audit.preflight(root)


def test_preflight_rejects_missing_installer_source(tmp_path: Path) -> None:
    """Browser admission binds the installer source before any package installation."""
    root = _base_repository(tmp_path)
    (root / dependency_audit.PLAYWRIGHT_INSTALLER_PATH).unlink()

    with pytest.raises(dependency_audit.DependencyAuditError, match=r"installer.*absent"):
        dependency_audit.preflight(root)


def test_browser_lock_rejects_shape_valid_trust_anchor_mutation(tmp_path: Path) -> None:
    """A plausible HTTPS URL cannot replace the reviewed browser archive trust anchor."""
    root = _base_repository(tmp_path)
    lock_path = root / dependency_audit.PLAYWRIGHT_BROWSER_LOCK_PATH
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    lock["artifacts"][0]["url"] = "https://cdn.playwright.dev/shape-valid-but-untrusted.zip"
    _write(lock_path, json.dumps(lock, indent=2) + "\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="reviewed trust map"):
        dependency_audit.preflight(root)


def test_browser_lock_requires_every_platform_artifact(tmp_path: Path) -> None:
    """Chromium and FFmpeg archives must both exist for every supported platform."""
    root = _base_repository(tmp_path)
    lock_path = root / dependency_audit.PLAYWRIGHT_BROWSER_LOCK_PATH
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    lock["artifacts"].pop()
    _write(lock_path, json.dumps(lock, indent=2) + "\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="artifact set/order"):
        dependency_audit.preflight(root)


def test_browser_and_nonpackage_dependencies_have_complete_closure_mapping(
    tmp_path: Path,
) -> None:
    """Tools, CI actions, system tools, and every browser archive remain graph-reachable."""
    root = _base_repository(tmp_path)
    entries = dependency_audit.build_inventory(root)

    closure = dependency_audit._dependency_closure(root, entries)  # noqa: SLF001
    nodes = closure["nodes"]
    assert isinstance(nodes, list)
    mapped = [record_id for node in nodes for record_id in node["direct_record_ids"]]
    assert sorted(mapped) == sorted(entry.record_id for entry in entries)
    browser_archives = [node for node in nodes if node["ecosystem"] == "browser-archive"]
    assert len(browser_archives) == len(dependency_audit._PLAYWRIGHT_ARTIFACT_TRUST)  # noqa: SLF001
    assert {node["source"] for node in browser_archives} == {
        trusted[0]
        for trusted in dependency_audit._PLAYWRIGHT_ARTIFACT_TRUST.values()  # noqa: SLF001
    }
    assert all(node["integrity"][0].startswith("sha256:") for node in browser_archives)


def test_gnu_make_inventory_requires_manifest_and_exact_runtime_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The compatibility floor and current supported runtime are separate fail-closed pins."""
    root = _base_repository(tmp_path)
    (root / "Makefile").unlink()
    with pytest.raises(dependency_audit.DependencyAuditError, match="absent: Makefile"):
        dependency_audit.build_inventory(root)

    _write(root / "Makefile", "verify-all:\n\t@true\n")
    monkeypatch.setattr(dependency_audit, "_probe_gnu_make_version", lambda: "99.0")
    with pytest.raises(dependency_audit.DependencyAuditError, match="runtime drifts"):
        dependency_audit.build_inventory(root)


def _tiny_browser_archive(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> tuple[Path, tuple[str, str, str]]:
    key = ("1.62.1", "chromium", "macos-arm64")
    trust = dict(dependency_audit._PLAYWRIGHT_ARTIFACT_TRUST)  # noqa: SLF001
    url = trust[key][0]
    digest = hashlib.sha256(payload).hexdigest()
    trust[key] = (url, digest, len(payload))
    monkeypatch.setattr(dependency_audit, "_PLAYWRIGHT_ARTIFACT_TRUST", trust)
    lock_path = root / dependency_audit.PLAYWRIGHT_BROWSER_LOCK_PATH
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    artifact = next(
        item for item in lock["artifacts"] if item["name"] == key[1] and item["platform"] == key[2]
    )
    artifact["sha256"] = digest
    artifact["bytes"] = len(payload)
    _write(lock_path, json.dumps(lock, indent=2) + "\n")
    archive = root / "downloads/chromium.zip"
    archive.parent.mkdir()
    archive.write_bytes(payload)
    return archive, key


def test_browser_archive_verifier_accepts_only_exact_bytes_and_emits_canonical_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The installer-facing verifier binds exact archive bytes to canonical metadata."""
    root = _base_repository(tmp_path)
    archive, key = _tiny_browser_archive(root, monkeypatch, b"fixture browser archive")

    result = dependency_audit.main(
        [
            "--verify-browser-artifact",
            str(archive),
            "--browser-name",
            key[1],
            "--browser-platform",
            key[2],
            "--root",
            str(root),
        ]
    )

    assert result == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified == {
        "bytes": archive.stat().st_size,
        "name": "chromium",
        "platform": "macos-arm64",
        "revision": "1234",
        "schema_version": "playwright-browser-artifact-verification/v1",
        "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "url": dependency_audit._PLAYWRIGHT_ARTIFACT_TRUST[key][0],  # noqa: SLF001
        "version": "151.0.7922.34",
    }


def test_browser_archive_verifier_rejects_post_download_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same-length post-download mutation is detected by the locked SHA-256."""
    root = _base_repository(tmp_path)
    archive, key = _tiny_browser_archive(root, monkeypatch, b"trusted bytes")
    archive.write_bytes(b"altered bytes")

    with pytest.raises(dependency_audit.DependencyAuditError, match="SHA-256"):
        dependency_audit.verify_browser_artifact(
            archive,
            browser_name=key[1],
            browser_platform=key[2],
            root=root,
        )


def test_browser_archive_verifier_rejects_symlink_and_wrong_selector(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Archive reads are no-follow and selectors must resolve one admitted artifact."""
    root = _base_repository(tmp_path)
    archive, key = _tiny_browser_archive(root, monkeypatch, b"trusted bytes")
    linked_archive = archive.with_name("linked.zip")
    linked_archive.symlink_to(archive)

    with pytest.raises(dependency_audit.DependencyAuditError, match="non-symlink"):
        dependency_audit.verify_browser_artifact(
            linked_archive,
            browser_name=key[1],
            browser_platform=key[2],
            root=root,
        )
    with pytest.raises(dependency_audit.DependencyAuditError, match="not admitted"):
        dependency_audit.verify_browser_artifact(
            archive,
            browser_name="webkit",
            browser_platform=key[2],
            root=root,
        )


def test_pnpm_nested_flow_resolution_cannot_smuggle_integrity(tmp_path: Path) -> None:
    """Only the exact one-key resolution grammar can carry package integrity."""
    root = _base_repository(tmp_path)
    _replace(
        root / "pnpm-lock.yaml",
        f"resolution: {{integrity: {PNPM_PACKAGE_INTEGRITY}}}",
        f"resolution: {{note: {{integrity: {PNPM_PACKAGE_INTEGRITY}}}}}",
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="lacks integrity"):
        dependency_audit.build_inventory(root)


def test_python_closure_rejects_duplicate_node_ids(tmp_path: Path) -> None:
    """Duplicate locked artifacts cannot collapse into one graph identity."""
    root = _base_repository(tmp_path)
    entries = dependency_audit.build_inventory(root)
    lock_path = root / "uv.lock"
    lock = lock_path.read_text(encoding="utf-8")
    alpha_block = lock[
        lock.index('[[package]]\nname = "alpha"') : lock.index('[[package]]\nname = "hatchling"')
    ]
    lock = lock.replace(
        'dependencies = [{ name = "alpha" }]',
        'dependencies = [{ name = "alpha", version = "1.2.3" }]',
        1,
    )
    _write(lock_path, lock + "\n" + alpha_block)

    with pytest.raises(dependency_audit.DependencyAuditError, match="duplicate node"):
        dependency_audit._dependency_closure(root, entries)  # noqa: SLF001


def test_python_closure_rejects_dangling_explicit_version(tmp_path: Path) -> None:
    """An explicit dependency version must identify a real locked node."""
    root = _base_repository(tmp_path)
    entries = dependency_audit.build_inventory(root)
    _replace(
        root / "uv.lock",
        'dependencies = [{ name = "alpha" }]',
        'dependencies = [{ name = "alpha", version = "9.9.9" }]',
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="dangling edge"):
        dependency_audit._dependency_closure(root, entries)  # noqa: SLF001


def test_javascript_closure_rejects_orphan_snapshot(tmp_path: Path) -> None:
    """Every pnpm artifact and resolution snapshot must be reachable from the importer."""
    root = _admitted_repository(tmp_path)
    _replace(
        root / "pnpm-lock.yaml",
        "snapshots:\n",
        (
            "  hidden@1.0.0:\n"
            f"    resolution: {{integrity: {PNPM_PACKAGE_INTEGRITY}}}\n\n"
            "snapshots:\n"
        ),
    )
    with (root / "pnpm-lock.yaml").open("a", encoding="utf-8") as stream:
        stream.write("  hidden@1.0.0: {}\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="orphan node"):
        dependency_audit.preflight(root)


def test_javascript_closure_rejects_missing_required_peer(tmp_path: Path) -> None:
    """Required peers are graph edges, not advisory lockfile prose."""
    root = _admitted_repository(tmp_path)
    _replace(
        root / "pnpm-lock.yaml",
        f"  react@19.2.8:\n    resolution: {{integrity: {PNPM_PACKAGE_INTEGRITY}}}",
        (
            f"  react@19.2.8:\n    resolution: {{integrity: {PNPM_PACKAGE_INTEGRITY}}}\n"
            "    peerDependencies:\n      missing-peer: 1.0.0"
        ),
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="lacks required peer"):
        dependency_audit.preflight(root)


def test_platform_conditioned_direct_snapshot_is_rejected(tmp_path: Path) -> None:
    """Platform-constrained snapshots may only be reached through optional edges."""
    root = _admitted_repository(tmp_path)
    _replace(
        root / "pnpm-lock.yaml",
        f"  react@19.2.8:\n    resolution: {{integrity: {PNPM_PACKAGE_INTEGRITY}}}",
        (
            f"  react@19.2.8:\n    resolution: {{integrity: {PNPM_PACKAGE_INTEGRITY}}}\n"
            "    os: [darwin]"
        ),
    )

    with pytest.raises(dependency_audit.DependencyAuditError, match="not optional"):
        dependency_audit.preflight(root)


def _assert_no_transaction_temps(root: Path) -> None:
    assert not [path for path in root.rglob("*.tmp") if path.is_file()]


def test_transaction_rejects_intermediate_symlink_without_outside_write(
    tmp_path: Path,
) -> None:
    """Pinned directory descriptors prevent output-parent symlink traversal."""
    root = tmp_path / "repository"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "evidence").symlink_to(outside, target_is_directory=True)

    with pytest.raises(dependency_audit.DependencyAuditError, match="parent is unsafe"):
        dependency_audit._transactional_replace(  # noqa: SLF001
            root,
            {Path("evidence/dependencies/a.json"): b"payload"},
        )

    assert not (outside / "dependencies/a.json").exists()


def test_transaction_rolls_back_nth_promotion_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A mid-promotion failure restores the complete previous output set."""
    root = tmp_path / "repository"
    root.mkdir()
    paths = [Path("a"), Path("b"), Path("c")]
    for path in paths:
        (root / path).write_bytes(f"old-{path}".encode())
    original_promote = dependency_audit._promote_staged_output  # noqa: SLF001
    calls = 0

    def fail_second(staged: object) -> None:
        nonlocal calls
        calls += 1
        if calls == SECOND_CALL:
            raise _InjectedWriteError
        original_promote(staged)  # type: ignore[arg-type]

    monkeypatch.setattr(dependency_audit, "_promote_staged_output", fail_second)
    with pytest.raises(dependency_audit.DependencyAuditError, match="failed atomically"):
        dependency_audit._transactional_replace(  # noqa: SLF001
            root,
            {path: f"new-{path}".encode() for path in paths},
        )

    assert [(root / path).read_bytes() for path in paths] == [
        f"old-{path}".encode() for path in paths
    ]
    _assert_no_transaction_temps(root)


def test_transaction_rolls_back_keyboard_interrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancellation after promotion restores originals and removes staged debris."""
    root = tmp_path / "repository"
    root.mkdir()
    paths = [Path("a"), Path("b")]
    for path in paths:
        (root / path).write_bytes(f"old-{path}".encode())
    original_promote = dependency_audit._promote_staged_output  # noqa: SLF001
    calls = 0

    def interrupt_second(staged: object) -> None:
        nonlocal calls
        calls += 1
        if calls == SECOND_CALL:
            raise KeyboardInterrupt
        original_promote(staged)  # type: ignore[arg-type]

    monkeypatch.setattr(dependency_audit, "_promote_staged_output", interrupt_second)
    with pytest.raises(KeyboardInterrupt):
        dependency_audit._transactional_replace(  # noqa: SLF001
            root,
            {path: f"new-{path}".encode() for path in paths},
        )

    assert [(root / path).read_bytes() for path in paths] == [
        f"old-{path}".encode() for path in paths
    ]
    _assert_no_transaction_temps(root)


def test_transaction_nth_stage_write_failure_leaves_no_mixed_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Failure while staging any output happens before promotion and cleans all temp files."""
    root = tmp_path / "repository"
    root.mkdir()
    paths = [Path("a"), Path("b")]
    for path in paths:
        (root / path).write_bytes(f"old-{path}".encode())
    original_stage = dependency_audit._stage_output_bytes  # noqa: SLF001
    calls = 0

    def fail_third(directory: int, filename: str, payload: bytes, mode: int) -> str:
        nonlocal calls
        calls += 1
        if calls == THIRD_CALL:
            raise _InjectedWriteError
        return original_stage(directory, filename, payload, mode)

    monkeypatch.setattr(dependency_audit, "_stage_output_bytes", fail_third)
    with pytest.raises(dependency_audit.DependencyAuditError, match="failed atomically"):
        dependency_audit._transactional_replace(  # noqa: SLF001
            root,
            {path: f"new-{path}".encode() for path in paths},
        )

    assert [(root / path).read_bytes() for path in paths] == [
        f"old-{path}".encode() for path in paths
    ]
    _assert_no_transaction_temps(root)


def test_review_evidence_path_rejects_intermediate_symlink_and_untracked_file(
    tmp_path: Path,
) -> None:
    """Manual evidence must be no-follow regular content tracked by the bound Git source."""
    root = tmp_path / "repository"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    _write(root / "tracked.txt", "tracked\n")
    _commit_repository(root)
    _write(outside / "claim.txt", "outside\n")
    (root / "linked").symlink_to(outside, target_is_directory=True)
    _write(root / "untracked.txt", "untracked\n")

    with pytest.raises(dependency_audit.DependencyAuditError, match="committed review evidence"):
        dependency_audit._validate_repository_path(  # noqa: SLF001
            root,
            "linked/claim.txt",
            "review evidence",
        )
    with pytest.raises(dependency_audit.DependencyAuditError, match="committed review evidence"):
        dependency_audit._validate_repository_path(  # noqa: SLF001
            root,
            "untracked.txt",
            "review evidence",
        )
