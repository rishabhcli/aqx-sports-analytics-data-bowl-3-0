"""Security regression tests for the trust-anchored Playwright installer."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, cast

import pytest

from scripts import install_playwright_browsers as installer

if TYPE_CHECKING:
    from collections.abc import Iterator
    from os import PathLike

# These tests intentionally exercise the installer's private trust-boundary helpers.
# ruff: noqa: SLF001

MAC_PLATFORM = "macos-arm64"
LINUX_PLATFORM = "ubuntu-24.04-x86_64"
LINUX_ARTIFACT_INDEX = 1
EXPECTED_SELECTED_ARTIFACTS = 2
EXPECTED_EXECUTABLE_MODE = 0o700
ROOT_UID = 0
UNPRIVILEGED_RUNNER_UID = 1001
ZIP_LOCAL_FLAG_OFFSET = 6
ZIP_CENTRAL_FLAG_OFFSET = 8
ZIP_ENCRYPTED_FLAG = 0x1


@pytest.fixture
def repository_tmp() -> Iterator[Path]:
    """Create an isolated private fixture directory under the repository scratch root."""
    installer.SCRATCH_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    installer.SCRATCH_ROOT.chmod(0o700)
    root = Path(tempfile.mkdtemp(prefix="browser-installer-test-", dir=installer.SCRATCH_ROOT))
    root.chmod(0o700)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _lock_payload() -> dict[str, object]:
    return cast(
        "dict[str, object]",
        json.loads(installer.LOCK_PATH.read_text(encoding="utf-8")),
    )


def _lock_artifacts(payload: dict[str, object]) -> list[dict[str, object]]:
    return cast("list[dict[str, object]]", payload["artifacts"])


def _serve_lock(
    monkeypatch: pytest.MonkeyPatch,
    raw: bytes,
    *,
    selected_platform: str = MAC_PLATFORM,
) -> None:
    def read_lock(_components: tuple[str, ...], _limit: int) -> bytes:
        return raw

    monkeypatch.setattr(installer, "_read_repository_file", read_lock)
    monkeypatch.setattr(installer, "supported_platform", lambda: selected_platform)


def _artifact_for(path: Path, *, revision: str = "fixture-revision") -> installer.BrowserArtifact:
    payload = path.read_bytes()
    return installer.BrowserArtifact(
        name="chromium",
        revision=revision,
        version="fixture-version",
        platform=MAC_PLATFORM,
        url="https://cdn.playwright.dev/fixture.zip",
        sha256=hashlib.sha256(payload).hexdigest(),
        bytes=len(payload),
    )


def _regular_info(name: str, *, executable: bool = False) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    permissions = 0o755 if executable else 0o644
    info.external_attr = (stat.S_IFREG | permissions) << 16
    return info


def _symlink_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    return info


def _write_zip(path: Path, entries: list[tuple[zipfile.ZipInfo, bytes]]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        for info, payload in entries:
            archive.writestr(info, payload)


def _validated_members(path: Path) -> tuple[zipfile.ZipInfo, ...]:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        return installer.validated_members(descriptor)
    finally:
        os.close(descriptor)


def _set_zip_flag(raw: bytearray, signature: bytes, offset: int, flag: int) -> None:
    cursor = 0
    found = False
    while (cursor := raw.find(signature, cursor)) >= 0:
        flag_offset = cursor + offset
        current = int.from_bytes(raw[flag_offset : flag_offset + 2], "little")
        raw[flag_offset : flag_offset + 2] = (current | flag).to_bytes(2, "little")
        cursor += len(signature)
        found = True
    assert found


def _configure_linux_runner(monkeypatch: pytest.MonkeyPatch, event_path: Path) -> None:
    values = {
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "RUNNER_ARCH": "X64",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        installer.IMAGE_OS_ENVIRONMENT: "ubuntu24",
        "GITHUB_WORKSPACE": str(installer.REPOSITORY_ROOT),
        "GITHUB_RUN_ID": "123456789",
        "GITHUB_SHA": "a" * 40,
        "GITHUB_EVENT_PATH": str(event_path),
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr("scripts.install_playwright_browsers.platform.system", lambda: "Linux")
    monkeypatch.setattr("scripts.install_playwright_browsers.platform.machine", lambda: "x86_64")


@pytest.mark.parametrize("selected_platform", [MAC_PLATFORM, LINUX_PLATFORM])
def test_current_lock_selects_only_the_exact_platform_artifacts(
    monkeypatch: pytest.MonkeyPatch,
    selected_platform: str,
) -> None:
    """The committed lock selects exactly Chromium and FFmpeg for one target."""
    monkeypatch.setattr(installer, "supported_platform", lambda: selected_platform)

    selected = installer.load_lock()

    assert len(selected) == EXPECTED_SELECTED_ARTIFACTS
    assert {artifact.name for artifact in selected} == installer.SUPPORTED_ARTIFACTS
    assert {artifact.platform for artifact in selected} == {selected_platform}
    for artifact in selected:
        assert (
            artifact.revision,
            artifact.version,
            artifact.url,
            artifact.sha256,
            artifact.bytes,
        ) == installer.TRUSTED_ARTIFACTS[(artifact.name, selected_platform)]


@pytest.mark.parametrize(
    ("target", "field", "replacement"),
    [
        ("artifact", "url", "https://cdn.playwright.dev/tampered.zip"),
        ("artifact", "sha256", "0" * 64),
        ("artifact", "bytes", 1),
        ("package", "name", "playwright"),
        ("package", "version", "0.0.0"),
        ("package", "integrity", "sha512-tampered"),
        ("root", "install_command", "python -m playwright install"),
    ],
)
def test_lock_refuses_tampered_identity_even_on_an_unselected_artifact(
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    field: str,
    replacement: object,
) -> None:
    """Every trust field is checked before current-platform filtering."""
    payload = _lock_payload()
    if target == "artifact":
        _lock_artifacts(payload)[LINUX_ARTIFACT_INDEX][field] = replacement
    elif target == "package":
        package = cast("dict[str, object]", payload["package"])
        package[field] = replacement
    else:
        payload[field] = replacement
    _serve_lock(monkeypatch, json.dumps(payload).encode())

    with pytest.raises(installer.BrowserInstallError):
        installer.load_lock()


def test_lock_refuses_a_duplicate_json_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """JSON duplicate keys cannot override a reviewed lock value."""
    raw = installer.LOCK_PATH.read_bytes()
    line = b'  "schema_version": "playwright-browser-lock/v1",\n'
    assert raw.count(line) == 1
    _serve_lock(monkeypatch, raw.replace(line, line + line, 1))

    with pytest.raises(installer.BrowserInstallError, match="cannot be parsed"):
        installer.load_lock()


def test_lock_refuses_duplicate_artifact_identities(monkeypatch: pytest.MonkeyPatch) -> None:
    """A repeated reviewed artifact cannot stand in for a missing platform artifact."""
    payload = _lock_payload()
    artifacts = _lock_artifacts(payload)
    artifacts[LINUX_ARTIFACT_INDEX] = dict(artifacts[0])
    _serve_lock(monkeypatch, json.dumps(payload).encode())

    with pytest.raises(installer.BrowserInstallError, match="four unique artifacts"):
        installer.load_lock()


def test_spoofing_only_generic_ci_does_not_admit_linux(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A generic CI marker is insufficient to impersonate the supported Linux runner."""
    for key in (
        "CI",
        "GITHUB_ACTIONS",
        "RUNNER_ARCH",
        "RUNNER_ENVIRONMENT",
        "RUNNER_OS",
        installer.IMAGE_OS_ENVIRONMENT,
        "GITHUB_WORKSPACE",
        "GITHUB_RUN_ID",
        "GITHUB_SHA",
        "GITHUB_EVENT_PATH",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setattr("scripts.install_playwright_browsers.platform.system", lambda: "Linux")
    monkeypatch.setattr("scripts.install_playwright_browsers.platform.machine", lambda: "x86_64")

    with pytest.raises(installer.BrowserInstallError, match="GitHub-hosted Actions"):
        installer.supported_platform()


def test_linux_runner_refuses_the_wrong_distribution(
    monkeypatch: pytest.MonkeyPatch,
    repository_tmp: Path,
) -> None:
    """Even complete runner metadata cannot weaken the exact Ubuntu release pin."""
    event = repository_tmp / "event.json"
    event.write_text("{}\n", encoding="utf-8")
    _configure_linux_runner(monkeypatch, event)
    monkeypatch.setattr(
        installer,
        "_read_os_release",
        lambda: {"ID": "ubuntu", "VERSION_ID": "22.04"},
    )

    with pytest.raises(installer.BrowserInstallError, match=r"Ubuntu 24\.04 exactly"):
        installer.supported_platform()


def test_linux_runner_refuses_a_symlinked_event_identity(
    monkeypatch: pytest.MonkeyPatch,
    repository_tmp: Path,
) -> None:
    """Runner identity metadata must itself be a regular filesystem object."""
    real_event = repository_tmp / "real-event.json"
    real_event.write_text("{}\n", encoding="utf-8")
    event_link = repository_tmp / "event.json"
    event_link.symlink_to(real_event.name)
    _configure_linux_runner(monkeypatch, event_link)

    with pytest.raises(installer.BrowserInstallError, match="not a regular file"):
        installer.supported_platform()


def test_linux_runner_accepts_only_the_complete_exact_identity(
    monkeypatch: pytest.MonkeyPatch,
    repository_tmp: Path,
) -> None:
    """The positive Linux mapping requires exact runner and distribution metadata."""
    event = repository_tmp / "event.json"
    event.write_text("{}\n", encoding="utf-8")
    _configure_linux_runner(monkeypatch, event)
    monkeypatch.setattr(
        installer,
        "_read_os_release",
        lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"},
    )

    assert installer.supported_platform() == LINUX_PLATFORM


def test_root_owned_os_release_is_readable_by_an_unprivileged_runner(
    monkeypatch: pytest.MonkeyPatch,
    repository_tmp: Path,
) -> None:
    """The required root-owned OS identity remains readable when runner uid is non-root."""
    release = repository_tmp / "os-release"
    release.write_bytes(b'ID=ubuntu\nVERSION_ID="24.04"\n')
    real_open = os.open
    real_fstat = os.fstat

    def open_release(
        path: str | bytes | PathLike[str] | PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        if path in {"/etc/os-release", "/usr/lib/os-release"}:
            return real_open(release, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def root_owned_fstat(descriptor: int) -> os.stat_result:
        fields = list(real_fstat(descriptor))
        fields[stat.ST_UID] = ROOT_UID
        return os.stat_result(fields)

    with monkeypatch.context() as patch:
        patch.setattr("scripts.install_playwright_browsers.os.open", open_release)
        patch.setattr("scripts.install_playwright_browsers.os.fstat", root_owned_fstat)
        patch.setattr(
            "scripts.install_playwright_browsers.os.getuid",
            lambda: UNPRIVILEGED_RUNNER_UID,
        )

        assert installer._read_os_release() == {"ID": "ubuntu", "VERSION_ID": "24.04"}


def test_valid_real_style_framework_symlinks_extract_inside_staging(
    repository_tmp: Path,
) -> None:
    """Chrome-style relative framework links survive validation and extraction."""
    archive_path = repository_tmp / "framework.zip"
    prefix = "chrome/Framework.framework"
    _write_zip(
        archive_path,
        [
            (_regular_info(f"{prefix}/Versions/151.0/Framework", executable=True), b"binary"),
            (_symlink_info(f"{prefix}/Versions/Current"), b"151.0"),
            (_symlink_info(f"{prefix}/Framework"), b"Versions/Current/Framework"),
        ],
    )
    artifact = _artifact_for(archive_path)
    snapshot = os.open(archive_path, os.O_RDONLY | os.O_CLOEXEC)
    scratch = os.open(repository_tmp, installer._directory_flags())
    try:
        installer._extract_to_staging(artifact, snapshot, scratch, "staging-fixture")
    finally:
        os.close(scratch)
        os.close(snapshot)

    staging = repository_tmp / "staging-fixture"
    assert (staging / prefix / "Versions/Current").readlink() == Path("151.0")
    assert (staging / prefix / "Framework").readlink() == Path("Versions/Current/Framework")
    assert (staging / prefix / "Framework").read_bytes() == b"binary"
    assert (
        stat.S_IMODE((staging / prefix / "Versions/151.0/Framework").stat().st_mode)
        == EXPECTED_EXECUTABLE_MODE
    )


def _installed_fixture(repository_tmp: Path) -> tuple[installer.BrowserArtifact, Path, Path]:
    """Extract one verified archive into a cache leaf named like a real install."""
    archive_path = repository_tmp / "installed.zip"
    _write_zip(archive_path, [(_regular_info("chrome/binary", executable=True), b"binary")])
    artifact = _artifact_for(archive_path)
    cache = repository_tmp / "cache"
    cache.mkdir(mode=0o700)
    snapshot = os.open(archive_path, os.O_RDONLY | os.O_CLOEXEC)
    scratch = os.open(repository_tmp, installer._directory_flags())
    try:
        installer._extract_to_staging(artifact, snapshot, scratch, artifact.installation_name)
    finally:
        os.close(scratch)
        os.close(snapshot)
    shutil.move(repository_tmp / artifact.installation_name, cache / artifact.installation_name)
    return artifact, archive_path, cache


def _tree_matches(artifact: installer.BrowserArtifact, archive_path: Path, cache: Path) -> bool:
    snapshot = os.open(archive_path, os.O_RDONLY | os.O_CLOEXEC)
    browser_cache = os.open(cache, installer._directory_flags())
    try:
        return installer._installed_tree_matches(artifact, snapshot, browser_cache)
    finally:
        os.close(browser_cache)
        os.close(snapshot)


def test_installed_tree_stays_valid_after_playwright_validates_dependencies(
    repository_tmp: Path,
) -> None:
    """Using the browser once must not make the next install look tampered with."""
    artifact, archive_path, cache = _installed_fixture(repository_tmp)
    assert _tree_matches(artifact, archive_path, cache)

    marker = cache / artifact.installation_name / "DEPENDENCIES_VALIDATED"
    marker.write_bytes(b"")
    marker.chmod(0o600)

    assert _tree_matches(artifact, archive_path, cache)


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("payload.sh", b"#!/bin/sh\n"),
        ("DEPENDENCIES_VALIDATED_EXTRA", b""),
        ("DEPENDENCIES_VALIDATED", b"x" * (installer.RUNTIME_MARKER_MAX_BYTES + 1)),
    ],
)
def test_installed_tree_refuses_any_other_added_file(
    repository_tmp: Path,
    name: str,
    payload: bytes,
) -> None:
    """Only the admitted Playwright marker is tolerated; anything else is drift."""
    artifact, archive_path, cache = _installed_fixture(repository_tmp)
    added = cache / artifact.installation_name / name
    added.write_bytes(payload)
    added.chmod(0o600)

    assert not _tree_matches(artifact, archive_path, cache)


@pytest.mark.parametrize(
    "unsafe_name",
    [
        "/absolute/payload",
        "bundle/../payload",
        "bundle\\payload",
    ],
)
def test_zip_refuses_unsafe_member_paths(repository_tmp: Path, unsafe_name: str) -> None:
    """Absolute, traversal, and cross-platform separator paths fail closed."""
    archive_path = repository_tmp / "unsafe-member.zip"
    _write_zip(archive_path, [(_regular_info(unsafe_name), b"payload")])

    with pytest.raises(installer.BrowserInstallError, match="unsafe path"):
        _validated_members(archive_path)


@pytest.mark.parametrize(
    "unsafe_target",
    [
        "/absolute/target",
        "../outside",
        "nested\\target",
    ],
)
def test_zip_refuses_unsafe_symlink_targets(
    repository_tmp: Path,
    unsafe_target: str,
) -> None:
    """Symlink targets cannot be absolute, traverse, or use backslashes."""
    archive_path = repository_tmp / "unsafe-link.zip"
    _write_zip(
        archive_path,
        [
            (_regular_info("bundle/target"), b"payload"),
            (_symlink_info("bundle/link"), unsafe_target.encode()),
        ],
    )

    with pytest.raises(installer.BrowserInstallError, match="symlink target"):
        _validated_members(archive_path)


def test_zip_refuses_an_entry_beneath_a_symlink_parent(repository_tmp: Path) -> None:
    """No later member may redirect extraction through an archive-created symlink."""
    archive_path = repository_tmp / "symlink-parent.zip"
    _write_zip(
        archive_path,
        [
            (_symlink_info("bundle/link"), b"target"),
            (_regular_info("bundle/link/payload"), b"escape attempt"),
        ],
    )

    with pytest.raises(installer.BrowserInstallError, match="traverses an archive symlink"):
        _validated_members(archive_path)


def test_zip_refuses_encrypted_entries(repository_tmp: Path) -> None:
    """Encrypted ZIP members cannot hide content from the admission scan."""
    archive_path = repository_tmp / "encrypted.zip"
    _write_zip(archive_path, [(_regular_info("payload"), b"content")])
    raw = bytearray(archive_path.read_bytes())
    _set_zip_flag(raw, b"PK\x03\x04", ZIP_LOCAL_FLAG_OFFSET, ZIP_ENCRYPTED_FLAG)
    _set_zip_flag(raw, b"PK\x01\x02", ZIP_CENTRAL_FLAG_OFFSET, ZIP_ENCRYPTED_FLAG)
    archive_path.write_bytes(raw)

    with pytest.raises(installer.BrowserInstallError, match="duplicate or encrypted"):
        _validated_members(archive_path)


def test_zip_refuses_casefold_duplicate_entries(repository_tmp: Path) -> None:
    """Case-insensitive destination collisions are rejected before extraction."""
    archive_path = repository_tmp / "duplicate.zip"
    _write_zip(
        archive_path,
        [
            (_regular_info("Bundle/Payload"), b"first"),
            (_regular_info("bundle/payload"), b"second"),
        ],
    )

    with pytest.raises(installer.BrowserInstallError, match="duplicate or encrypted"):
        _validated_members(archive_path)


def test_zip_refuses_a_high_compression_ratio_bomb(repository_tmp: Path) -> None:
    """A small compressed payload cannot expand past the declared ratio budget."""
    archive_path = repository_tmp / "bomb.zip"
    info = _regular_info("payload")
    info.compress_type = zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(info, b"0" * (1024 * 1024))

    with pytest.raises(installer.BrowserInstallError, match="compression ratio"):
        _validated_members(archive_path)


def test_unlinked_snapshot_is_immutable_after_cache_path_replacement(
    repository_tmp: Path,
) -> None:
    """Installation consumes the verified unlinked snapshot, not a mutable cache name."""
    archive_path = repository_tmp / "archive.zip"
    _write_zip(archive_path, [(_regular_info("payload"), b"reviewed")])
    reviewed = archive_path.read_bytes()
    artifact = _artifact_for(archive_path)
    source = os.open(archive_path, os.O_RDONLY | os.O_CLOEXEC)
    scratch = os.open(repository_tmp, installer._directory_flags())
    try:
        snapshot = installer._create_snapshot(artifact, source, scratch)
    finally:
        os.close(scratch)
        os.close(source)
    try:
        archive_path.write_bytes(b"tampered archive")
        os.lseek(snapshot, 0, os.SEEK_SET)
        assert os.read(snapshot, len(reviewed) + 1) == reviewed
        assert {member.filename for member in installer.validated_members(snapshot)} == {"payload"}
        assert not any(repository_tmp.glob("snapshot-*"))
    finally:
        os.close(snapshot)


def test_snapshot_refuses_source_mutation_during_copy(
    monkeypatch: pytest.MonkeyPatch,
    repository_tmp: Path,
) -> None:
    """A cache file changed while snapshotting never reaches extraction."""
    archive_path = repository_tmp / "racing.zip"
    _write_zip(archive_path, [(_regular_info("payload"), b"reviewed payload")])
    artifact = _artifact_for(archive_path)
    source = os.open(archive_path, os.O_RDONLY | os.O_CLOEXEC)
    scratch = os.open(repository_tmp, installer._directory_flags())
    real_read = os.read
    mutated = False

    def racing_read(descriptor: int, size: int) -> bytes:
        nonlocal mutated
        chunk = real_read(descriptor, size)
        if descriptor == source and chunk and not mutated:
            mutated = True
            with archive_path.open("r+b") as stream:
                stream.seek(-1, os.SEEK_END)
                final_byte = stream.read(1)
                stream.seek(-1, os.SEEK_END)
                stream.write(bytes([final_byte[0] ^ 0xFF]))
                stream.flush()
                os.fsync(stream.fileno())
        return chunk

    monkeypatch.setattr(installer, "STREAM_BYTES", 1)
    monkeypatch.setattr("scripts.install_playwright_browsers.os.read", racing_read)
    try:
        with pytest.raises(installer.BrowserInstallError, match="changed or failed"):
            installer._create_snapshot(artifact, source, scratch)
    finally:
        os.close(scratch)
        os.close(source)
    assert mutated
    assert not any(repository_tmp.glob("snapshot-*"))


def test_external_auditor_receives_exact_argv_and_rejects_tampering(
    monkeypatch: pytest.MonkeyPatch,
    repository_tmp: Path,
) -> None:
    """The real subprocess boundary carries exact identity and fails closed on bytes."""
    archive_path = repository_tmp / "audited.zip"
    archive_path.write_bytes(b"reviewed archive")
    artifact = _artifact_for(archive_path)
    observed_path = repository_tmp / "observed.json"
    fake_auditor = repository_tmp / "fake_auditor.py"
    fake_auditor.write_text(
        """\
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

arguments = sys.argv[1:]
Path(os.environ["AQX_TEST_OBSERVED"]).write_text(json.dumps(arguments), encoding="utf-8")
expected = json.loads(os.environ["AQX_TEST_EXPECTED_ARGV"])
if arguments != expected:
    sys.stderr.write("unexpected verifier argv")
    raise SystemExit(21)
archive = Path(arguments[1])
if hashlib.sha256(archive.read_bytes()).hexdigest() != os.environ["AQX_TEST_DIGEST"]:
    sys.stderr.write("tampered archive")
    raise SystemExit(22)
""",
        encoding="utf-8",
    )
    fake_auditor.chmod(0o700)
    expected = [
        "--verify-browser-artifact",
        str(archive_path),
        "--browser-name",
        artifact.name,
        "--browser-platform",
        artifact.platform,
    ]
    monkeypatch.setattr(installer, "DEPENDENCY_AUDITOR", fake_auditor)
    monkeypatch.setenv("AQX_TEST_OBSERVED", str(observed_path))
    monkeypatch.setenv("AQX_TEST_EXPECTED_ARGV", json.dumps(expected))
    monkeypatch.setenv("AQX_TEST_DIGEST", artifact.sha256)

    installer._verify_with_auditor(artifact, archive_path)

    assert json.loads(observed_path.read_text(encoding="utf-8")) == expected
    archive_path.write_bytes(b"tampered archive")
    with pytest.raises(installer.BrowserInstallError, match="tampered archive"):
        installer._verify_with_auditor(artifact, archive_path)


def test_descriptor_chain_refuses_a_symlinked_parent(
    monkeypatch: pytest.MonkeyPatch,
    repository_tmp: Path,
) -> None:
    """Repository cache parents are opened without following symbolic links."""
    if not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("descriptor no-follow support is required for this confinement test")
    repository = repository_tmp / "repository"
    repository.mkdir(mode=0o700)
    dev = repository / ".dev"
    dev.mkdir(mode=0o700)
    outside = repository_tmp / "outside"
    outside.mkdir(mode=0o700)
    (dev / "cache").symlink_to(outside, target_is_directory=True)
    monkeypatch.setattr(installer, "REPOSITORY_ROOT", repository)

    with pytest.raises(installer.BrowserInstallError, match="cannot be opened safely"):
        installer._open_directory_chain((".dev", "cache"), create=False, private=True)


def test_open_descriptor_remains_confined_after_parent_path_swap(
    monkeypatch: pytest.MonkeyPatch,
    repository_tmp: Path,
) -> None:
    """A pathname swap cannot redirect descriptor-relative file creation."""
    repository = repository_tmp / "repository"
    repository.mkdir(mode=0o700)
    dev = repository / ".dev"
    dev.mkdir(mode=0o700)
    cache = dev / "cache"
    cache.mkdir(mode=0o700)
    monkeypatch.setattr(installer, "REPOSITORY_ROOT", repository)

    descriptor = installer._open_directory_chain((".dev", "cache"), create=False, private=True)
    moved = dev / "original-cache"
    cache.rename(moved)
    cache.mkdir(mode=0o700)
    try:
        sentinel = installer._create_exclusive_file(descriptor, "descriptor-bound")
        os.close(sentinel)
    finally:
        os.close(descriptor)

    assert (moved / "descriptor-bound").is_file()
    assert not (cache / "descriptor-bound").exists()
