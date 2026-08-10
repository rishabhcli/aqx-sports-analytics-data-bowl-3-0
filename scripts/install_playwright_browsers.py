#!/usr/bin/env python3
"""Install only trust-anchored Playwright archives into a private local cache."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import signal
import stat
import subprocess
import sys
import unicodedata
import uuid
import zipfile
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import IO, TYPE_CHECKING, Final, Never, cast
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from zipfile import ZipInfo

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping
    from types import FrameType

REPOSITORY_ROOT: Final = Path(__file__).resolve().parents[1]
LOCK_PATH: Final = REPOSITORY_ROOT / "apps" / "web" / "playwright-browser-lock.json"
DEPENDENCY_AUDITOR: Final = REPOSITORY_ROOT / "scripts" / "dependency_audit.py"
ARCHIVE_CACHE: Final = REPOSITORY_ROOT / ".dev" / "cache" / "playwright-archives"
BROWSER_CACHE: Final = REPOSITORY_ROOT / ".dev" / "cache" / "ms-playwright"
SCRATCH_ROOT: Final = REPOSITORY_ROOT / ".dev" / "tmp"
INSTALL_COMMAND: Final = "./.venv/bin/python scripts/install_playwright_browsers.py"
LOCK_SCHEMA: Final = "playwright-browser-lock/v1"
PACKAGE_NAME: Final = "playwright-core"
PACKAGE_VERSION: Final = "1.62.1"
PACKAGE_INTEGRITY: Final = (
    "sha512-wPYSwEBJY9GHraISXqyqtx0na0LpO3XEX7jNDhntbex7tzUS7kLnZsOlFruFJB4Hi/"
    "rhDMjXGqHewDZ68nYZVw=="
)
SUPPORTED_ARTIFACTS: Final = frozenset({"chromium", "ffmpeg"})
SUPPORTED_PLATFORMS: Final = frozenset({"macos-arm64", "ubuntu-24.04-x86_64"})
ALLOWED_DOWNLOAD_HOSTS: Final = frozenset(
    {
        "cdn.playwright.dev",
        "playwright.download.prss.microsoft.com",
        "storage.googleapis.com",
    }
)
PRIVATE_DIRECTORY_MODE: Final = 0o700
PRIVATE_FILE_MODE: Final = 0o600
EXECUTABLE_FILE_MODE: Final = 0o700
MAX_ARCHIVE_ENTRIES: Final = 10_000
MAX_TREE_ENTRIES: Final = 50_000
MAX_ARCHIVE_BYTES: Final = 512 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES: Final = 1024 * 1024 * 1024
MAX_MEMBER_BYTES: Final = 512 * 1024 * 1024
MAX_PATH_CHARS: Final = 1024
MAX_PATH_COMPONENTS: Final = 32
MAX_FILESYSTEM_COMPONENT_CHARS: Final = 255
MAX_COMPRESSION_RATIO: Final = 100.0
STREAM_BYTES: Final = 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS: Final = 300.0
SOCKET_TIMEOUT_SECONDS: Final = 15.0
AUDITOR_TIMEOUT_SECONDS: Final = 60.0
HTTP_OK: Final = 200
LOCK_MAX_BYTES: Final = 64 * 1024
OS_RELEASE_MAX_BYTES: Final = 16 * 1024
SHA256_HEX_LENGTH: Final = 64
LOCK_ARTIFACT_COUNT: Final = 4
MARKER_NAME: Final = ".aqx-browser-artifact.json"
PLAYWRIGHT_MARKER_NAME: Final = "INSTALLATION_COMPLETE"
# Playwright writes this empty top-level file into the browser directory the
# first time it validates host dependencies. Without admitting it, an installed
# tree that has been used once looks tampered with and the gate can only pass on
# a machine that has never run it. Nothing else may appear.
RUNTIME_MARKER_NAMES: Final = frozenset({"DEPENDENCIES_VALIDATED"})
RUNTIME_MARKER_MAX_BYTES: Final = 1024
SAFE_LEAF_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}\Z")
HEX40_PATTERN: Final = re.compile(r"[0-9a-f]{40}\Z")
IMAGE_OS_ENVIRONMENT: Final = "ImageOS"

CHROMIUM_MAC_URL: Final = (
    "https://cdn.playwright.dev/builds/cft/151.0.7922.34/mac-arm64/chrome-mac-arm64.zip"
)
CHROMIUM_LINUX_URL: Final = (
    "https://cdn.playwright.dev/builds/cft/151.0.7922.34/linux64/chrome-linux64.zip"
)
FFMPEG_MAC_URL: Final = (
    "https://cdn.playwright.dev/dbazure/download/playwright/builds/ffmpeg/1011/ffmpeg-mac-arm64.zip"
)
FFMPEG_LINUX_URL: Final = (
    "https://cdn.playwright.dev/dbazure/download/playwright/builds/ffmpeg/1011/ffmpeg-linux.zip"
)
TRUSTED_ARTIFACTS: Final = {
    ("chromium", "macos-arm64"): (
        "1234",
        "151.0.7922.34",
        CHROMIUM_MAC_URL,
        "01a23ef9501b2745e0c2944c2e583207e6f6132d8d91c3a87ff65b5079e438ef",
        187_406_357,
    ),
    ("chromium", "ubuntu-24.04-x86_64"): (
        "1234",
        "151.0.7922.34",
        CHROMIUM_LINUX_URL,
        "ae8736ac28bc69278551500f219fc749575648263c43ec5990749eff43b9fcf8",
        193_282_658,
    ),
    ("ffmpeg", "macos-arm64"): (
        "1011",
        "not-applicable",
        FFMPEG_MAC_URL,
        "7d77eb0d44b59acc4065faa2476c0df1a242cc904c346f820626818c953c5277",
        1_097_141,
    ),
    ("ffmpeg", "ubuntu-24.04-x86_64"): (
        "1011",
        "not-applicable",
        FFMPEG_LINUX_URL,
        "ebc74fc5b94830176a3c2914ae96bd8bc7f6a91f4f33890230f84a172ee61ccc",
        2_376_500,
    ),
}


class BrowserInstallError(RuntimeError):
    """A safe explanation for a refused browser installation."""


class _DuplicateJsonKeyError(ValueError):
    """Internal strict-JSON duplicate marker."""


@dataclass(frozen=True, slots=True)
class BrowserArtifact:
    """One exact browser archive selected for a support target."""

    name: str
    revision: str
    version: str
    platform: str
    url: str
    sha256: str
    bytes: int

    @property
    def archive_name(self) -> str:
        """Return the safe private-cache leaf for this archive."""
        return f"{self.name}-{self.platform}-{self.sha256}.zip"

    @property
    def installation_name(self) -> str:
        """Return Playwright's safe exact-revision cache leaf."""
        return f"{self.name}-{self.revision}"

    @property
    def archive_path(self) -> Path:
        """Return the canonical path used by the external admission verifier."""
        return ARCHIVE_CACHE / self.archive_name


def _fail(message: str, *, cause: BaseException | None = None) -> Never:
    error = BrowserInstallError(message)
    if cause is None:
        raise error
    raise error from cause


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKeyError(key)
        result[key] = value
    return result


def _require_exact_fields(value: object, expected: set[str], label: str) -> Mapping[str, object]:
    if not isinstance(value, dict) or set(value) != expected:
        _fail(f"{label} fields do not match the browser-lock schema")
    return cast("Mapping[str, object]", value)


def _directory_flags() -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _regular_read_flags() -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _validate_directory(metadata: os.stat_result, *, private: bool) -> None:
    mode = stat.S_IMODE(metadata.st_mode)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid():
        _fail("browser runtime path is not a repository-owned directory")
    if (private and mode != PRIVATE_DIRECTORY_MODE) or (not private and mode & 0o022):
        _fail("browser runtime directory permissions are unsafe")


def _validate_component(component: str) -> None:
    if component in {".dev", MARKER_NAME}:
        return
    if (
        not component
        or component != unicodedata.normalize("NFC", component)
        or len(component) > MAX_FILESYSTEM_COMPONENT_CHARS
        or "/" in component
        or "\\" in component
        or "\x00" in component
        or component in {".", ".."}
        or component.startswith(".")
    ):
        _fail("browser runtime path contains an unsafe component")


def _open_repository_root() -> int:
    try:
        descriptor = os.open(REPOSITORY_ROOT, _directory_flags())
        _validate_directory(os.fstat(descriptor), private=False)
    except OSError as exc:
        _fail("repository root cannot be opened safely", cause=exc)
    return descriptor


def _open_directory_chain(
    components: tuple[str, ...],
    *,
    create: bool,
    private: bool,
) -> int:
    current = _open_repository_root()
    try:
        for component in components:
            _validate_component(component)
            if create:
                with suppress(FileExistsError):
                    os.mkdir(component, PRIVATE_DIRECTORY_MODE, dir_fd=current)
            child = os.open(component, _directory_flags(), dir_fd=current)
            _validate_directory(os.fstat(child), private=private)
            os.close(current)
            current = child
    except (OSError, BrowserInstallError) as exc:
        os.close(current)
        if isinstance(exc, BrowserInstallError):
            raise
        _fail("repository directory chain cannot be opened safely", cause=exc)
    return current


@contextmanager
def _directory_chain(
    components: tuple[str, ...],
    *,
    create: bool = False,
    private: bool = False,
) -> Iterator[int]:
    descriptor = _open_directory_chain(components, create=create, private=private)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _read_bounded_descriptor(
    descriptor: int,
    limit: int,
    *,
    expected_uid: int | None = None,
) -> bytes:
    before = os.fstat(descriptor)
    owner_uid = os.getuid() if expected_uid is None else expected_uid
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != owner_uid
        or before.st_size < 0
        or before.st_size > limit
    ):
        _fail("browser policy file is not a bounded repository-owned regular file")
    chunks: list[bytes] = []
    total = 0
    os.lseek(descriptor, 0, os.SEEK_SET)
    while chunk := os.read(descriptor, min(STREAM_BYTES, limit + 1 - total)):
        total += len(chunk)
        if total > limit:
            _fail("browser policy file exceeds its size boundary")
        chunks.append(chunk)
    after = os.fstat(descriptor)
    identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if identity_before != identity_after or total != before.st_size:
        _fail("browser policy file changed while it was read")
    return b"".join(chunks)


def _read_repository_file(components: tuple[str, ...], limit: int) -> bytes:
    parent_components = components[:-1]
    leaf = components[-1]
    _validate_component(leaf)
    with _directory_chain(parent_components) as parent:
        try:
            descriptor = os.open(leaf, _regular_read_flags(), dir_fd=parent)
        except OSError as exc:
            _fail("browser policy file cannot be opened safely", cause=exc)
        try:
            return _read_bounded_descriptor(descriptor, limit)
        finally:
            os.close(descriptor)


def _artifact_from_payload(value: object) -> BrowserArtifact:
    payload = _require_exact_fields(
        value,
        {"name", "revision", "version", "platform", "url", "sha256", "bytes"},
        "browser artifact",
    )
    string_values = {key: payload[key] for key in payload if key != "bytes"}
    if not all(isinstance(item, str) for item in string_values.values()):
        _fail("browser artifact string fields are invalid")
    byte_count = payload["bytes"]
    if type(byte_count) is not int or not 0 < byte_count <= MAX_ARCHIVE_BYTES:
        _fail("browser artifact byte count is invalid")
    artifact = BrowserArtifact(
        name=cast("str", payload["name"]),
        revision=cast("str", payload["revision"]),
        version=cast("str", payload["version"]),
        platform=cast("str", payload["platform"]),
        url=cast("str", payload["url"]),
        sha256=cast("str", payload["sha256"]),
        bytes=byte_count,
    )
    if artifact.name not in SUPPORTED_ARTIFACTS or artifact.platform not in SUPPORTED_PLATFORMS:
        _fail("browser artifact name or platform is unsupported")
    if not SAFE_LEAF_PATTERN.fullmatch(artifact.revision):
        _fail("browser artifact revision is not a safe cache component")
    if len(artifact.sha256) != SHA256_HEX_LENGTH or any(
        character not in "0123456789abcdef" for character in artifact.sha256
    ):
        _fail("browser artifact SHA-256 is invalid")
    expected = TRUSTED_ARTIFACTS.get((artifact.name, artifact.platform))
    actual = (artifact.revision, artifact.version, artifact.url, artifact.sha256, artifact.bytes)
    if expected != actual:
        _fail("browser artifact differs from the reviewed trust anchor")
    parsed_url = urlsplit(artifact.url)
    if (
        parsed_url.scheme != "https"
        or parsed_url.hostname != "cdn.playwright.dev"
        or parsed_url.username is not None
        or parsed_url.password is not None
        or parsed_url.fragment
    ):
        _fail("browser artifact source is not the reviewed Playwright CDN")
    return artifact


def _parse_os_release(raw: bytes) -> Mapping[str, str]:
    values: dict[str, str] = {}
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        _fail("runner operating-system identity is not UTF-8", cause=exc)
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not re.fullmatch(r"[A-Z_]+", key):
            _fail("runner operating-system identity is malformed")
        values[key] = value.strip('"')
    return values


def _read_os_release() -> Mapping[str, str]:
    flags = _regular_read_flags()
    try:
        descriptor = os.open("/usr/lib/os-release", flags)
    except OSError as exc:
        _fail("GitHub Actions runner lacks /etc/os-release", cause=exc)
    try:
        metadata = os.fstat(descriptor)
        if metadata.st_uid != 0:
            _fail("runner operating-system identity is not root-owned")
        return _parse_os_release(
            _read_bounded_descriptor(
                descriptor,
                OS_RELEASE_MAX_BYTES,
                expected_uid=0,
            )
        )
    finally:
        os.close(descriptor)


def _validate_github_runner() -> None:
    required = {
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "RUNNER_ARCH": "X64",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
    }
    if any(os.environ.get(key) != value for key, value in required.items()):
        _fail("Linux browser installation is restricted to the GitHub-hosted Actions target")
    if os.environ.get(IMAGE_OS_ENVIRONMENT) != "ubuntu24":
        _fail("GitHub Actions browser installation requires the Ubuntu 24 image")
    if os.environ.get("GITHUB_WORKSPACE") != str(REPOSITORY_ROOT):
        _fail("GITHUB_WORKSPACE does not identify this checkout")
    if not str(os.environ.get("GITHUB_RUN_ID", "")).isdigit():
        _fail("GitHub Actions run identity is missing")
    if not HEX40_PATTERN.fullmatch(os.environ.get("GITHUB_SHA", "")):
        _fail("GitHub Actions source revision is missing")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    try:
        event_metadata = Path(event_path).lstat()
    except OSError as exc:
        _fail("GitHub Actions event identity is unavailable", cause=exc)
    if not stat.S_ISREG(event_metadata.st_mode):
        _fail("GitHub Actions event identity is not a regular file")


def supported_platform() -> str:
    """Map only the two admitted execution targets to lock identifiers."""
    system = platform.system()
    machine = platform.machine()
    if system == "Darwin" and machine == "arm64":
        return "macos-arm64"
    if system == "Linux" and machine == "x86_64":
        _validate_github_runner()
        release = _read_os_release()
        if release.get("ID") != "ubuntu" or release.get("VERSION_ID") != "24.04":
            _fail("GitHub Actions browser installation requires Ubuntu 24.04 exactly")
        return "ubuntu-24.04-x86_64"
    _fail(f"Playwright browser installation is unsupported on {system}/{machine}")


def load_lock() -> tuple[BrowserArtifact, ...]:
    """Strictly select the trust-anchored artifacts for the current platform."""
    raw = _read_repository_file(
        ("apps", "web", "playwright-browser-lock.json"),
        LOCK_MAX_BYTES,
    )
    try:
        decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object)
    except (UnicodeDecodeError, json.JSONDecodeError, _DuplicateJsonKeyError) as exc:
        _fail("Playwright browser lock cannot be parsed", cause=exc)
    payload = _require_exact_fields(
        decoded,
        {"schema_version", "package", "install_command", "artifacts"},
        "Playwright browser lock",
    )
    package = _require_exact_fields(payload["package"], {"name", "version", "integrity"}, "package")
    if (
        payload["schema_version"] != LOCK_SCHEMA
        or payload["install_command"] != INSTALL_COMMAND
        or package["name"] != PACKAGE_NAME
        or package["version"] != PACKAGE_VERSION
        or package["integrity"] != PACKAGE_INTEGRITY
    ):
        _fail("Playwright browser lock identity is invalid")
    artifacts_raw = payload["artifacts"]
    if not isinstance(artifacts_raw, list):
        _fail("Playwright browser artifact list is invalid")
    artifacts = tuple(_artifact_from_payload(value) for value in artifacts_raw)
    identities = {(item.name, item.platform) for item in artifacts}
    if len(artifacts) != LOCK_ARTIFACT_COUNT or len(identities) != LOCK_ARTIFACT_COUNT:
        _fail("Playwright browser lock must contain four unique artifacts")
    if artifacts != tuple(sorted(artifacts, key=lambda item: (item.name, item.platform))):
        _fail("Playwright browser artifacts are not in canonical order")
    current_platform = supported_platform()
    selected = tuple(item for item in artifacts if item.platform == current_platform)
    if {item.name for item in selected} != SUPPORTED_ARTIFACTS:
        _fail("Playwright browser lock lacks the current platform artifacts")
    return selected


@contextmanager
def _download_deadline(seconds: float) -> Iterator[None]:
    previous_handler = signal.getsignal(signal.SIGALRM)

    def expire(_signum: int, _frame: FrameType | None) -> None:
        raise TimeoutError

    signal.signal(signal.SIGALRM, expire)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, *previous_timer)
        signal.signal(signal.SIGALRM, previous_handler)


def _validate_download_response(artifact: BrowserArtifact, response: object) -> None:
    final_url = urlsplit(response.geturl())  # type: ignore[attr-defined]
    if (
        final_url.scheme != "https"
        or final_url.hostname not in ALLOWED_DOWNLOAD_HOSTS
        or final_url.username is not None
        or final_url.password is not None
    ):
        _fail("browser download redirected outside the reviewed HTTPS hosts")
    status_code = getattr(response, "status", None)
    if status_code != HTTP_OK:
        _fail("browser download did not return HTTP 200")
    headers = response.headers  # type: ignore[attr-defined]
    encoding = headers.get("Content-Encoding")
    if encoding not in {None, "identity"}:
        _fail("browser download used an unsupported content encoding")
    content_length = headers.get("Content-Length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError as exc:
            _fail("browser download Content-Length is invalid", cause=exc)
        if declared_length != artifact.bytes:
            _fail("browser download Content-Length does not match the lock")


def _write_download(artifact: BrowserArtifact, response: object, descriptor: int) -> None:
    total = 0
    digest = hashlib.sha256()
    while chunk := response.read(STREAM_BYTES):  # type: ignore[attr-defined]
        total += len(chunk)
        if total > artifact.bytes:
            _fail("browser download exceeded its exact byte boundary")
        digest.update(chunk)
        view = memoryview(chunk)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
    if total != artifact.bytes or digest.hexdigest() != artifact.sha256:
        _fail("browser download bytes do not match the trust-anchored lock")
    os.fsync(descriptor)


def _download_to_descriptor(artifact: BrowserArtifact, descriptor: int) -> None:
    request = Request(  # noqa: S310 - exact trust-map URL; redirects are revalidated.
        artifact.url,
        headers={"Accept-Encoding": "identity", "User-Agent": "aqx-tier0-browser-installer/1"},
    )
    with _download_deadline(DOWNLOAD_TIMEOUT_SECONDS):
        try:
            with urlopen(  # noqa: S310 - exact HTTPS trust-map URL and bounded redirects.
                request,
                timeout=SOCKET_TIMEOUT_SECONDS,
            ) as response:
                _validate_download_response(artifact, response)
                _write_download(artifact, response, descriptor)
        except (OSError, ValueError, TimeoutError) as exc:
            _fail("browser archive download failed", cause=exc)


def _hash_open_file(descriptor: int) -> tuple[str, int]:
    clone = os.dup(descriptor)
    digest = hashlib.sha256()
    total = 0
    try:
        os.lseek(clone, 0, os.SEEK_SET)
        while chunk := os.read(clone, STREAM_BYTES):
            digest.update(chunk)
            total += len(chunk)
    finally:
        os.close(clone)
    return digest.hexdigest(), total


def _validate_open_archive(artifact: BrowserArtifact, descriptor: int) -> None:
    before = os.fstat(descriptor)
    digest, byte_count = _hash_open_file(descriptor)
    after = os.fstat(descriptor)
    identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.getuid()
        or before.st_nlink != 1
        or stat.S_IMODE(before.st_mode) != PRIVATE_FILE_MODE
        or identity_before != identity_after
        or byte_count != artifact.bytes
        or digest != artifact.sha256
    ):
        _fail("browser archive does not match the trust-anchored bytes")


def _verify_with_auditor(artifact: BrowserArtifact, archive_path: Path) -> None:
    command = (
        sys.executable,
        str(DEPENDENCY_AUDITOR),
        "--verify-browser-artifact",
        str(archive_path),
        "--browser-name",
        artifact.name,
        "--browser-platform",
        artifact.platform,
    )
    try:
        completed = subprocess.run(  # noqa: S603 - fixed local auditor and strict arguments.
            command,
            cwd=REPOSITORY_ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=AUDITOR_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _fail("browser archive admission verifier could not run", cause=exc)
    if completed.returncode != 0:
        detail = (completed.stderr.strip() or completed.stdout.strip())[:300]
        _fail(f"browser archive admission verification failed: {detail}")


def _create_exclusive_file(parent: int, name: str) -> int:
    _validate_component(name)
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(name, flags, PRIVATE_FILE_MODE, dir_fd=parent)
    os.fchmod(descriptor, PRIVATE_FILE_MODE)
    return descriptor


def _open_cached_archive(parent: int, name: str) -> int:
    _validate_component(name)
    return os.open(name, _regular_read_flags(), dir_fd=parent)


def _promote_archive(parent: int, temporary: str, destination: str) -> None:
    try:
        os.link(
            temporary,
            destination,
            src_dir_fd=parent,
            dst_dir_fd=parent,
            follow_symlinks=False,
        )
    except FileExistsError:
        return
    os.unlink(temporary, dir_fd=parent)
    os.fsync(parent)


def ensure_archive(artifact: BrowserArtifact) -> None:
    """Download and promote one archive without following mutable parent paths."""
    components = (".dev", "cache", "playwright-archives")
    with _directory_chain(components, create=True, private=True) as cache:
        try:
            descriptor = _open_cached_archive(cache, artifact.archive_name)
        except FileNotFoundError:
            descriptor = -1
        except OSError as exc:
            _fail("cached browser archive cannot be opened safely", cause=exc)
        if descriptor >= 0:
            try:
                _validate_open_archive(artifact, descriptor)
            finally:
                os.close(descriptor)
            _verify_with_auditor(artifact, artifact.archive_path)
            return

        temporary = f"tmp-{artifact.name}-{uuid.uuid4().hex}.part"
        descriptor = _create_exclusive_file(cache, temporary)
        try:
            _download_to_descriptor(artifact, descriptor)
            _validate_open_archive(artifact, descriptor)
        finally:
            os.close(descriptor)
        try:
            temporary_path = ARCHIVE_CACHE / temporary
            _verify_with_auditor(artifact, temporary_path)
            _promote_archive(cache, temporary, artifact.archive_name)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(temporary, dir_fd=cache)
        final_descriptor = _open_cached_archive(cache, artifact.archive_name)
        try:
            _validate_open_archive(artifact, final_descriptor)
        finally:
            os.close(final_descriptor)
        _verify_with_auditor(artifact, artifact.archive_path)


def _safe_member_path(filename: str) -> PurePosixPath:
    path = PurePosixPath(filename)
    normalized = unicodedata.normalize("NFC", filename)
    if (
        not filename
        or filename != normalized
        or len(filename) > MAX_PATH_CHARS
        or "\\" in filename
        or "\x00" in filename
        or path.is_absolute()
        or len(path.parts) > MAX_PATH_COMPONENTS
        or any(part in {"", ".", ".."} or part.startswith(".") for part in path.parts)
    ):
        _fail("browser archive contains an unsafe path")
    return path


def _member_path(info: ZipInfo) -> PurePosixPath:
    filename = (
        info.filename[:-1] if info.is_dir() and info.filename.endswith("/") else info.filename
    )
    return _safe_member_path(filename)


def _member_kind(info: ZipInfo) -> str:
    file_type = stat.S_IFMT(info.external_attr >> 16)
    if info.is_dir() or file_type == stat.S_IFDIR:
        return "directory"
    if file_type == stat.S_IFLNK:
        return "symlink"
    if file_type in {0, stat.S_IFREG}:
        return "file"
    _fail("browser archive contains a special filesystem entry")


def _validate_member_size(info: ZipInfo, running_total: int) -> int:
    if not 0 <= info.file_size <= MAX_MEMBER_BYTES:
        _fail("browser archive member exceeds its size boundary")
    total = running_total + info.file_size
    if total > MAX_UNCOMPRESSED_BYTES:
        _fail("browser archive expands beyond its total size boundary")
    if info.file_size and (
        info.compress_size <= 0 or info.file_size / info.compress_size > MAX_COMPRESSION_RATIO
    ):
        _fail("browser archive compression ratio exceeds the limit")
    return total


def _validate_symlink(source: zipfile.ZipFile, info: ZipInfo) -> None:
    target = source.read(info)
    if len(target) > MAX_PATH_CHARS:
        _fail("browser archive symlink target is too long")
    try:
        target_text = target.decode("utf-8")
    except UnicodeDecodeError as exc:
        _fail("browser archive symlink target is not UTF-8", cause=exc)
    target_path = PurePosixPath(target_text)
    if (
        not target_text
        or "\\" in target_text
        or target_path.is_absolute()
        or any(part in {"", ".", ".."} for part in target_path.parts)
    ):
        _fail("browser archive symlink target escapes its directory")


def _validate_archive_members(source: zipfile.ZipFile) -> tuple[ZipInfo, ...]:
    members = tuple(source.infolist())
    if not 0 < len(members) <= MAX_ARCHIVE_ENTRIES:
        _fail("browser archive entry count is outside the limit")
    seen: set[str] = set()
    symlinks: set[PurePosixPath] = set()
    total = 0
    for info in members:
        path = _member_path(info)
        canonical = path.as_posix().casefold()
        if canonical in seen or info.flag_bits & 0x1:
            _fail("browser archive contains a duplicate or encrypted entry")
        seen.add(canonical)
        total = _validate_member_size(info, total)
        if _member_kind(info) == "symlink":
            _validate_symlink(source, info)
            symlinks.add(path)
    for info in members:
        path = _member_path(info)
        ancestors = (PurePosixPath(*path.parts[:index]) for index in range(1, len(path.parts)))
        if any(ancestor in symlinks for ancestor in ancestors):
            _fail("browser archive entry traverses an archive symlink")
    return members


@contextmanager
def _open_zip(descriptor: int) -> Iterator[zipfile.ZipFile]:
    clone = os.dup(descriptor)
    os.lseek(clone, 0, os.SEEK_SET)
    with os.fdopen(clone, "rb") as source_file, zipfile.ZipFile(source_file) as source:
        yield source


def validated_members(descriptor: int) -> tuple[ZipInfo, ...]:
    """Validate all archive paths, types, expansion limits, and link targets."""
    try:
        with _open_zip(descriptor) as source:
            return _validate_archive_members(source)
    except (OSError, zipfile.BadZipFile) as exc:
        _fail("browser archive is not a readable ZIP", cause=exc)


def _create_snapshot(artifact: BrowserArtifact, source: int, scratch: int) -> int:
    name = f"snapshot-{artifact.name}-{uuid.uuid4().hex}"
    snapshot = _create_exclusive_file(scratch, name)
    os.unlink(name, dir_fd=scratch)
    before = os.fstat(source)
    try:
        os.lseek(source, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(source, STREAM_BYTES):
            total += len(chunk)
            if total > artifact.bytes:
                _fail("browser archive changed while it was snapshotted")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(snapshot, view)
                view = view[written:]
        after = os.fstat(source)
        before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        if (
            before_identity != after_identity
            or total != artifact.bytes
            or digest.hexdigest() != artifact.sha256
        ):
            _fail("browser archive changed or failed its trust-anchor digest")
        os.fsync(snapshot)
        os.lseek(snapshot, 0, os.SEEK_SET)
    except BaseException:
        os.close(snapshot)
        raise
    return snapshot


def _open_child_directory(parent: int, component: str, *, create: bool) -> int:
    _validate_component(component)
    if create:
        with suppress(FileExistsError):
            os.mkdir(component, PRIVATE_DIRECTORY_MODE, dir_fd=parent)
    child = os.open(component, _directory_flags(), dir_fd=parent)
    _validate_directory(os.fstat(child), private=True)
    return child


def _open_descendant(root: int, parts: tuple[str, ...], *, create: bool) -> int:
    current = os.dup(root)
    try:
        for component in parts:
            child = _open_child_directory(current, component, create=create)
            os.close(current)
            current = child
    except BaseException:
        os.close(current)
        raise
    return current


@contextmanager
def _parent_for(root: int, path: PurePosixPath, *, create: bool) -> Iterator[tuple[int, str]]:
    parent = _open_descendant(root, tuple(path.parts[:-1]), create=create)
    try:
        yield parent, path.name
    finally:
        os.close(parent)


def _destination_mode(info: ZipInfo) -> int:
    source_mode = stat.S_IMODE(info.external_attr >> 16)
    return EXECUTABLE_FILE_MODE if source_mode & 0o111 else PRIVATE_FILE_MODE


def _write_member(source: zipfile.ZipFile, info: ZipInfo, parent: int, leaf: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(leaf, flags, _destination_mode(info), dir_fd=parent)
    os.fchmod(descriptor, _destination_mode(info))
    total = 0
    try:
        with source.open(info) as input_file:
            while chunk := input_file.read(STREAM_BYTES):
                total += len(chunk)
                if total > info.file_size:
                    _fail("browser archive member exceeded its declared size")
                view = memoryview(chunk)
                while view:
                    written = os.write(descriptor, view)
                    view = view[written:]
        if total != info.file_size:
            _fail("browser archive member ended before its declared size")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_private_file(parent: int, leaf: str, payload: bytes) -> None:
    descriptor = _create_exclusive_file(parent, leaf)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _marker_payload(artifact: BrowserArtifact) -> bytes:
    payload = {
        "name": artifact.name,
        "platform": artifact.platform,
        "revision": artifact.revision,
        "schema_version": LOCK_SCHEMA,
        "sha256": artifact.sha256,
    }
    return (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode()


def _extract_to_staging(
    artifact: BrowserArtifact,
    snapshot: int,
    scratch: int,
    staging_name: str,
) -> None:
    members = validated_members(snapshot)
    os.mkdir(staging_name, PRIVATE_DIRECTORY_MODE, dir_fd=scratch)
    staging = _open_child_directory(scratch, staging_name, create=False)
    try:
        with _open_zip(snapshot) as source:
            symlinks: list[tuple[ZipInfo, PurePosixPath]] = []
            for info in members:
                relative = _member_path(info)
                kind = _member_kind(info)
                if kind == "symlink":
                    symlinks.append((info, relative))
                    continue
                if kind == "directory":
                    directory = _open_descendant(staging, tuple(relative.parts), create=True)
                    os.close(directory)
                    continue
                with _parent_for(staging, relative, create=True) as (parent, leaf):
                    _write_member(source, info, parent, leaf)
            for info, relative in symlinks:
                with _parent_for(staging, relative, create=True) as (parent, leaf):
                    os.symlink(source.read(info).decode("utf-8"), leaf, dir_fd=parent)
        _write_private_file(staging, MARKER_NAME, _marker_payload(artifact))
        _write_private_file(staging, PLAYWRIGHT_MARKER_NAME, b"")
        os.fsync(staging)
    finally:
        os.close(staging)


def _remove_tree(parent: int, leaf: str) -> None:
    try:
        directory = _open_child_directory(parent, leaf, create=False)
    except (FileNotFoundError, NotADirectoryError):
        with suppress(FileNotFoundError):
            os.unlink(leaf, dir_fd=parent)
        return
    try:
        for child in os.listdir(directory):  # noqa: PTH208 - descriptor-relative traversal.
            metadata = os.stat(child, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISDIR(metadata.st_mode):
                _remove_tree(directory, child)
            else:
                os.unlink(child, dir_fd=directory)
    finally:
        os.close(directory)
    os.rmdir(leaf, dir_fd=parent)


def _expected_tree_paths(members: tuple[ZipInfo, ...]) -> set[str]:
    expected = {MARKER_NAME, PLAYWRIGHT_MARKER_NAME}
    for info in members:
        parts = _member_path(info).parts
        expected.update(
            PurePosixPath(*parts[:index]).as_posix() for index in range(1, len(parts) + 1)
        )
    return expected


def _collect_tree_paths(root: int, prefix: PurePosixPath | None = None) -> set[str]:
    if prefix is None:
        prefix = PurePosixPath()
    result: set[str] = set()
    for child in os.listdir(root):
        relative = prefix / child
        result.add(relative.as_posix())
        if len(result) > MAX_TREE_ENTRIES:
            _fail("installed browser tree exceeds its entry boundary")
        metadata = os.stat(child, dir_fd=root, follow_symlinks=False)
        if stat.S_ISDIR(metadata.st_mode):
            descriptor = _open_child_directory(root, child, create=False)
            try:
                nested = _collect_tree_paths(descriptor, relative)
            finally:
                os.close(descriptor)
            result.update(nested)
            if len(result) > MAX_TREE_ENTRIES:
                _fail("installed browser tree exceeds its entry boundary")
    return result


def _streams_match(installed: int, source: IO[bytes]) -> bool:
    installed_hash = hashlib.sha256()
    source_hash = hashlib.sha256()
    os.lseek(installed, 0, os.SEEK_SET)
    while chunk := os.read(installed, STREAM_BYTES):
        installed_hash.update(chunk)
    while chunk := source.read(STREAM_BYTES):
        source_hash.update(chunk)
    return installed_hash.digest() == source_hash.digest()


def _regular_member_matches(
    root: int,
    relative: PurePosixPath,
    source: zipfile.ZipFile,
    info: ZipInfo,
) -> bool:
    with _parent_for(root, relative, create=False) as (parent, leaf):
        descriptor = os.open(leaf, _regular_read_flags(), dir_fd=parent)
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) != _destination_mode(info)
                or metadata.st_size != info.file_size
            ):
                return False
            with source.open(info) as original:
                return _streams_match(descriptor, original)
        finally:
            os.close(descriptor)


def _member_matches(root: int, source: zipfile.ZipFile, info: ZipInfo) -> bool:
    relative = _member_path(info)
    kind = _member_kind(info)
    if kind == "directory":
        try:
            descriptor = _open_descendant(root, tuple(relative.parts), create=False)
        except (OSError, BrowserInstallError):
            return False
        os.close(descriptor)
        return True
    if kind == "symlink":
        try:
            with _parent_for(root, relative, create=False) as (parent, leaf):
                return os.readlink(leaf, dir_fd=parent) == source.read(info).decode("utf-8")
        except (OSError, UnicodeDecodeError, BrowserInstallError):
            return False
    try:
        return _regular_member_matches(root, relative, source, info)
    except (OSError, BrowserInstallError):
        return False


def _marker_matches(root: int, artifact: BrowserArtifact) -> bool:
    marker = -1
    complete = -1
    try:
        marker = os.open(MARKER_NAME, _regular_read_flags(), dir_fd=root)
        complete = os.open(PLAYWRIGHT_MARKER_NAME, _regular_read_flags(), dir_fd=root)
    except OSError:
        return False
    try:
        return (
            _read_bounded_descriptor(marker, LOCK_MAX_BYTES) == _marker_payload(artifact)
            and _read_bounded_descriptor(complete, 0) == b""
        )
    except BrowserInstallError:
        return False
    finally:
        if marker >= 0:
            os.close(marker)
        if complete >= 0:
            os.close(complete)


def _runtime_marker_is_admissible(root: int, name: str) -> bool:
    """Accept one small owner-only Playwright marker written after installation."""
    if name not in RUNTIME_MARKER_NAMES:
        return False
    try:
        descriptor = os.open(name, _regular_read_flags(), dir_fd=root)
    except OSError:
        return False
    try:
        metadata = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    return (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_uid == os.getuid()
        and metadata.st_size <= RUNTIME_MARKER_MAX_BYTES
    )


def _installed_tree_matches(
    artifact: BrowserArtifact,
    snapshot: int,
    browser_cache: int,
) -> bool:
    try:
        root = _open_child_directory(browser_cache, artifact.installation_name, create=False)
    except (OSError, BrowserInstallError):
        return False
    try:
        members = validated_members(snapshot)
        if not _marker_matches(root, artifact):
            return False
        with _open_zip(snapshot) as source:
            if not all(_member_matches(root, source, info) for info in members):
                return False
        actual = _collect_tree_paths(root)
        unexpected = actual - _expected_tree_paths(members)
        if not all(_runtime_marker_is_admissible(root, name) for name in unexpected):
            return False
        return actual - unexpected == _expected_tree_paths(members)
    except (OSError, UnicodeDecodeError, zipfile.BadZipFile, BrowserInstallError):
        return False
    finally:
        os.close(root)


def install_artifact(artifact: BrowserArtifact) -> None:
    """Install or revalidate one exact cache tree from an unlinked verified snapshot."""
    archive_components = (".dev", "cache", "playwright-archives")
    browser_components = (".dev", "cache", "ms-playwright")
    scratch_components = (".dev", "tmp")
    with (
        _directory_chain(archive_components, private=True) as archive_cache,
        _directory_chain(browser_components, create=True, private=True) as browser_cache,
        _directory_chain(scratch_components, create=True, private=True) as scratch,
    ):
        archive = _open_cached_archive(archive_cache, artifact.archive_name)
        try:
            snapshot = _create_snapshot(artifact, archive, scratch)
        finally:
            os.close(archive)
        try:
            if _installed_tree_matches(artifact, snapshot, browser_cache):
                return
            try:
                existing = _open_child_directory(
                    browser_cache,
                    artifact.installation_name,
                    create=False,
                )
            except (FileNotFoundError, NotADirectoryError):
                existing = -1
            except OSError as exc:
                _fail("installed browser cache leaf cannot be opened safely", cause=exc)
            if existing >= 0:
                os.close(existing)
                _fail(
                    "installed browser cache drifted; remove its exact revision directory and retry"
                )
            staging_name = f"staging-{artifact.name}-{uuid.uuid4().hex}"
            try:
                _extract_to_staging(artifact, snapshot, scratch, staging_name)
                os.rename(
                    staging_name,
                    artifact.installation_name,
                    src_dir_fd=scratch,
                    dst_dir_fd=browser_cache,
                )
                os.fsync(browser_cache)
            finally:
                with suppress(FileNotFoundError):
                    _remove_tree(scratch, staging_name)
            if not _installed_tree_matches(artifact, snapshot, browser_cache):
                _fail("installed browser tree does not match the verified archive")
        finally:
            os.close(snapshot)


def main() -> int:
    """Verify admission, download, snapshot, and install both platform artifacts."""
    os.umask(0o077)
    artifacts = load_lock()
    for artifact in artifacts:
        ensure_archive(artifact)
        install_artifact(artifact)
        sys.stdout.write(
            f"[ok] Playwright {artifact.name} {artifact.revision} "
            f"installed for {artifact.platform}\n"
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrowserInstallError as exc:
        sys.stderr.write(f"browser install error: {exc}\n")
        raise SystemExit(2) from None
