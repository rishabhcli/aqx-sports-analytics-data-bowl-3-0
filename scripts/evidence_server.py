#!/usr/bin/env python3
"""Bounded read-only loopback server for registered evidence artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import stat
import threading
import uuid
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Final, Never, Protocol, cast, override
from urllib.parse import unquote, urlsplit

ALLOWED_HOST: Final = "127.0.0.1"
EVIDENCE_PORT: Final = 4133
MAX_ARTIFACT_BYTES: Final = 10 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES: Final = 64 * 1024 * 1024
MAX_MANIFEST_BYTES: Final = 1024 * 1024
MAX_MANIFEST_ENTRIES: Final = 1_000
MAX_REQUEST_PATH_CHARS: Final = 2_048
MAX_EVIDENCE_PATH_CHARS: Final = 512
MAX_EVIDENCE_PATH_COMPONENTS: Final = 12
MAX_CONCURRENT_REQUESTS: Final = 8
SOCKET_TIMEOUT_SECONDS: Final = 5.0
REQUEST_DEADLINE_SECONDS: Final = 5.0
STREAM_CHUNK_BYTES: Final = 64 * 1024
PRIVATE_DIRECTORY_MODE: Final = 0o700
MANIFEST_NAME: Final = "manifest.json"
MANIFEST_SCHEMA: Final = "evidence-manifest/v1"
SHA256_PATTERN: Final = re.compile(r"^[0-9a-f]{64}$")
MEDIA_TYPE_PATTERN: Final = re.compile(
    r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,127}$"
)
SAFE_FILENAME_PATTERN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
INSTANCE_ID_ENV: Final = "AQX_DEV_INSTANCE_ID"
PORT_ENV: Final = "AQX_PORT"
REPOSITORY_ROOT: Final = Path(__file__).resolve().parents[1]
EXPECTED_EVIDENCE_ROOT: Final = (REPOSITORY_ROOT / "evidence").resolve(strict=False)
EXPECTED_SNAPSHOT_ROOT: Final = REPOSITORY_ROOT / ".dev" / "tmp"

if TYPE_CHECKING:
    from collections.abc import Iterator


class EvidenceManifestError(RuntimeError):
    """A safe, local explanation of why evidence cannot be served."""


class EvidenceNotFoundError(EvidenceManifestError):
    """A requested path is absent or outside the registered artifact surface."""


class DuplicateJsonKeyError(ValueError):
    """A JSON object repeated a key and is therefore semantically ambiguous."""


def _fail(message: str, *, cause: BaseException | None = None) -> Never:
    """Raise the one safe boundary exception type with optional cause preservation."""
    error = EvidenceManifestError(message)
    if cause is None:
        raise error
    raise error from cause


def _fail_not_found(message: str, *, cause: BaseException | None = None) -> Never:
    """Raise a registered-surface absence without conflating infrastructure."""
    error = EvidenceNotFoundError(message)
    if cause is None:
        raise error
    raise error from cause


def _fail_duplicate_json_key(message: str) -> Never:
    """Raise the strict decoder's private duplicate-key signal."""
    error = DuplicateJsonKeyError(message)
    raise error


def reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one JSON object while rejecting duplicate keys at every depth."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail_duplicate_json_key("duplicate JSON key")
        result[key] = value
    return result


class _BinaryWriter(Protocol):
    def write(self, data: bytes, /) -> int:
        """Write one complete binary chunk."""


@dataclass(frozen=True)
class ManifestEntry:
    """One immutable artifact admitted by the generated evidence manifest."""

    path: str
    sha256: str
    bytes: int
    media_type: str


@dataclass(frozen=True)
class ValidatedManifest:
    """A manifest whose referenced bytes matched the declared digests."""

    producer_command: str
    seed: str
    artifacts: tuple[ManifestEntry, ...]


@dataclass(frozen=True)
class _DescriptorSnapshot:
    """Identity and mutation-sensitive metadata for one opened artifact."""

    device: int
    inode: int
    mode: int
    bytes: int
    modified_ns: int
    changed_ns: int


@dataclass(frozen=True)
class RegisteredArtifact:
    """An unlinked, digest-verified snapshot held open across response streaming."""

    entry: ManifestEntry
    _descriptor: int
    _snapshot: _DescriptorSnapshot

    def stream_to(self, destination: _BinaryWriter) -> None:
        """Stream verified bytes in bounded chunks from the already-open descriptor."""
        if _snapshot_descriptor(self._descriptor) != self._snapshot:
            _fail("registered artifact changed before streaming")
        _seek_start(self._descriptor)
        digest = hashlib.sha256()
        remaining = self.entry.bytes
        while remaining:
            try:
                chunk = os.read(self._descriptor, min(STREAM_CHUNK_BYTES, remaining))
            except OSError as exc:
                _fail("registered artifact cannot be read safely", cause=exc)
            if not chunk:
                _fail("registered artifact changed during streaming")
            try:
                written = destination.write(chunk)
            except OSError as exc:
                _fail("registered artifact response could not be streamed", cause=exc)
            if written != len(chunk):
                _fail("registered artifact response could not be streamed")
            digest.update(chunk)
            remaining -= len(chunk)
        try:
            trailing = os.read(self._descriptor, 1)
        except OSError as exc:
            _fail("registered artifact cannot be read safely", cause=exc)
        if (
            trailing
            or digest.hexdigest() != self.entry.sha256
            or _snapshot_descriptor(self._descriptor) != self._snapshot
        ):
            _fail("registered artifact changed during streaming")


class EvidenceServer(ThreadingHTTPServer):
    """Bounded HTTP server carrying the one approved evidence root."""

    daemon_threads = True
    request_queue_size = 16
    evidence_root: Path
    instance_id: str
    request_slots: threading.BoundedSemaphore

    @override
    def process_request(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        """Bound request concurrency before allocating a handler thread."""
        if not self.request_slots.acquire(blocking=False):
            request_socket = request[1] if isinstance(request, tuple) else request
            request_socket.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.request_slots.release()
            raise

    @override
    def process_request_thread(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.request_slots.release()


def _safe_relative_path(raw_path: str) -> PurePosixPath:
    decoded = unquote(raw_path)
    relative = PurePosixPath(decoded)
    if (
        not decoded
        or len(decoded) > MAX_EVIDENCE_PATH_CHARS
        or "\\" in decoded
        or relative.is_absolute()
        or len(relative.parts) > MAX_EVIDENCE_PATH_COMPONENTS
        or any(part in {"", ".", ".."} for part in relative.parts)
        or any(part.startswith(".") for part in relative.parts)
    ):
        _fail("artifact path is not a safe relative path")
    return relative


def _open_root(root: Path) -> int:
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        _fail("evidence root is unavailable", cause=exc)
    if resolved != EXPECTED_EVIDENCE_ROOT or root.is_symlink():
        _fail("evidence root is not the repository evidence directory")
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        return os.open(resolved, flags)
    except OSError as exc:
        _fail("evidence root cannot be opened safely", cause=exc)


def _open_relative_regular(root_fd: int, relative: PurePosixPath) -> int:
    """Open beneath root using descriptor-relative no-follow traversal."""
    directory_fd = os.dup(root_fd)
    try:
        for part in relative.parts[:-1]:
            flags = os.O_RDONLY | os.O_CLOEXEC
            if hasattr(os, "O_DIRECTORY"):
                flags |= os.O_DIRECTORY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            next_fd = os.open(part, flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        file_flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            file_flags |= os.O_NOFOLLOW
        file_fd = os.open(relative.parts[-1], file_flags, dir_fd=directory_fd)
    except OSError as exc:
        _fail("registered artifact cannot be opened safely", cause=exc)
    finally:
        os.close(directory_fd)
    file_stat = os.fstat(file_fd)
    if not stat.S_ISREG(file_stat.st_mode):
        os.close(file_fd)
        _fail("registered artifact is not a regular file")
    return file_fd


def _open_snapshot_root() -> int:
    """Open the private repository scratch directory without following its leaf."""
    root = EXPECTED_SNAPSHOT_ROOT
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        _fail("evidence snapshot directory is unavailable", cause=exc)
    if resolved != root or root.is_symlink():
        _fail("evidence snapshot directory is unsafe")
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        root_fd = os.open(root, flags)
    except OSError as exc:
        _fail("evidence snapshot directory cannot be opened safely", cause=exc)
    root_stat = os.fstat(root_fd)
    root_mode = stat.S_IMODE(root_stat.st_mode)
    if (
        not stat.S_ISDIR(root_stat.st_mode)
        or root_stat.st_uid != os.getuid()
        or root_mode & 0o077
        or root_mode & PRIVATE_DIRECTORY_MODE != PRIVATE_DIRECTORY_MODE
    ):
        os.close(root_fd)
        _fail("evidence snapshot directory is unsafe")
    return root_fd


def validate_snapshot_support() -> None:
    """Prove private scratch create, unlink, and fsync used by GET and HEAD."""
    snapshot_fd = _create_unlinked_snapshot()
    try:
        try:
            os.fsync(snapshot_fd)
        except OSError as exc:
            _fail("evidence snapshot cannot be finalized safely", cause=exc)
    finally:
        os.close(snapshot_fd)


def _create_unlinked_snapshot() -> int:
    """Create a private O_EXCL snapshot and unlink its name before use."""
    root_fd = _open_snapshot_root()
    name = f".evidence-snapshot.{uuid.uuid4().hex}.tmp"
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            snapshot_fd = os.open(name, flags, 0o600, dir_fd=root_fd)
        except OSError as exc:
            _fail("evidence snapshot cannot be created safely", cause=exc)
        try:
            os.unlink(name, dir_fd=root_fd)
        except OSError as exc:
            os.close(snapshot_fd)
            with suppress(OSError):
                os.unlink(name, dir_fd=root_fd)
            _fail("evidence snapshot cannot be unlinked safely", cause=exc)
    finally:
        os.close(root_fd)
    return snapshot_fd


def _read_bounded(file_fd: int, byte_limit: int) -> bytes:
    file_stat = os.fstat(file_fd)
    if file_stat.st_size < 0 or file_stat.st_size > byte_limit:
        _fail("registered artifact exceeds its size boundary")
    chunks: list[bytes] = []
    remaining = byte_limit + 1
    while remaining > 0:
        chunk = os.read(file_fd, min(64 * 1024, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    payload = b"".join(chunks)
    if len(payload) > byte_limit:
        _fail("registered artifact exceeds its size boundary")
    return payload


def _snapshot_descriptor(file_fd: int) -> _DescriptorSnapshot:
    try:
        file_stat = os.fstat(file_fd)
    except OSError as exc:
        _fail("registered artifact cannot be inspected safely", cause=exc)
    return _DescriptorSnapshot(
        device=file_stat.st_dev,
        inode=file_stat.st_ino,
        mode=file_stat.st_mode,
        bytes=file_stat.st_size,
        modified_ns=file_stat.st_mtime_ns,
        changed_ns=file_stat.st_ctime_ns,
    )


def _seek_start(file_fd: int) -> None:
    try:
        os.lseek(file_fd, 0, os.SEEK_SET)
    except OSError as exc:
        _fail("registered artifact cannot be read safely", cause=exc)


def _digest_descriptor(file_fd: int) -> tuple[int, str]:
    """Hash a regular file with constant memory and an enforced byte ceiling."""
    _seek_start(file_fd)
    digest = hashlib.sha256()
    byte_count = 0
    while True:
        remaining = MAX_ARTIFACT_BYTES - byte_count
        try:
            chunk = os.read(file_fd, min(STREAM_CHUNK_BYTES, remaining + 1))
        except OSError as exc:
            _fail("registered artifact cannot be read safely", cause=exc)
        if not chunk:
            break
        byte_count += len(chunk)
        if byte_count > MAX_ARTIFACT_BYTES:
            _fail("registered artifact exceeds its size boundary")
        digest.update(chunk)
    return byte_count, digest.hexdigest()


def _validate_entry_descriptor(file_fd: int, entry: ManifestEntry) -> _DescriptorSnapshot:
    """Validate size and digest on one stable no-follow descriptor, then rewind it."""
    before = _snapshot_descriptor(file_fd)
    if before.bytes != entry.bytes or not stat.S_ISREG(before.mode):
        _fail("registered artifact does not match its manifest digest")
    byte_count, digest = _digest_descriptor(file_fd)
    after = _snapshot_descriptor(file_fd)
    if before != after or byte_count != entry.bytes or digest != entry.sha256:
        _fail("registered artifact does not match its manifest digest")
    _seek_start(file_fd)
    return after


def _write_all(file_fd: int, payload: bytes) -> None:
    remaining = memoryview(payload)
    while remaining:
        try:
            written = os.write(file_fd, remaining)
        except OSError as exc:
            _fail("evidence snapshot cannot be written safely", cause=exc)
        if written <= 0:
            _fail("evidence snapshot cannot be written safely")
        remaining = remaining[written:]


def _copy_entry_to_snapshot(
    file_fd: int, snapshot_fd: int, entry: ManifestEntry
) -> _DescriptorSnapshot:
    """Copy, hash, and verify one stable source descriptor into a snapshot."""
    before = _snapshot_descriptor(file_fd)
    if before.bytes != entry.bytes or not stat.S_ISREG(before.mode):
        _fail("registered artifact does not match its manifest digest")
    _seek_start(file_fd)
    digest = hashlib.sha256()
    byte_count = 0
    while True:
        remaining = MAX_ARTIFACT_BYTES - byte_count
        try:
            chunk = os.read(file_fd, min(STREAM_CHUNK_BYTES, remaining + 1))
        except OSError as exc:
            _fail("registered artifact cannot be read safely", cause=exc)
        if not chunk:
            break
        byte_count += len(chunk)
        if byte_count > MAX_ARTIFACT_BYTES:
            _fail("registered artifact exceeds its size boundary")
        digest.update(chunk)
        _write_all(snapshot_fd, chunk)
    after = _snapshot_descriptor(file_fd)
    if before != after or byte_count != entry.bytes or digest.hexdigest() != entry.sha256:
        _fail("registered artifact does not match its manifest digest")
    try:
        os.fsync(snapshot_fd)
    except OSError as exc:
        _fail("evidence snapshot cannot be finalized safely", cause=exc)
    return _validate_entry_descriptor(snapshot_fd, entry)


def _snapshot_entry_descriptor(
    file_fd: int, entry: ManifestEntry
) -> tuple[int, _DescriptorSnapshot]:
    """Copy and hash one stable source fd into a private immutable response snapshot."""
    snapshot_fd = _create_unlinked_snapshot()
    try:
        snapshot = _copy_entry_to_snapshot(file_fd, snapshot_fd, entry)
    except BaseException:
        os.close(snapshot_fd)
        raise
    else:
        return snapshot_fd, snapshot


def _validate_total_artifact_bytes(entries: list[ManifestEntry]) -> None:
    if sum(entry.bytes for entry in entries) > MAX_TOTAL_ARTIFACT_BYTES:
        _fail("evidence manifest exceeds the total artifact-byte limit")


def _decode_manifest_json(payload: bytes) -> object:
    """Decode one unambiguous bounded manifest document."""
    try:
        return json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=reject_duplicate_json_keys,
        )
    except DuplicateJsonKeyError as exc:
        _fail("evidence manifest contains duplicate JSON keys", cause=exc)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        _fail("evidence manifest is not valid UTF-8 JSON", cause=exc)


def _parse_manifest_entry(item: object, seen: set[str]) -> ManifestEntry:
    """Validate and canonicalize one manifest entry."""
    if not isinstance(item, dict):
        _fail("evidence manifest entry must be an object")
    if set(item) != {"path", "sha256", "bytes", "media_type"}:
        _fail("evidence manifest entry fields do not match the schema")
    path_value = item.get("path")
    digest = item.get("sha256")
    byte_count = item.get("bytes")
    media_type = item.get("media_type")
    if (
        not isinstance(path_value, str)
        or not isinstance(digest, str)
        or SHA256_PATTERN.fullmatch(digest) is None
        or type(byte_count) is not int
        or not 0 <= byte_count <= MAX_ARTIFACT_BYTES
        or not isinstance(media_type, str)
        or MEDIA_TYPE_PATTERN.fullmatch(media_type) is None
    ):
        _fail("evidence manifest entry fields are invalid")
    relative = _safe_relative_path(path_value)
    canonical = relative.as_posix()
    if canonical != path_value:
        _fail("evidence manifest entry path is not canonical")
    if (
        canonical == MANIFEST_NAME
        or canonical in seen
        or SAFE_FILENAME_PATTERN.fullmatch(relative.name) is None
    ):
        _fail("evidence manifest contains a duplicate or self entry")
    seen.add(canonical)
    return ManifestEntry(
        path=canonical,
        sha256=digest,
        bytes=byte_count,
        media_type=media_type,
    )


def _parse_manifest_payload(payload: bytes) -> ValidatedManifest:
    raw = _decode_manifest_json(payload)
    if not isinstance(raw, dict):
        _fail("evidence manifest must be an object")
    if set(raw) != {"schema_version", "producer_command", "seed", "artifacts"}:
        _fail("evidence manifest fields do not match the schema")
    if raw.get("schema_version") != MANIFEST_SCHEMA:
        _fail("evidence manifest schema is unsupported")
    producer_command = raw.get("producer_command")
    seed = raw.get("seed")
    artifacts_raw = raw.get("artifacts")
    if not isinstance(producer_command, str) or not producer_command:
        _fail("evidence manifest has no producer command")
    if not isinstance(seed, str) or not seed:
        _fail("evidence manifest has no seed declaration")
    if not isinstance(artifacts_raw, list) or len(artifacts_raw) > MAX_MANIFEST_ENTRIES:
        _fail("evidence manifest artifact list is invalid")

    seen: set[str] = set()
    entries = [_parse_manifest_entry(item, seen) for item in artifacts_raw]
    _validate_total_artifact_bytes(entries)
    return ValidatedManifest(
        producer_command=producer_command,
        seed=seed,
        artifacts=tuple(entries),
    )


def _read_manifest(root_fd: int) -> ValidatedManifest:
    """Read only the bounded JSON manifest from an already-approved root."""
    manifest_fd = _open_relative_regular(root_fd, PurePosixPath(MANIFEST_NAME))
    try:
        return _parse_manifest_payload(_read_bounded(manifest_fd, MAX_MANIFEST_BYTES))
    finally:
        os.close(manifest_fd)


def _validate_entry(root_fd: int, entry: ManifestEntry) -> None:
    """Digest one entry from exactly one no-follow artifact descriptor."""
    file_fd = _open_relative_regular(root_fd, _safe_relative_path(entry.path))
    try:
        _validate_entry_descriptor(file_fd, entry)
    finally:
        os.close(file_fd)


def validate_manifest(root: Path) -> ValidatedManifest:
    """Digest every entry in constant memory without following symlinks."""
    root_fd = _open_root(root)
    try:
        manifest = _read_manifest(root_fd)
        for entry in manifest.artifacts:
            _validate_entry(root_fd, entry)
        return manifest
    finally:
        os.close(root_fd)


@contextmanager
def open_registered_artifact(root: Path, requested_path: str) -> Iterator[RegisteredArtifact]:
    """Snapshot one admitted source descriptor and hold the snapshot for streaming."""
    try:
        relative = _safe_relative_path(requested_path).as_posix()
    except EvidenceManifestError as exc:
        _fail_not_found(str(exc), cause=exc)
    root_fd = _open_root(root)
    source_fd: int | None = None
    snapshot_fd: int | None = None
    try:
        manifest = _read_manifest(root_fd)
        entry = next(
            (candidate for candidate in manifest.artifacts if candidate.path == relative), None
        )
        if entry is None:
            _fail_not_found("artifact is not registered")
        source_fd = _open_relative_regular(root_fd, _safe_relative_path(entry.path))
        snapshot_fd, snapshot = _snapshot_entry_descriptor(source_fd, entry)
        os.close(source_fd)
        source_fd = None
        yield RegisteredArtifact(entry=entry, _descriptor=snapshot_fd, _snapshot=snapshot)
    finally:
        if source_fd is not None:
            os.close(source_fd)
        if snapshot_fd is not None:
            os.close(snapshot_fd)
        os.close(root_fd)


def readiness_payload(
    manifest: ValidatedManifest, *, port: int, instance_id: str
) -> dict[str, object]:
    """Return the exact semantic readiness contract for a verified manifest."""
    return {
        "schema_version": "1.0.0",
        "service": "evidence-server",
        "status": "ready",
        "manifest_status": "verified",
        "artifact_count": len(manifest.artifacts),
        "port": port,
        "instance_id": instance_id,
    }


def attachment_headers(entry: ManifestEntry) -> tuple[tuple[str, str], ...]:
    """Build response headers only from manifest values already proven header-safe."""
    filename = PurePosixPath(entry.path).name
    if (
        MEDIA_TYPE_PATTERN.fullmatch(entry.media_type) is None
        or SAFE_FILENAME_PATTERN.fullmatch(filename) is None
    ):
        _fail("registered artifact response metadata is unsafe")
    return (
        ("Content-Type", entry.media_type),
        ("Content-Length", str(entry.bytes)),
        ("Content-Disposition", f'attachment; filename="{filename}"'),
        ("Cache-Control", "no-store"),
        ("Content-Security-Policy", "default-src 'none'; sandbox"),
        ("X-Content-Type-Options", "nosniff"),
    )


class EvidenceHandler(BaseHTTPRequestHandler):
    """Serve health, the verified index, and attachment-only evidence bytes."""

    @override
    def setup(self) -> None:
        """Apply a finite request timeout before parsing any request bytes."""
        super().setup()
        self.connection.settimeout(SOCKET_TIMEOUT_SECONDS)

    @override
    def handle_one_request(self) -> None:
        """Enforce an absolute deadline that slow request bytes cannot refresh."""
        deadline_expired = threading.Event()
        connection = self.connection

        def expire_request() -> None:
            deadline_expired.set()
            with suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)

        deadline = threading.Timer(REQUEST_DEADLINE_SECONDS, expire_request)
        deadline.daemon = True
        deadline.start()
        try:
            super().handle_one_request()
        finally:
            deadline.cancel()
            if deadline_expired.is_set():
                self.close_connection = True

    @override
    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        """Map every syntactically valid unsupported method to the JSON 405 contract."""
        if code == HTTPStatus.NOT_IMPLEMENTED and getattr(self, "command", None):
            self._reject_method()
            return
        super().send_error(code, message, explain)

    def _json(
        self,
        status_code: HTTPStatus,
        payload: object,
        *,
        send_body: bool = True,
        additional_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in additional_headers:
            self.send_header(name, value)
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def _host_is_valid(self, *, send_body: bool) -> bool:
        server = cast("EvidenceServer", self.server)
        expected = f"{ALLOWED_HOST}:{server.server_port}"
        host_values = self.headers.get_all("Host")
        if host_values == [expected]:
            return True
        self._json(
            HTTPStatus.BAD_REQUEST,
            {"error": {"code": "INVALID_HOST", "retryable": False}},
            send_body=send_body,
        )
        return False

    def _manifest_or_error(self, *, send_body: bool) -> ValidatedManifest | None:
        server = cast("EvidenceServer", self.server)
        try:
            validate_snapshot_support()
            return validate_manifest(server.evidence_root)
        except EvidenceManifestError:
            self._json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": {"code": "EVIDENCE_MANIFEST_NOT_READY", "retryable": True}},
                send_body=send_body,
            )
            return None

    def _serve_artifact(self, requested: str, *, send_body: bool) -> None:
        """Serve one registered artifact with distinct absent and unavailable outcomes."""
        server = cast("EvidenceServer", self.server)
        response_started = False
        try:
            with open_registered_artifact(server.evidence_root, requested) as artifact:
                headers = attachment_headers(artifact.entry)
                self.send_response(HTTPStatus.OK)
                for name, value in headers:
                    self.send_header(name, value)
                self.end_headers()
                response_started = True
                if send_body:
                    artifact.stream_to(self.wfile)
        except EvidenceNotFoundError:
            if response_started:
                self.close_connection = True
                return
            self._json(
                HTTPStatus.NOT_FOUND,
                {"error": {"code": "EVIDENCE_NOT_FOUND", "retryable": False}},
                send_body=send_body,
            )
        except EvidenceManifestError:
            if response_started:
                self.close_connection = True
                return
            self._json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": {"code": "EVIDENCE_MANIFEST_NOT_READY", "retryable": True}},
                send_body=send_body,
            )

    def _dispatch_read(self, *, send_body: bool) -> None:
        if not self._host_is_valid(send_body=send_body):
            return
        if len(self.path) > MAX_REQUEST_PATH_CHARS:
            self._json(
                HTTPStatus.REQUEST_URI_TOO_LONG,
                {"error": {"code": "REQUEST_PATH_TOO_LONG", "retryable": False}},
                send_body=send_body,
            )
            return
        request_path = urlsplit(self.path).path
        if request_path == "/health/live":
            server = cast("EvidenceServer", self.server)
            self._json(
                HTTPStatus.OK,
                {
                    "schema_version": "1.0.0",
                    "service": "evidence-server",
                    "status": "alive",
                    "port": server.server_port,
                    "instance_id": server.instance_id,
                },
                send_body=send_body,
            )
            return
        if request_path == "/health/ready":
            manifest = self._manifest_or_error(send_body=send_body)
            if manifest is not None:
                server = cast("EvidenceServer", self.server)
                self._json(
                    HTTPStatus.OK,
                    readiness_payload(
                        manifest,
                        port=server.server_port,
                        instance_id=server.instance_id,
                    ),
                    send_body=send_body,
                )
            return
        if request_path == "/":
            manifest = self._manifest_or_error(send_body=send_body)
            if manifest is not None:
                self._json(
                    HTTPStatus.OK,
                    {
                        "schema_version": "1.0.0",
                        "service": "evidence-server",
                        "artifacts": [entry.path for entry in manifest.artifacts],
                    },
                    send_body=send_body,
                )
            return
        if request_path.startswith("/artifacts/"):
            requested = request_path.removeprefix("/artifacts/")
            self._serve_artifact(requested, send_body=send_body)
            return
        self._json(
            HTTPStatus.NOT_FOUND,
            {"error": {"code": "ROUTE_NOT_FOUND", "retryable": False}},
            send_body=send_body,
        )

    def do_GET(self) -> None:
        """Handle the intentionally small read-only HTTP surface."""
        self._dispatch_read(send_body=True)

    def do_HEAD(self) -> None:
        """Return GET-equivalent headers without a response body."""
        self._dispatch_read(send_body=False)

    def _reject_method(self) -> None:
        if not self._host_is_valid(send_body=True):
            return
        self._json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": {"code": "METHOD_NOT_ALLOWED", "retryable": False}},
            additional_headers=(("Allow", "GET, HEAD"),),
        )

    def do_POST(self) -> None:
        """Reject mutation attempts."""
        self._reject_method()

    def do_PUT(self) -> None:
        """Reject mutation attempts."""
        self._reject_method()

    def do_PATCH(self) -> None:
        """Reject mutation attempts."""
        self._reject_method()

    def do_DELETE(self) -> None:
        """Reject mutation attempts."""
        self._reject_method()

    @override
    def log_message(self, format_: str, *args: object) -> None:
        """Never echo raw request content into logs."""
        del format_, args


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse and validate the loopback-only, repository-rooted configuration."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=ALLOWED_HOST)
    parser.add_argument("--port", type=int, default=EVIDENCE_PORT)
    parser.add_argument("--directory", type=Path, default=Path("evidence"))
    args = parser.parse_args(argv)
    if args.host != ALLOWED_HOST:
        parser.error(f"host must be {ALLOWED_HOST}")
    if args.port != EVIDENCE_PORT:
        parser.error(f"port must be {EVIDENCE_PORT}")
    try:
        directory = args.directory.resolve(strict=True)
    except OSError:
        parser.error("evidence directory must exist")
    if directory != EXPECTED_EVIDENCE_ROOT or args.directory.is_symlink():
        parser.error("directory must be this repository's evidence directory")
    raw_instance_id = os.environ.get(INSTANCE_ID_ENV, "")
    try:
        instance_id = str(uuid.UUID(raw_instance_id))
    except ValueError:
        parser.error(f"{INSTANCE_ID_ENV} must be a canonical UUID")
    if raw_instance_id != instance_id:
        parser.error(f"{INSTANCE_ID_ENV} must be a canonical UUID")
    if os.environ.get(PORT_ENV) != str(args.port):
        parser.error(f"{PORT_ENV} must match --port")
    args.directory = directory
    args.instance_id = instance_id
    return args


def main() -> None:
    """Run until explicitly stopped by the repository-owned supervisor."""
    args = parse_args()
    server = EvidenceServer((args.host, args.port), EvidenceHandler)
    server.evidence_root = args.directory
    server.instance_id = args.instance_id
    server.request_slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
    server.serve_forever(poll_interval=0.25)


if __name__ == "__main__":
    main()
