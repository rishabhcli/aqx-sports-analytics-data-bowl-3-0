"""Bridge Playwright's webServer lifecycle to the ownership-safe dev supervisor."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import FrameType
from typing import Never, TypedDict, cast

SignalHandler = Callable[[int, FrameType | None], object] | int | None


class CancellationPolicy(StrEnum):
    """Whether a wrapper signal may be forwarded to the current child."""

    FORWARD = "forward"
    DEFER = "defer"


RunDev = Callable[[Sequence[str], threading.Event, CancellationPolicy], int]
Prepare = Callable[[threading.Event], int]
LoadReadiness = Callable[[], str]

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY_PYTHON = REPOSITORY_ROOT / ".venv" / "bin" / "python"
DEV_SCRIPT = REPOSITORY_ROOT / "scripts" / "dev.py"
PLAYWRIGHT_PROFILE = REPOSITORY_ROOT / ".dev" / "pw-profile"
PLAYWRIGHT_PORT = 4132
PLAYWRIGHT_HOST = "127.0.0.1"
PLAYWRIGHT_MARKER_OWNER = "playwright-webserver"
REPOSITORY_NAME = "aqx-sports-analytics-data-bowl-3-0"
POLL_SECONDS = 0.05
CHILD_TERMINATION_SECONDS = 3.0
CHILD_COMMAND_SECONDS = 150.0
SIGNAL_EXIT = 130
COMMAND_TIMEOUT_EXIT = 124
BRIDGE_FAILURE_EXIT = 2
HTTP_OK = 200
MAXIMUM_HEALTH_BYTES = 64 * 1024
MAXIMUM_MARKER_BYTES = 4 * 1024
MAXIMUM_PROCESS_START_BYTES = 128
PRIVATE_DIRECTORY_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
UUID_VERSION = 4


class ProcessGroupOwnershipError(RuntimeError):
    """A child no longer matches the private session created by this bridge."""


class PlaywrightSessionError(RuntimeError):
    """The bridge cannot safely prove or publish this Playwright session."""


class _DuplicateJsonKeyError(ValueError):
    """A JSON control document contains an ambiguous duplicate field."""


class PlaywrightSessionMarker(TypedDict):
    """Exact marker schema consumed by the production viewer boundary."""

    bridge_pid: int
    bridge_start_token: str
    mode: str
    owner: str
    repository: str
    repository_root: str
    schema_version: int
    service_instance_id: str
    session_id: str


@dataclass(frozen=True)
class MarkerHandle:
    """Exact marker bytes authorized for removal by this bridge."""

    path: Path
    payload: bytes


def _fail_process_group(message: str, *, cause: BaseException | None = None) -> Never:
    error = ProcessGroupOwnershipError(message)
    if cause is None:
        raise error
    raise error from cause


def _fail_session(message: str, *, cause: BaseException | None = None) -> Never:
    error = PlaywrightSessionError(message)
    if cause is None:
        raise error
    raise error from cause


def _emit(message: str, *, error: bool = False) -> None:
    stream = sys.stderr if error else sys.stdout
    stream.write(f"{message}\n")
    stream.flush()


def _owned_process_group(process: subprocess.Popen[bytes]) -> int | None:
    """Capture the exact live child session before any group-directed signal."""
    if process.poll() is not None:
        return None
    try:
        group_id = os.getpgid(process.pid)
        session_id = os.getsid(process.pid)
    except ProcessLookupError:
        process.poll()
        return None
    except OSError as exc:
        _fail_process_group("child process group identity cannot be inspected", cause=exc)
    if group_id != process.pid or session_id != process.pid:
        _fail_process_group("child is not the owned process-group and session leader")
    return group_id


def _process_group_exists(group_id: int) -> bool:
    try:
        os.killpg(group_id, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # POSIX signal 0 uses EPERM to report an extant group whose remaining
        # member cannot currently be signaled (observed for reparenting exit).
        return True
    except OSError as exc:
        _fail_process_group("child process group cannot be inspected", cause=exc)
    return True


def _signal_process_group(group_id: int, signum: signal.Signals) -> None:
    try:
        os.killpg(group_id, signum)
    except ProcessLookupError:
        return
    except OSError as exc:
        _fail_process_group("owned child process group cannot be signaled", cause=exc)


def _wait_for_process_group(
    process: subprocess.Popen[bytes], group_id: int, timeout_seconds: float
) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while True:
        leader_exited = process.poll() is not None
        if leader_exited and not _process_group_exists(group_id):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(POLL_SECONDS, remaining))


def _terminate_child(process: subprocess.Popen[bytes]) -> None:
    """Stop the exact supervisor process group, including inherited descendants."""
    group_id = _owned_process_group(process)
    if group_id is None:
        return
    _signal_process_group(group_id, signal.SIGTERM)
    if _wait_for_process_group(process, group_id, CHILD_TERMINATION_SECONDS):
        return
    _signal_process_group(group_id, signal.SIGKILL)
    if not _wait_for_process_group(process, group_id, CHILD_TERMINATION_SECONDS):
        _fail_process_group("owned child process group did not exit after SIGKILL")


def _run_process(
    arguments: Sequence[str],
    stop_event: threading.Event,
    cancellation_policy: CancellationPolicy,
) -> int:
    """Poll one exact child and forward cancellation only at a safe boundary."""
    process = subprocess.Popen(  # noqa: S603 - argv is a fixed repository command.
        list(arguments),
        cwd=REPOSITORY_ROOT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + CHILD_COMMAND_SECONDS
    while True:
        returncode = process.poll()
        if returncode is not None:
            if returncode == 0 and stop_event.is_set():
                return SIGNAL_EXIT
            return returncode
        if stop_event.is_set() and cancellation_policy is CancellationPolicy.FORWARD:
            _terminate_child(process)
            return SIGNAL_EXIT
        if time.monotonic() >= deadline:
            _emit("[error] bounded supervisor child timed out", error=True)
            _terminate_child(process)
            return COMMAND_TIMEOUT_EXIT
        stop_event.wait(POLL_SECONDS)


def _run_dev(
    arguments: Sequence[str],
    stop_event: threading.Event,
    cancellation_policy: CancellationPolicy,
) -> int:
    """Run one supervisor command without shell interpolation."""
    if not REPOSITORY_PYTHON.is_file():
        _emit("[error] repository Python is unavailable; run make bootstrap", error=True)
        return 2
    return _run_process(
        (str(REPOSITORY_PYTHON), str(DEV_SCRIPT), *arguments),
        stop_event,
        cancellation_policy,
    )


def _prepare_harness(stop_event: threading.Event) -> int:
    """Build the current production web artifact through the canonical Make surface."""
    return _run_process(
        ("/usr/bin/make", "dev:e2e-prepare"),
        stop_event,
        CancellationPolicy.FORWARD,
    )


def _canonical_uuid_v4(raw: str, *, label: str) -> str:
    """Return one lowercase RFC-4122 UUIDv4 without accepting aliases."""
    message = f"{label} must be a canonical UUIDv4"
    try:
        parsed = uuid.UUID(raw)
    except (AttributeError, ValueError) as exc:
        _fail_session(message, cause=exc)
    if parsed.version != UUID_VERSION or str(parsed) != raw:
        _fail_session(message)
    return raw


def _strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKeyError(key)
        result[key] = value
    return result


def _load_playwright_instance_id() -> str:  # noqa: C901 - exact HTTP states fail closed.
    """Bind the marker to the exact semantic readiness document on port 4132."""
    connection = http.client.HTTPConnection(PLAYWRIGHT_HOST, PLAYWRIGHT_PORT, timeout=1.0)
    try:
        connection.request(
            "GET",
            "/health/ready",
            headers={
                "Accept": "application/json",
                "Connection": "close",
                "Host": f"{PLAYWRIGHT_HOST}:{PLAYWRIGHT_PORT}",
            },
        )
        response = connection.getresponse()
        content_length = response.getheader("Content-Length")
        if content_length is not None:
            try:
                declared_length = int(content_length)
            except ValueError as exc:
                _fail_session("playwright readiness has an invalid Content-Length", cause=exc)
            if declared_length < 0 or declared_length > MAXIMUM_HEALTH_BYTES:
                _fail_session("playwright readiness exceeds its size boundary")
        body = response.read(MAXIMUM_HEALTH_BYTES + 1)
        if response.status != HTTP_OK:
            _fail_session(f"playwright readiness returned HTTP {response.status}")
        if len(body) > MAXIMUM_HEALTH_BYTES:
            _fail_session("playwright readiness exceeds its size boundary")
        content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            _fail_session("playwright readiness is not application/json")
        try:
            decoded: object = json.loads(
                body.decode("utf-8"),
                object_pairs_hook=_strict_json_object,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, _DuplicateJsonKeyError) as exc:
            _fail_session("playwright readiness is not exact UTF-8 JSON", cause=exc)
    except (OSError, http.client.HTTPException) as exc:
        _fail_session(f"playwright readiness probe failed: {exc}", cause=exc)
    finally:
        connection.close()

    if not isinstance(decoded, dict) or set(decoded) != {
        "schema_version",
        "service",
        "status",
        "mode",
        "port",
        "instance_id",
    }:
        _fail_session("playwright readiness fields do not match the contract")
    if (
        decoded.get("schema_version") != "1.0.0"
        or decoded.get("service") != "viewer"
        or decoded.get("status") != "ready"
        or decoded.get("mode") != "production-build"
        or decoded.get("port") != PLAYWRIGHT_PORT
    ):
        _fail_session("playwright readiness semantics do not match the contract")
    instance_id = decoded.get("instance_id")
    if not isinstance(instance_id, str):
        _fail_session("playwright readiness instance identity is invalid")
    return _canonical_uuid_v4(instance_id, label="playwright service instance identity")


def _marker_path(directory: Path, session_id: str) -> Path:
    return directory / f"playwright-session-{session_id}.json"


def _bridge_start_token(pid: int) -> str:
    """Return a boot-scoped process birth identity so stale markers fail closed."""
    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.exists():
        try:
            raw = proc_stat.read_text(encoding="utf-8")
            fields_after_name = raw[raw.rfind(")") + 2 :].split()
            start_ticks = fields_after_name[19]
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        except (OSError, IndexError, ValueError) as exc:
            _fail_session("cannot inspect the Playwright bridge process birth", cause=exc)
        if not start_ticks.isdecimal() or not boot_id:
            _fail_session("Playwright bridge process birth identity is invalid")
        return f"linux:{boot_id}:{start_ticks}"
    if sys.platform == "darwin":
        environment = os.environ.copy()
        environment["LC_ALL"] = "C"
        try:
            result = subprocess.run(  # noqa: S603 - absolute executable and fixed argv.
                ("/bin/ps", "-o", "lstart=", "-p", str(pid)),
                check=False,
                capture_output=True,
                text=True,
                timeout=1.0,
                env=environment,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            _fail_session("cannot inspect the Playwright bridge process birth", cause=exc)
        started_at = result.stdout.strip()
        if (
            result.returncode != 0
            or not started_at
            or len(started_at) > MAXIMUM_PROCESS_START_BYTES
        ):
            _fail_session("Playwright bridge process birth identity is invalid")
        return f"darwin:{started_at}"
    _fail_session(f"unsupported platform for Playwright bridge identity: {sys.platform}")


def _open_private_marker_directory(directory: Path) -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(directory, flags)
    except OSError as exc:
        _fail_session(f"Playwright marker directory is unavailable: {directory}: {exc}", cause=exc)
    directory_stat = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(directory_stat.st_mode)
        or directory_stat.st_uid != os.getuid()
        or stat.S_IMODE(directory_stat.st_mode) != PRIVATE_DIRECTORY_MODE
    ):
        os.close(descriptor)
        _fail_session(f"Playwright marker directory is not owner-only: {directory}")
    return descriptor


def _marker_payload(session_id: str, service_instance_id: str) -> bytes:
    marker: PlaywrightSessionMarker = {
        "bridge_pid": os.getpid(),
        "bridge_start_token": _bridge_start_token(os.getpid()),
        "mode": "production-build",
        "owner": PLAYWRIGHT_MARKER_OWNER,
        "repository": REPOSITORY_NAME,
        "repository_root": str(REPOSITORY_ROOT),
        "schema_version": 1,
        "service_instance_id": service_instance_id,
        "session_id": session_id,
    }
    payload = (
        json.dumps(marker, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        + b"\n"
    )
    if len(payload) > MAXIMUM_MARKER_BYTES:
        _fail_session("Playwright marker exceeds its size boundary")
    return payload


def _write_session_marker(
    directory: Path,
    session_id: str,
    service_instance_id: str,
) -> MarkerHandle:
    """Publish one no-overwrite owner-only marker after semantic health succeeds."""
    session_id = _canonical_uuid_v4(session_id, label="Playwright session identity")
    service_instance_id = _canonical_uuid_v4(
        service_instance_id,
        label="playwright service instance identity",
    )
    destination = _marker_path(directory, session_id)
    payload = _marker_payload(session_id, service_instance_id)
    parent_descriptor = _open_private_marker_directory(directory)
    temporary_name = f".playwright-session-{uuid.uuid4().hex}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(
            temporary_name,
            flags,
            PRIVATE_FILE_MODE,
            dir_fd=parent_descriptor,
        )
        written = 0
        while written < len(payload):
            count = os.write(descriptor, payload[written:])
            if count <= 0:
                _fail_session("cannot complete the Playwright marker write")
            written += count
        os.fsync(descriptor)
        file_stat = os.fstat(descriptor)
        if (
            not stat.S_ISREG(file_stat.st_mode)
            or file_stat.st_uid != os.getuid()
            or stat.S_IMODE(file_stat.st_mode) != PRIVATE_FILE_MODE
            or file_stat.st_nlink != 1
            or file_stat.st_size != len(payload)
        ):
            _fail_session("Playwright marker is not a private regular file")
        os.close(descriptor)
        descriptor = -1
        # link() is the POSIX no-replace commit primitive available in the
        # standard library. A stale or duplicate final marker fails closed.
        os.link(
            temporary_name,
            destination.name,
            src_dir_fd=parent_descriptor,
            dst_dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        os.unlink(temporary_name, dir_fd=parent_descriptor)
        os.fsync(parent_descriptor)
    except OSError as exc:
        _fail_session(f"cannot publish Playwright marker {destination}: {exc}", cause=exc)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        with suppress(OSError):
            os.unlink(temporary_name, dir_fd=parent_descriptor)
        os.close(parent_descriptor)
    return MarkerHandle(path=destination, payload=payload)


def _read_marker_at(
    parent_descriptor: int,
    path: Path,
) -> tuple[bytes, tuple[int, int, int, int, int]]:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path.name, flags, dir_fd=parent_descriptor)
    except OSError as exc:
        _fail_session(f"cannot open Playwright marker {path}: {exc}", cause=exc)
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) != PRIVATE_FILE_MODE
            or before.st_nlink != 1
            or before.st_size <= 0
            or before.st_size > MAXIMUM_MARKER_BYTES
        ):
            _fail_session(f"Playwright marker is not a small owner-only single-link file: {path}")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(descriptor, MAXIMUM_MARKER_BYTES + 1):
            total += len(chunk)
            if total > MAXIMUM_MARKER_BYTES:
                _fail_session(f"Playwright marker exceeds its size boundary: {path}")
            chunks.append(chunk)
        after = os.fstat(descriptor)
        before_snapshot = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        after_snapshot = (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if before_snapshot != after_snapshot or total != before.st_size:
            _fail_session(f"Playwright marker changed while read: {path}")
        return b"".join(chunks), after_snapshot
    except OSError as exc:
        _fail_session(f"cannot read Playwright marker {path}: {exc}", cause=exc)
    finally:
        os.close(descriptor)


def _remove_session_marker(directory: Path, handle: MarkerHandle) -> None:
    """Remove only the unchanged marker this bridge published."""
    if handle.path.parent != directory:
        _fail_session("Playwright marker escaped its private directory")
    parent_descriptor = _open_private_marker_directory(directory)
    try:
        actual, descriptor_identity = _read_marker_at(parent_descriptor, handle.path)
        if actual != handle.payload:
            _fail_session(
                f"Playwright marker changed since publication; refusing removal: {handle.path}"
            )
        current = os.stat(handle.path.name, dir_fd=parent_descriptor, follow_symlinks=False)
        current_identity = (
            current.st_dev,
            current.st_ino,
            current.st_size,
            current.st_mtime_ns,
            current.st_ctime_ns,
        )
        if current_identity != descriptor_identity:
            _fail_session(f"Playwright marker identity changed before removal: {handle.path}")
        os.unlink(handle.path.name, dir_fd=parent_descriptor)
        os.fsync(parent_descriptor)
    except OSError as exc:
        _fail_session(f"cannot remove Playwright marker {handle.path}: {exc}", cause=exc)
    finally:
        os.close(parent_descriptor)


def run_server(  # noqa: C901,PLR0912,PLR0913,PLR0917 - one auditable lifecycle transaction.
    stop_event: threading.Event,
    token_path: Path,
    session_id: str,
    run_dev: RunDev = _run_dev,
    prepare_harness: Prepare = _prepare_harness,
    load_readiness: LoadReadiness = _load_playwright_instance_id,
    marker_directory: Path = PLAYWRIGHT_PROFILE,
) -> int:
    """Hold atomic session readiness and stop only instances this bridge started."""
    try:
        session_id = _canonical_uuid_v4(session_id, label="Playwright session identity")
    except PlaywrightSessionError as exc:
        _emit(f"[error] {exc}", error=True)
        return BRIDGE_FAILURE_EXIT
    primary_status = run_dev(("preflight",), stop_event, CancellationPolicy.FORWARD)
    if primary_status != 0:
        return primary_status
    primary_status = prepare_harness(stop_event)
    if primary_status != 0:
        return primary_status

    marker: MarkerHandle | None = None
    try:
        primary_status = run_dev(
            ("up", "--timeout", "15", "--ownership-token", str(token_path)),
            stop_event,
            CancellationPolicy.DEFER,
        )
        if primary_status == 0:
            primary_status = run_dev(
                ("health", "--timeout", "5"),
                stop_event,
                CancellationPolicy.FORWARD,
            )
        if primary_status == 0:
            if stop_event.is_set():
                primary_status = SIGNAL_EXIT
            else:
                try:
                    service_instance_id = load_readiness()
                    if stop_event.is_set():
                        primary_status = SIGNAL_EXIT
                    else:
                        marker = _write_session_marker(
                            marker_directory,
                            session_id,
                            service_instance_id,
                        )
                except PlaywrightSessionError as exc:
                    _emit(f"[error] {exc}", error=True)
                    primary_status = BRIDGE_FAILURE_EXIT
        if primary_status == 0 and marker is not None:
            _emit(
                "[ok] Playwright foreground bridge published exact session readiness "
                f"for {session_id}"
            )
            stop_event.wait()
            primary_status = SIGNAL_EXIT if stop_event.is_set() else 0
    finally:
        if marker is not None:
            try:
                _remove_session_marker(marker_directory, marker)
            except PlaywrightSessionError as exc:
                _emit(f"[error] Playwright session marker cleanup failed: {exc}", error=True)
                if primary_status in {0, SIGNAL_EXIT}:
                    primary_status = BRIDGE_FAILURE_EXIT
        if os.path.lexists(token_path):
            cleanup_status = run_dev(
                ("down", "--timeout", "5", "--ownership-token", str(token_path)),
                threading.Event(),
                CancellationPolicy.DEFER,
            )
            if cleanup_status != 0:
                _emit("[error] Playwright webServer owned teardown failed", error=True)
                if primary_status in {0, SIGNAL_EXIT}:
                    primary_status = cleanup_status
    return primary_status


def _install_stop_handlers(stop_event: threading.Event) -> dict[int, SignalHandler]:
    previous: dict[int, SignalHandler] = {}

    def request_stop(_signum: int, _frame: FrameType | None) -> None:
        stop_event.set()

    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        previous[signum] = signal.getsignal(signum)
        signal.signal(signum, request_stop)
    return previous


def _restore_stop_handlers(previous: dict[int, SignalHandler]) -> None:
    for signum, handler in previous.items():
        signal.signal(signum, handler)


def serve(session_id: str) -> int:
    """Run the foreground lifecycle Playwright supervises."""
    stop_event = threading.Event()
    previous = _install_stop_handlers(stop_event)
    token_path = (
        REPOSITORY_ROOT / ".dev" / "tmp" / f"playwright-webserver-{os.getpid()}-{session_id}.json"
    )
    try:
        return run_server(stop_event, token_path, session_id)
    finally:
        _restore_stop_handlers(previous)


def build_parser() -> argparse.ArgumentParser:
    """Build the foreground-only CLI used by the Playwright configuration."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("serve",))
    parser.add_argument("--session-id", required=True)
    return parser


def main() -> int:
    """Run the one foreground lifecycle action."""
    arguments = build_parser().parse_args()
    return serve(cast("str", arguments.session_id))


if __name__ == "__main__":
    raise SystemExit(main())
