#!/usr/bin/env python3
"""Repository-owned development service supervisor.

This module deliberately uses only the Python standard library.  It owns four
loopback listeners, records enough process identity to avoid PID-reuse kills,
and treats an HTTP readiness document as the gate (not merely an open socket).
"""

from __future__ import annotations

import argparse
import ctypes
import fcntl
import hashlib
import http.client
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence

REPOSITORY_NAME = "aqx-sports-analytics-data-bowl-3-0"
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
LOOPBACK_HOST = "127.0.0.1"
EXPECTED_PORTS: Mapping[str, int] = {
    "PORT_0": 4130,
    "PORT_1": 4131,
    "PORT_2": 4132,
    "PORT_3": 4133,
}
EXCLUSIVE_PORTS = tuple(range(4130, 4140))
PID_SCHEMA_VERSION = 2
FINGERPRINT_SCHEMA_VERSION = 1
MAX_SERVICE_INPUT_BYTES = 256 * 1024 * 1024
FINGERPRINT_CHUNK_BYTES = 1024 * 1024
MAX_READY_BODY_BYTES = 64 * 1024
HTTP_OK = 200
MINIMUM_HTTP_TIMEOUT_SECONDS = 0.05
PROCESS_LIST_FIELD_COUNT = 2
MAX_PROCESS_COMMAND_BYTES = 64 * 1024
DEFAULT_HEALTH_TIMEOUT_SECONDS = 30.0
DEFAULT_STOP_TIMEOUT_SECONDS = 5.0
LOCK_TIMEOUT_SECONDS = 10.0
MAX_CLI_TIMEOUT_SECONDS = 120.0
PRIVATE_DIRECTORY_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
MAX_CONTROL_FILE_BYTES = 64 * 1024
CONTROL_READ_CHUNK_BYTES = 8192


class DevRuntimeError(RuntimeError):
    """An expected, safely reportable development-runtime failure."""


class _DuplicateJsonKeyError(ValueError):
    """Internal marker for duplicate keys in a control document."""


@dataclass(frozen=True)
class RuntimeLayout:
    """Repository-local runtime paths controlled by this supervisor."""

    root: Path
    dev: Path
    pids: Path
    logs: Path
    tmp: Path
    cache: Path
    artifacts: Path
    playwright_profile: Path
    lock: Path

    @classmethod
    def for_root(cls, root: Path) -> RuntimeLayout:
        """Derive every runtime path beneath one repository root."""
        dev = root / ".dev"
        return cls(
            root=root,
            dev=dev,
            pids=dev / "pids",
            logs=dev / "logs",
            tmp=dev / "tmp",
            cache=dev / "cache",
            artifacts=dev / "artifacts",
            playwright_profile=dev / "pw-profile",
            lock=dev / "runtime.lock",
        )


@dataclass(frozen=True)
class ServiceSpec:
    """Immutable launch and readiness contract for one fixed listener."""

    key: str
    label: str
    port_key: str
    port: int
    health_path: str
    command: tuple[str, ...]
    required_paths: tuple[str, ...]
    input_paths: tuple[str, ...] = ()

    @property
    def ready_url(self) -> str:
        """Return the fixed loopback readiness URL."""
        return f"http://{LOOPBACK_HOST}:{self.port}{self.health_path}"


@dataclass(frozen=True)
class Listener:
    """One listening process discovered through lsof."""

    pid: int
    command: str
    endpoint: str


@dataclass(frozen=True)
class ProcessIdentity:
    """PID, high-resolution birth token, and command identity."""

    pid: int
    start_token: str
    command_fingerprint: str


@dataclass(frozen=True)
class PidRecord:
    """Persisted proof binding one service to its private process group."""

    schema_version: int
    repository: str
    repository_root: str
    instance_id: str
    service: str
    host: str
    port: int
    pid: int
    pgid: int
    start_token: str
    leader_command_fingerprint: str
    argv: tuple[str, ...]
    log_path: str
    started_at: str
    input_fingerprint: str
    listener_identities: tuple[ProcessIdentity, ...] = ()


@dataclass(frozen=True)
class HealthResult:
    """One bounded readiness observation and its listener identities."""

    ready: bool
    terminal: bool
    detail: str
    listener_identities: tuple[ProcessIdentity, ...] = ()


@dataclass(frozen=True)
class StartedService:
    """Exact service instance started by a lifecycle caller."""

    service: str
    instance_id: str


class _DarwinProcBsdInfo(ctypes.Structure):
    """Darwin ``proc_bsdinfo`` fields through the microsecond start time."""

    _fields_ = (  # type: ignore[mutable-override]  # ctypes requires this class table.
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("pbi_rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    )


SERVICE_TEMPLATES: tuple[ServiceSpec, ...] = (
    ServiceSpec(
        key="api",
        label="FastAPI artifact service",
        port_key="PORT_0",
        port=0,
        health_path="/health/ready",
        command=(
            "./scripts/toolchain.sh",
            "uv",
            "run",
            "--locked",
            "uvicorn",
            "services.api.app:app",
            "--host",
            "{host}",
            "--port",
            "{port}",
            "--no-access-log",
        ),
        required_paths=("scripts/toolchain.sh", "services/api/app.py", "pyproject.toml"),
        input_paths=(
            ".python-version",
            "pyproject.toml",
            "scripts/toolchain.sh",
            "services/api",
            "uv.lock",
        ),
    ),
    ServiceSpec(
        key="web",
        label="React pitch and timeline viewer",
        port_key="PORT_1",
        port=0,
        health_path="/health/ready",
        command=(
            "./scripts/toolchain.sh",
            "pnpm",
            "--dir",
            "apps/web",
            "dev",
            "--host",
            "{host}",
            "--port",
            "{port}",
            "--strictPort",
        ),
        required_paths=("scripts/toolchain.sh", "apps/web/package.json"),
        input_paths=(
            ".node-version",
            ".npmrc",
            "apps/web/index.html",
            "apps/web/package.json",
            "apps/web/runtime-boundary.ts",
            "apps/web/src",
            "apps/web/tsconfig.app.json",
            "apps/web/tsconfig.json",
            "apps/web/tsconfig.node.json",
            "apps/web/vite.config.ts",
            "package.json",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "scripts/toolchain.sh",
        ),
    ),
    ServiceSpec(
        key="playwright",
        label="Playwright production-build harness",
        port_key="PORT_2",
        port=0,
        health_path="/health/ready",
        command=(
            "./scripts/toolchain.sh",
            "pnpm",
            "--dir",
            "apps/web",
            "preview",
            "--host",
            "{host}",
            "--port",
            "{port}",
            "--strictPort",
        ),
        required_paths=(
            "scripts/toolchain.sh",
            "apps/web/package.json",
            "apps/web/dist/index.html",
        ),
        input_paths=(
            ".node-version",
            ".npmrc",
            "apps/web/dist",
            "apps/web/index.html",
            "apps/web/package.json",
            "apps/web/runtime-boundary.ts",
            "apps/web/src",
            "apps/web/tsconfig.app.json",
            "apps/web/tsconfig.json",
            "apps/web/tsconfig.node.json",
            "apps/web/vite.config.ts",
            "package.json",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
            "scripts/toolchain.sh",
        ),
    ),
    ServiceSpec(
        key="evidence",
        label="Evidence and validation report server",
        port_key="PORT_3",
        port=0,
        health_path="/health/ready",
        command=(
            "./scripts/toolchain.sh",
            "uv",
            "run",
            "--locked",
            "python",
            "scripts/evidence_server.py",
            "--host",
            "{host}",
            "--port",
            "{port}",
            "--directory",
            "evidence",
        ),
        required_paths=(
            "scripts/toolchain.sh",
            "scripts/evidence_server.py",
            "pyproject.toml",
            "evidence",
            "evidence/manifest.json",
        ),
        input_paths=(
            ".python-version",
            "evidence/manifest.json",
            "pyproject.toml",
            "scripts/evidence_server.py",
            "scripts/toolchain.sh",
            "uv.lock",
        ),
    ),
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _emit(message: str, *, error: bool = False) -> None:
    stream = sys.stderr if error else sys.stdout
    stream.write(f"{message}\n")
    stream.flush()


def _path_is_within(path: Path, parent: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(parent.resolve(strict=True))
    except (OSError, ValueError):
        return False
    return True


def _ensure_directory(path: Path, root: Path) -> None:
    if not _path_is_within(path, root):
        msg = f"runtime path escapes repository: {path}"
        raise DevRuntimeError(msg)
    if path.is_symlink():
        msg = f"runtime path must not be a symlink: {path}"
        raise DevRuntimeError(msg)
    if path.exists() and not path.is_dir():
        msg = f"runtime path is not a directory: {path}"
        raise DevRuntimeError(msg)
    path.mkdir(mode=PRIVATE_DIRECTORY_MODE, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        msg = f"could not create a safe runtime directory: {path}"
        raise DevRuntimeError(msg)
    file_stat = path.stat()
    if file_stat.st_uid != os.getuid():
        msg = f"runtime path has a foreign owner: {path}"
        raise DevRuntimeError(msg)
    if stat.S_IMODE(file_stat.st_mode) != PRIVATE_DIRECTORY_MODE:
        try:
            path.chmod(PRIVATE_DIRECTORY_MODE)
        except OSError as exc:
            msg = f"cannot make runtime path owner-only: {path}: {exc}"
            raise DevRuntimeError(msg) from exc
    if stat.S_IMODE(path.stat().st_mode) != PRIVATE_DIRECTORY_MODE:
        msg = f"runtime path is not owner-only: {path}"
        raise DevRuntimeError(msg)


def ensure_runtime_layout(layout: RuntimeLayout) -> None:
    """Create the repository-private runtime tree without following symlinks."""
    if not layout.root.is_dir():
        msg = f"repository root does not exist: {layout.root}"
        raise DevRuntimeError(msg)
    for path in (
        layout.dev,
        layout.pids,
        layout.logs,
        layout.tmp,
        layout.cache,
        layout.artifacts,
        layout.playwright_profile,
    ):
        _ensure_directory(path, layout.root)


def load_ports(path: Path) -> dict[str, int]:  # noqa: C901 - strict line-by-line parser.
    """Parse the deliberately tiny, non-shell ``ports.env`` contract."""
    if path.is_symlink():
        msg = f"ports file must not be a symlink: {path}"
        raise DevRuntimeError(msg)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        msg = f"cannot read {path}: {exc}"
        raise DevRuntimeError(msg) from exc

    assignment = re.compile(r"^([A-Z][A-Z0-9_]*)=(\d+)(?:\s*(?:#.*)?)?$")
    values: dict[str, int] = {}
    for line_number, source_line in enumerate(raw.splitlines(), start=1):
        line = source_line.strip()
        if not line or line.startswith("#"):
            continue
        match = assignment.fullmatch(line)
        if match is None:
            msg = f"{path}:{line_number}: expected a literal NAME=INTEGER assignment"
            raise DevRuntimeError(msg)
        key, raw_value = match.groups()
        if key in values:
            msg = f"{path}:{line_number}: duplicate assignment for {key}"
            raise DevRuntimeError(msg)
        if key not in EXPECTED_PORTS:
            msg = f"{path}:{line_number}: unsupported assignment {key}"
            raise DevRuntimeError(msg)
        values[key] = int(raw_value)

    missing = sorted(set(EXPECTED_PORTS).difference(values))
    if missing:
        msg = f"{path}: missing assignments: {', '.join(missing)}"
        raise DevRuntimeError(msg)
    if values != dict(EXPECTED_PORTS):
        expected = ", ".join(f"{key}={value}" for key, value in EXPECTED_PORTS.items())
        actual = ", ".join(f"{key}={values[key]}" for key in EXPECTED_PORTS)
        msg = f"allocated ports may only be 4130-4133; expected [{expected}], found [{actual}]"
        raise DevRuntimeError(msg)
    if len(set(values.values())) != len(values):
        msg = f"{path}: allocated ports must be unique"
        raise DevRuntimeError(msg)
    return values


def build_services(ports: Mapping[str, int]) -> tuple[ServiceSpec, ...]:
    """Bind immutable service templates to the exact allocated ports."""
    services: list[ServiceSpec] = []
    for template in SERVICE_TEMPLATES:
        port = ports[template.port_key]
        command = tuple(token.format(host=LOOPBACK_HOST, port=port) for token in template.command)
        if LOOPBACK_HOST not in command or str(port) not in command:
            msg = f"{template.key}: command does not explicitly contain its host and port"
            raise DevRuntimeError(msg)
        services.append(replace(template, port=port, command=command))
    return tuple(services)


def _configured_input_path(repository_root: Path, configured_path: str) -> Path:
    relative = Path(configured_path)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        msg = f"service input must be a repository-relative path: {configured_path!r}"
        raise DevRuntimeError(msg)
    candidate = repository_root / relative
    current = repository_root
    for part in relative.parts:
        current /= part
        if current.is_symlink():
            msg = f"service input must not traverse a symlink: {configured_path}"
            raise DevRuntimeError(msg)
    if not _path_is_within(candidate, repository_root) or not candidate.exists():
        msg = f"service input is missing or escapes the repository: {configured_path}"
        raise DevRuntimeError(msg)
    return candidate


def _ignored_generated_input(path: Path) -> bool:
    return "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}


def _digest_regular_input(path: Path) -> tuple[str, int, int]:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        msg = f"cannot open service input {path}: {exc}"
        raise DevRuntimeError(msg) from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            msg = f"service input is not a regular file: {path}"
            raise DevRuntimeError(msg)
        digest = hashlib.sha256()
        size = 0
        while chunk := os.read(descriptor, FINGERPRINT_CHUNK_BYTES):
            size += len(chunk)
            if size > MAX_SERVICE_INPUT_BYTES:
                msg = f"individual service input exceeds the fingerprint limit: {path}"
                raise DevRuntimeError(msg)
            digest.update(chunk)
        after = os.fstat(descriptor)
        snapshot_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        snapshot_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        if snapshot_before != snapshot_after or size != before.st_size:
            msg = f"service input changed while it was fingerprinted: {path}"
            raise DevRuntimeError(msg)
        return digest.hexdigest(), size, stat.S_IMODE(before.st_mode)
    except OSError as exc:
        msg = f"cannot read service input {path}: {exc}"
        raise DevRuntimeError(msg) from exc
    finally:
        os.close(descriptor)


def service_input_fingerprint(repository_root: Path, service: ServiceSpec) -> str:
    """Hash every immutable launch input so a healthy stale process cannot be reused."""
    root = repository_root.resolve(strict=True)
    digest = hashlib.sha256()
    launch_contract = {
        "schema_version": FINGERPRINT_SCHEMA_VERSION,
        "service": service.key,
        "host": LOOPBACK_HOST,
        "port": service.port,
        "command": service.command,
    }
    digest.update(json.dumps(launch_contract, sort_keys=True, separators=(",", ":")).encode())
    total_bytes = 0
    seen: set[Path] = set()
    for configured_path in service.input_paths:
        configured = _configured_input_path(root, configured_path)
        relative_configured = configured.relative_to(root)
        digest.update(f"\0input:{relative_configured.as_posix()}\0".encode())
        candidates = (configured,) if configured.is_file() else tuple(sorted(configured.rglob("*")))
        if configured.is_dir():
            digest.update(b"directory\0")
        for candidate in candidates:
            relative = candidate.relative_to(root)
            if _ignored_generated_input(relative):
                continue
            if candidate.is_symlink():
                msg = f"service input tree contains a symlink: {relative}"
                raise DevRuntimeError(msg)
            if candidate.is_dir():
                digest.update(f"dir:{relative.as_posix()}\0".encode())
                continue
            if not candidate.is_file() or candidate in seen:
                msg = f"service input is duplicate or not a regular file: {relative}"
                raise DevRuntimeError(msg)
            seen.add(candidate)
            file_digest, size, mode = _digest_regular_input(candidate)
            total_bytes += size
            if total_bytes > MAX_SERVICE_INPUT_BYTES:
                msg = f"{service.key} service inputs exceed the fingerprint byte limit"
                raise DevRuntimeError(msg)
            metadata = f"file:{relative.as_posix()}:{mode:o}:{size}:{file_digest}\0"
            digest.update(metadata.encode())
    return digest.hexdigest()


def _safe_open_append(path: Path) -> IO[str]:
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    parent_descriptor = _open_private_parent(path.parent, "runtime file")
    try:
        descriptor = os.open(
            path.name,
            flags,
            PRIVATE_FILE_MODE,
            dir_fd=parent_descriptor,
        )
    except OSError as exc:
        msg = f"cannot open runtime file {path}: {exc}"
        raise DevRuntimeError(msg) from exc
    finally:
        os.close(parent_descriptor)
    file_stat = os.fstat(descriptor)
    if (
        not stat.S_ISREG(file_stat.st_mode)
        or file_stat.st_uid != os.getuid()
        or stat.S_IMODE(file_stat.st_mode) != PRIVATE_FILE_MODE
        or file_stat.st_nlink != 1
    ):
        os.close(descriptor)
        msg = f"runtime file is not an owner-only single-link regular file: {path}"
        raise DevRuntimeError(msg)
    return os.fdopen(descriptor, "a", encoding="utf-8", buffering=1)


def _required_executable(name: str) -> str:
    executable = shutil.which(name)
    if executable is None:
        msg = f"required executable is not on PATH: {name}"
        raise DevRuntimeError(msg)
    return executable


@contextmanager
def runtime_lock(layout: RuntimeLayout, timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Serialize lifecycle operations through one bounded repository lock."""
    deadline = time.monotonic() + timeout
    lock_file = _safe_open_append(layout.lock)
    try:
        while True:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    msg = f"timed out waiting for repository runtime lock {layout.lock}"
                    raise DevRuntimeError(msg) from None
                time.sleep(0.05)
        lock_file.seek(0)
        lock_file.truncate()
        lock_file.write(f"pid={os.getpid()} acquired_at={_now_iso()}\n")
        lock_file.flush()
        yield
    finally:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        finally:
            lock_file.close()


def _git(args: Sequence[str], root: Path) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(  # noqa: S603 - resolved executable; fixed argv; no shell.
            (_required_executable("git"), *args),
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"could not run git {' '.join(args)}: {exc}"
        raise DevRuntimeError(msg) from exc


def verify_repository_and_ignore(layout: RuntimeLayout) -> None:
    """Prove the supervisor is rooted correctly and runtime state is ignored."""
    top_level = _git(("rev-parse", "--show-toplevel"), layout.root)
    if top_level.returncode != 0:
        detail = top_level.stderr.strip() or top_level.stdout.strip()
        msg = f"not inside a Git repository: {detail}"
        raise DevRuntimeError(msg)
    try:
        actual_root = Path(top_level.stdout.strip()).resolve(strict=True)
        expected_root = layout.root.resolve(strict=True)
    except OSError as exc:
        msg = f"cannot resolve Git repository root: {exc}"
        raise DevRuntimeError(msg) from exc
    if actual_root != expected_root:
        message = (
            f"refusing to operate outside repository root {expected_root}: "
            f"Git reports {actual_root}"
        )
        raise DevRuntimeError(message)

    ignored = _git(("check-ignore", "--quiet", "--no-index", ".dev/runtime-probe"), layout.root)
    if ignored.returncode == 1:
        msg = ".dev/ is not git-ignored; add an explicit .dev/ rule"
        raise DevRuntimeError(msg)
    if ignored.returncode != 0:
        detail = ignored.stderr.strip() or ignored.stdout.strip()
        msg = f"could not verify .dev/ ignore rule: {detail}"
        raise DevRuntimeError(msg)


def _process_start_token(  # noqa: PLR0911 - each platform fails closed independently.
    pid: int,
) -> str | None:
    if pid <= 1:
        return None
    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.exists():
        try:
            raw = proc_stat.read_text(encoding="utf-8")
            fields_after_name = raw[raw.rfind(")") + 2 :].split()
            start_ticks = fields_after_name[19]
            boot_id_path = Path("/proc/sys/kernel/random/boot_id")
            boot_id = boot_id_path.read_text(encoding="ascii").strip()
        except (OSError, IndexError, ValueError):
            return None
        else:
            return f"linux:{boot_id}:{start_ticks}"
    platform_name = str(sys.platform)
    if platform_name == "darwin":
        try:
            library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
            proc_pidinfo = library.proc_pidinfo
            proc_pidinfo.argtypes = [
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint64,
                ctypes.c_void_p,
                ctypes.c_int,
            ]
            proc_pidinfo.restype = ctypes.c_int
            process_info = _DarwinProcBsdInfo()
            result = proc_pidinfo(
                pid,
                3,
                0,
                ctypes.byref(process_info),
                ctypes.sizeof(process_info),
            )
        except (AttributeError, OSError):
            return None
        if result != ctypes.sizeof(process_info) or process_info.pbi_pid != pid:
            return None
        return f"darwin:{process_info.pbi_start_tvsec}:{process_info.pbi_start_tvusec}"
    try:
        result = subprocess.run(  # noqa: S603 - resolved executable; numeric PID; no shell.
            (_required_executable("ps"), "-o", "lstart=", "-p", str(pid)),
            check=False,
            capture_output=True,
            text=True,
            timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    started = result.stdout.strip()
    return f"ps:{started}" if result.returncode == 0 and started else None


def _process_command_fingerprint(  # noqa: PLR0911 - platform probes fail closed.
    pid: int,
) -> str | None:
    if pid <= 1:
        return None
    proc_command = Path(f"/proc/{pid}/cmdline")
    if proc_command.is_file():
        try:
            command = proc_command.read_bytes()
        except OSError:
            return None
        if not command or len(command) > MAX_PROCESS_COMMAND_BYTES:
            return None
        return hashlib.sha256(command).hexdigest()
    try:
        result = subprocess.run(  # noqa: S603 - resolved executable; numeric PID; no shell.
            (_required_executable("ps"), "-ww", "-o", "command=", "-p", str(pid)),
            check=False,
            capture_output=True,
            timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    command = result.stdout.rstrip(b"\n")
    if result.returncode != 0 or not command or len(command) > MAX_PROCESS_COMMAND_BYTES:
        return None
    return hashlib.sha256(command).hexdigest()


def _identity_matches(identity: ProcessIdentity) -> bool:
    return (
        _process_start_token(identity.pid) == identity.start_token
        and _process_command_fingerprint(identity.pid) == identity.command_fingerprint
    )


def _record_path(layout: RuntimeLayout, service: ServiceSpec) -> Path:
    return layout.pids / f"{service.key}.json"


def _private_directory_open_flags() -> int:
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return flags


def _validate_private_directory_descriptor(descriptor: int, label: str, path: Path) -> None:
    directory_stat = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(directory_stat.st_mode)
        or directory_stat.st_uid != os.getuid()
        or stat.S_IMODE(directory_stat.st_mode) != PRIVATE_DIRECTORY_MODE
    ):
        msg = f"{label} parent chain is not owner-only: {path}"
        raise DevRuntimeError(msg)


def _open_private_parent(parent: Path, label: str) -> int:
    flags = _private_directory_open_flags()
    if parent.name == ".dev":
        repository_root = parent.parent
        child_name: str | None = None
    elif parent.parent.name == ".dev":
        repository_root = parent.parent.parent
        child_name = parent.name
    else:
        msg = f"{label} parent is outside the repository runtime tree: {parent}"
        raise DevRuntimeError(msg)
    root_descriptor = -1
    dev_descriptor = -1
    descriptor = -1
    try:
        root_descriptor = os.open(repository_root, flags)
        dev_descriptor = os.open(".dev", flags, dir_fd=root_descriptor)
        _validate_private_directory_descriptor(dev_descriptor, label, parent)
        descriptor = (
            os.dup(dev_descriptor)
            if child_name is None
            else os.open(child_name, flags, dir_fd=dev_descriptor)
        )
        _validate_private_directory_descriptor(descriptor, label, parent)
    except OSError as exc:
        msg = f"{label} parent is not a private directory: {parent}: {exc}"
        raise DevRuntimeError(msg) from exc
    except DevRuntimeError:
        if descriptor >= 0:
            os.close(descriptor)
        raise
    else:
        return descriptor
    finally:
        if dev_descriptor >= 0:
            os.close(dev_descriptor)
        if root_descriptor >= 0:
            os.close(root_descriptor)


def _strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKeyError(key)
        result[key] = value
    return result


def _read_private_bytes_at(
    parent_descriptor: int,
    path: Path,
    label: str,
) -> tuple[bytes, tuple[int, int, int, int, int]]:
    """Read one private leaf and return bytes plus its stable descriptor identity."""
    flags = os.O_RDONLY | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path.name, flags, dir_fd=parent_descriptor)
    except OSError as exc:
        msg = f"cannot open {label} {path}: {exc}"
        raise DevRuntimeError(msg) from exc
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or stat.S_IMODE(before.st_mode) != PRIVATE_FILE_MODE
            or before.st_size > MAX_CONTROL_FILE_BYTES
        ):
            msg = f"{label} is not a small owner-only regular file: {path}"
            raise DevRuntimeError(msg)
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(descriptor, CONTROL_READ_CHUNK_BYTES):
            total += len(chunk)
            if total > MAX_CONTROL_FILE_BYTES:
                msg = f"{label} exceeds its size boundary: {path}"
                raise DevRuntimeError(msg)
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
            msg = f"{label} changed while it was read: {path}"
            raise DevRuntimeError(msg)
        return b"".join(chunks), after_snapshot
    except OSError as exc:
        msg = f"cannot read {label} {path}: {exc}"
        raise DevRuntimeError(msg) from exc
    finally:
        os.close(descriptor)


def _read_private_json(path: Path, parent: Path, label: str) -> object:
    """Read one kill-authority file through a bounded, no-follow descriptor."""
    if path.parent != parent:
        msg = f"{label} must be a direct child of {parent}"
        raise DevRuntimeError(msg)
    parent_descriptor = _open_private_parent(parent, label)
    try:
        raw, _identity = _read_private_bytes_at(parent_descriptor, path, label)
    finally:
        os.close(parent_descriptor)
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_json_object,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, _DuplicateJsonKeyError) as exc:
        msg = f"cannot parse {label} {path}: {exc}"
        raise DevRuntimeError(msg) from exc


def _write_private_json(
    parent: Path,
    destination_name: str,
    temporary_name: str,
    payload: Mapping[str, object],
    label: str,
) -> None:
    """Atomically write a control document relative to one pinned private directory."""
    parent_descriptor = _open_private_parent(parent, label)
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
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            descriptor = -1
            json.dump(payload, output, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.rename(
            temporary_name,
            destination_name,
            src_dir_fd=parent_descriptor,
            dst_dir_fd=parent_descriptor,
        )
        os.fsync(parent_descriptor)
    except OSError as exc:
        msg = f"cannot write {label} {parent / destination_name}: {exc}"
        raise DevRuntimeError(msg) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        with suppress(OSError):
            os.unlink(temporary_name, dir_fd=parent_descriptor)
        os.close(parent_descriptor)


def _unlink_private_child(
    parent: Path,
    path: Path,
    label: str,
    *,
    expected_payload: Mapping[str, object],
) -> None:
    """Remove only the exact control payload authorized by the caller."""
    if path.parent != parent:
        msg = f"{label} must be a direct child of {parent}"
        raise DevRuntimeError(msg)
    parent_descriptor = _open_private_parent(parent, label)
    try:
        actual, descriptor_identity = _read_private_bytes_at(parent_descriptor, path, label)
        expected = json.dumps(expected_payload, sort_keys=True).encode("utf-8") + b"\n"
        if actual != expected:
            msg = f"{label} changed since it was authorized; refusing removal: {path}"
            raise DevRuntimeError(msg)
        current = os.stat(path.name, dir_fd=parent_descriptor, follow_symlinks=False)
        current_identity = (
            current.st_dev,
            current.st_ino,
            current.st_size,
            current.st_mtime_ns,
            current.st_ctime_ns,
        )
        if current_identity != descriptor_identity:
            msg = f"{label} identity changed before removal; refusing: {path}"
            raise DevRuntimeError(msg)
        os.unlink(path.name, dir_fd=parent_descriptor)
        os.fsync(parent_descriptor)
    except OSError as exc:
        msg = f"cannot remove {label} {path}: {exc}"
        raise DevRuntimeError(msg) from exc
    finally:
        os.close(parent_descriptor)


def _record_to_json(record: PidRecord) -> dict[str, object]:
    payload = asdict(record)
    payload["argv"] = list(record.argv)
    payload["listener_identities"] = [asdict(identity) for identity in record.listener_identities]
    return payload


def write_pid_record(layout: RuntimeLayout, service: ServiceSpec, record: PidRecord) -> None:
    """Atomically persist one strict process identity record."""
    destination = _record_path(layout, service)
    _write_private_json(
        layout.pids,
        destination.name,
        f".{service.key}.{uuid.uuid4().hex}.tmp",
        _record_to_json(record),
        "PID record",
    )


def _validate_ownership_token_path(layout: RuntimeLayout, path: Path) -> Path:
    unnormalized = path if path.is_absolute() else layout.root / path
    # abspath normalizes lexical traversal without following a swapped parent symlink.
    candidate = Path(os.path.abspath(unnormalized))  # noqa: PTH100
    expected_parent = Path(os.path.abspath(layout.tmp))  # noqa: PTH100
    if candidate.parent != expected_parent:
        msg = "ownership token must be a direct child of .dev/tmp"
        raise DevRuntimeError(msg)
    return candidate


def write_ownership_token(
    layout: RuntimeLayout,
    path: Path,
    records: Sequence[PidRecord],
) -> None:
    """Atomically bind one caller to only the service instances it started."""
    destination = _validate_ownership_token_path(layout, path)
    entries = tuple(
        StartedService(service=record.service, instance_id=record.instance_id) for record in records
    )
    payload = _ownership_token_payload(layout, entries)
    _write_private_json(
        layout.tmp,
        destination.name,
        f".ownership.{uuid.uuid4().hex}.tmp",
        payload,
        "ownership token",
    )


def _ownership_token_payload(
    layout: RuntimeLayout,
    entries: Sequence[StartedService],
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "repository": REPOSITORY_NAME,
        "repository_root": str(layout.root.resolve(strict=True)),
        "services": [
            {"service": entry.service, "instance_id": entry.instance_id} for entry in entries
        ],
    }


def read_ownership_token(layout: RuntimeLayout, path: Path) -> tuple[StartedService, ...]:
    """Strictly parse a caller token without accepting alternate service identities."""
    token_path = _validate_ownership_token_path(layout, path)
    raw = _read_private_json(token_path, layout.tmp, "ownership token")
    if not isinstance(raw, dict) or set(raw) != {
        "schema_version",
        "repository",
        "repository_root",
        "services",
    }:
        msg = "ownership token fields do not match the schema"
        raise DevRuntimeError(msg)
    if (
        raw.get("schema_version") != 1
        or raw.get("repository") != REPOSITORY_NAME
        or raw.get("repository_root") != str(layout.root.resolve(strict=True))
    ):
        msg = "ownership token repository identity mismatch"
        raise DevRuntimeError(msg)
    services_raw = raw.get("services")
    if not isinstance(services_raw, list) or len(services_raw) > len(SERVICE_TEMPLATES):
        msg = "ownership token service list is invalid"
        raise DevRuntimeError(msg)
    allowed = {service.key for service in SERVICE_TEMPLATES}
    entries: list[StartedService] = []
    seen: set[str] = set()
    for entry in services_raw:
        if not isinstance(entry, dict) or set(entry) != {"service", "instance_id"}:
            msg = "ownership token service entry is invalid"
            raise DevRuntimeError(msg)
        service_key = entry.get("service")
        instance_id = entry.get("instance_id")
        if (
            not isinstance(service_key, str)
            or service_key not in allowed
            or service_key in seen
            or not isinstance(instance_id, str)
            or not instance_id
        ):
            msg = "ownership token service identity is invalid"
            raise DevRuntimeError(msg)
        seen.add(service_key)
        entries.append(StartedService(service=service_key, instance_id=instance_id))
    return tuple(entries)


def _require_json_type[T](value: object, expected: type[T], field: str, path: Path) -> T:
    if type(value) is not expected:
        msg = f"invalid PID record {path}: {field} has the wrong type"
        raise DevRuntimeError(msg)
    return value


def _record_field[T](payload: Mapping[str, object], path: Path, name: str, expected: type[T]) -> T:
    if name not in payload:
        msg = f"invalid PID record {path}: missing {name}"
        raise DevRuntimeError(msg)
    return _require_json_type(payload[name], expected, name, path)


def _read_record_payload(path: Path, parent: Path) -> dict[str, object]:
    raw_payload = _read_private_json(path, parent, "PID record")
    if not isinstance(raw_payload, dict) or not all(isinstance(key, str) for key in raw_payload):
        msg = f"invalid PID record {path}: expected an object"
        raise DevRuntimeError(msg)
    payload = cast("dict[str, object]", raw_payload)
    expected_fields = {
        "argv",
        "host",
        "input_fingerprint",
        "instance_id",
        "listener_identities",
        "leader_command_fingerprint",
        "log_path",
        "pgid",
        "pid",
        "port",
        "repository",
        "repository_root",
        "schema_version",
        "service",
        "start_token",
        "started_at",
    }
    if set(payload) != expected_fields:
        msg = f"invalid PID record {path}: fields do not match schema"
        raise DevRuntimeError(msg)
    return payload


def _parse_listener_identities(
    payload: Mapping[str, object], path: Path
) -> tuple[ProcessIdentity, ...]:
    listeners_raw = cast("list[object]", _record_field(payload, path, "listener_identities", list))
    listeners: list[ProcessIdentity] = []
    for index, raw_identity in enumerate(listeners_raw):
        if not isinstance(raw_identity, dict) or not all(
            isinstance(key, str) for key in raw_identity
        ):
            msg = f"invalid PID record {path}: listener_identities[{index}] is not an object"
            raise DevRuntimeError(msg)
        if set(raw_identity) != {"command_fingerprint", "pid", "start_token"}:
            msg = f"invalid PID record {path}: listener_identities[{index}] fields are invalid"
            raise DevRuntimeError(msg)
        pid = raw_identity.get("pid")
        token = raw_identity.get("start_token")
        command_fingerprint = raw_identity.get("command_fingerprint")
        if (
            type(pid) is not int
            or not isinstance(token, str)
            or pid <= 1
            or not token
            or not isinstance(command_fingerprint, str)
            or re.fullmatch(r"[0-9a-f]{64}", command_fingerprint) is None
        ):
            msg = f"invalid PID record {path}: listener_identities[{index}] is invalid"
            raise DevRuntimeError(msg)
        listeners.append(
            ProcessIdentity(
                pid=pid,
                start_token=token,
                command_fingerprint=command_fingerprint,
            )
        )
    return tuple(listeners)


def _parse_record_argv(payload: Mapping[str, object], path: Path) -> tuple[str, ...]:
    argv_raw = cast("list[object]", _record_field(payload, path, "argv", list))
    if not argv_raw or not all(isinstance(item, str) and item for item in argv_raw):
        msg = f"invalid PID record {path}: argv must be non-empty strings"
        raise DevRuntimeError(msg)
    return tuple(cast("list[str]", argv_raw))


def _validate_pid_record(
    record: PidRecord,
    *,
    path: Path,
    layout: RuntimeLayout,
    service: ServiceSpec,
) -> None:
    expected_log = str((layout.logs / f"{service.key}.log").relative_to(layout.root))
    exact_checks: tuple[tuple[str, object, object], ...] = (
        ("schema_version", record.schema_version, PID_SCHEMA_VERSION),
        ("repository", record.repository, REPOSITORY_NAME),
        ("repository_root", record.repository_root, str(layout.root.resolve(strict=True))),
        ("service", record.service, service.key),
        ("host", record.host, LOOPBACK_HOST),
        ("port", record.port, service.port),
        ("argv", record.argv, service.command),
        ("log_path", record.log_path, expected_log),
    )
    for name, actual, expected in exact_checks:
        if actual != expected:
            msg = f"invalid PID record {path}: {name}={actual!r}, expected {expected!r}"
            raise DevRuntimeError(msg)
    if record.pid <= 1 or record.pgid <= 1 or record.pgid != record.pid:
        msg = f"invalid PID record {path}: unsafe pid/pgid"
        raise DevRuntimeError(msg)
    if not record.start_token or not record.instance_id or not record.started_at:
        msg = f"invalid PID record {path}: empty identity field"
        raise DevRuntimeError(msg)
    if re.fullmatch(r"[0-9a-f]{64}", record.input_fingerprint) is None:
        msg = f"invalid PID record {path}: input_fingerprint is not SHA-256"
        raise DevRuntimeError(msg)
    if re.fullmatch(r"[0-9a-f]{64}", record.leader_command_fingerprint) is None:
        msg = f"invalid PID record {path}: leader command fingerprint is not SHA-256"
        raise DevRuntimeError(msg)


def read_pid_record(
    layout: RuntimeLayout, service: ServiceSpec, *, missing_ok: bool = True
) -> PidRecord | None:
    """Read and validate one exact PID record, or return absent when allowed."""
    path = _record_path(layout, service)
    if not path.exists() and not path.is_symlink():
        if missing_ok:
            return None
        msg = f"missing PID record for {service.key}: {path}"
        raise DevRuntimeError(msg)
    if path.is_symlink():
        msg = f"PID record must not be a symlink: {path}"
        raise DevRuntimeError(msg)
    payload = _read_record_payload(path, layout.pids)
    listeners = _parse_listener_identities(payload, path)
    argv = _parse_record_argv(payload, path)

    record = PidRecord(
        schema_version=_record_field(payload, path, "schema_version", int),
        repository=_record_field(payload, path, "repository", str),
        repository_root=_record_field(payload, path, "repository_root", str),
        instance_id=_record_field(payload, path, "instance_id", str),
        service=_record_field(payload, path, "service", str),
        host=_record_field(payload, path, "host", str),
        port=_record_field(payload, path, "port", int),
        pid=_record_field(payload, path, "pid", int),
        pgid=_record_field(payload, path, "pgid", int),
        start_token=_record_field(payload, path, "start_token", str),
        leader_command_fingerprint=_record_field(
            payload,
            path,
            "leader_command_fingerprint",
            str,
        ),
        argv=argv,
        log_path=_record_field(payload, path, "log_path", str),
        started_at=_record_field(payload, path, "started_at", str),
        input_fingerprint=_record_field(payload, path, "input_fingerprint", str),
        listener_identities=listeners,
    )
    _validate_pid_record(record, path=path, layout=layout, service=service)
    return record


def _process_cwd(pid: int) -> Path | None:
    proc_cwd = Path(f"/proc/{pid}/cwd")
    if proc_cwd.exists() or proc_cwd.is_symlink():
        try:
            return proc_cwd.resolve(strict=True)
        except OSError:
            return None
    try:
        result = subprocess.run(  # noqa: S603 - fixed lsof argv and validated numeric PID.
            (_lsof_executable(), "-a", "-p", str(pid), "-d", "cwd", "-Fn"),
            check=False,
            capture_output=True,
            text=True,
            timeout=2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in result.stdout.splitlines():
        if line.startswith("n"):
            try:
                return Path(line[1:]).resolve(strict=True)
            except OSError:
                return None
    return None


def _record_leader_matches(record: PidRecord) -> bool:
    if _process_start_token(record.pid) != record.start_token:
        return False
    leader_cwd = _process_cwd(record.pid)
    if leader_cwd is None or not _path_is_within(leader_cwd, Path(record.repository_root)):
        return False
    if (
        record.listener_identities
        and _process_command_fingerprint(record.pid) != record.leader_command_fingerprint
    ):
        return False
    try:
        return os.getpgid(record.pid) == record.pgid
    except (OSError, ProcessLookupError):
        return False


def _recorded_listener_matches(record: PidRecord) -> bool:
    for identity in record.listener_identities:
        if not _identity_matches(identity):
            continue
        listener_cwd = _process_cwd(identity.pid)
        if listener_cwd is None or not _path_is_within(listener_cwd, Path(record.repository_root)):
            continue
        try:
            if os.getpgid(identity.pid) == record.pgid:
                return True
        except (OSError, ProcessLookupError):
            continue
    return False


def record_has_live_process(record: PidRecord) -> bool:
    """Return whether the recorded leader or listener still proves continuity."""
    return _record_leader_matches(record) or _recorded_listener_matches(record)


def record_owns_listener(record: PidRecord, listener: Listener) -> bool:
    """Prove a listener belongs to the recorded private process group."""
    listener_cwd = _process_cwd(listener.pid)
    if listener_cwd is None or not _path_is_within(listener_cwd, Path(record.repository_root)):
        return False
    if _record_leader_matches(record):
        try:
            return os.getpgid(listener.pid) == record.pgid
        except (OSError, ProcessLookupError):
            return False
    for identity in record.listener_identities:
        if identity.pid == listener.pid and _identity_matches(identity):
            try:
                return os.getpgid(listener.pid) == record.pgid
            except (OSError, ProcessLookupError):
                return False
    return False


def _lsof_executable() -> str:
    executable = shutil.which("lsof")
    if executable is None and Path("/usr/sbin/lsof").is_file():
        executable = "/usr/sbin/lsof"
    if executable is None:
        msg = "lsof is required for foreign-listener detection"
        raise DevRuntimeError(msg)
    return executable


def listeners_for_port(port: int) -> tuple[Listener, ...]:  # noqa: C901 - strict lsof parser.
    """Inspect one port inside the exclusive repository block."""
    if port not in EXCLUSIVE_PORTS:
        msg = f"refusing to inspect port outside 4130-4139: {port}"
        raise DevRuntimeError(msg)
    command = (
        _lsof_executable(),
        "-nP",
        "-Fpcn",
        f"-iTCP:{port}",
        "-sTCP:LISTEN",
    )
    try:
        result = subprocess.run(  # noqa: S603 - validated lsof path and numeric port.
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"listener inspection failed for port {port}: {exc}"
        raise DevRuntimeError(msg) from exc
    if result.returncode == 1 and not result.stdout.strip():
        return ()
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        msg = f"lsof failed for port {port}: {detail}"
        raise DevRuntimeError(msg)

    listeners: list[Listener] = []
    current_pid: int | None = None
    current_command = "unknown"
    for line in result.stdout.splitlines():
        if not line:
            continue
        field, value = line[0], line[1:]
        if field == "p":
            try:
                current_pid = int(value)
            except ValueError:
                current_pid = None
            current_command = "unknown"
        elif field == "c" and current_pid is not None:
            current_command = value or "unknown"
        elif field == "n" and current_pid is not None:
            listeners.append(Listener(pid=current_pid, command=current_command, endpoint=value))
    return tuple(listeners)


def _listener_is_loopback(listener: Listener, port: int) -> bool:
    return listener.endpoint == f"{LOOPBACK_HOST}:{port}"


def _listener_description(listener: Listener) -> str:
    return f"pid={listener.pid} command={listener.command!r} endpoint={listener.endpoint!r}"


def _pid_record_status(
    layout: RuntimeLayout, service: ServiceSpec
) -> tuple[PidRecord | None, str | None]:
    try:
        return read_pid_record(layout, service), None
    except DevRuntimeError as exc:
        return None, str(exc)


def _inspect_allocated_port(
    layout: RuntimeLayout,
    service: ServiceSpec,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    record, record_error = _pid_record_status(layout, service)
    listeners = listeners_for_port(service.port)
    if record_error is not None:
        errors.append(record_error)
    elif record is not None and not record_has_live_process(record):
        warnings.append(f"{service.key}: stale PID record will be removed by dev:up/dev:down")
    elif record is not None:
        try:
            current_fingerprint = service_input_fingerprint(layout.root, service)
        except DevRuntimeError as exc:
            errors.append(str(exc))
        else:
            if current_fingerprint != record.input_fingerprint:
                warnings.append(f"{service.key}: service inputs changed; dev:up will restart it")
    for listener in listeners:
        inspection = (
            f"lsof -nP -iTCP:{service.port} -sTCP:LISTEN => {_listener_description(listener)}"
        )
        if not _listener_is_loopback(listener, service.port):
            errors.append(
                f"{service.key}: listener is not bound exclusively to {LOOPBACK_HOST}; {inspection}"
            )
        elif record is None or not record_owns_listener(record, listener):
            errors.append(f"{service.key}: foreign process holds allocated port; {inspection}")
    return errors, warnings


def run_preflight(
    layout: RuntimeLayout, services: Sequence[ServiceSpec], *, emit: bool = True
) -> None:
    """Inspect the entire exclusive port block without signaling processes."""
    _ensure_directory(layout.root / "evidence", layout.root)
    verify_repository_and_ignore(layout)
    errors: list[str] = []
    warnings: list[str] = []
    services_by_port = {service.port: service for service in services}
    if set(services_by_port) != set(EXPECTED_PORTS.values()):
        msg = "preflight received an incomplete or unexpected service allocation"
        raise DevRuntimeError(msg)
    for port in EXCLUSIVE_PORTS:
        service = services_by_port.get(port)
        if service is None:
            for listener in listeners_for_port(port):
                inspection = (
                    f"lsof -nP -iTCP:{port} -sTCP:LISTEN => {_listener_description(listener)}"
                )
                errors.append(f"reserved port {port} is held by a foreign process; {inspection}")
            continue
        port_errors, port_warnings = _inspect_allocated_port(layout, service)
        errors.extend(port_errors)
        warnings.extend(port_warnings)
    if errors:
        raise DevRuntimeError("preflight failed:\n  - " + "\n  - ".join(errors))
    if emit:
        for warning in warnings:
            _emit(f"[warn] {warning}")
        allocated = f"{EXCLUSIVE_PORTS[0]}-{EXCLUSIVE_PORTS[-1]}"
        _emit(
            f"[ok] preflight: exclusive block {allocated} is free or repository-owned on "
            f"{LOOPBACK_HOST}; "
            ".dev/ is local and git-ignored"
        )


def validate_service_commands(root: Path, services: Sequence[ServiceSpec]) -> None:
    """Reject missing launch inputs or commands that omit fixed bind arguments."""
    errors: list[str] = []
    checked_executables: set[str] = set()
    for service in services:
        executable = service.command[0]
        if executable not in checked_executables and shutil.which(executable) is None:
            errors.append(f"required executable is not on PATH: {executable}")
        checked_executables.add(executable)
        for relative_path in service.required_paths:
            path = root / relative_path
            if not _path_is_within(path, root) or not path.exists():
                errors.append(
                    f"{service.key}: required repository path is missing: {relative_path}"
                )
        if service.command.count(LOOPBACK_HOST) != 1:
            errors.append(f"{service.key}: command must bind exactly once to {LOOPBACK_HOST}")
        if service.command.count(str(service.port)) != 1:
            errors.append(f"{service.key}: command must declare port {service.port} exactly once")
        try:
            service_input_fingerprint(root, service)
        except DevRuntimeError as exc:
            errors.append(str(exc))
    if errors:
        raise DevRuntimeError("cannot start services:\n  - " + "\n  - ".join(errors))


def _log_path(layout: RuntimeLayout, service: ServiceSpec) -> Path:
    return layout.logs / f"{service.key}.log"


def _tail_log(path: Path, byte_limit: int = 4096) -> str:
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        with path.open("rb") as source:
            source.seek(0, os.SEEK_END)
            length = source.tell()
            source.seek(max(0, length - byte_limit))
            return source.read(byte_limit).decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _rollback_unrecorded_process(process: subprocess.Popen[bytes], start_token: str | None) -> None:
    """Best-effort cleanup for a child that failed before its PID record committed."""
    if process.poll() is not None:
        return
    current_token = _process_start_token(process.pid)
    if start_token is not None and current_token != start_token:
        return
    try:
        pgid = os.getpgid(process.pid)
        if pgid == process.pid and pgid != os.getpgrp():
            os.killpg(pgid, signal.SIGTERM)
        else:
            process.terminate()
    except (OSError, ProcessLookupError):
        return
    try:
        process.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        if start_token is None or _process_start_token(process.pid) == start_token:
            with suppress(OSError, ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=1.0)


def start_service(layout: RuntimeLayout, service: ServiceSpec) -> PidRecord:
    """Transactionally start and record one private service process group."""
    log_path = _log_path(layout, service)
    instance_id = str(uuid.uuid4())
    input_fingerprint = service_input_fingerprint(layout.root, service)
    environment = os.environ.copy()
    environment.update(
        {
            "HOST": LOOPBACK_HOST,
            "PORT": str(service.port),
            "COMPOSE_PROJECT_NAME": REPOSITORY_NAME,
            "AQX_DEV_SERVICE": service.key,
            "AQX_DEV_INSTANCE_ID": instance_id,
            "AQX_SERVICE_INPUT_SHA256": input_fingerprint,
            "AQX_BIND_HOST": LOOPBACK_HOST,
            "AQX_PORT": str(service.port),
            "AQX_ARTIFACT_ROOT": str(layout.artifacts),
            "AQX_PLAYWRIGHT_PROFILE": str(layout.playwright_profile),
            "COVERAGE_FILE": str(layout.cache / "coverage" / ".coverage"),
            "HYPOTHESIS_STORAGE_DIRECTORY": str(layout.cache / "hypothesis"),
            "PYTHONUNBUFFERED": "1",
            "PYTHONPYCACHEPREFIX": str(layout.cache / "pycache"),
            "TMPDIR": str(layout.tmp),
            "UV_CACHE_DIR": str(layout.cache / "uv"),
            "XDG_CACHE_HOME": str(layout.cache / "xdg"),
        }
    )
    with _safe_open_append(log_path) as log:
        log.write(
            f"\n[{_now_iso()}] starting service={service.key} argv={json.dumps(service.command)}\n"
        )
        try:
            process = subprocess.Popen(  # noqa: S603 - immutable shell-free argv.
                service.command,
                cwd=layout.root,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            msg = f"could not start {service.key}: {exc}"
            raise DevRuntimeError(msg) from exc

    start_token: str | None = None
    leader_command_fingerprint: str | None = None
    try:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            start_token = _process_start_token(process.pid)
            leader_command_fingerprint = _process_command_fingerprint(process.pid)
            if start_token is not None and leader_command_fingerprint is not None:
                break
            if process.poll() is not None:
                break
            time.sleep(0.02)
        if start_token is None or leader_command_fingerprint is None or process.poll() is not None:
            detail = _tail_log(log_path)
            suffix = f"\n{detail}" if detail else ""
            msg = f"{service.key} exited before ownership could be recorded{suffix}"
            raise DevRuntimeError(msg)  # noqa: TRY301 - outer transaction owns rollback.
        try:
            pgid = os.getpgid(process.pid)
        except OSError as exc:
            msg = f"could not identify {service.key} process group: {exc}"
            raise DevRuntimeError(msg) from exc
        if pgid != process.pid or pgid == os.getpgrp():
            msg = f"{service.key} did not start in a private process group"
            raise DevRuntimeError(msg)  # noqa: TRY301 - outer transaction owns rollback.

        record = PidRecord(
            schema_version=PID_SCHEMA_VERSION,
            repository=REPOSITORY_NAME,
            repository_root=str(layout.root.resolve(strict=True)),
            instance_id=instance_id,
            service=service.key,
            host=LOOPBACK_HOST,
            port=service.port,
            pid=process.pid,
            pgid=pgid,
            start_token=start_token,
            leader_command_fingerprint=leader_command_fingerprint,
            argv=service.command,
            log_path=str(log_path.relative_to(layout.root)),
            started_at=_now_iso(),
            input_fingerprint=input_fingerprint,
        )
        write_pid_record(layout, service, record)
    except BaseException:
        _rollback_unrecorded_process(process, start_token)
        raise
    _emit(f"[start] {service.key}: pid={record.pid} log={record.log_path}")
    return record


def _group_members(pgid: int) -> tuple[ProcessIdentity, ...]:
    try:
        result = subprocess.run(  # noqa: S603 - resolved executable; fixed argv; no shell.
            (_required_executable("ps"), "-axo", "pid=,pgid="),
            check=False,
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"could not enumerate process group {pgid}: {exc}"
        raise DevRuntimeError(msg) from exc
    if result.returncode != 0:
        msg = f"could not enumerate process group {pgid}"
        raise DevRuntimeError(msg)
    identities: list[ProcessIdentity] = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) != PROCESS_LIST_FIELD_COUNT:
            continue
        try:
            pid, candidate_pgid = (int(field) for field in fields)
        except ValueError:
            continue
        if candidate_pgid != pgid or pid <= 1:
            continue
        token = _process_start_token(pid)
        command_fingerprint = _process_command_fingerprint(pid)
        if token is not None and command_fingerprint is not None:
            identities.append(
                ProcessIdentity(
                    pid=pid,
                    start_token=token,
                    command_fingerprint=command_fingerprint,
                )
            )
    return tuple(identities)


def _owned_group_snapshot(record: PidRecord) -> tuple[ProcessIdentity, ...]:
    if record.pgid <= 1 or record.pgid == os.getpgrp():
        msg = f"refusing unsafe process group for {record.service}: pgid={record.pgid}"
        raise DevRuntimeError(msg)
    if not record_has_live_process(record):
        return ()
    members = _group_members(record.pgid)
    if not members:
        return ()
    known_pids = {record.pid, *(item.pid for item in record.listener_identities)}
    if not any(item.pid in known_pids for item in members):
        msg = f"refusing to signal unverified process group {record.pgid} for {record.service}"
        raise DevRuntimeError(msg)
    return members


def stop_service(  # noqa: C901,PLR0912,PLR0915 - one auditable signal transaction.
    layout: RuntimeLayout, service: ServiceSpec, timeout: float = DEFAULT_STOP_TIMEOUT_SECONDS
) -> bool:
    """Stop only a fully verified private process group and remove its record."""
    path = _record_path(layout, service)
    record = read_pid_record(layout, service)
    if record is None:
        return False
    members = _owned_group_snapshot(record)
    if not members:
        stale_listeners = listeners_for_port(service.port)
        if stale_listeners:
            detail = "; ".join(_listener_description(listener) for listener in stale_listeners)
            msg = f"stale {service.key} record retained because its listener survives: {detail}"
            raise DevRuntimeError(msg)
        _unlink_private_child(
            layout.pids,
            path,
            "PID record",
            expected_payload=_record_to_json(record),
        )
        _emit(f"[stale] {service.key}: removed PID record without signalling a process")
        return False

    initial_listeners = listeners_for_port(service.port)
    unowned_initial = [
        listener for listener in initial_listeners if not record_owns_listener(record, listener)
    ]
    if unowned_initial:
        detail = "; ".join(_listener_description(listener) for listener in unowned_initial)
        msg = f"refusing to stop {service.key} while its port has an unowned listener: {detail}"
        raise DevRuntimeError(msg)

    try:
        os.killpg(record.pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError as exc:
        msg = f"could not stop {service.key} pid={record.pid}: {exc}"
        raise DevRuntimeError(msg) from exc

    deadline = time.monotonic() + max(0.0, timeout)
    remaining = _group_members(record.pgid)
    while remaining and time.monotonic() < deadline:
        time.sleep(0.05)
        remaining = _group_members(record.pgid)
    if remaining:
        original_members = {identity.pid: identity for identity in members}
        reused_members = [
            identity
            for identity in remaining
            if identity.pid in original_members and identity != original_members[identity.pid]
        ]
        if reused_members:
            detail = ", ".join(str(identity.pid) for identity in reused_members)
            msg = f"refusing SIGKILL after process identity changed for {service.key}: {detail}"
            raise DevRuntimeError(msg)
        try:
            os.killpg(record.pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            msg = f"could not kill owned {service.key} process group {record.pgid}: {exc}"
            raise DevRuntimeError(msg) from exc
        kill_deadline = time.monotonic() + 2.0
        remaining = _group_members(record.pgid)
        while remaining and time.monotonic() < kill_deadline:
            time.sleep(0.05)
            remaining = _group_members(record.pgid)
    if remaining:
        detail = ", ".join(str(item.pid) for item in remaining)
        msg = f"owned {service.key} processes did not stop: {detail}"
        raise DevRuntimeError(msg)

    remaining_listeners = listeners_for_port(service.port)
    if remaining_listeners:
        detail = "; ".join(_listener_description(listener) for listener in remaining_listeners)
        msg = (
            f"{service.key} listener survived outside the recorded process group; "
            f"PID record retained: {detail}"
        )
        raise DevRuntimeError(msg)

    _unlink_private_child(
        layout.pids,
        path,
        "PID record",
        expected_payload=_record_to_json(record),
    )
    _emit(f"[stop] {service.key}: stopped owned process group {record.pgid}")
    return True


def _api_payload_readiness(payload: Mapping[str, object]) -> tuple[bool, str]:
    fields = {
        "schema_version",
        "service",
        "status",
        "artifact_store",
        "port",
        "instance_id",
    }
    expected = {
        "service": "artifact-api",
        "status": "ready",
        "artifact_store": "readable",
    }
    if set(payload) != fields:
        return False, "artifact API readiness fields do not match the contract"
    if any(payload.get(key) != value for key, value in expected.items()):
        return False, "artifact API readiness contract mismatch"
    return True, "artifact API configuration and artifact store are ready"


def _viewer_payload_readiness(
    payload: Mapping[str, object], *, service_key: str
) -> tuple[bool, str]:
    fields = {"schema_version", "service", "status", "mode", "port", "instance_id"}
    expected_mode = "development" if service_key == "web" else "production-build"
    if set(payload) != fields:
        return False, "viewer readiness fields do not match the contract"
    if (
        payload.get("service") != "viewer"
        or payload.get("status") != "ready"
        or payload.get("mode") != expected_mode
    ):
        return False, "viewer readiness contract mismatch"
    return True, f"viewer {expected_mode} listener is ready"


def _evidence_payload_readiness(payload: Mapping[str, object]) -> tuple[bool, str]:
    fields = {
        "schema_version",
        "service",
        "status",
        "manifest_status",
        "artifact_count",
        "port",
        "instance_id",
    }
    artifact_count = payload.get("artifact_count")
    if set(payload) != fields:
        return False, "evidence readiness fields do not match the contract"
    if (
        payload.get("service") != "evidence-server"
        or payload.get("status") != "ready"
        or payload.get("manifest_status") != "verified"
        or type(artifact_count) is not int
        or artifact_count < 0
    ):
        return False, "evidence server manifest readiness contract mismatch"
    return True, "evidence manifest and registered artifacts are verified"


def _payload_readiness(
    service: ServiceSpec,
    payload: object,
    *,
    expected_instance_id: str,
) -> tuple[bool, str]:
    """Validate the exact semantic contract expected from one owned service."""
    if not isinstance(payload, dict) or not all(isinstance(key, str) for key in payload):
        return False, "readiness JSON must be an object with string keys"
    typed_payload = cast("dict[str, object]", payload)
    common_error = next(
        (
            detail
            for valid, detail in (
                (
                    typed_payload.get("schema_version") == "1.0.0",
                    "readiness schema_version is not 1.0.0",
                ),
                (
                    typed_payload.get("port") == service.port,
                    "readiness port does not match the allocated service port",
                ),
                (
                    typed_payload.get("instance_id") == expected_instance_id,
                    "readiness instance identity does not match the PID record",
                ),
            )
            if not valid
        ),
        None,
    )
    if common_error is not None:
        return False, common_error
    validators = {
        "api": _api_payload_readiness,
        "web": lambda value: _viewer_payload_readiness(value, service_key="web"),
        "playwright": lambda value: _viewer_payload_readiness(value, service_key="playwright"),
        "evidence": _evidence_payload_readiness,
    }
    validator = validators.get(service.key)
    if validator is None:
        return False, f"unsupported readiness contract for {service.key}"
    return validator(typed_payload)


def probe_http_readiness(  # noqa: PLR0911 - malformed HTTP states fail immediately.
    service: ServiceSpec,
    expected_instance_id: str,
    request_timeout: float = 1.0,
) -> tuple[bool, str]:
    """Fetch and validate one identity-bound semantic readiness document."""
    connection = http.client.HTTPConnection(
        LOOPBACK_HOST,
        service.port,
        timeout=max(MINIMUM_HTTP_TIMEOUT_SECONDS, request_timeout),
    )
    try:
        connection.request(
            "GET",
            service.health_path,
            headers={
                "Accept": "application/json",
                "Connection": "close",
                "Host": f"{LOOPBACK_HOST}:{service.port}",
            },
        )
        response = connection.getresponse()
        content_length = response.getheader("Content-Length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_READY_BODY_BYTES:
                    return False, "readiness document exceeds size limit"
            except ValueError:
                return False, "invalid readiness Content-Length"
        body = response.read(MAX_READY_BODY_BYTES + 1)
        if len(body) > MAX_READY_BODY_BYTES:
            return False, "readiness document exceeds size limit"
        if response.status != HTTP_OK:
            return False, f"HTTP {response.status}"
        content_type = response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json" and not content_type.endswith("+json"):
            return False, f"unexpected readiness content type {content_type or '<missing>'}"
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, "readiness response is not valid UTF-8 JSON"
        return _payload_readiness(
            service,
            payload,
            expected_instance_id=expected_instance_id,
        )
    except (OSError, http.client.HTTPException) as exc:
        return False, f"HTTP probe failed: {exc}"
    finally:
        connection.close()


def health_once(  # noqa: C901,PLR0911 - ownership failures must not fall through.
    layout: RuntimeLayout, service: ServiceSpec
) -> HealthResult:
    """Observe process, listener, and HTTP readiness for one owned service."""
    try:
        record = read_pid_record(layout, service, missing_ok=False)
    except DevRuntimeError as exc:
        return HealthResult(ready=False, terminal=True, detail=str(exc))
    if record is None:  # read_pid_record(missing_ok=False) guarantees this branch is unreachable.
        return HealthResult(ready=False, terminal=True, detail="missing PID record")
    try:
        current_fingerprint = service_input_fingerprint(layout.root, service)
    except DevRuntimeError as exc:
        return HealthResult(ready=False, terminal=True, detail=str(exc))
    if current_fingerprint != record.input_fingerprint:
        return HealthResult(
            ready=False,
            terminal=True,
            detail="service inputs changed after this process started",
        )
    if record.listener_identities and not _record_leader_matches(record):
        return HealthResult(
            ready=False,
            terminal=True,
            detail="owned service leader identity changed after readiness",
        )
    if not record_has_live_process(record):
        return HealthResult(ready=False, terminal=True, detail="owned process is not running")
    try:
        listeners = listeners_for_port(service.port)
    except DevRuntimeError as exc:
        return HealthResult(ready=False, terminal=True, detail=str(exc))
    if not listeners:
        return HealthResult(ready=False, terminal=False, detail="no listening socket yet")
    identities: list[ProcessIdentity] = []
    for listener in listeners:
        if not _listener_is_loopback(listener, service.port):
            return HealthResult(
                ready=False,
                terminal=True,
                detail=f"listener escaped loopback: {_listener_description(listener)}",
            )
        if not record_owns_listener(record, listener):
            return HealthResult(
                ready=False,
                terminal=True,
                detail=f"foreign listener detected: {_listener_description(listener)}",
            )
        token = _process_start_token(listener.pid)
        command_fingerprint = _process_command_fingerprint(listener.pid)
        if token is None or command_fingerprint is None:
            return HealthResult(
                ready=False,
                terminal=False,
                detail=f"listener pid {listener.pid} disappeared",
            )
        identities.append(
            ProcessIdentity(
                pid=listener.pid,
                start_token=token,
                command_fingerprint=command_fingerprint,
            )
        )
    ready, detail = probe_http_readiness(service, record.instance_id)
    return HealthResult(
        ready=ready,
        terminal=False,
        detail=detail,
        listener_identities=tuple(identities),
    )


def _poll_health_once(
    layout: RuntimeLayout,
    services: Sequence[ServiceSpec],
    last_results: dict[str, HealthResult],
) -> bool:
    all_ready = True
    for service in services:
        result = health_once(layout, service)
        last_results[service.key] = result
        if not result.ready:
            all_ready = False
            if result.terminal:
                msg = f"health failed for {service.key} ({service.ready_url}): {result.detail}"
                raise DevRuntimeError(msg)
            continue
        if not result.listener_identities:
            continue
        record = read_pid_record(layout, service, missing_ok=False)
        if record is None:
            msg = f"missing PID record for ready service {service.key}"
            raise DevRuntimeError(msg)
        identities = tuple(sorted(result.listener_identities, key=lambda identity: identity.pid))
        leader_command_fingerprint = _process_command_fingerprint(record.pid)
        if leader_command_fingerprint is None:
            leader_command_fingerprint = record.leader_command_fingerprint
        if (
            record.listener_identities != identities
            or record.leader_command_fingerprint != leader_command_fingerprint
        ):
            write_pid_record(
                layout,
                service,
                replace(
                    record,
                    listener_identities=identities,
                    leader_command_fingerprint=leader_command_fingerprint,
                ),
            )
    return all_ready


def wait_for_health(
    layout: RuntimeLayout,
    services: Sequence[ServiceSpec],
    timeout: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
    *,
    emit: bool = True,
) -> None:
    """Poll every selected service until all are ready or a bounded failure occurs."""
    deadline = time.monotonic() + max(0.0, timeout)
    last_results: dict[str, HealthResult] = {}
    while True:
        all_ready = _poll_health_once(layout, services, last_results)
        if all_ready:
            if emit:
                for service in services:
                    _emit(f"[ok] {service.key}: ready at {service.ready_url}")
            return
        if time.monotonic() >= deadline:
            details = "; ".join(
                f"{service.key}: {last_results[service.key].detail}" for service in services
            )
            msg = f"health timed out after {timeout:.1f}s ({details})"
            raise DevRuntimeError(msg)
        time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))


def _remove_stale_record(layout: RuntimeLayout, service: ServiceSpec) -> None:
    record = read_pid_record(layout, service)
    if record is not None and not record_has_live_process(record):
        _unlink_private_child(
            layout.pids,
            _record_path(layout, service),
            "PID record",
            expected_payload=_record_to_json(record),
        )
        _emit(f"[stale] {service.key}: removed stale PID record")


def run_up(
    layout: RuntimeLayout,
    services: Sequence[ServiceSpec],
    health_timeout: float = DEFAULT_HEALTH_TIMEOUT_SECONDS,
) -> tuple[PidRecord, ...]:
    """Start the full stack transactionally and return only newly started records."""
    run_preflight(layout, services)
    validate_service_commands(layout.root, services)
    started: list[tuple[ServiceSpec, PidRecord]] = []
    try:
        for service in services:
            _remove_stale_record(layout, service)
            record = read_pid_record(layout, service)
            if record is not None:
                current = health_once(layout, service)
                if current.ready:
                    _emit(f"[reuse] {service.key}: pid={record.pid} is already ready")
                    continue
                stop_service(layout, service)
            record = start_service(layout, service)
            started.append((service, record))
        wait_for_health(layout, services, health_timeout)
        return tuple(record for _service, record in started)
    except BaseException:
        rollback_errors: list[str] = []
        for service, _record in reversed(started):
            try:
                stop_service(layout, service)
            except DevRuntimeError as exc:
                rollback_errors.append(str(exc))
        if rollback_errors:
            _emit(
                "[error] rollback failures:\n  - " + "\n  - ".join(rollback_errors),
                error=True,
            )
        raise


def run_down_owned(
    layout: RuntimeLayout,
    services: Sequence[ServiceSpec],
    token_path: Path,
    stop_timeout: float = DEFAULT_STOP_TIMEOUT_SECONDS,
) -> None:
    """Stop only exact instances named by a caller token, leaving reused services alive."""
    entries = read_ownership_token(layout, token_path)
    by_key = {service.key: service for service in services}
    errors: list[str] = []
    for entry in reversed(entries):
        service = by_key[entry.service]
        try:
            current = read_pid_record(layout, service)
            if current is None or current.instance_id != entry.instance_id:
                continue
            stop_service(layout, service, stop_timeout)
        except DevRuntimeError as exc:
            errors.append(str(exc))
    destination = _validate_ownership_token_path(layout, token_path)
    if not errors:
        _unlink_private_child(
            layout.tmp,
            destination,
            "ownership token",
            expected_payload=_ownership_token_payload(layout, entries),
        )
    if errors:
        raise DevRuntimeError(
            "owned teardown could not safely stop every started service:\n  - "
            + "\n  - ".join(errors)
        )
    _emit(f"[ok] owned down: stopped {len(entries)} caller-started service(s)")


def run_down(
    layout: RuntimeLayout,
    services: Sequence[ServiceSpec],
    stop_timeout: float = DEFAULT_STOP_TIMEOUT_SECONDS,
) -> None:
    """Stop every recorded repository service while preserving foreign holders."""
    errors: list[str] = []
    for service in reversed(services):
        try:
            stop_service(layout, service, stop_timeout)
        except DevRuntimeError as exc:
            errors.append(str(exc))
    if errors:
        raise DevRuntimeError(
            "dev:down could not safely stop every service:\n  - " + "\n  - ".join(errors)
        )
    service_names = {service.port: service.key for service in services}
    remaining_foreign = [
        f"{service_names.get(port, 'reserved')}: port {port} is still held; "
        f"{_listener_description(listener)}"
        for port in EXCLUSIVE_PORTS
        for listener in listeners_for_port(port)
    ]
    if remaining_foreign:
        raise DevRuntimeError(
            "dev:down left processes it does not own untouched:\n  - "
            + "\n  - ".join(remaining_foreign)
        )
    _emit("[ok] down: no repository-owned development services are running")


def _non_negative_float(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        msg = "expected a number"
        raise argparse.ArgumentTypeError(msg) from exc
    if not math.isfinite(value) or value < 0 or value > MAX_CLI_TIMEOUT_SECONDS:
        msg = f"expected a finite number from 0 through {MAX_CLI_TIMEOUT_SECONDS:g}"
        raise argparse.ArgumentTypeError(msg)
    return value


def build_parser() -> argparse.ArgumentParser:
    """Build the strict non-shell command-line contract."""
    parser = argparse.ArgumentParser(
        description="Manage this repository's isolated development services."
    )
    subparsers = parser.add_subparsers(dest="action", required=True)
    subparsers.add_parser("preflight", help="verify port, process, and .dev ownership")
    up = subparsers.add_parser("up", help="start all four repository services")
    up.add_argument(
        "--timeout",
        type=_non_negative_float,
        default=DEFAULT_HEALTH_TIMEOUT_SECONDS,
        help="seconds to wait for HTTP readiness (default: %(default)s)",
    )
    up.add_argument(
        "--ownership-token",
        type=Path,
        help="write the exact caller-started service identities beneath .dev/tmp",
    )
    health = subparsers.add_parser("health", help="poll real HTTP readiness for every service")
    health.add_argument(
        "--timeout",
        type=_non_negative_float,
        default=DEFAULT_HEALTH_TIMEOUT_SECONDS,
        help="seconds to wait for HTTP readiness (default: %(default)s)",
    )
    down = subparsers.add_parser("down", help="stop only recorded repository processes")
    down.add_argument(
        "--timeout",
        type=_non_negative_float,
        default=DEFAULT_STOP_TIMEOUT_SECONDS,
        help="seconds to wait before killing a still-running owned PID (default: %(default)s)",
    )
    down.add_argument(
        "--ownership-token",
        type=Path,
        help="stop only exact instances named by this caller token",
    )
    return parser


def _write_caller_token_or_rollback(
    layout: RuntimeLayout,
    services: Sequence[ServiceSpec],
    token_path: Path,
    records: Sequence[PidRecord],
) -> None:
    try:
        write_ownership_token(layout, token_path, records)
    except BaseException:
        by_key = {service.key: service for service in services}
        for record in reversed(records):
            current = read_pid_record(layout, by_key[record.service])
            if current is not None and current.instance_id == record.instance_id:
                stop_service(layout, by_key[record.service])
        raise


def _run_action(
    arguments: argparse.Namespace,
    layout: RuntimeLayout,
    services: Sequence[ServiceSpec],
) -> None:
    action = cast("str", arguments.action)
    if action == "preflight":
        run_preflight(layout, services)
        return
    if action == "up":
        records = run_up(layout, services, cast("float", arguments.timeout))
        token_path = cast("Path | None", arguments.ownership_token)
        if token_path is not None:
            _write_caller_token_or_rollback(layout, services, token_path, records)
        return
    if action == "health":
        run_preflight(layout, services, emit=False)
        wait_for_health(layout, services, cast("float", arguments.timeout))
        return
    if action == "down":
        token_path = cast("Path | None", arguments.ownership_token)
        if token_path is None:
            run_down(layout, services, cast("float", arguments.timeout))
        else:
            run_down_owned(
                layout,
                services,
                token_path,
                cast("float", arguments.timeout),
            )
        return
    msg = f"unsupported action: {action}"
    raise DevRuntimeError(msg)


def main(argv: Sequence[str] | None = None) -> int:
    """Execute one serialized lifecycle action and return a stable status code."""
    arguments = build_parser().parse_args(argv)
    layout = RuntimeLayout.for_root(REPOSITORY_ROOT)
    try:
        ensure_runtime_layout(layout)
        ports = load_ports(layout.root / "ports.env")
        services = build_services(ports)
        with runtime_lock(layout):
            _run_action(arguments, layout, services)
    except KeyboardInterrupt:
        _emit("[error] interrupted", error=True)
        return 130
    except DevRuntimeError as exc:
        _emit(f"[error] {exc}", error=True)
        return 1
    else:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
