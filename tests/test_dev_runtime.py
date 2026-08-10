"""Behavioral tests for repository-local development process isolation."""

from __future__ import annotations

import http.client
import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from scripts import dev

if TYPE_CHECKING:
    from pathlib import Path


PROCESS_SLEEP_SECONDS = 60
MICROSECONDS_PER_SECOND = 1_000_000
TEST_INSTANCE_ID = "12345678-1234-4234-8234-123456789abc"


class _Response:
    def __init__(self, body: bytes, content_type: str, status: int = dev.HTTP_OK) -> None:
        self.status = status
        self._body = body
        self._headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
        }

    def getheader(self, name: str, default: str | None = None) -> str | None:
        return self._headers.get(name, default)

    def read(self, _limit: int) -> bytes:
        return self._body


class _Connection:
    def __init__(self, response: _Response) -> None:
        self.response = response

    def request(self, *_args: object, **_kwargs: object) -> None:
        return

    def getresponse(self) -> _Response:
        return self.response

    def close(self) -> None:
        return


def _mock_http(
    monkeypatch: pytest.MonkeyPatch,
    *,
    body: bytes,
    content_type: str = "application/json",
    status: int = dev.HTTP_OK,
) -> None:
    response = _Response(body, content_type, status)

    def connection_factory(*_args: object, **_kwargs: object) -> _Connection:
        return _Connection(response)

    monkeypatch.setattr(http.client, "HTTPConnection", connection_factory)


def _layout(tmp_path: Path) -> dev.RuntimeLayout:
    root = tmp_path / "repository"
    root.mkdir()
    layout = dev.RuntimeLayout.for_root(root)
    dev.ensure_runtime_layout(layout)
    return layout


def _services() -> tuple[dev.ServiceSpec, ...]:
    return dev.build_services(dev.EXPECTED_PORTS)


def _record_for(layout: dev.RuntimeLayout, service: dev.ServiceSpec) -> dev.PidRecord:
    return dev.PidRecord(
        schema_version=dev.PID_SCHEMA_VERSION,
        repository=dev.REPOSITORY_NAME,
        repository_root=str(layout.root.resolve()),
        instance_id=TEST_INSTANCE_ID,
        service=service.key,
        host=dev.LOOPBACK_HOST,
        port=service.port,
        pid=32140,
        pgid=32140,
        start_token="control-file-process",
        leader_command_fingerprint="1" * 64,
        argv=service.command,
        log_path=f".dev/logs/{service.key}.log",
        started_at="2026-08-10T00:00:00+00:00",
        input_fingerprint="0" * 64,
    )


def test_ports_contract_and_commands_are_exactly_loopback_only() -> None:
    """Every launched command names one assigned port and IPv4 loopback."""
    ports = dev.load_ports(dev.REPOSITORY_ROOT / "ports.env")

    assert ports == dict(dev.EXPECTED_PORTS)
    assert tuple(ports.values()) == (4130, 4131, 4132, 4133)
    for service in dev.build_services(ports):
        assert service.command.count(dev.LOOPBACK_HOST) == 1
        assert service.command.count(str(service.port)) == 1
        assert service.ready_url.startswith(f"http://{dev.LOOPBACK_HOST}:")


def test_ports_contract_rejects_shell_syntax(tmp_path: Path) -> None:
    """The port contract is data and is never evaluated as shell input."""
    ports_file = tmp_path / "ports.env"
    ports_file.write_text(
        "PORT_0=$(echo 4130)\nPORT_1=4131\nPORT_2=4132\nPORT_3=4133\n",
        encoding="utf-8",
    )

    with pytest.raises(dev.DevRuntimeError, match="literal NAME=INTEGER"):
        dev.load_ports(ports_file)


def test_ports_contract_rejects_drift_into_reserved_port(tmp_path: Path) -> None:
    """Only the four allocated ports are inspected or launched."""
    ports_file = tmp_path / "ports.env"
    ports_file.write_text(
        "PORT_0=4134\nPORT_1=4131\nPORT_2=4132\nPORT_3=4133\n",
        encoding="utf-8",
    )

    with pytest.raises(dev.DevRuntimeError, match="may only be 4130-4133"):
        dev.load_ports(ports_file)


def test_runtime_layout_rejects_symlinked_dev_directory(tmp_path: Path) -> None:
    """Runtime state cannot be redirected outside the repository."""
    root = tmp_path / "repository"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / ".dev").symlink_to(outside, target_is_directory=True)

    with pytest.raises(dev.DevRuntimeError, match="runtime path escapes repository"):
        dev.ensure_runtime_layout(dev.RuntimeLayout.for_root(root))


def test_pid_record_rejects_extra_top_level_and_listener_fields(tmp_path: Path) -> None:
    """Unknown JSON cannot expand the authority granted by a PID record."""
    layout = _layout(tmp_path)
    service = _services()[0]
    path = layout.pids / "api.json"
    dev.write_pid_record(layout, service, _record_for(layout, service))
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["unexpected"] = True
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(dev.DevRuntimeError, match="fields do not match schema"):
        dev.read_pid_record(layout, service)

    dev.write_pid_record(layout, service, _record_for(layout, service))
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["listener_identities"] = [{"pid": 32141, "start_token": "listener", "unexpected": True}]
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(dev.DevRuntimeError, match=r"listener_identities.*fields"):
        dev.read_pid_record(layout, service)


def test_pid_record_leaf_symlink_is_never_followed(tmp_path: Path) -> None:
    """Kill authority never comes from a redirected leaf path."""
    layout = _layout(tmp_path)
    service = _services()[0]
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    outside.chmod(dev.PRIVATE_FILE_MODE)
    (layout.pids / "api.json").symlink_to(outside)

    with pytest.raises(dev.DevRuntimeError, match="must not be a symlink"):
        dev.read_pid_record(layout, service)


def test_ownership_token_rejects_a_symlinked_parent(tmp_path: Path) -> None:
    """A parent swap cannot redirect the token used by owned teardown."""
    layout = _layout(tmp_path)
    token = layout.tmp / "owner.json"
    dev.write_ownership_token(layout, token, ())
    real_tmp = layout.dev / "tmp-real"
    layout.tmp.rename(real_tmp)
    layout.tmp.symlink_to(real_tmp, target_is_directory=True)

    with pytest.raises(dev.DevRuntimeError, match="parent is not a private directory"):
        dev.read_ownership_token(layout, token)


def test_pid_record_path_swap_cannot_change_the_opened_payload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A coordinated leaf replacement cannot redirect an already-open descriptor."""
    layout = _layout(tmp_path)
    service = _services()[0]
    expected = _record_for(layout, service)
    path = layout.pids / "api.json"
    dev.write_pid_record(layout, service, expected)
    backup = layout.pids / "api-original.json"
    outside = tmp_path / "outside.json"
    outside.write_text('{"unexpected":true}', encoding="utf-8")
    original_read = os.read
    swapped = False

    def swap_after_open(descriptor: int, size: int) -> bytes:
        nonlocal swapped
        chunk = original_read(descriptor, size)
        if not swapped:
            swapped = True
            path.rename(backup)
            path.symlink_to(outside)
        return chunk

    monkeypatch.setattr(os, "read", swap_after_open)

    with pytest.raises(dev.DevRuntimeError, match="changed while it was read"):
        dev.read_pid_record(layout, service)

    assert path.is_symlink()


def test_pid_record_parent_swap_remains_bound_to_open_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Replacing `.dev/pids` after open cannot redirect the relative child read."""
    layout = _layout(tmp_path)
    service = _services()[0]
    expected = _record_for(layout, service)
    dev.write_pid_record(layout, service, expected)
    original_pids = layout.dev / "pids-original"
    foreign_pids = tmp_path / "foreign-pids"
    foreign_pids.mkdir(mode=dev.PRIVATE_DIRECTORY_MODE)
    (foreign_pids / "api.json").write_text('{"unexpected":true}', encoding="utf-8")
    (foreign_pids / "api.json").chmod(dev.PRIVATE_FILE_MODE)
    original_open = os.open
    swapped = False

    def swap_parent_after_open(
        target: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        nonlocal swapped
        descriptor = original_open(target, flags, mode, dir_fd=dir_fd)
        if not swapped and target == "pids" and dir_fd is not None:
            swapped = True
            layout.pids.rename(original_pids)
            layout.pids.symlink_to(foreign_pids, target_is_directory=True)
        return descriptor

    monkeypatch.setattr(os, "open", swap_parent_after_open)
    actual = dev.read_pid_record(layout, service)

    assert actual == expected
    assert layout.pids.is_symlink()


def test_pid_record_intermediate_dev_swap_remains_bound_to_open_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Replacing `.dev` after open cannot redirect a later `pids` open."""
    layout = _layout(tmp_path)
    service = _services()[0]
    expected = _record_for(layout, service)
    dev.write_pid_record(layout, service, expected)
    original_dev = layout.root / ".dev-original"
    foreign_dev = tmp_path / "foreign-dev"
    foreign_pids = foreign_dev / "pids"
    foreign_dev.mkdir(mode=dev.PRIVATE_DIRECTORY_MODE)
    foreign_pids.mkdir(mode=dev.PRIVATE_DIRECTORY_MODE)
    (foreign_pids / "api.json").write_text('{"unexpected":true}', encoding="utf-8")
    (foreign_pids / "api.json").chmod(dev.PRIVATE_FILE_MODE)
    original_open = os.open
    swapped = False

    def swap_dev_after_open(
        target: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        nonlocal swapped
        descriptor = original_open(target, flags, mode, dir_fd=dir_fd)
        if not swapped and target == ".dev" and dir_fd is not None:
            swapped = True
            layout.dev.rename(original_dev)
            layout.dev.symlink_to(foreign_dev, target_is_directory=True)
        return descriptor

    monkeypatch.setattr(os, "open", swap_dev_after_open)
    actual = dev.read_pid_record(layout, service)

    assert actual == expected
    assert layout.dev.is_symlink()


@pytest.mark.parametrize("runtime_file", ["lock", "log"])
def test_runtime_lock_and_log_open_remain_bound_to_open_dev_ancestor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    runtime_file: str,
) -> None:
    """An intermediate `.dev` swap cannot redirect locks or logs outside the repo."""
    layout = _layout(tmp_path)
    destination = layout.lock if runtime_file == "lock" else layout.logs / "test.log"
    original_dev = layout.root / ".dev-original"
    foreign_dev = tmp_path / "foreign-dev"
    foreign_dev.mkdir(mode=dev.PRIVATE_DIRECTORY_MODE)
    (foreign_dev / "logs").mkdir(mode=dev.PRIVATE_DIRECTORY_MODE)
    original_open = os.open
    swapped = False

    def swap_dev_after_open(
        target: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        nonlocal swapped
        descriptor = original_open(target, flags, mode, dir_fd=dir_fd)
        if not swapped and target == ".dev" and dir_fd is not None:
            swapped = True
            layout.dev.rename(original_dev)
            layout.dev.symlink_to(foreign_dev, target_is_directory=True)
        return descriptor

    monkeypatch.setattr(os, "open", swap_dev_after_open)
    with dev._safe_open_append(destination) as output:
        output.write("repository-owned\n")

    relative = destination.relative_to(layout.dev)
    assert (original_dev / relative).read_text(encoding="utf-8") == "repository-owned\n"
    assert not (foreign_dev / relative).exists()


def test_control_json_rejects_duplicate_keys(tmp_path: Path) -> None:
    """A duplicate field cannot overwrite the identity a reviewer saw first."""
    layout = _layout(tmp_path)
    service = _services()[0]
    path = layout.pids / "api.json"
    payload = json.dumps(dev._record_to_json(_record_for(layout, service)), sort_keys=True)
    duplicate = payload.replace(
        '"schema_version": 2',
        '"schema_version": 2, "schema_version": 2',
        1,
    )
    path.write_text(duplicate, encoding="utf-8")
    path.chmod(dev.PRIVATE_FILE_MODE)

    with pytest.raises(dev.DevRuntimeError, match="cannot parse PID record"):
        dev.read_pid_record(layout, service)


def test_preflight_creates_artifact_directories_and_rejects_foreign_listener(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preflight creates owned stores and identifies an unowned holder."""
    layout = _layout(tmp_path)
    services = _services()
    service = services[0]
    foreign = dev.Listener(
        pid=os.getpid(),
        command="foreign-server",
        endpoint=f"{dev.LOOPBACK_HOST}:{service.port}",
    )

    def verify_ignore(_layout_value: dev.RuntimeLayout) -> None:
        return

    def find_listeners(port: int) -> tuple[dev.Listener, ...]:
        return (foreign,) if port == service.port else ()

    monkeypatch.setattr(dev, "verify_repository_and_ignore", verify_ignore)
    monkeypatch.setattr(dev, "listeners_for_port", find_listeners)

    with pytest.raises(dev.DevRuntimeError, match="foreign process holds allocated port"):
        dev.run_preflight(layout, services)

    assert layout.artifacts.is_dir()
    assert (layout.root / "evidence").is_dir()


def test_preflight_rejects_non_loopback_listener(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even an owned port may never listen on wildcard interfaces."""
    layout = _layout(tmp_path)
    services = _services()
    service = services[0]
    escaped = dev.Listener(pid=os.getpid(), command="escaped", endpoint=f"*:{service.port}")

    def verify_ignore(_layout_value: dev.RuntimeLayout) -> None:
        return

    def find_listeners(_port: int) -> tuple[dev.Listener, ...]:
        return (escaped,)

    monkeypatch.setattr(dev, "verify_repository_and_ignore", verify_ignore)
    monkeypatch.setattr(dev, "listeners_for_port", find_listeners)

    with pytest.raises(dev.DevRuntimeError, match=r"not bound exclusively to 127\.0\.0\.1"):
        dev.run_preflight(layout, services)


def test_preflight_inspects_unallocated_reserved_ports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A foreign listener on 4134-4139 fails the exclusive-block gate."""
    layout = _layout(tmp_path)
    reserved_port = 4137
    foreign = dev.Listener(
        pid=os.getpid(),
        command="foreign-server",
        endpoint=f"{dev.LOOPBACK_HOST}:{reserved_port}",
    )
    monkeypatch.setattr(dev, "verify_repository_and_ignore", lambda _layout_value: None)
    monkeypatch.setattr(
        dev,
        "listeners_for_port",
        lambda port: (foreign,) if port == reserved_port else (),
    )

    with pytest.raises(dev.DevRuntimeError, match="reserved port 4137"):
        dev.run_preflight(layout, _services())


def test_readiness_requires_semantic_json_not_only_open_http_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An open HTTP socket with a generic response is not readiness."""
    service = _services()[0]
    _mock_http(monkeypatch, body=b"up", content_type="text/plain")
    ready, detail = dev.probe_http_readiness(service, TEST_INSTANCE_ID)

    assert not ready
    assert "content type" in detail


def test_readiness_accepts_exact_api_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the versioned artifact API readiness contract is accepted for 4130."""
    service = _services()[0]
    _mock_http(
        monkeypatch,
        body=(
            b'{"schema_version":"1.0.0","service":"artifact-api",'
            b'"status":"ready","artifact_store":"readable","port":4130,'
            b'"instance_id":"12345678-1234-4234-8234-123456789abc"}'
        ),
        content_type="application/json; charset=utf-8",
    )
    ready, detail = dev.probe_http_readiness(service, TEST_INSTANCE_ID)

    assert ready
    assert "artifact store" in detail


@pytest.mark.parametrize(
    ("service_index", "payload"),
    [
        (
            1,
            {
                "schema_version": "1.0.0",
                "service": "viewer",
                "status": "ready",
                "mode": "development",
                "port": 4131,
                "instance_id": TEST_INSTANCE_ID,
            },
        ),
        (
            2,
            {
                "schema_version": "1.0.0",
                "service": "viewer",
                "status": "ready",
                "mode": "production-build",
                "port": 4132,
                "instance_id": TEST_INSTANCE_ID,
            },
        ),
        (
            3,
            {
                "schema_version": "1.0.0",
                "service": "evidence-server",
                "status": "ready",
                "manifest_status": "verified",
                "artifact_count": 0,
                "port": 4133,
                "instance_id": TEST_INSTANCE_ID,
            },
        ),
    ],
)
def test_each_service_requires_its_exact_contract(
    service_index: int,
    payload: dict[str, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Viewer proxy and evidence readiness cannot be impersonated by generic JSON."""
    service = _services()[service_index]
    _mock_http(monkeypatch, body=json.dumps(payload).encode())

    ready, _detail = dev.probe_http_readiness(service, TEST_INSTANCE_ID)

    assert ready


def test_wrong_service_identity_is_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    """A syntactically healthy response for another process is never accepted."""
    _mock_http(
        monkeypatch,
        body=(
            b'{"schema_version":"1.0.0","service":"foreign","status":"ready",'
            b'"artifact_store":"readable","port":4130,'
            b'"instance_id":"12345678-1234-4234-8234-123456789abc"}'
        ),
    )

    ready, detail = dev.probe_http_readiness(_services()[0], TEST_INSTANCE_ID)

    assert not ready
    assert "mismatch" in detail


def test_stale_runtime_instance_cannot_impersonate_readiness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A prior process on the same fixed port cannot satisfy the current PID record."""
    _mock_http(
        monkeypatch,
        body=(
            b'{"schema_version":"1.0.0","service":"artifact-api",'
            b'"status":"ready","artifact_store":"readable","port":4130,'
            b'"instance_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}'
        ),
    )

    ready, detail = dev.probe_http_readiness(_services()[0], TEST_INSTANCE_ID)

    assert not ready
    assert "instance identity" in detail


def test_stale_pid_identity_is_removed_without_signalling_reused_pid(tmp_path: Path) -> None:
    """A PID whose birth token changed is never signalled."""
    layout = _layout(tmp_path)
    service = _services()[0]
    process = subprocess.Popen(  # noqa: S603 - fixed interpreter and inert test program.
        (sys.executable, "-c", f"import time; time.sleep({PROCESS_SLEEP_SECONDS})"),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )
    try:
        mismatched_token = f"mismatch:{process.pid}"
        record = dev.PidRecord(
            schema_version=dev.PID_SCHEMA_VERSION,
            repository=dev.REPOSITORY_NAME,
            repository_root=str(layout.root.resolve(strict=True)),
            instance_id="pid-reuse-test",
            service=service.key,
            host=dev.LOOPBACK_HOST,
            port=service.port,
            pid=process.pid,
            pgid=os.getpgid(process.pid),
            start_token=mismatched_token,
            leader_command_fingerprint="1" * 64,
            argv=service.command,
            log_path=str((layout.logs / f"{service.key}.log").relative_to(layout.root)),
            started_at="2026-08-10T00:00:00+00:00",
            input_fingerprint="0" * 64,
        )
        dev.write_pid_record(layout, service, record)

        stopped = dev.stop_service(layout, service, timeout=0)

        assert not stopped
        assert process.poll() is None
        assert not (layout.pids / f"{service.key}.json").exists()
    finally:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


@pytest.mark.skipif(sys.platform != "darwin", reason="Darwin libproc contract")
def test_darwin_process_birth_token_includes_microsecond_precision() -> None:
    """Darwin kill authority never falls back to second-resolution `ps` output."""
    token = dev._process_start_token(os.getpid())

    assert token is not None
    platform_name, seconds, microseconds = token.split(":")
    assert platform_name == "darwin"
    assert int(seconds) > 0
    assert 0 <= int(microseconds) < MICROSECONDS_PER_SECOND


def test_process_identity_rejects_same_birth_token_with_changed_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reused or exec-replaced PID cannot pass on its birth token alone."""
    identity = dev.ProcessIdentity(
        pid=32144,
        start_token="same-birth-token",
        command_fingerprint="1" * 64,
    )
    monkeypatch.setattr(dev, "_process_start_token", lambda _pid: identity.start_token)
    monkeypatch.setattr(dev, "_process_command_fingerprint", lambda _pid: "2" * 64)

    assert not dev._identity_matches(identity)


def test_listener_inspection_refuses_port_outside_exclusive_block() -> None:
    """The supervisor never inspects any sibling-owned port."""
    with pytest.raises(dev.DevRuntimeError, match="outside 4130-4139"):
        dev.listeners_for_port(4140)


def test_listener_child_cwd_may_be_inside_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pnpm child in apps/web remains owned while outside paths do not."""
    layout = _layout(tmp_path)
    app_cwd = layout.root / "apps" / "web"
    app_cwd.mkdir(parents=True)
    service = _services()[1]
    listener = dev.Listener(pid=32123, command="node", endpoint="127.0.0.1:4131")
    identity = dev.ProcessIdentity(
        pid=listener.pid,
        start_token="listener-token",
        command_fingerprint="2" * 64,
    )
    record = dev.PidRecord(
        schema_version=dev.PID_SCHEMA_VERSION,
        repository=dev.REPOSITORY_NAME,
        repository_root=str(layout.root.resolve()),
        instance_id="within-repository-child",
        service=service.key,
        host=dev.LOOPBACK_HOST,
        port=service.port,
        pid=32122,
        pgid=32122,
        start_token="leader-token",
        leader_command_fingerprint="1" * 64,
        argv=service.command,
        log_path=".dev/logs/web.log",
        started_at="2026-08-10T00:00:00+00:00",
        input_fingerprint="0" * 64,
        listener_identities=(identity,),
    )
    monkeypatch.setattr(dev, "_record_leader_matches", lambda _record: False)
    monkeypatch.setattr(dev, "_identity_matches", lambda _identity: True)
    monkeypatch.setattr(dev, "_process_cwd", lambda _pid: app_cwd.resolve())
    monkeypatch.setattr(os, "getpgid", lambda _pid: record.pgid)

    assert dev.record_owns_listener(record, listener)


def test_exec_chain_may_settle_before_readiness_but_not_change_afterward(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Capture the final exec identity at readiness, then enforce it immutably."""
    layout = _layout(tmp_path)
    service = _services()[0]
    record = _record_for(layout, service)
    final_command_fingerprint = "2" * 64
    listener_identity = dev.ProcessIdentity(
        pid=32141,
        start_token="listener-token",
        command_fingerprint="3" * 64,
    )
    monkeypatch.setattr(dev, "_process_start_token", lambda _pid: record.start_token)
    monkeypatch.setattr(
        dev,
        "_process_command_fingerprint",
        lambda pid: final_command_fingerprint if pid == record.pid else "3" * 64,
    )
    monkeypatch.setattr(dev, "_process_cwd", lambda _pid: layout.root.resolve())
    monkeypatch.setattr(os, "getpgid", lambda _pid: record.pgid)

    assert dev._record_leader_matches(record)

    settled = replace(
        record,
        leader_command_fingerprint=final_command_fingerprint,
        listener_identities=(listener_identity,),
    )
    assert dev._record_leader_matches(settled)

    changed_after_readiness = replace(settled, leader_command_fingerprint="4" * 64)
    monkeypatch.setattr(dev, "read_pid_record", lambda *_args, **_kwargs: changed_after_readiness)
    monkeypatch.setattr(
        dev,
        "service_input_fingerprint",
        lambda *_args, **_kwargs: changed_after_readiness.input_fingerprint,
    )

    result = dev.health_once(layout, service)

    assert not result.ready
    assert result.terminal
    assert "leader identity changed" in result.detail


def test_start_failure_rolls_back_unrecorded_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A PID-record failure cannot leave the just-spawned private group alive."""
    layout = _layout(tmp_path)
    command = (
        sys.executable,
        "-c",
        f"import time; time.sleep({PROCESS_SLEEP_SECONDS})",
    )
    service = replace(_services()[0], command=command, input_paths=())
    spawned_pids: list[int] = []

    def fail_record(
        _layout_value: dev.RuntimeLayout,
        _service_value: dev.ServiceSpec,
        record_value: dev.PidRecord,
    ) -> None:
        spawned_pids.append(record_value.pid)
        raise dev.DevRuntimeError("injected PID-record failure")

    monkeypatch.setattr(dev, "write_pid_record", fail_record)

    with pytest.raises(dev.DevRuntimeError, match="injected PID-record failure"):
        dev.start_service(layout, service)

    assert len(spawned_pids) == 1
    spawned_pid = spawned_pids[0]
    deadline = time.monotonic() + 2
    while dev._process_start_token(spawned_pid) is not None and time.monotonic() < deadline:
        time.sleep(0.01)
    assert dev._process_start_token(spawned_pid) is None


def test_stop_retains_record_when_term_handler_detaches_listener(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A TERM-time setsid escape is reported without discarding kill authority."""
    layout = _layout(tmp_path)
    service = _services()[0]
    identity = dev.ProcessIdentity(
        pid=32140,
        start_token="owned-start",
        command_fingerprint="1" * 64,
    )
    record = replace(
        _record_for(layout, service),
        pid=identity.pid,
        pgid=identity.pid,
        start_token=identity.start_token,
        listener_identities=(identity,),
    )
    dev.write_pid_record(layout, service, record)
    initial_listener = dev.Listener(
        pid=identity.pid,
        command="owned-server",
        endpoint=f"{dev.LOOPBACK_HOST}:{service.port}",
    )
    detached_listener = dev.Listener(
        pid=32145,
        command="detached-server",
        endpoint=f"{dev.LOOPBACK_HOST}:{service.port}",
    )
    listener_snapshots = iter(((initial_listener,), (detached_listener,)))
    signals: list[tuple[int, int]] = []
    monkeypatch.setattr(dev, "_owned_group_snapshot", lambda _record: (identity,))
    monkeypatch.setattr(dev, "_group_members", lambda _pgid: ())
    monkeypatch.setattr(dev, "listeners_for_port", lambda _port: next(listener_snapshots))
    monkeypatch.setattr(dev, "record_owns_listener", lambda *_args: True)
    monkeypatch.setattr(os, "killpg", lambda pgid, sig: signals.append((pgid, sig)))

    with pytest.raises(dev.DevRuntimeError, match="listener survived outside"):
        dev.stop_service(layout, service)

    assert signals == [(record.pgid, signal.SIGTERM)]
    assert (layout.pids / "api.json").is_file()


def test_stop_refuses_to_unlink_a_replaced_pid_record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teardown never erases a newer instance's ownership proof."""
    layout = _layout(tmp_path)
    service = _services()[0]
    original = _record_for(layout, service)
    replacement_record = replace(original, instance_id="replacement-instance")
    dev.write_pid_record(layout, service, original)
    replaced = False

    def replace_record_before_unlink(_port: int) -> tuple[dev.Listener, ...]:
        nonlocal replaced
        if not replaced:
            replaced = True
            dev.write_pid_record(layout, service, replacement_record)
        return ()

    monkeypatch.setattr(dev, "_owned_group_snapshot", lambda _record: ())
    monkeypatch.setattr(dev, "listeners_for_port", replace_record_before_unlink)

    with pytest.raises(dev.DevRuntimeError, match="changed since it was authorized"):
        dev.stop_service(layout, service)

    assert dev.read_pid_record(layout, service) == replacement_record


def test_empty_ownership_token_never_stops_reused_services(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lifecycle caller that reused the stack owns no teardown authority."""
    layout = _layout(tmp_path)
    token = layout.tmp / "reused-stack.json"
    dev.write_ownership_token(layout, token, ())

    def unexpected_stop(*_args: object, **_kwargs: object) -> bool:
        pytest.fail("reused service must not be stopped")

    monkeypatch.setattr(dev, "stop_service", unexpected_stop)

    dev.run_down_owned(layout, _services(), token)

    assert not token.exists()


def test_ownership_token_stops_only_matching_started_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Caller teardown is bound to an exact service instance, not a fixed port."""
    layout = _layout(tmp_path)
    services = _services()
    service = services[0]
    record = dev.PidRecord(
        schema_version=dev.PID_SCHEMA_VERSION,
        repository=dev.REPOSITORY_NAME,
        repository_root=str(layout.root.resolve()),
        instance_id=TEST_INSTANCE_ID,
        service=service.key,
        host=dev.LOOPBACK_HOST,
        port=service.port,
        pid=32120,
        pgid=32120,
        start_token="test-process-identity",
        leader_command_fingerprint="1" * 64,
        argv=service.command,
        log_path=".dev/logs/api.log",
        started_at="2026-08-10T00:00:00+00:00",
        input_fingerprint="0" * 64,
    )
    token = layout.tmp / "started-stack.json"
    dev.write_ownership_token(layout, token, (record,))
    stopped: list[str] = []

    def record_stop(
        _layout: dev.RuntimeLayout,
        selected: dev.ServiceSpec,
        _timeout: float,
    ) -> bool:
        stopped.append(selected.key)
        return True

    monkeypatch.setattr(dev, "read_pid_record", lambda *_args, **_kwargs: record)
    monkeypatch.setattr(dev, "stop_service", record_stop)

    dev.run_down_owned(layout, services, token)

    assert stopped == ["api"]
    assert not token.exists()


def test_health_refuses_to_reuse_a_process_after_required_source_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bind reuse to the exact service inputs rather than a stale healthy socket."""
    layout = _layout(tmp_path)
    source = layout.root / "service-input.txt"
    source.write_text("first revision\n", encoding="utf-8")
    service = replace(_services()[0], input_paths=("service-input.txt",))
    record = dev.PidRecord(
        schema_version=dev.PID_SCHEMA_VERSION,
        repository=dev.REPOSITORY_NAME,
        repository_root=str(layout.root.resolve()),
        instance_id=TEST_INSTANCE_ID,
        service=service.key,
        host=dev.LOOPBACK_HOST,
        port=service.port,
        pid=32130,
        pgid=32130,
        start_token="source-revision-process",
        leader_command_fingerprint="1" * 64,
        argv=service.command,
        log_path=".dev/logs/api.log",
        started_at="2026-08-10T00:00:00+00:00",
        input_fingerprint=dev.service_input_fingerprint(layout.root, service),
    )
    monkeypatch.setattr(dev, "read_pid_record", lambda *_args, **_kwargs: record)
    source.write_text("second revision\n", encoding="utf-8")

    result = dev.health_once(layout, service)

    assert not result.ready
    assert result.terminal
    assert "inputs changed" in result.detail


@pytest.mark.parametrize("raw_timeout", ["nan", "inf", "-inf", "120.0001"])
def test_cli_rejects_non_finite_or_unbounded_timeouts(raw_timeout: str) -> None:
    """No lifecycle command may disable its deadline with a float edge case."""
    with pytest.raises(SystemExit):
        dev.build_parser().parse_args(("health", "--timeout", raw_timeout))
