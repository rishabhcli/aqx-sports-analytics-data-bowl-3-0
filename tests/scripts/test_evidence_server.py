"""Security properties for the manifest-gated evidence server."""

from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import threading
import time
from contextlib import suppress
from http import HTTPStatus
from http.client import HTTPMessage
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import pytest

from scripts import evidence_server

if TYPE_CHECKING:
    from pathlib import Path, PurePosixPath


def _manifest_document(entries: list[dict[str, object]]) -> dict[str, object]:
    return {
        "schema_version": evidence_server.MANIFEST_SCHEMA,
        "producer_command": "test helper",
        "seed": "none",
        "artifacts": entries,
    }


def _write_manifest(root: Path, artifacts: dict[str, bytes]) -> None:
    entries: list[dict[str, object]] = []
    for relative, payload in artifacts.items():
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(payload)
        entries.append(
            {
                "path": relative,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "bytes": len(payload),
                "media_type": "application/json",
            }
        )
    (root / evidence_server.MANIFEST_NAME).write_text(
        json.dumps(_manifest_document(entries)),
        encoding="utf-8",
    )


def _write_raw_manifest(root: Path, document: dict[str, object]) -> None:
    (root / evidence_server.MANIFEST_NAME).write_text(
        json.dumps(document),
        encoding="utf-8",
    )


def _approve_root(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    monkeypatch.setattr(evidence_server, "EXPECTED_EVIDENCE_ROOT", root.resolve())
    snapshot_root = root.parent / f"{root.name}-snapshots"
    snapshot_root.mkdir(mode=0o700)
    monkeypatch.setattr(evidence_server, "EXPECTED_SNAPSHOT_ROOT", snapshot_root.resolve())


def _run_read_request(
    root: Path,
    request_path: str,
    *,
    head: bool,
) -> tuple[list[HTTPStatus], list[tuple[str, str]], bytes, bool]:
    """Exercise the handler without opening a TCP listener."""
    handler: Any = object.__new__(evidence_server.EvidenceHandler)
    handler.server = SimpleNamespace(
        evidence_root=root,
        server_port=evidence_server.EVIDENCE_PORT,
        instance_id="12345678-1234-4234-8234-123456789abc",
    )
    headers = HTTPMessage()
    headers["Host"] = f"127.0.0.1:{evidence_server.EVIDENCE_PORT}"
    handler.headers = headers
    handler.path = request_path
    handler.wfile = io.BytesIO()
    handler.close_connection = False
    statuses: list[HTTPStatus] = []
    response_headers: list[tuple[str, str]] = []

    def send_response(status_code: int, message: str | None = None) -> None:
        del message
        statuses.append(HTTPStatus(status_code))

    def send_header(name: str, value: str) -> None:
        response_headers.append((name, value))

    def end_headers() -> None:
        return

    handler.send_response = send_response
    handler.send_header = send_header
    handler.end_headers = end_headers
    if head:
        handler.do_HEAD()
    else:
        handler.do_GET()
    return statuses, response_headers, handler.wfile.getvalue(), handler.close_connection


def _run_raw_request(request: bytes) -> bytes:
    """Run one raw HTTP request over a local socket pair without binding a port."""
    server_socket, client_socket = socket.socketpair()
    client_socket.settimeout(1)
    server: Any = object.__new__(evidence_server.EvidenceServer)
    server.server_port = evidence_server.EVIDENCE_PORT
    try:
        client_socket.sendall(request)
        client_socket.shutdown(socket.SHUT_WR)
        evidence_server.EvidenceHandler(server_socket, ("127.0.0.1", 0), server)
        server_socket.close()
        chunks: list[bytes] = []
        while chunk := client_socket.recv(64 * 1024):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        server_socket.close()
        client_socket.close()


def test_manifest_validates_registered_regular_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A digest-matched regular file is admitted and can be read by descriptor."""
    _approve_root(monkeypatch, tmp_path)
    _write_manifest(tmp_path, {"tier-0/status.json": b'{"status":"verified"}'})

    manifest = evidence_server.validate_manifest(tmp_path)
    destination = io.BytesIO()
    with evidence_server.open_registered_artifact(tmp_path, "tier-0/status.json") as artifact:
        artifact.stream_to(destination)

    assert len(manifest.artifacts) == 1
    assert artifact.entry.path == "tier-0/status.json"
    assert destination.getvalue() == b'{"status":"verified"}'


def test_manifest_refuses_parent_traversal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Encoded or literal parent traversal never escapes the approved root."""
    _approve_root(monkeypatch, tmp_path)
    _write_manifest(tmp_path, {})

    with (
        pytest.raises(evidence_server.EvidenceManifestError, match="safe relative"),
        evidence_server.open_registered_artifact(tmp_path, "%2e%2e/secret.txt"),
    ):
        pytest.fail("unsafe traversal was opened")


def test_manifest_refuses_noncanonical_percent_encoded_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The allowlist itself must use one canonical spelling for every admitted path."""
    _approve_root(monkeypatch, tmp_path)
    payload = b"{}"
    (tmp_path / "report.json").write_bytes(payload)
    _write_raw_manifest(
        tmp_path,
        _manifest_document(
            [
                {
                    "path": "report%2Ejson",
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "bytes": len(payload),
                    "media_type": "application/json",
                }
            ]
        ),
    )

    with pytest.raises(evidence_server.EvidenceManifestError, match="not canonical"):
        evidence_server.validate_manifest(tmp_path)


def test_manifest_refuses_symlinked_artifact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Descriptor-relative O_NOFOLLOW rejects a symlink even when its target is in-root."""
    _approve_root(monkeypatch, tmp_path)
    payload = b"{}"
    target = tmp_path / "target.json"
    target.write_bytes(payload)
    (tmp_path / "link.json").symlink_to(target)
    (tmp_path / evidence_server.MANIFEST_NAME).write_text(
        json.dumps(
            {
                "schema_version": evidence_server.MANIFEST_SCHEMA,
                "producer_command": "test helper",
                "seed": "none",
                "artifacts": [
                    {
                        "path": "link.json",
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "bytes": len(payload),
                        "media_type": "application/json",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(evidence_server.EvidenceManifestError, match="opened safely"):
        evidence_server.validate_manifest(tmp_path)


def test_manifest_refuses_tampered_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Any mutation after manifest generation makes readiness fail closed."""
    _approve_root(monkeypatch, tmp_path)
    _write_manifest(tmp_path, {"metric.json": b'{"value":1}'})
    (tmp_path / "metric.json").write_text('{"value":2}', encoding="utf-8")

    with pytest.raises(evidence_server.EvidenceManifestError, match="manifest digest"):
        evidence_server.validate_manifest(tmp_path)


def test_unregistered_regular_file_is_not_served(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A readable file is not evidence until the generated manifest admits it."""
    _approve_root(monkeypatch, tmp_path)
    _write_manifest(tmp_path, {})
    (tmp_path / "unregistered.json").write_text("{}", encoding="utf-8")

    with (
        pytest.raises(evidence_server.EvidenceManifestError, match="not registered"),
        evidence_server.open_registered_artifact(tmp_path, "unregistered.json"),
    ):
        pytest.fail("unregistered artifact was opened")


def test_manifest_refuses_declared_total_artifact_bytes_over_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Individually valid entries cannot aggregate beyond the Tier 0 corpus cap."""
    _approve_root(monkeypatch, tmp_path)
    entries = [
        {
            "path": f"report-{index}.json",
            "sha256": "0" * 64,
            "bytes": evidence_server.MAX_ARTIFACT_BYTES,
            "media_type": "application/json",
        }
        for index in range(
            evidence_server.MAX_TOTAL_ARTIFACT_BYTES // evidence_server.MAX_ARTIFACT_BYTES + 1
        )
    ]
    _write_raw_manifest(tmp_path, _manifest_document(entries))

    with pytest.raises(evidence_server.EvidenceManifestError, match="total artifact-byte"):
        evidence_server.validate_manifest(tmp_path)


@pytest.mark.parametrize(
    "payload",
    [
        (
            b'{"schema_version":"evidence-manifest/v1","producer_command":"test",'
            b'"seed":"","seed":"none","artifacts":[]}'
        ),
        (
            b'{"schema_version":"evidence-manifest/v1","producer_command":"test",'
            b'"seed":"none","artifacts":[{"path":"report.json",'
            b'"path":"substituted.json","sha256":"'
            + b"0" * 64
            + b'","bytes":0,"media_type":"application/json"}]}'
        ),
    ],
    ids=("top-level", "nested-entry"),
)
def test_manifest_refuses_duplicate_json_keys(
    payload: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No parser layer may silently apply last-key-wins semantics."""
    _approve_root(monkeypatch, tmp_path)
    (tmp_path / evidence_server.MANIFEST_NAME).write_bytes(payload)

    with pytest.raises(evidence_server.EvidenceManifestError, match="duplicate JSON keys"):
        evidence_server.validate_manifest(tmp_path)


def test_snapshot_support_proves_create_unlink_and_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Readiness exercises the private snapshot lifecycle instead of only opening its root."""
    _approve_root(monkeypatch, tmp_path)
    snapshot_root = evidence_server.EXPECTED_SNAPSHOT_ROOT
    original_fsync = os.fsync
    fsynced_descriptors: list[int] = []

    def record_fsync(descriptor: int) -> None:
        fsynced_descriptors.append(descriptor)
        original_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", record_fsync)

    evidence_server.validate_snapshot_support()

    assert len(fsynced_descriptors) == 1
    with pytest.raises(OSError, match="Bad file descriptor"):
        os.fstat(fsynced_descriptors[0])
    assert list(snapshot_root.iterdir()) == []


def test_snapshot_support_fails_closed_when_snapshot_cannot_be_fsynced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scratch filesystem lacking the required finalization primitive is not ready."""
    _approve_root(monkeypatch, tmp_path)

    def refuse_fsync(_descriptor: int) -> None:
        error = OSError()
        raise error

    monkeypatch.setattr(os, "fsync", refuse_fsync)

    with pytest.raises(evidence_server.EvidenceManifestError, match="finalized safely"):
        evidence_server.validate_snapshot_support()

    assert list(evidence_server.EXPECTED_SNAPSHOT_ROOT.iterdir()) == []


def test_registered_artifact_opens_source_once_and_streams_snapshot_in_bounded_chunks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path swap cannot replace the source copied into the bounded response snapshot."""
    _approve_root(monkeypatch, tmp_path)
    payload = b"a" * (evidence_server.STREAM_CHUNK_BYTES * 2 + 17)
    _write_manifest(tmp_path, {"report.json": payload})
    artifact_path = tmp_path / "report.json"
    displaced_path = tmp_path / "report.original.json"
    original_open = evidence_server._open_relative_regular  # noqa: SLF001
    artifact_open_count = 0

    def open_then_swap(root_fd: int, relative: PurePosixPath) -> int:
        nonlocal artifact_open_count
        descriptor = original_open(root_fd, relative)
        if relative.as_posix() == "report.json":
            artifact_open_count += 1
            artifact_path.replace(displaced_path)
            artifact_path.write_bytes(b"tampered replacement")
        return descriptor

    original_read = os.read
    requested_read_sizes: list[int] = []

    def record_read(descriptor: int, byte_count: int) -> bytes:
        requested_read_sizes.append(byte_count)
        return original_read(descriptor, byte_count)

    monkeypatch.setattr(evidence_server, "_open_relative_regular", open_then_swap)
    monkeypatch.setattr(os, "read", record_read)
    destination = io.BytesIO()

    with evidence_server.open_registered_artifact(tmp_path, "report.json") as artifact:
        requested_read_sizes.clear()
        artifact.stream_to(destination)

    assert artifact_open_count == 1
    assert destination.getvalue() == payload
    assert requested_read_sizes == [
        evidence_server.STREAM_CHUNK_BYTES,
        evidence_server.STREAM_CHUNK_BYTES,
        17,
        1,
    ]


def test_stream_uses_digest_admitted_snapshot_after_same_size_source_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An in-place source mutation after admission cannot alter emitted bytes."""
    _approve_root(monkeypatch, tmp_path)
    admitted = b"digest-admitted-evidence"
    mutated = b"same-size-mutated-bytes!"
    assert len(admitted) == len(mutated)
    _write_manifest(tmp_path, {"report.json": admitted})
    destination = io.BytesIO()

    with evidence_server.open_registered_artifact(tmp_path, "report.json") as artifact:
        (tmp_path / "report.json").write_bytes(mutated)
        artifact.stream_to(destination)

    assert destination.getvalue() == admitted


def test_head_and_readiness_both_fail_closed_on_digest_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HEAD validates the same manifest bytes that determine readiness, without a body."""
    _approve_root(monkeypatch, tmp_path)
    payload = b'{"status":"verified"}'
    _write_manifest(tmp_path, {"status.json": payload})

    statuses, response_headers, body, close_connection = _run_read_request(
        tmp_path,
        "/artifacts/status.json",
        head=True,
    )

    assert statuses == [HTTPStatus.OK]
    assert ("Content-Length", str(len(payload))) in response_headers
    assert body == b""
    assert close_connection is False

    (tmp_path / "status.json").write_bytes(b'{"status":"tampered"}')

    head_statuses, _, head_body, _ = _run_read_request(
        tmp_path,
        "/artifacts/status.json",
        head=True,
    )
    get_statuses, _, get_body, _ = _run_read_request(
        tmp_path,
        "/artifacts/status.json",
        head=False,
    )
    ready_statuses, _, ready_body, _ = _run_read_request(
        tmp_path,
        "/health/ready",
        head=True,
    )

    assert head_statuses == [HTTPStatus.SERVICE_UNAVAILABLE]
    assert get_statuses == [HTTPStatus.SERVICE_UNAVAILABLE]
    assert ready_statuses == [HTTPStatus.SERVICE_UNAVAILABLE]
    assert head_body == ready_body == b""
    assert json.loads(get_body) == {
        "error": {"code": "EVIDENCE_MANIFEST_NOT_READY", "retryable": True}
    }


def test_unregistered_http_artifact_remains_a_nonretryable_not_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a valid manifest's absent path maps to 404; infrastructure failures do not."""
    _approve_root(monkeypatch, tmp_path)
    _write_manifest(tmp_path, {})

    statuses, _, body, close_connection = _run_read_request(
        tmp_path,
        "/artifacts/missing.json",
        head=False,
    )

    assert statuses == [HTTPStatus.NOT_FOUND]
    assert json.loads(body) == {"error": {"code": "EVIDENCE_NOT_FOUND", "retryable": False}}
    assert close_connection is False


def test_duplicate_host_header_is_rejected_even_when_first_value_is_valid() -> None:
    """HTTP Host authority requires exactly one value, not a valid first value."""
    handler: Any = object.__new__(evidence_server.EvidenceHandler)
    handler.server = SimpleNamespace(server_port=4133)
    headers = HTTPMessage()
    headers["Host"] = "127.0.0.1:4133"
    headers["Host"] = "foreign.invalid:4133"
    handler.headers = headers
    responses: list[tuple[HTTPStatus, object, bool]] = []

    def record_json(
        status_code: HTTPStatus,
        payload: object,
        *,
        send_body: bool = True,
    ) -> None:
        responses.append((status_code, payload, send_body))

    handler._json = record_json  # noqa: SLF001

    assert handler._host_is_valid(send_body=False) is False  # noqa: SLF001
    assert responses == [
        (
            HTTPStatus.BAD_REQUEST,
            {"error": {"code": "INVALID_HOST", "retryable": False}},
            False,
        )
    ]


@pytest.mark.parametrize("method", ["OPTIONS", "TRACE", "CONNECT", "PROPFIND"])
def test_every_unsupported_raw_method_uses_the_stable_json_405(method: str) -> None:
    """Known and arbitrary methods never fall through to BaseHTTP's HTML 501 path."""
    response = _run_raw_request(
        (
            f"{method} /health/live HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{evidence_server.EVIDENCE_PORT}\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
    )
    header_block, body = response.split(b"\r\n\r\n", 1)
    header_lines = header_block.decode("ascii").split("\r\n")
    headers = {
        name.lower(): value.strip()
        for name, value in (line.split(":", 1) for line in header_lines[1:])
    }

    assert header_lines[0] == "HTTP/1.0 405 Method Not Allowed"
    assert headers["content-type"] == "application/json; charset=utf-8"
    assert headers["cache-control"] == "no-store"
    assert headers["content-security-policy"] == "default-src 'none'; sandbox"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["allow"] == "GET, HEAD"
    assert json.loads(body) == {"error": {"code": "METHOD_NOT_ALLOWED", "retryable": False}}


def test_absolute_request_deadline_releases_concurrency_slot_after_slow_drip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bytes arriving below the idle timeout cannot occupy a request slot indefinitely."""
    monkeypatch.setattr(evidence_server, "REQUEST_DEADLINE_SECONDS", 0.08)
    server_socket, client_socket = socket.socketpair()
    client_socket.settimeout(1)
    server: Any = object.__new__(evidence_server.EvidenceServer)
    server.server_port = evidence_server.EVIDENCE_PORT
    server.request_slots = threading.BoundedSemaphore(1)
    handled_errors: list[bool] = []

    def finish_request(request: socket.socket, client_address: tuple[str, int]) -> None:
        evidence_server.EvidenceHandler(request, client_address, server)

    def shutdown_request(request: socket.socket) -> None:
        with suppress(OSError):
            request.shutdown(socket.SHUT_RDWR)
        request.close()

    def handle_error(request: socket.socket, client_address: tuple[str, int]) -> None:
        del request, client_address
        handled_errors.append(True)

    server.finish_request = finish_request
    server.shutdown_request = shutdown_request
    server.handle_error = handle_error
    assert server.request_slots.acquire(blocking=False)
    worker = threading.Thread(
        target=server.process_request_thread,
        args=(server_socket, ("127.0.0.1", 0)),
    )
    worker.start()
    slow_request = (
        f"GET /health/live HTTP/1.1\r\nHost: 127.0.0.1:{evidence_server.EVIDENCE_PORT}\r\n\r\n"
    ).encode()
    for byte in slow_request:
        if not worker.is_alive():
            break
        try:
            client_socket.sendall(bytes((byte,)))
        except OSError:
            break
        time.sleep(0.02)

    worker.join(timeout=1)
    client_socket.close()

    assert not worker.is_alive()
    assert len(handled_errors) <= 1
    assert server.request_slots.acquire(blocking=False)
    server.request_slots.release()


def test_configuration_refuses_another_reserved_port(capsys: pytest.CaptureFixture[str]) -> None:
    """The evidence service cannot bind a sibling service's reserved port."""
    with pytest.raises(SystemExit):
        evidence_server.parse_args(["--port", "4132"])

    assert "port must be 4133" in capsys.readouterr().err


@pytest.mark.parametrize("path", [".hidden.json", "tier-0/.hidden.json"])
def test_manifest_refuses_dotfile_components(
    path: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No manifest path can expose dotfiles or hidden directory components."""
    _approve_root(monkeypatch, tmp_path)
    payload = b"{}"
    _write_raw_manifest(
        tmp_path,
        _manifest_document(
            [
                {
                    "path": path,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "bytes": len(payload),
                    "media_type": "application/json",
                }
            ]
        ),
    )

    with pytest.raises(evidence_server.EvidenceManifestError, match="safe relative"):
        evidence_server.validate_manifest(tmp_path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("media_type", "application/json\r\nX-Injected: yes"),
        ("path", "report.json\r\nX-Injected-header"),
    ],
)
def test_manifest_refuses_response_header_injection(
    field: str,
    value: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Manifest-controlled HTTP header values reject control characters."""
    _approve_root(monkeypatch, tmp_path)
    payload = b"{}"
    entry: dict[str, object] = {
        "path": "report.json",
        "sha256": hashlib.sha256(payload).hexdigest(),
        "bytes": len(payload),
        "media_type": "application/json",
    }
    entry[field] = value
    _write_raw_manifest(tmp_path, _manifest_document([entry]))

    with pytest.raises(evidence_server.EvidenceManifestError):
        evidence_server.validate_manifest(tmp_path)


@pytest.mark.parametrize("scope", ["manifest", "entry"])
def test_manifest_refuses_unknown_schema_fields(
    scope: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unexpected keys cannot silently weaken or drift the allowlist schema."""
    _approve_root(monkeypatch, tmp_path)
    payload = b"{}"
    entry: dict[str, object] = {
        "path": "report.json",
        "sha256": hashlib.sha256(payload).hexdigest(),
        "bytes": len(payload),
        "media_type": "application/json",
    }
    document = _manifest_document([entry])
    if scope == "manifest":
        document["unexpected"] = True
    else:
        entry["unexpected"] = True
    _write_raw_manifest(tmp_path, document)

    with pytest.raises(evidence_server.EvidenceManifestError, match="fields"):
        evidence_server.validate_manifest(tmp_path)


def test_readiness_payload_is_exact_and_runtime_identity_bound() -> None:
    """Readiness binds verified manifest facts to the expected listener instance."""
    manifest = evidence_server.ValidatedManifest(
        producer_command="make evidence-manifest",
        seed="none",
        artifacts=(),
    )

    assert evidence_server.readiness_payload(
        manifest,
        port=4133,
        instance_id="12345678-1234-4234-8234-123456789abc",
    ) == {
        "schema_version": "1.0.0",
        "service": "evidence-server",
        "status": "ready",
        "manifest_status": "verified",
        "artifact_count": 0,
        "port": 4133,
        "instance_id": "12345678-1234-4234-8234-123456789abc",
    }


def test_attachment_headers_are_safe_and_complete() -> None:
    """Registered downloads carry an attachment policy without active-content execution."""
    entry = evidence_server.ManifestEntry(
        path="tier-0/report.json",
        sha256="0" * 64,
        bytes=2,
        media_type="application/json",
    )

    assert dict(evidence_server.attachment_headers(entry)) == {
        "Content-Type": "application/json",
        "Content-Length": "2",
        "Content-Disposition": 'attachment; filename="report.json"',
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "X-Content-Type-Options": "nosniff",
    }
