"""Tests for the Playwright-to-supervisor ownership bridge."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from contextlib import suppress
from textwrap import dedent
from typing import TYPE_CHECKING

import pytest

from scripts import playwright_webserver
from scripts.playwright_webserver import (
    SIGNAL_EXIT,
    CancellationPolicy,
    run_server,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

PRECHECK_FAILURE = 17
HEALTH_FAILURE = 19
PREPARE_FAILURE = 23
UP_FAILURE = 29
SESSION_ID = "11111111-1111-4111-8111-111111111111"
SERVICE_INSTANCE_ID = "22222222-2222-4222-8222-222222222222"


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _write_process_group_fixture(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    grandchild_script = tmp_path / "grandchild.py"
    parent_script = tmp_path / "parent.py"
    pid_path = tmp_path / "grandchild.pid"
    ready_path = tmp_path / "grandchild.ready"
    term_path = tmp_path / "grandchild.term"
    grandchild_script.write_text(
        dedent(
            """
            import signal
            import sys
            import time
            from pathlib import Path

            term_path = Path(sys.argv[2])

            def record_term(_signum, _frame):
                term_path.write_text("term", encoding="utf-8")

            signal.signal(signal.SIGTERM, record_term)
            Path(sys.argv[1]).write_text("ready", encoding="utf-8")
            while True:
                time.sleep(1)
            """
        ),
        encoding="utf-8",
    )
    parent_script.write_text(
        dedent(
            """
            import subprocess
            import sys
            import time
            from pathlib import Path

            child = subprocess.Popen(
                [sys.executable, sys.argv[2], sys.argv[3], sys.argv[4]],
            )
            Path(sys.argv[1]).write_text(str(child.pid), encoding="utf-8")
            while True:
                time.sleep(1)
            """
        ),
        encoding="utf-8",
    )
    return parent_script, grandchild_script, pid_path, ready_path, term_path


def _wait_for_process_group_fixture(
    pid_path: Path, ready_path: Path, worker: threading.Thread
) -> None:
    startup_deadline = time.monotonic() + 10
    while (not pid_path.is_file() or not ready_path.is_file()) and worker.is_alive():
        if time.monotonic() >= startup_deadline:
            return
        time.sleep(0.01)


def _private_marker_directory(tmp_path: Path) -> Path:
    marker_directory = tmp_path / "pw-profile"
    marker_directory.mkdir(mode=0o700)
    marker_directory.chmod(0o700)
    return marker_directory


def test_config_uses_an_inherited_session_url_and_never_reuses_a_generic_2xx() -> None:
    """A foreign catch-all 2xx can fail startup but can never authorize test reuse.

    The identity must be inherited rather than minted here: Playwright evaluates
    this config once per process, so a locally generated value would differ
    between the runner and every worker and no bridge would have published it.
    """
    source = (playwright_webserver.REPOSITORY_ROOT / "apps/web/playwright.config.ts").read_text(
        encoding="utf-8"
    )

    assert "randomUUID" not in source
    assert "process.env.AQX_PLAYWRIGHT_SESSION_ID" in source
    assert "/health/playwright/${playwrightSessionId}" in source
    assert "reuseExistingServer: false" in source
    assert "execFileSync" not in source
    assert '"precheck"' not in source


def test_full_block_preflight_failure_never_prepares_or_publishes(tmp_path: Path) -> None:
    """Foreign ownership failure occurs inside the foreground bridge."""
    calls: list[tuple[tuple[str, ...], CancellationPolicy]] = []

    def run_dev(
        arguments: Sequence[str],
        _stop_event: threading.Event,
        cancellation_policy: CancellationPolicy,
    ) -> int:
        calls.append((tuple(arguments), cancellation_policy))
        return PRECHECK_FAILURE

    marker_directory = _private_marker_directory(tmp_path)
    assert (
        run_server(
            threading.Event(),
            tmp_path / "owner.json",
            SESSION_ID,
            run_dev,
            lambda _event: pytest.fail("preflight failure must prevent preparation"),
            lambda: pytest.fail("preflight failure must prevent readiness publication"),
            marker_directory,
        )
        == PRECHECK_FAILURE
    )
    assert calls == [(("preflight",), CancellationPolicy.FORWARD)]
    assert tuple(marker_directory.iterdir()) == ()


def test_holder_replacement_after_preflight_fails_inside_foreground_bridge(
    tmp_path: Path,
) -> None:
    """A precheck-to-foreign-holder race cannot fall through to Playwright tests."""
    calls: list[tuple[str, ...]] = []

    def run_dev(
        arguments: Sequence[str],
        _stop_event: threading.Event,
        _cancellation_policy: CancellationPolicy,
    ) -> int:
        calls.append(tuple(arguments))
        return UP_FAILURE if arguments[0] == "up" else 0

    marker_directory = _private_marker_directory(tmp_path)
    assert (
        run_server(
            threading.Event(),
            tmp_path / "owner.json",
            SESSION_ID,
            run_dev,
            lambda _event: 0,
            lambda: pytest.fail("failed up must prevent readiness publication"),
            marker_directory,
        )
        == UP_FAILURE
    )
    assert [call[0] for call in calls] == ["preflight", "up"]
    assert tuple(marker_directory.iterdir()) == ()


def test_prepare_failure_never_starts_or_stops_services(tmp_path: Path) -> None:
    """An unbuilt production artifact cannot reach the listener lifecycle."""
    calls: list[tuple[str, ...]] = []

    def run_dev(
        arguments: Sequence[str],
        _stop_event: threading.Event,
        _cancellation_policy: CancellationPolicy,
    ) -> int:
        calls.append(tuple(arguments))
        return 0

    assert (
        run_server(
            threading.Event(),
            tmp_path / "owner.json",
            SESSION_ID,
            run_dev,
            lambda _event: PREPARE_FAILURE,
            lambda: pytest.fail("prepare failure must prevent readiness publication"),
            _private_marker_directory(tmp_path),
        )
        == PREPARE_FAILURE
    )
    assert calls == [("preflight",)]


def test_signal_during_prepare_never_reaches_listener_lifecycle(tmp_path: Path) -> None:
    """Cancellation during the build remains before ownership and marker publication."""
    stop_event = threading.Event()
    calls: list[tuple[str, ...]] = []

    def run_dev(
        arguments: Sequence[str],
        _event: threading.Event,
        _cancellation_policy: CancellationPolicy,
    ) -> int:
        calls.append(tuple(arguments))
        return 0

    def cancel_prepare(event: threading.Event) -> int:
        event.set()
        return SIGNAL_EXIT

    marker_directory = _private_marker_directory(tmp_path)
    assert (
        run_server(
            stop_event,
            tmp_path / "owner.json",
            SESSION_ID,
            run_dev,
            cancel_prepare,
            lambda: pytest.fail("cancelled prepare must prevent readiness publication"),
            marker_directory,
        )
        == SIGNAL_EXIT
    )
    assert calls == [("preflight",)]
    assert tuple(marker_directory.iterdir()) == ()


def test_signal_during_up_still_tears_down_the_committed_token(tmp_path: Path) -> None:
    """Cancellation during startup cannot strand caller-owned services."""
    token_path = tmp_path / "owner.json"
    stop_event = threading.Event()
    calls: list[tuple[str, ...]] = []

    def run_dev(
        arguments: Sequence[str], event: threading.Event, _cancellation_policy: CancellationPolicy
    ) -> int:
        calls.append(tuple(arguments))
        if arguments[0] == "up":
            token_path.write_text("{}", encoding="utf-8")
            event.set()
            return SIGNAL_EXIT
        if arguments[0] == "down":
            token_path.unlink()
        return 0

    assert (
        run_server(
            stop_event,
            token_path,
            SESSION_ID,
            run_dev,
            lambda _event: 0,
            lambda: pytest.fail("cancelled up must prevent readiness publication"),
            _private_marker_directory(tmp_path),
        )
        == SIGNAL_EXIT
    )
    assert calls[-1] == (
        "down",
        "--timeout",
        "5",
        "--ownership-token",
        str(token_path),
    )
    assert not token_path.exists()


def test_signal_during_health_still_tears_down_the_committed_token(tmp_path: Path) -> None:
    """Cancellation of readiness polling preserves exact teardown authority."""
    token_path = tmp_path / "owner.json"
    stop_event = threading.Event()
    calls: list[tuple[str, ...]] = []

    def run_dev(
        arguments: Sequence[str], event: threading.Event, _cancellation_policy: CancellationPolicy
    ) -> int:
        calls.append(tuple(arguments))
        if arguments[0] == "up":
            token_path.write_text("{}", encoding="utf-8")
        elif arguments[0] == "health":
            event.set()
            return SIGNAL_EXIT
        elif arguments[0] == "down":
            token_path.unlink()
        return 0

    assert (
        run_server(
            stop_event,
            token_path,
            SESSION_ID,
            run_dev,
            lambda _event: 0,
            lambda: pytest.fail("cancelled health must prevent readiness publication"),
            _private_marker_directory(tmp_path),
        )
        == SIGNAL_EXIT
    )
    assert calls[-1][0] == "down"
    assert not token_path.exists()


def test_health_failure_still_tears_down_owned_instances(tmp_path: Path) -> None:
    """Clean up an exact ownership token when readiness fails after startup."""
    token_path = tmp_path / "owner.json"
    calls: list[tuple[str, ...]] = []

    def run_dev(
        arguments: Sequence[str], _event: threading.Event, _cancellation_policy: CancellationPolicy
    ) -> int:
        calls.append(tuple(arguments))
        if arguments[0] == "up":
            token_path.write_text("{}", encoding="utf-8")
        elif arguments[0] == "health":
            return HEALTH_FAILURE
        elif arguments[0] == "down":
            token_path.unlink()
        return 0

    assert (
        run_server(
            threading.Event(),
            token_path,
            SESSION_ID,
            run_dev,
            lambda _event: 0,
            lambda: pytest.fail("failed health must prevent readiness publication"),
            _private_marker_directory(tmp_path),
        )
        == HEALTH_FAILURE
    )
    assert calls[-1][0] == "down"


def test_marker_is_private_exact_and_duplicate_publication_fails(tmp_path: Path) -> None:
    """The session leaf is owner-only, canonical, and never replaced in place."""
    marker_directory = _private_marker_directory(tmp_path)
    handle = playwright_webserver._write_session_marker(  # noqa: SLF001
        marker_directory,
        SESSION_ID,
        SERVICE_INSTANCE_ID,
    )
    try:
        marker_stat = handle.path.stat()
        assert marker_stat.st_mode & 0o777 == playwright_webserver.PRIVATE_FILE_MODE
        assert marker_stat.st_uid == os.getuid()
        assert marker_stat.st_nlink == 1
        assert handle.path.read_bytes() == handle.payload
        assert handle.payload.endswith(b"\n")

        with pytest.raises(
            playwright_webserver.PlaywrightSessionError,
            match="cannot publish Playwright marker",
        ):
            playwright_webserver._write_session_marker(  # noqa: SLF001
                marker_directory,
                SESSION_ID,
                SERVICE_INSTANCE_ID,
            )
        assert handle.path.read_bytes() == handle.payload
    finally:
        playwright_webserver._remove_session_marker(marker_directory, handle)  # noqa: SLF001
    assert not handle.path.exists()


def test_cleanup_refuses_a_wrong_marker_without_unlinking_it(tmp_path: Path) -> None:
    """A replaced marker never turns this bridge into unlink authority."""
    marker_directory = _private_marker_directory(tmp_path)
    handle = playwright_webserver._write_session_marker(  # noqa: SLF001
        marker_directory,
        SESSION_ID,
        SERVICE_INSTANCE_ID,
    )
    handle.path.write_text('{"wrong":true}\n', encoding="utf-8")
    handle.path.chmod(0o600)

    with pytest.raises(
        playwright_webserver.PlaywrightSessionError,
        match="changed since publication",
    ):
        playwright_webserver._remove_session_marker(marker_directory, handle)  # noqa: SLF001

    assert handle.path.read_text(encoding="utf-8") == '{"wrong":true}\n'
    handle.path.unlink()


def test_marker_is_published_only_after_health_and_removed_before_owned_down(
    tmp_path: Path,
) -> None:
    """Readiness exists only while the same foreground bridge holds lifecycle authority."""
    marker_directory = _private_marker_directory(tmp_path)
    token_path = tmp_path / "owner.json"
    marker_path = marker_directory / f"playwright-session-{SESSION_ID}.json"
    stop_event = threading.Event()
    calls: list[str] = []
    results: list[int] = []
    errors: list[Exception] = []

    def run_dev(
        arguments: Sequence[str],
        _event: threading.Event,
        _cancellation_policy: CancellationPolicy,
    ) -> int:
        calls.append(arguments[0])
        if arguments[0] == "up":
            token_path.write_text("owned", encoding="utf-8")
        elif arguments[0] == "down":
            assert not marker_path.exists()
            token_path.unlink()
        return 0

    def load_readiness() -> str:
        calls.append("semantic-readiness")
        return SERVICE_INSTANCE_ID

    def run_bridge() -> None:
        try:
            results.append(
                run_server(
                    stop_event,
                    token_path,
                    SESSION_ID,
                    run_dev,
                    lambda _event: 0,
                    load_readiness,
                    marker_directory,
                )
            )
        except Exception as exc:  # noqa: BLE001 - surfaced on the test thread.
            errors.append(exc)

    worker = threading.Thread(target=run_bridge)
    worker.start()
    deadline = time.monotonic() + 3
    while not marker_path.is_file() and worker.is_alive() and time.monotonic() < deadline:
        time.sleep(0.01)
    try:
        assert marker_path.is_file()
        assert calls == ["preflight", "up", "health", "semantic-readiness"]
    finally:
        stop_event.set()
        worker.join(timeout=3)

    assert not worker.is_alive()
    assert errors == []
    assert results == [SIGNAL_EXIT]
    assert calls[-1] == "down"
    assert not marker_path.exists()
    assert not token_path.exists()


def test_reused_persistent_stack_survives_foreground_bridge_cleanup(tmp_path: Path) -> None:
    """An empty ownership token removes the session but leaves reused services alive."""
    marker_directory = _private_marker_directory(tmp_path)
    token_path = tmp_path / "owner.json"
    marker_path = marker_directory / f"playwright-session-{SESSION_ID}.json"
    stop_event = threading.Event()
    persistent_stack_alive = True
    results: list[int] = []

    def run_dev(
        arguments: Sequence[str],
        _event: threading.Event,
        _cancellation_policy: CancellationPolicy,
    ) -> int:
        nonlocal persistent_stack_alive
        if arguments[0] == "up":
            token_path.write_text('{"services":[]}\n', encoding="utf-8")
        elif arguments[0] == "down":
            assert token_path.read_text(encoding="utf-8") == '{"services":[]}\n'
            assert not marker_path.exists()
            token_path.unlink()
            # A real empty dev.py ownership token has no stop_service entries.
            persistent_stack_alive = True
        return 0

    worker = threading.Thread(
        target=lambda: results.append(
            run_server(
                stop_event,
                token_path,
                SESSION_ID,
                run_dev,
                lambda _event: 0,
                lambda: SERVICE_INSTANCE_ID,
                marker_directory,
            )
        )
    )
    worker.start()
    deadline = time.monotonic() + 3
    while not marker_path.is_file() and worker.is_alive() and time.monotonic() < deadline:
        time.sleep(0.01)
    try:
        assert marker_path.is_file()
    finally:
        stop_event.set()
        worker.join(timeout=3)

    assert results == [SIGNAL_EXIT]
    assert persistent_stack_alive
    assert not marker_path.exists()
    assert not token_path.exists()


def test_termination_refuses_a_child_outside_its_private_process_group() -> None:
    """A process not created as a session leader is never group-signaled."""
    process = subprocess.Popen(
        (sys.executable, "-c", "import time; time.sleep(30)"),
        stdin=subprocess.DEVNULL,
        start_new_session=False,
    )
    try:
        with pytest.raises(
            playwright_webserver.ProcessGroupOwnershipError,
            match="not the owned process-group",
        ):
            playwright_webserver._terminate_child(process)  # noqa: SLF001
        assert process.poll() is None
    finally:
        process.terminate()
        process.wait(timeout=3)


def test_cancellation_terminates_grandchild_in_owned_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TERM then KILL reaches a grandchild that inherited the bridge's private group."""
    parent_script, grandchild_script, pid_path, ready_path, term_path = (
        _write_process_group_fixture(tmp_path)
    )
    monkeypatch.setattr(playwright_webserver, "CHILD_TERMINATION_SECONDS", 1.0)
    monkeypatch.setattr(playwright_webserver, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(playwright_webserver, "CHILD_COMMAND_SECONDS", 15.0)
    stop_event = threading.Event()
    results: list[int] = []
    errors: list[Exception] = []

    def run_bridge_child() -> None:
        try:
            results.append(
                playwright_webserver._run_process(  # noqa: SLF001
                    (
                        sys.executable,
                        str(parent_script),
                        str(pid_path),
                        str(grandchild_script),
                        str(ready_path),
                        str(term_path),
                    ),
                    stop_event,
                    CancellationPolicy.FORWARD,
                )
            )
        except Exception as exc:  # noqa: BLE001 - surfaced on the test thread.
            errors.append(exc)

    worker = threading.Thread(target=run_bridge_child)
    worker.start()
    _wait_for_process_group_fixture(pid_path, ready_path, worker)

    grandchild_pid: int | None = None
    owned_group_id: int | None = None
    try:
        assert pid_path.is_file()
        assert ready_path.is_file()
        grandchild_pid = int(pid_path.read_text(encoding="utf-8"))
        owned_group_id = os.getpgid(grandchild_pid)
        assert owned_group_id == os.getsid(grandchild_pid)
        assert owned_group_id != os.getpgrp()

        stop_event.set()
        worker.join(timeout=3)
        disappearance_deadline = time.monotonic() + 2
        while _pid_exists(grandchild_pid) and time.monotonic() < disappearance_deadline:
            time.sleep(0.01)

        assert not worker.is_alive()
        assert errors == [], [(str(error), repr(error.__cause__)) for error in errors]
        assert results == [SIGNAL_EXIT]
        assert term_path.is_file()
        assert not _pid_exists(grandchild_pid)
    finally:
        stop_event.set()
        if owned_group_id is not None and grandchild_pid is not None:
            with suppress(ProcessLookupError):
                if os.getpgid(grandchild_pid) == owned_group_id:
                    os.killpg(owned_group_id, signal.SIGKILL)
        worker.join(timeout=3)
