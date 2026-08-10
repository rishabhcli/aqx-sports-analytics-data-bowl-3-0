"""Integration tests for the exact executable toolchain boundary."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest

REPOSITORY_ROOT = Path(__file__).parents[2]
TOOLCHAIN = REPOSITORY_ROOT / "scripts" / "toolchain.sh"
EXPECTED_PACKAGE_MANAGER = (
    "pnpm@11.9.0+sha512."
    "bd682d5d03fe525ef7c9fd6780c6884d1e756ac4c9c9fe00c538782824310dcf"
    "90e3ddc4f53835f06dfaebd5085e41855e0bcbb3b60de2ac5bbab89e5036f03b"
)
TOOLCHAIN_ERROR = 2


def _write_executable(path: Path, source: str) -> None:
    path.write_text(source, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _run_with_fake_python_resolution(
    tmp_path: Path, resolved_python: Path
) -> subprocess.CompletedProcess[str]:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    _write_executable(
        fake_bin / "uv",
        (
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = --version ]; then printf '%s\\n' 'uv 0.12.3'; exit 0; fi\n"
            'if [ "${1:-}" = python ] && [ "${2:-}" = find ]; then '
            f"printf '%s\\n' {str(resolved_python)!r}; exit 0; fi\n"
            "exit 2\n"
        ),
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"packageManager": EXPECTED_PACKAGE_MANAGER}),
        encoding="utf-8",
    )
    (tmp_path / ".python-version").write_text("3.13.15\n", encoding="utf-8")
    environment = os.environ.copy()
    environment["PATH"] = f"{fake_bin}{os.pathsep}{environment['PATH']}"
    environment.pop("CI", None)
    return subprocess.run(  # noqa: S603 - fixed reviewed repository script.
        (str(TOOLCHAIN), "verify"),
        cwd=tmp_path,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )


def test_changed_valid_length_package_manager_digest_is_rejected(tmp_path: Path) -> None:
    """A syntactically valid SHA-512 cannot substitute for the reviewed pnpm artifact."""
    package_manager = f"pnpm@11.9.0+sha512.{'0' * 128}"
    (tmp_path / "package.json").write_text(
        json.dumps({"packageManager": package_manager}),
        encoding="utf-8",
    )
    (tmp_path / ".python-version").write_text("3.13.15\n", encoding="utf-8")

    completed = subprocess.run(  # noqa: S603 - fixed reviewed repository script.
        (str(TOOLCHAIN), "verify"),
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )

    assert completed.returncode == TOOLCHAIN_ERROR
    assert "reviewed pnpm 11.9.0 artifact" in completed.stderr


def test_correct_version_file_cannot_hide_a_wrong_python_runtime(tmp_path: Path) -> None:
    """The executable selected by uv, not version-file prose, is authoritative."""
    fake_python = tmp_path / "python3.13"
    _write_executable(fake_python, "#!/bin/sh\nprintf '%s\\n' 3.12.0\n")

    completed = _run_with_fake_python_resolution(tmp_path, fake_python)

    assert completed.returncode == TOOLCHAIN_ERROR
    assert "uv resolved 3.12.0" in completed.stderr


def test_correct_version_file_cannot_hide_a_missing_python_runtime(tmp_path: Path) -> None:
    """A path reported by uv must name an executable before verification is green."""
    completed = _run_with_fake_python_resolution(tmp_path, tmp_path / "missing-python")

    assert completed.returncode == TOOLCHAIN_ERROR
    assert "resolved a missing Python interpreter" in completed.stderr


def test_global_pnpm_binary_is_ignored_in_favor_of_corepack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A fake binary reporting the pinned version never bypasses Corepack integrity."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "fake-pnpm-ran"
    _write_executable(
        fake_bin / "pnpm",
        f"#!/bin/sh\nprintf '%s' invoked > {str(marker)!r}\nprintf '%s\\n' 11.9.0\n",
    )
    environment = os.environ.copy()
    environment["PATH"] = f"{fake_bin}{os.pathsep}{environment['PATH']}"
    monkeypatch.delenv("CI", raising=False)

    completed = subprocess.run(  # noqa: S603 - fixed reviewed repository script.
        (str(TOOLCHAIN), "verify"),
        cwd=REPOSITORY_ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=90,
    )

    assert completed.returncode == 0, completed.stderr
    assert not marker.exists()
    assert EXPECTED_PACKAGE_MANAGER in (REPOSITORY_ROOT / "package.json").read_text()


GNU_STAT_STUB = """#!/bin/sh
# GNU coreutils `stat`: `-c` is the format option and `-f` means --file-system,
# which succeeds while printing `?` for directives it does not recognise.
case "$1" in
  -c)
    case "$2" in
      '%a') printf '%s\\n' 'MODE'; exit 0 ;;
      '%u') printf '%s\\n' 'OWNER'; exit 0 ;;
    esac
    printf '%s\\n' 'stat: invalid directive' >&2
    exit 1
    ;;
  -f)
    printf '%s\\n' '?p'
    exit 0
    ;;
esac
exit 1
"""

BSD_STAT_STUB = """#!/bin/sh
# BSD `stat`: `-f` is the format option and `-c` does not exist at all.
case "$1" in
  -f)
    case "$2" in
      '%Lp') printf '%s\\n' 'MODE'; exit 0 ;;
      '%u') printf '%s\\n' 'OWNER'; exit 0 ;;
    esac
    printf '%s\\n' 'stat: invalid directive' >&2
    exit 1
    ;;
esac
printf '%s\\n' 'stat: illegal option -- c' >&2
exit 1
"""

UNREADABLE_STAT_STUB = """#!/bin/sh
printf '%s\\n' 'stat: cannot read file status' >&2
exit 1
"""


def _run_verify_with_stat_stub(
    tmp_path: Path,
    stub_source: str,
    *,
    mode: str = "700",
) -> subprocess.CompletedProcess[str]:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    _write_executable(
        fake_bin / "stat",
        stub_source.replace("MODE", mode).replace("OWNER", str(os.getuid())),
    )
    environment = os.environ.copy()
    environment["PATH"] = f"{fake_bin}{os.pathsep}{environment['PATH']}"
    environment.pop("CI", None)
    return subprocess.run(  # noqa: S603 - fixed reviewed repository script.
        (str(TOOLCHAIN), "verify"),
        cwd=REPOSITORY_ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=90,
    )


def test_gnu_stat_dialect_validates_the_private_runtime_directories(tmp_path: Path) -> None:
    """On the Linux release runner the GNU `stat` dialect must be read correctly."""
    completed = _run_verify_with_stat_stub(tmp_path, GNU_STAT_STUB)

    assert completed.returncode == 0, completed.stderr


def test_bsd_stat_dialect_validates_the_private_runtime_directories(tmp_path: Path) -> None:
    """The macOS development host uses the other `stat` dialect and must also pass."""
    completed = _run_verify_with_stat_stub(tmp_path, BSD_STAT_STUB)

    assert completed.returncode == 0, completed.stderr


def test_gnu_stat_dialect_still_refuses_a_world_readable_runtime_directory(
    tmp_path: Path,
) -> None:
    """Reading the GNU dialect must not become a way to stop enforcing mode 0700."""
    completed = _run_verify_with_stat_stub(tmp_path, GNU_STAT_STUB, mode="755")

    assert completed.returncode == TOOLCHAIN_ERROR
    assert "not mode 0700" in completed.stderr


def test_unreadable_directory_metadata_fails_closed(tmp_path: Path) -> None:
    """Neither dialect answering is a refusal, never an implicitly satisfied check."""
    completed = _run_verify_with_stat_stub(tmp_path, UNREADABLE_STAT_STUB)

    assert completed.returncode == TOOLCHAIN_ERROR
    assert "unreadable" in completed.stderr


def test_nested_bare_pnpm_cannot_escape_the_pinned_release(tmp_path: Path) -> None:
    """A child process running bare `pnpm` resolves the pinned Corepack release."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "unpinned-pnpm-ran"
    _write_executable(
        fake_bin / "pnpm",
        f"#!/bin/sh\nprintf '%s' invoked > {str(marker)!r}\nprintf '%s\\n' 99.0.0\n",
    )
    environment = os.environ.copy()
    environment["PATH"] = f"{fake_bin}{os.pathsep}{environment['PATH']}"
    environment.pop("CI", None)

    completed = subprocess.run(  # noqa: S603 - fixed reviewed repository script.
        (str(TOOLCHAIN), "node", "sh", "-c", "pnpm --version"),
        cwd=REPOSITORY_ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=90,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip().splitlines()[-1] == "11.9.0"
    assert not marker.exists()


def test_no_package_manifest_script_can_re_enter_an_unpinned_pnpm() -> None:
    """Workspace scripts must not shell out to a package manager the Makefile did not pin."""
    manifests = [
        REPOSITORY_ROOT / "package.json",
        *sorted((REPOSITORY_ROOT / "apps").glob("*/package.json")),
        *sorted((REPOSITORY_ROOT / "packages").glob("*/package.json")),
    ]

    offending = {
        str(manifest.relative_to(REPOSITORY_ROOT)): name
        for manifest in manifests
        for name, command in json.loads(manifest.read_text(encoding="utf-8"))
        .get("scripts", {})
        .items()
        if "pnpm" in command or "npm " in command or "yarn" in command
    }

    assert offending == {}


def test_local_linux_platform_refuses_before_package_install(tmp_path: Path) -> None:
    """The CI-only Linux target cannot silently become a local support claim."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    _write_executable(
        fake_bin / "uname",
        '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n',
    )
    environment = os.environ.copy()
    environment["PATH"] = f"{fake_bin}{os.pathsep}{environment['PATH']}"
    environment.pop("CI", None)

    completed = subprocess.run(  # noqa: S603 - fixed reviewed repository script.
        (str(TOOLCHAIN), "verify"),
        cwd=REPOSITORY_ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )

    assert completed.returncode == TOOLCHAIN_ERROR
    assert "declared GitHub Actions runner" in completed.stderr


def test_spoofed_generic_ci_does_not_become_the_github_actions_target(
    tmp_path: Path,
) -> None:
    """A user-controlled generic CI marker cannot admit an arbitrary Linux host."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    _write_executable(
        fake_bin / "uname",
        '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n',
    )
    environment = os.environ.copy()
    environment["PATH"] = f"{fake_bin}{os.pathsep}{environment['PATH']}"
    environment["CI"] = "true"
    environment.pop("GITHUB_ACTIONS", None)

    completed = subprocess.run(  # noqa: S603 - fixed reviewed repository script.
        (str(TOOLCHAIN), "verify"),
        cwd=REPOSITORY_ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )

    assert completed.returncode == TOOLCHAIN_ERROR
    assert "declared GitHub Actions runner" in completed.stderr
