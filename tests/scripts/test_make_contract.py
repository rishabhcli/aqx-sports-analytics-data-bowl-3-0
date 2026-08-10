r"""Command-contract tests for the public `make` interface.

A Make target that returns zero is not evidence that it did anything. GNU Make
3.81 — the version shipped by the declared macOS development host — unescapes
``\:`` only in the *target* field of a rule, so the same spelling used as a
prerequisite quietly names a second, recipe-less target and Make reports success
without running the intended work. These tests assert that every documented
entry point actually performs its recipe.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).parents[2]
MAKEFILE = REPOSITORY_ROOT / "Makefile"
DEV_RUNTIME = "scripts/dev.py"
MAKE_EXECUTABLE = shutil.which("make")

# Each public target mapped to command fragments its dry run must contain.
PUBLIC_TARGET_COMMANDS: dict[str, tuple[str, ...]] = {
    "dev:preflight": (f"{DEV_RUNTIME} preflight",),
    "dev:up": (f"{DEV_RUNTIME} up",),
    "dev:health": (f"{DEV_RUNTIME} health",),
    "dev:down": (f"{DEV_RUNTIME} down",),
    "dev:e2e-prepare": (
        "pnpm --dir apps/web build",
        "generate_evidence_manifest.py --check",
    ),
    "dev:e2e-server": (f"{DEV_RUNTIME} up",),
    "run-local": (f"{DEV_RUNTIME} up", "http://127.0.0.1:4130"),
    "test-integration": (f"{DEV_RUNTIME} preflight", f"{DEV_RUNTIME} health"),
    "test-e2e": ("install_playwright_browsers.py", "pnpm --dir apps/web test:e2e"),
    "bootstrap": ("pnpm install --frozen-lockfile",),
    "verify-all": (
        "ruff format --check .",
        "mypy .",
        f"{DEV_RUNTIME} up",
        "pnpm --dir apps/web test:e2e",
    ),
}


def _dry_run(target: str, *, cwd: Path = REPOSITORY_ROOT) -> subprocess.CompletedProcess[str]:
    assert MAKE_EXECUTABLE is not None, "GNU Make is part of the declared toolchain"
    return subprocess.run(  # noqa: S603 - fixed executable and target list.
        (MAKE_EXECUTABLE, "--dry-run", target),
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize(("target", "fragments"), sorted(PUBLIC_TARGET_COMMANDS.items()))
def test_public_target_performs_its_recipe(target: str, fragments: tuple[str, ...]) -> None:
    """A documented entry point must plan real commands, not silently succeed."""
    completed = _dry_run(target)

    assert completed.returncode == 0, completed.stderr
    assert "Nothing to be done" not in completed.stdout
    for fragment in fragments:
        assert fragment in completed.stdout, f"{target} never plans: {fragment}"


def test_colliding_file_cannot_disable_a_public_colon_target(tmp_path: Path) -> None:
    """`.PHONY` cannot name a colon target here, so the always-stale guard must hold."""
    shutil.copy(MAKEFILE, tmp_path / "Makefile")
    (tmp_path / "dev:up").write_text("stale artifact\n", encoding="utf-8")

    completed = _dry_run("dev:up", cwd=tmp_path)

    assert completed.returncode == 0, completed.stderr
    assert "is up to date" not in completed.stdout
    assert f"{DEV_RUNTIME} up" in completed.stdout


def test_no_rule_uses_an_escaped_colon_as_a_prerequisite() -> None:
    r"""`dev\:up` in a prerequisite list names a different target than `dev:up`."""
    offending: list[str] = []
    for line in MAKEFILE.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith(("\t", "#", " ")):
            continue
        separator = re.search(r"(?<!\\):", line)
        if separator is None:
            continue
        if "\\:" in line[separator.end() :]:
            offending.append(line)

    assert offending == []
