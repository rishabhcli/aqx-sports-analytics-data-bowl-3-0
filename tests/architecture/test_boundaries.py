"""Tests for the executable Python package-boundary policy."""

from __future__ import annotations

import keyword
import re
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hypothesis import given, settings, strategies

from tests.architecture.boundaries import (
    BoundaryConfigurationError,
    BoundaryPolicy,
    BoundarySourceError,
    DomainBoundary,
    ViolationKind,
    find_boundary_violations,
    load_boundary_policy,
)

REPOSITORY_ROOT = Path(__file__).parents[2]
PROPERTY_CASES = 100


def _is_non_keyword_identifier(value: str) -> bool:
    return value.isidentifier() and not keyword.iskeyword(value)


def test_repository_domain_packages_respect_import_boundaries() -> None:
    """Fail the build when checked-in domain code reaches an application or SDK."""
    policy = load_boundary_policy(REPOSITORY_ROOT)

    violations = find_boundary_violations(policy)

    assert not violations, "\n".join(violation.render() for violation in violations)


@pytest.mark.parametrize(
    ("statement", "expected_module", "expected_kind"),
    [
        ("from services.api import artifact", "services.api", ViolationKind.APPLICATION_LAYER),
        ("import apps.web", "apps.web", ViolationKind.APPLICATION_LAYER),
        ("from fastapi import APIRouter", "fastapi", ViolationKind.FORBIDDEN_EXTERNAL),
        ("import boto3.session", "boto3.session", ViolationKind.FORBIDDEN_EXTERNAL),
    ],
)
def test_forbidden_imports_are_reported_with_stable_categories(
    tmp_path: Path,
    statement: str,
    expected_module: str,
    expected_kind: ViolationKind,
) -> None:
    """Prove both architecture directions fail closed with actionable output."""
    policy = _policy_for(tmp_path)
    source_path = policy.domain_roots[0] / "line_fit.py"
    source_path.parent.mkdir(parents=True)
    source_path.write_text(f"{statement}\n", encoding="utf-8")

    violations = find_boundary_violations(policy)

    assert len(violations) == 1
    assert violations[0].imported_module == expected_module
    assert violations[0].kind is expected_kind
    assert violations[0].render().startswith("packages/geometry/line_fit.py:1:1:")


def test_approved_domain_dependencies_remain_available(tmp_path: Path) -> None:
    """Permit deterministic math, schemas, and imports between domain packages."""
    policy = _policy_for(tmp_path)
    source_path = policy.domain_roots[0] / "line_fit.py"
    source_path.parent.mkdir(parents=True)
    source_path.write_text(
        (
            "import math\n"
            "import numpy\n"
            "from dataclasses import dataclass\n"
            "from packages import data\n"
            "from packages.data import coordinates\n"
            "from pydantic import BaseModel\n"
            "from . import uncertainty\n"
        ),
        encoding="utf-8",
    )

    assert find_boundary_violations(policy) == ()


@pytest.mark.parametrize(
    "imported_module",
    [
        "urllib.request",
        "socket",
        "pydantic_settings",
        "google.api_core",
        "opentelemetry",
        "arbitrary_new_sdk",
    ],
)
def test_positive_allowlist_rejects_unknown_and_capability_bypass_roots(
    tmp_path: Path,
    imported_module: str,
) -> None:
    """Reject unreviewed stdlib capabilities and unknown third-party roots."""
    policy = _policy_for(tmp_path)
    source_path = policy.domain_roots[0] / "bypass.py"
    source_path.parent.mkdir(parents=True)
    source_path.write_text(f"import {imported_module}\n", encoding="utf-8")

    violations = find_boundary_violations(policy)

    assert len(violations) == 1
    assert violations[0].imported_module == imported_module
    assert violations[0].kind is ViolationKind.FORBIDDEN_EXTERNAL


def test_data_adapter_allowlist_does_not_exempt_contracts_or_unknown_transports(
    tmp_path: Path,
) -> None:
    """Scope a reviewed provider SDK exception to adapters and nothing broader."""
    _write_boundary_repository(
        tmp_path,
        {"packages/data": ()},
        data_adapter_imports=("provider_sdk",),
    )
    adapter_path = tmp_path / "packages/data/adapters/provider.py"
    adapter_path.parent.mkdir(parents=True)
    adapter_path.write_text("import provider_sdk\nimport socket\n", encoding="utf-8")
    contract_path = tmp_path / "packages/data/contracts/provider.py"
    contract_path.parent.mkdir(parents=True)
    contract_path.write_text("import provider_sdk\n", encoding="utf-8")
    policy = load_boundary_policy(tmp_path)

    violations = find_boundary_violations(policy)

    assert [(violation.source, violation.imported_module) for violation in violations] == [
        (Path("packages/data/adapters/provider.py"), "socket"),
        (Path("packages/data/contracts/provider.py"), "provider_sdk"),
    ]
    assert all(violation.kind is ViolationKind.FORBIDDEN_EXTERNAL for violation in violations)


def test_external_subarea_allowlist_is_rejected_outside_data_adapters(tmp_path: Path) -> None:
    """Prevent non-adapter domain packages from declaring SDK escape hatches."""
    _write_boundary_config(tmp_path, ("packages/geometry",))
    _write_boundary_manifest(
        tmp_path,
        "packages/geometry",
        data_adapter_imports=("provider_sdk",),
    )

    with pytest.raises(
        BoundaryConfigurationError,
        match=re.escape("is permitted only for 'packages.data'"),
    ):
        load_boundary_policy(tmp_path)


def test_forbidden_domain_direction_is_reported(tmp_path: Path) -> None:
    """Reject a lower-level data package reaching upward into geometry."""
    policy = _policy_for(tmp_path)
    policy.domain_roots[0].mkdir(parents=True)
    source_path = policy.domain_roots[1] / "provider_contract.py"
    source_path.write_text("from packages import geometry\n", encoding="utf-8")

    violations = find_boundary_violations(policy)

    assert len(violations) == 1
    assert violations[0].imported_module == "packages.geometry"
    assert violations[0].kind is ViolationKind.FORBIDDEN_DOMAIN
    assert violations[0].render().startswith("packages/data/provider_contract.py:1:1:")


def test_domain_dependency_cycle_fails_closed_deterministically(tmp_path: Path) -> None:
    """Reject a cycle and name its stable path for review."""
    _write_boundary_repository(
        tmp_path,
        {
            "packages/data": ("packages.geometry",),
            "packages/geometry": ("packages.data",),
        },
    )

    with pytest.raises(
        BoundaryConfigurationError,
        match=re.escape(
            "domain dependency cycle detected: packages.data -> packages.geometry -> packages.data"
        ),
    ):
        load_boundary_policy(tmp_path)


def test_missing_domain_boundary_manifest_fails_closed(tmp_path: Path) -> None:
    """Require every configured root to carry its committed ownership contract."""
    _write_boundary_config(tmp_path, ("packages/geometry",))
    (tmp_path / "packages/geometry").mkdir(parents=True)

    with pytest.raises(BoundaryConfigurationError, match="cannot read boundary manifest"):
        load_boundary_policy(tmp_path)


def test_malformed_domain_boundary_manifest_fails_closed(tmp_path: Path) -> None:
    """Reject a manifest with an unversioned schema shape."""
    _write_boundary_config(tmp_path, ("packages/geometry",))
    manifest_path = tmp_path / "packages/geometry/boundary.toml"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(
        """
schema-version = "1"
import-prefix = "packages.geometry"
owner = "geometry"
allowed-domain-imports = []
""".strip(),
        encoding="utf-8",
    )

    with pytest.raises(BoundaryConfigurationError, match="schema-version must be the integer 1"):
        load_boundary_policy(tmp_path)


def test_domain_manifest_import_prefix_must_match_root(tmp_path: Path) -> None:
    """Prevent a manifest from claiming another package's import identity."""
    _write_boundary_config(tmp_path, ("packages/geometry",))
    _write_boundary_manifest(
        tmp_path,
        "packages/geometry",
        import_prefix="packages.data",
    )

    with pytest.raises(BoundaryConfigurationError, match="import-prefix must match its root"):
        load_boundary_policy(tmp_path)


@pytest.mark.parametrize(
    ("allowed_imports", "expected_message"),
    [
        (("packages.geometry",), "contains self dependency"),
        (("packages.data", "packages.data"), "contains duplicate prefixes"),
        (("packages.unknown",), "contains unknown domain"),
    ],
)
def test_invalid_domain_dependency_references_fail_closed(
    tmp_path: Path,
    allowed_imports: tuple[str, ...],
    expected_message: str,
) -> None:
    """Reject self, duplicate, and unknown domain dependency declarations."""
    _write_boundary_repository(
        tmp_path,
        {
            "packages/data": (),
            "packages/geometry": allowed_imports,
        },
    )

    with pytest.raises(BoundaryConfigurationError, match=expected_message):
        load_boundary_policy(tmp_path)


def test_unknown_domain_manifest_keys_fail_closed(tmp_path: Path) -> None:
    """Refuse schema drift instead of silently ignoring a misspelled control."""
    _write_boundary_config(tmp_path, ("packages/geometry",))
    manifest_path = _write_boundary_manifest(tmp_path, "packages/geometry")
    manifest_path.write_text(
        f"{manifest_path.read_text(encoding='utf-8')}\nallow-domain-imports = []\n",
        encoding="utf-8",
    )

    with pytest.raises(BoundaryConfigurationError, match="contains unknown keys"):
        load_boundary_policy(tmp_path)


def test_domain_roots_cannot_escape_repository(tmp_path: Path) -> None:
    """Reject a policy that would make the checker inspect unrelated repositories."""
    (tmp_path / "pyproject.toml").write_text(
        """
[tool.aqx.boundaries]
domain-roots = ["../sibling-repository"]
application-import-prefixes = ["apps", "services"]
allowed-import-prefixes = ["__future__", "dataclasses", "math", "numpy", "pydantic"]
""".strip(),
        encoding="utf-8",
    )

    with pytest.raises(BoundaryConfigurationError, match="escapes the repository"):
        load_boundary_policy(tmp_path)


@pytest.mark.parametrize(
    ("document", "expected_message"),
    [
        ("", "tool must be a TOML table"),
        ("[tool]\naqx = 1", "tool.aqx must be a TOML table"),
        (
            """
[tool.aqx.boundaries]
domain-roots = "packages/geometry"
application-import-prefixes = ["apps"]
allowed-import-prefixes = ["fastapi"]
""",
            "domain-roots must be a non-empty array of strings",
        ),
        (
            """
[tool.aqx.boundaries]
domain-roots = [" "]
application-import-prefixes = ["apps"]
allowed-import-prefixes = ["fastapi"]
""",
            "domain-roots contains an empty string",
        ),
        (
            """
[tool.aqx.boundaries]
domain-roots = ["packages/geometry"]
application-import-prefixes = ["apps"]
allowed-import-prefixes = ["not-a-module"]
""",
            "contains invalid import prefix",
        ),
        (
            """
[tool.aqx.boundaries]
domain-roots = ["/outside/repository"]
application-import-prefixes = ["apps"]
allowed-import-prefixes = ["fastapi"]
""",
            "domain root must be relative",
        ),
        (
            """
[tool.aqx.boundaries]
domain-roots = ["packages/geometry", "packages/geometry"]
application-import-prefixes = ["apps"]
allowed-import-prefixes = ["fastapi"]
""",
            "domain-roots contains duplicate paths",
        ),
    ],
)
def test_malformed_boundary_configuration_fails_closed(
    tmp_path: Path,
    document: str,
    expected_message: str,
) -> None:
    """Reject unsafe policy shapes instead of silently weakening enforcement."""
    (tmp_path / "pyproject.toml").write_text(document.strip(), encoding="utf-8")

    with pytest.raises(BoundaryConfigurationError, match=expected_message):
        load_boundary_policy(tmp_path)


def test_missing_policy_file_fails_closed(tmp_path: Path) -> None:
    """Require the architecture policy to be committed and readable."""
    with pytest.raises(BoundaryConfigurationError, match="cannot read boundary policy"):
        load_boundary_policy(tmp_path)


def test_domain_root_must_be_a_directory(tmp_path: Path) -> None:
    """Reject a configured file path that would silently skip all domain sources."""
    policy = _policy_for(tmp_path)
    policy.domain_roots[0].parent.mkdir(parents=True, exist_ok=True)
    policy.domain_roots[0].write_text("not a package directory\n", encoding="utf-8")

    with pytest.raises(BoundaryConfigurationError, match="is not a directory"):
        find_boundary_violations(policy)


def test_missing_domain_root_fails_closed(tmp_path: Path) -> None:
    """A declared ownership boundary cannot pass while physically absent."""
    policy = _policy_for(tmp_path)

    with pytest.raises(BoundaryConfigurationError, match="domain root is missing"):
        find_boundary_violations(policy)


def test_unparseable_domain_source_fails_closed(tmp_path: Path) -> None:
    """Surface syntax and decoding failures rather than omitting the source."""
    policy = _policy_for(tmp_path)
    source_path = policy.domain_roots[0] / "invalid.py"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("def invalid(:\n", encoding="utf-8")

    with pytest.raises(BoundarySourceError, match="cannot inspect Python source"):
        find_boundary_violations(policy)


def test_relative_imports_cannot_escape_into_application_layers(tmp_path: Path) -> None:
    """Distinguish a safe local import from a relative traversal into services."""
    policy = _policy_for(tmp_path)
    source_path = policy.domain_roots[0] / "relative_imports.py"
    source_path.parent.mkdir(parents=True)
    source_path.write_text(
        "from . import fastapi\nfrom .... import services\n",
        encoding="utf-8",
    )
    (policy.domain_roots[0] / "ignored.py").mkdir()

    violations = find_boundary_violations(policy)

    assert len(violations) == 1
    assert violations[0].imported_module == "services"
    assert violations[0].kind is ViolationKind.APPLICATION_LAYER


@settings(max_examples=PROPERTY_CASES, derandomize=True, deadline=None)
@given(
    forbidden_prefix=strategies.sampled_from(
        ("fastapi", "boto3", "httpx2", "requests", "sqlalchemy"),
    ),
    suffix=strategies.lists(
        strategies.from_regex(r"[a-z][a-z0-9_]{0,7}", fullmatch=True).filter(
            _is_non_keyword_identifier,
        ),
        min_size=0,
        max_size=3,
    ),
)
def test_forbidden_prefixes_cannot_be_evaded_by_submodules(
    forbidden_prefix: str,
    suffix: list[str],
) -> None:
    """Attack prefix matching with 100 generated, deterministic import paths."""
    with TemporaryDirectory() as temporary_directory:
        policy = _policy_for(Path(temporary_directory))
        imported_module = ".".join((forbidden_prefix, *suffix))
        source_path = policy.domain_roots[0] / "generated_import.py"
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.write_text(f"import {imported_module}\n", encoding="utf-8")

        violations = find_boundary_violations(policy)

        assert len(violations) == 1
        assert violations[0].imported_module == imported_module
        assert violations[0].kind is ViolationKind.FORBIDDEN_EXTERNAL


def _policy_for(repository_root: Path) -> BoundaryPolicy:
    geometry_root = (repository_root / "packages/geometry").resolve()
    data_root = (repository_root / "packages/data").resolve()
    data_root.mkdir(parents=True)
    return BoundaryPolicy(
        repository_root=repository_root.resolve(),
        domain_boundaries=(
            DomainBoundary(
                root=geometry_root,
                import_prefix="packages.geometry",
                owner="geometry",
                allowed_domain_imports=("packages.data",),
            ),
            DomainBoundary(
                root=data_root,
                import_prefix="packages.data",
                owner="data",
                allowed_domain_imports=(),
            ),
        ),
        application_import_prefixes=("apps", "services"),
        allowed_import_prefixes=("__future__", "dataclasses", "math", "numpy", "pydantic"),
    )


def _write_boundary_config(repository_root: Path, domain_roots: tuple[str, ...]) -> None:
    quoted_roots = ", ".join(f'"{root}"' for root in domain_roots)
    (repository_root / "pyproject.toml").write_text(
        f"""
[tool.aqx.boundaries]
domain-roots = [{quoted_roots}]
application-import-prefixes = ["apps", "services"]
allowed-import-prefixes = ["__future__", "dataclasses", "math", "numpy", "pydantic"]
""".strip(),
        encoding="utf-8",
    )


def _write_boundary_manifest(
    repository_root: Path,
    domain_root: str,
    *,
    import_prefix: str | None = None,
    allowed_imports: tuple[str, ...] = (),
    data_adapter_imports: tuple[str, ...] | None = None,
) -> Path:
    manifest_path = repository_root / domain_root / "boundary.toml"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = import_prefix if import_prefix is not None else domain_root.replace("/", ".")
    quoted_imports = ", ".join(f'"{item}"' for item in allowed_imports)
    manifest = f"""
schema-version = 1
import-prefix = "{prefix}"
owner = "test-owner"
allowed-domain-imports = [{quoted_imports}]
""".strip()
    if data_adapter_imports is not None:
        quoted_adapter_imports = ", ".join(f'"{item}"' for item in data_adapter_imports)
        manifest = (
            f"{manifest}\n\n"
            '[subareas]\nadapters = "provider translation"\n'
            'contracts = "transport-free schemas"\n\n'
            "[subarea-import-allowlists]\n"
            f"adapters = [{quoted_adapter_imports}]"
        )
    manifest_path.write_text(manifest, encoding="utf-8")
    return manifest_path


def _write_boundary_repository(
    repository_root: Path,
    dependency_graph: dict[str, tuple[str, ...]],
    *,
    data_adapter_imports: tuple[str, ...] | None = None,
) -> None:
    domain_roots = tuple(dependency_graph)
    _write_boundary_config(repository_root, domain_roots)
    for domain_root, allowed_imports in dependency_graph.items():
        _write_boundary_manifest(
            repository_root,
            domain_root,
            allowed_imports=allowed_imports,
            data_adapter_imports=(data_adapter_imports if domain_root == "packages/data" else None),
        )
