"""Fail-closed Python import-boundary enforcement for domain packages."""

from __future__ import annotations

import ast
import keyword
import tokenize
import tomllib
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

ADAPTER_DOMAIN_PREFIX = "packages.data"
ADAPTER_SUBAREA = "adapters"


class BoundaryConfigurationError(ValueError):
    """Report a malformed or unsafe boundary policy."""


class BoundarySourceError(ValueError):
    """Report Python source that cannot be inspected safely."""


class ViolationKind(StrEnum):
    """Stable categories emitted by the architecture check."""

    APPLICATION_LAYER = "application_layer"
    FORBIDDEN_DOMAIN = "forbidden_domain"
    FORBIDDEN_EXTERNAL = "forbidden_external"


class ImportOrigin(StrEnum):
    """Whether Python resolves an import from the root or current package."""

    ABSOLUTE = "absolute"
    RELATIVE = "relative"


@dataclass(frozen=True, slots=True)
class SubareaImportAllowlist:
    """Reviewed external import exceptions for one directory subarea."""

    name: str
    allowed_import_prefixes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class DomainBoundary:
    """One validated domain root and its declared dependency direction."""

    root: Path
    import_prefix: str
    owner: str
    allowed_domain_imports: tuple[str, ...]
    subarea_import_allowlists: tuple[SubareaImportAllowlist, ...] = ()


@dataclass(frozen=True, slots=True)
class BoundaryPolicy:
    """Validated import policy rooted at a single repository."""

    repository_root: Path
    domain_boundaries: tuple[DomainBoundary, ...]
    application_import_prefixes: tuple[str, ...]
    allowed_import_prefixes: tuple[str, ...]

    @property
    def domain_roots(self) -> tuple[Path, ...]:
        """Return configured roots in their deterministic policy order."""
        return tuple(boundary.root for boundary in self.domain_boundaries)


@dataclass(frozen=True, slots=True, order=True)
class BoundaryViolation:
    """One forbidden import with stable source location and classification."""

    source: Path
    line: int
    column: int
    imported_module: str
    kind: ViolationKind

    def render(self) -> str:
        """Render the violation in compiler-compatible location format."""
        return (
            f"{self.source}:{self.line}:{self.column}: {self.kind.value}: "
            f"domain code must not import {self.imported_module!r}"
        )


def load_boundary_policy(repository_root: Path) -> BoundaryPolicy:
    """Load and validate ``tool.aqx.boundaries`` from the repository config."""
    root = repository_root.resolve(strict=True)
    config_path = root / "pyproject.toml"

    try:
        document: Mapping[str, object] = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        message = f"cannot read boundary policy from {config_path}: {error}"
        raise BoundaryConfigurationError(message) from error

    tool = _require_mapping(document.get("tool"), "tool")
    aqx = _require_mapping(tool.get("aqx"), "tool.aqx")
    boundaries = _require_mapping(aqx.get("boundaries"), "tool.aqx.boundaries")
    boundary_keys = {
        "allowed-import-prefixes",
        "application-import-prefixes",
        "domain-roots",
    }
    missing_boundary_keys = sorted(boundary_keys - set(boundaries))
    extra_boundary_keys = sorted(set(boundaries) - boundary_keys)
    if missing_boundary_keys:
        message = (
            f"tool.aqx.boundaries is missing required keys: {', '.join(missing_boundary_keys)}"
        )
        raise BoundaryConfigurationError(message)
    if extra_boundary_keys:
        message = f"tool.aqx.boundaries contains unknown keys: {', '.join(extra_boundary_keys)}"
        raise BoundaryConfigurationError(message)

    configured_domain_roots = _require_string_tuple(
        boundaries.get("domain-roots"),
        "tool.aqx.boundaries.domain-roots",
    )
    application_prefixes = _require_import_prefixes(
        boundaries.get("application-import-prefixes"),
        "tool.aqx.boundaries.application-import-prefixes",
    )
    allowed_prefixes = _require_import_prefixes(
        boundaries.get("allowed-import-prefixes"),
        "tool.aqx.boundaries.allowed-import-prefixes",
    )

    domain_roots = tuple(_safe_repository_path(root, value) for value in configured_domain_roots)
    if len(set(domain_roots)) != len(domain_roots):
        message = "tool.aqx.boundaries.domain-roots contains duplicate paths"
        raise BoundaryConfigurationError(message)

    domain_boundaries = tuple(
        _load_domain_boundary(root, domain_root) for domain_root in domain_roots
    )
    _validate_domain_graph(domain_boundaries)

    return BoundaryPolicy(
        repository_root=root,
        domain_boundaries=domain_boundaries,
        application_import_prefixes=application_prefixes,
        allowed_import_prefixes=allowed_prefixes,
    )


def find_boundary_violations(policy: BoundaryPolicy) -> tuple[BoundaryViolation, ...]:
    """Inspect every existing domain root and return deterministic violations."""
    violations: list[BoundaryViolation] = []
    for boundary in policy.domain_boundaries:
        domain_root = boundary.root
        if not domain_root.exists():
            message = f"configured domain root is missing: {domain_root}"
            raise BoundaryConfigurationError(message)
        if not domain_root.is_dir():
            message = f"configured domain root is not a directory: {domain_root}"
            raise BoundaryConfigurationError(message)

        for source_path in sorted(domain_root.rglob("*.py")):
            if not source_path.is_file():
                continue
            violations.extend(_inspect_source(source_path, boundary, policy))

    return tuple(sorted(violations))


def _inspect_source(
    source_path: Path,
    source_boundary: DomainBoundary,
    policy: BoundaryPolicy,
) -> Iterable[BoundaryViolation]:
    try:
        with tokenize.open(source_path) as source_file:
            tree = ast.parse(source_file.read(), filename=str(source_path))
    except (OSError, SyntaxError, UnicodeError) as error:
        message = f"cannot inspect Python source {source_path}: {error}"
        raise BoundarySourceError(message) from error

    resolved_source = source_path.resolve(strict=True)
    if not resolved_source.is_relative_to(source_boundary.root):
        message = f"domain source escapes its configured root: {source_path}"
        raise BoundarySourceError(message)
    source = resolved_source.relative_to(policy.repository_root)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for imported_module, import_origin in _imported_modules(
            node,
            resolved_source,
            source_boundary,
            policy,
        ):
            violation_kind = _classify_import(
                imported_module,
                import_origin,
                resolved_source,
                source_boundary,
                policy,
            )
            if violation_kind is not None:
                yield BoundaryViolation(
                    source=source,
                    line=node.lineno,
                    column=node.col_offset + 1,
                    imported_module=imported_module,
                    kind=violation_kind,
                )


def _imported_modules(
    node: ast.Import | ast.ImportFrom,
    source_path: Path,
    source_boundary: DomainBoundary,
    policy: BoundaryPolicy,
) -> Iterable[tuple[str, ImportOrigin]]:
    if isinstance(node, ast.Import):
        yield from ((alias.name, ImportOrigin.ABSOLUTE) for alias in node.names)
        return

    origin = ImportOrigin.ABSOLUTE if node.level == 0 else ImportOrigin.RELATIVE
    base = _resolve_import_from_base(node, source_path, source_boundary)
    if base is None:
        yield from ((alias.name, origin) for alias in node.names)
        return

    domain_namespaces = _domain_namespaces(policy)
    if base in domain_namespaces and _matching_domain_prefix(base, policy) is None:
        for alias in node.names:
            if alias.name == "*":
                yield from (
                    (boundary.import_prefix, origin)
                    for boundary in sorted(
                        policy.domain_boundaries,
                        key=lambda item: item.import_prefix,
                    )
                )
            else:
                yield f"{base}.{alias.name}", origin
        return

    if node.module is None:
        yield from ((f"{base}.{alias.name}", origin) for alias in node.names)
        return

    yield base, origin


def _resolve_import_from_base(
    node: ast.ImportFrom,
    source_path: Path,
    source_boundary: DomainBoundary,
) -> str | None:
    if node.level == 0:
        return node.module

    relative_source = source_path.relative_to(source_boundary.root)
    subpackage_parts = relative_source.parent.parts
    package_parts = [*source_boundary.import_prefix.split("."), *subpackage_parts]
    parents_to_remove = node.level - 1
    if parents_to_remove > len(package_parts):
        return None
    if parents_to_remove:
        package_parts = package_parts[:-parents_to_remove]
    if node.module is not None:
        package_parts.extend(node.module.split("."))
    resolved_module = ".".join(package_parts)
    return resolved_module or None


def _classify_import(
    imported_module: str,
    import_origin: ImportOrigin,
    source_path: Path,
    source_boundary: DomainBoundary,
    policy: BoundaryPolicy,
) -> ViolationKind | None:
    if _matches_any_prefix(imported_module, policy.application_import_prefixes):
        return ViolationKind.APPLICATION_LAYER
    target_prefix = _matching_domain_prefix(imported_module, policy)
    if target_prefix is not None:
        is_forbidden_direction = (
            target_prefix != source_boundary.import_prefix
            and target_prefix not in source_boundary.allowed_domain_imports
        )
        return ViolationKind.FORBIDDEN_DOMAIN if is_forbidden_direction else None
    if import_origin is ImportOrigin.RELATIVE:
        return None
    if _matches_any_prefix(
        imported_module,
        policy.allowed_import_prefixes,
    ) or _subarea_allows_import(imported_module, source_path, source_boundary):
        return None
    return ViolationKind.FORBIDDEN_EXTERNAL


def _subarea_allows_import(
    imported_module: str,
    source_path: Path,
    source_boundary: DomainBoundary,
) -> bool:
    relative_parent_parts = source_path.relative_to(source_boundary.root).parent.parts
    if not relative_parent_parts:
        return False
    for allowlist in source_boundary.subarea_import_allowlists:
        if relative_parent_parts[0] == allowlist.name and _matches_any_prefix(
            imported_module,
            allowlist.allowed_import_prefixes,
        ):
            return True
    return False


def _matching_domain_prefix(module: str, policy: BoundaryPolicy) -> str | None:
    matches = (
        boundary.import_prefix
        for boundary in policy.domain_boundaries
        if module == boundary.import_prefix or module.startswith(f"{boundary.import_prefix}.")
    )
    return next(iter(sorted(matches, key=lambda prefix: (-len(prefix), prefix))), None)


def _domain_namespaces(policy: BoundaryPolicy) -> frozenset[str]:
    namespaces: set[str] = set()
    for boundary in policy.domain_boundaries:
        parts = boundary.import_prefix.split(".")
        namespaces.update(".".join(parts[:length]) for length in range(1, len(parts)))
    return frozenset(namespaces)


def _matches_any_prefix(module: str, prefixes: tuple[str, ...]) -> bool:
    return any(module == prefix or module.startswith(f"{prefix}.") for prefix in prefixes)


def _load_domain_boundary(repository_root: Path, domain_root: Path) -> DomainBoundary:
    manifest_path = domain_root / "boundary.toml"
    try:
        document: Mapping[str, object] = tomllib.loads(
            manifest_path.read_text(encoding="utf-8"),
        )
    except (OSError, tomllib.TOMLDecodeError) as error:
        message = f"cannot read boundary manifest from {manifest_path}: {error}"
        raise BoundaryConfigurationError(message) from error

    required_keys = {
        "allowed-domain-imports",
        "import-prefix",
        "owner",
        "schema-version",
    }
    optional_keys = {"subarea-import-allowlists", "subareas"}
    actual_keys = set(document)
    missing_keys = sorted(required_keys - actual_keys)
    extra_keys = sorted(actual_keys - required_keys - optional_keys)
    if missing_keys:
        message = f"{manifest_path} is missing required keys: {', '.join(missing_keys)}"
        raise BoundaryConfigurationError(message)
    if extra_keys:
        message = f"{manifest_path} contains unknown keys: {', '.join(extra_keys)}"
        raise BoundaryConfigurationError(message)

    schema_version = document.get("schema-version")
    if type(schema_version) is not int or schema_version != 1:
        message = f"{manifest_path}: schema-version must be the integer 1"
        raise BoundaryConfigurationError(message)

    import_prefix = _require_nonempty_string(
        document.get("import-prefix"),
        f"{manifest_path}: import-prefix",
    )
    _validate_import_prefix(import_prefix, f"{manifest_path}: import-prefix")
    expected_import_prefix = _import_prefix_for_root(repository_root, domain_root)
    if import_prefix != expected_import_prefix:
        message = (
            f"{manifest_path}: import-prefix must match its root; "
            f"expected {expected_import_prefix!r}, found {import_prefix!r}"
        )
        raise BoundaryConfigurationError(message)

    owner = _require_nonempty_string(document.get("owner"), f"{manifest_path}: owner")
    allowed_imports = _require_import_prefix_array(
        document.get("allowed-domain-imports"),
        f"{manifest_path}: allowed-domain-imports",
        allow_empty=True,
    )
    if len(set(allowed_imports)) != len(allowed_imports):
        message = f"{manifest_path}: allowed-domain-imports contains duplicate prefixes"
        raise BoundaryConfigurationError(message)

    subarea_names: frozenset[str] = frozenset()
    if "subareas" in document:
        subarea_names = _validate_subareas(document.get("subareas"), manifest_path)
    subarea_allowlists: tuple[SubareaImportAllowlist, ...] = ()
    if "subarea-import-allowlists" in document:
        subarea_allowlists = _load_subarea_import_allowlists(
            document.get("subarea-import-allowlists"),
            manifest_path,
            import_prefix,
            subarea_names,
        )

    return DomainBoundary(
        root=domain_root,
        import_prefix=import_prefix,
        owner=owner,
        allowed_domain_imports=allowed_imports,
        subarea_import_allowlists=subarea_allowlists,
    )


def _validate_domain_graph(domain_boundaries: tuple[DomainBoundary, ...]) -> None:
    prefixes = tuple(boundary.import_prefix for boundary in domain_boundaries)
    if len(set(prefixes)) != len(prefixes):
        message = "domain boundary manifests contain duplicate import-prefix values"
        raise BoundaryConfigurationError(message)

    known_prefixes = frozenset(prefixes)
    dependencies: dict[str, tuple[str, ...]] = {}
    for boundary in domain_boundaries:
        for dependency in boundary.allowed_domain_imports:
            if dependency == boundary.import_prefix:
                message = (
                    f"{boundary.root / 'boundary.toml'}: allowed-domain-imports "
                    f"contains self dependency {dependency!r}"
                )
                raise BoundaryConfigurationError(message)
            if dependency not in known_prefixes:
                message = (
                    f"{boundary.root / 'boundary.toml'}: allowed-domain-imports "
                    f"contains unknown domain {dependency!r}"
                )
                raise BoundaryConfigurationError(message)
        dependencies[boundary.import_prefix] = tuple(sorted(boundary.allowed_domain_imports))

    _reject_dependency_cycles(dependencies)


def _reject_dependency_cycles(dependencies: Mapping[str, tuple[str, ...]]) -> None:
    visiting: set[str] = set()
    visited: set[str] = set()
    path: list[str] = []

    def visit(prefix: str) -> None:
        if prefix in visited:
            return
        if prefix in visiting:
            cycle_start = path.index(prefix)
            cycle = [*path[cycle_start:], prefix]
            message = f"domain dependency cycle detected: {' -> '.join(cycle)}"
            raise BoundaryConfigurationError(message)

        visiting.add(prefix)
        path.append(prefix)
        for dependency in dependencies[prefix]:
            visit(dependency)
        path.pop()
        visiting.remove(prefix)
        visited.add(prefix)

    for prefix in sorted(dependencies):
        visit(prefix)


def _validate_subareas(value: object, manifest_path: Path) -> frozenset[str]:
    subareas = _require_mapping(value, f"{manifest_path}: subareas")
    if not subareas:
        message = f"{manifest_path}: subareas must not be empty when declared"
        raise BoundaryConfigurationError(message)
    for name, responsibility in subareas.items():
        if not name.isidentifier():
            message = f"{manifest_path}: subareas contains invalid name {name!r}"
            raise BoundaryConfigurationError(message)
        _require_nonempty_string(
            responsibility,
            f"{manifest_path}: subareas.{name}",
        )
    return frozenset(subareas)


def _load_subarea_import_allowlists(
    value: object,
    manifest_path: Path,
    import_prefix: str,
    declared_subareas: frozenset[str],
) -> tuple[SubareaImportAllowlist, ...]:
    dotted_key = f"{manifest_path}: subarea-import-allowlists"
    allowlists = _require_mapping(value, dotted_key)
    if not allowlists:
        message = f"{dotted_key} must not be empty when declared"
        raise BoundaryConfigurationError(message)
    if import_prefix != ADAPTER_DOMAIN_PREFIX:
        message = f"{dotted_key} is permitted only for {ADAPTER_DOMAIN_PREFIX!r}"
        raise BoundaryConfigurationError(message)

    parsed: list[SubareaImportAllowlist] = []
    for name, configured_prefixes in sorted(allowlists.items()):
        if name != ADAPTER_SUBAREA:
            message = f"{dotted_key} contains unsupported subarea {name!r}"
            raise BoundaryConfigurationError(message)
        if name not in declared_subareas:
            message = f"{dotted_key} references undeclared subarea {name!r}"
            raise BoundaryConfigurationError(message)
        allowed_prefixes = _require_import_prefix_array(
            configured_prefixes,
            f"{dotted_key}.{name}",
            allow_empty=True,
        )
        if len(set(allowed_prefixes)) != len(allowed_prefixes):
            message = f"{dotted_key}.{name} contains duplicate import prefixes"
            raise BoundaryConfigurationError(message)
        parsed.append(
            SubareaImportAllowlist(
                name=name,
                allowed_import_prefixes=allowed_prefixes,
            ),
        )
    return tuple(parsed)


def _import_prefix_for_root(repository_root: Path, domain_root: Path) -> str:
    relative_root = domain_root.relative_to(repository_root)
    if not relative_root.parts or any(
        not _is_import_identifier(part) for part in relative_root.parts
    ):
        message = f"configured domain root is not a Python import path: {relative_root}"
        raise BoundaryConfigurationError(message)
    return ".".join(relative_root.parts)


def _require_mapping(value: object, dotted_key: str) -> Mapping[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        message = f"{dotted_key} must be a TOML table"
        raise BoundaryConfigurationError(message)
    return value


def _require_string_tuple(value: object, dotted_key: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
        message = f"{dotted_key} must be a non-empty array of strings"
        raise BoundaryConfigurationError(message)
    result = tuple(value)
    if any(not item.strip() for item in result):
        message = f"{dotted_key} contains an empty string"
        raise BoundaryConfigurationError(message)
    return result


def _require_import_prefixes(value: object, dotted_key: str) -> tuple[str, ...]:
    result = _require_string_tuple(value, dotted_key)
    for prefix in result:
        _validate_import_prefix(prefix, dotted_key)
    if len(set(result)) != len(result):
        message = f"{dotted_key} contains duplicate import prefixes"
        raise BoundaryConfigurationError(message)
    return result


def _require_import_prefix_array(
    value: object,
    dotted_key: str,
    *,
    allow_empty: bool,
) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        message = f"{dotted_key} must be an array of strings"
        raise BoundaryConfigurationError(message)
    if not value and not allow_empty:
        message = f"{dotted_key} must not be empty"
        raise BoundaryConfigurationError(message)
    result = tuple(value)
    for prefix in result:
        _validate_import_prefix(prefix, dotted_key)
    return result


def _validate_import_prefix(prefix: str, dotted_key: str) -> None:
    if not prefix or any(not _is_import_identifier(part) for part in prefix.split(".")):
        message = f"{dotted_key} contains invalid import prefix {prefix!r}"
        raise BoundaryConfigurationError(message)


def _is_import_identifier(value: str) -> bool:
    return value.isidentifier() and not keyword.iskeyword(value)


def _require_nonempty_string(value: object, dotted_key: str) -> str:
    if not isinstance(value, str) or not value.strip():
        message = f"{dotted_key} must be a non-empty string"
        raise BoundaryConfigurationError(message)
    return value


def _safe_repository_path(repository_root: Path, configured_path: str) -> Path:
    candidate = Path(configured_path)
    if candidate.is_absolute():
        message = f"domain root must be relative to the repository: {configured_path!r}"
        raise BoundaryConfigurationError(message)

    resolved = (repository_root / candidate).resolve()
    if not resolved.is_relative_to(repository_root):
        message = f"domain root escapes the repository: {configured_path!r}"
        raise BoundaryConfigurationError(message)
    return resolved
