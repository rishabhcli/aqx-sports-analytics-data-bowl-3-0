#!/usr/bin/env python3
# ruff: noqa: EM101, EM102, TRY003
"""Validate and render the repository's deterministic direct-dependency inventory."""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tomllib
from dataclasses import dataclass, replace
from dataclasses import field as dataclass_field
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Final, cast
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence


REPOSITORY_ROOT: Final = Path(__file__).resolve().parents[1]
REGISTER_RELATIVE_PATH: Final = Path("docs/DEPENDENCY_REGISTER.md")
DEPENDENCY_EVIDENCE_DIRECTORY: Final = Path("evidence/dependencies")
DEPENDENCY_EVIDENCE_JSON: Final = DEPENDENCY_EVIDENCE_DIRECTORY / "dependency-audit.json"
DEPENDENCY_EVIDENCE_MARKDOWN: Final = DEPENDENCY_EVIDENCE_DIRECTORY / "dependency-audit.md"
DEPENDENCY_EVIDENCE_DIGESTS: Final = DEPENDENCY_EVIDENCE_DIRECTORY / "dependency-audit.sha256"
EVIDENCE_METADATA_SUFFIX: Final = ".meta.json"
DEPENDENCY_EVIDENCE_JSON_METADATA: Final = Path(
    f"{DEPENDENCY_EVIDENCE_JSON.as_posix()}{EVIDENCE_METADATA_SUFFIX}"
)
DEPENDENCY_EVIDENCE_MARKDOWN_METADATA: Final = Path(
    f"{DEPENDENCY_EVIDENCE_MARKDOWN.as_posix()}{EVIDENCE_METADATA_SUFFIX}"
)
DEPENDENCY_EVIDENCE_DIGESTS_METADATA: Final = Path(
    f"{DEPENDENCY_EVIDENCE_DIGESTS.as_posix()}{EVIDENCE_METADATA_SUFFIX}"
)
PLAYWRIGHT_BROWSER_LOCK_PATH: Final = Path("apps/web/playwright-browser-lock.json")
PLAYWRIGHT_INSTALLER_PATH: Final = Path("scripts/install_playwright_browsers.py")
PLAYWRIGHT_INSTALL_COMMAND: Final = "./.venv/bin/python scripts/install_playwright_browsers.py"
PRODUCER_COMMAND: Final = (
    "./scripts/toolchain.sh uv run --locked python scripts/dependency_audit.py --update"
)
PRODUCER_VERSION: Final = "dependency-audit/v1"
BEGIN_MARKER: Final = "<!-- dependency-audit:begin -->"
END_MARKER: Final = "<!-- dependency-audit:end -->"

_PYTHON_REQUIREMENT_PATTERN: Final = re.compile(
    r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\[(?P<extras>[A-Za-z0-9._-]+(?:,[A-Za-z0-9._-]+)*)\])?"
    r"==(?P<version>[A-Za-z0-9](?:[A-Za-z0-9.!+_-]*[A-Za-z0-9])?)"
)
_EXACT_VERSION_PATTERN: Final = re.compile(
    r"[0-9]+(?:\.[0-9]+)+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?"
    r"(?:\+[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?"
)
_PYTHON_SERIES_PATTERN: Final = re.compile(r"==(?P<major>[0-9]+)\.(?P<minor>[0-9]+)\.\*")
_PYTHON_EXACT_PATTERN: Final = re.compile(
    r"==(?P<major>[0-9]+)\.(?P<minor>[0-9]+)\.(?P<patch>[0-9]+)"
)
_NPM_NAME_PATTERN: Final = re.compile(
    r"(?:@[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?/)?"
    r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?"
)
_ACTION_SHA_PATTERN: Final = re.compile(r"[0-9a-f]{40}")
_DOCKER_DIGEST_PATTERN: Final = re.compile(r"sha256:[0-9a-f]{64}")
_USES_LINE_PATTERN: Final = re.compile(
    r"^\s*(?:-\s*)?uses\s*:\s*(?P<value>.*?)\s*$",
)
_USES_TOKEN_PATTERN: Final = re.compile(r"(?:^|[{,\s-])(?:uses|['\"]uses['\"])\s*:")
_SHA256_HASH_PATTERN: Final = re.compile(r"sha256:[0-9a-f]{64}")
_PNPM_INTEGRITY_TOKEN_PATTERN: Final = re.compile(r"(?:^|[,{]\s*)integrity:\s*(?P<value>[^,}\s]+)")
_PNPM_INLINE_RESOLUTION_PATTERN: Final = re.compile(r"\{integrity: (?P<value>[^,{}\s]+)\}")
_SCOPE_ORDER: Final = {
    "runtime": 0,
    "development": 1,
    "build": 2,
    "build-system": 3,
    "toolchain": 4,
    "ci": 5,
}
_CONTROL_CODEPOINT_LIMIT: Final = 32
_EXPECTED_MIRRORED_DECLARATIONS: Final = 2
_IMPORTER_INDENT: Final = 2
_IMPORTER_SECTION_INDENT: Final = 4
_IMPORTER_DEPENDENCY_INDENT: Final = 6
_IMPORTER_FIELD_INDENT: Final = 8
_SHA512_BYTES: Final = 64
_MINIMUM_ACTION_PATH_PARTS: Final = 2
_MINIMUM_ABSOLUTE_PATH_PARTS: Final = 2
_MINIMUM_QUOTED_SCALAR_LENGTH: Final = 2
_EXPECTED_MARKDOWN_BACKTICKS: Final = 2
_MINIMUM_GIT_STATUS_RECORD_BYTES: Final = 4
_MAXIMUM_SOURCE_FILE_BYTES: Final = 64 * 1024 * 1024
_MANUAL_REVIEW_HEADERS: Final = (
    "Record ID",
    "Name",
    "Reviewed version",
    "Review date",
    "Reviewer",
    "Review expiry",
    "Purpose",
    "Manifest/integrity/source",
    "Transitive closure proof",
    "Licence",
    "Maintenance",
    "Exact-version security",
    "Historical security",
    "Native/binary",
    "Build/install cost",
    "Runtime cost",
    "Bundle cost",
    "Network/install behavior",
    "Adapter boundary",
    "Alternatives",
    "Admission decision",
    "Conditions",
    "Evidence",
)
_MAINTENANCE_STATES: Final = frozenset({"healthy", "watch", "replace"})
_ADMISSION_STATES: Final = frozenset({"accepted", "conditional", "rejected"})
_NATIVE_STATES: Final = frozenset(
    {"none", "native", "binary", "install-script", "browser-download", "mixed"}
)
_COST_STATES: Final = frozenset({"measured", "not-applicable", "unmeasured"})
_EXACT_SECURITY_STATES: Final = frozenset({"clear", "affected", "not-applicable", "unassessed"})
_HISTORICAL_SECURITY_STATES: Final = frozenset(
    {"none-known", "history", "not-applicable", "unassessed"}
)
_LICENCE_COMPATIBILITY_STATES: Final = frozenset({"compatible", "conditional", "incompatible"})
_SECURITY_SEVERITIES: Final = frozenset({"low", "moderate", "high", "critical"})
_EXPLOITABILITY_STATES: Final = frozenset({"yes", "no"})
_DEPENDENCY_EVIDENCE_SCHEMA: Final = "dependency-audit-evidence/v1"
_EVIDENCE_METADATA_SCHEMA: Final = "evidence-metadata/v1"
_DEPENDENCY_AUDIT_ORACLE: Final = (
    "dependency-audit/oracle-v1: exact direct declarations and immutable action refs; "
    "complete hashed registry lock closure; complete nonblocking manual reviews; "
    "generated_at_utc equals the latest exact-version advisory assessment snapshot; "
    "conditional records permit local bootstrap only and block release"
)
_DEPENDENCY_CLAIM_IDS: Final = ("SM-DEPS-001",)
_PROHIBITED_EVIDENCE_PATTERN: Final = re.compile(
    r"(?i)(?:authorization\s*:|bearer\s+[A-Za-z0-9._~-]{16,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(?:api[_-]?key|password|access[_-]?token)\s*[:=]\s*[^\s;,]{8,})"
)
_EVIDENCE_MEDIA_TYPES: Final = {
    DEPENDENCY_EVIDENCE_JSON: "application/json",
    DEPENDENCY_EVIDENCE_MARKDOWN: "text/markdown",
    DEPENDENCY_EVIDENCE_DIGESTS: "text/plain",
}
_EVIDENCE_PRIMARY_PATHS: Final = tuple(_EVIDENCE_MEDIA_TYPES)
_EVIDENCE_METADATA_PATHS: Final = (
    DEPENDENCY_EVIDENCE_JSON_METADATA,
    DEPENDENCY_EVIDENCE_MARKDOWN_METADATA,
    DEPENDENCY_EVIDENCE_DIGESTS_METADATA,
)
_REQUIRED_NPMRC_SETTINGS: Final = {
    "engine-strict": "true",
    "save-exact": "true",
    "strict-peer-dependencies": "true",
    "verify-store-integrity": "true",
}
_JAVASCRIPT_DEPENDENCY_FIELDS: Final = frozenset(
    {
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
        "bundledDependencies",
        "bundleDependencies",
    }
)
_PLACEHOLDER_VALUES: Final = frozenset(
    {"", "-", "n/a", "na", "noassertion", "none", "pending", "tbd", "todo", "unknown"}
)
_PNPM_COREPACK_SHA512_BY_VERSION: Final = {
    "11.9.0": (
        "bd682d5d03fe525ef7c9fd6780c6884d1e756ac4c9c9fe00c538782824310dcf"
        "90e3ddc4f53835f06dfaebd5085e41855e0bcbb3b60de2ac5bbab89e5036f03b"
    )
}
_PLAYWRIGHT_BROWSER_RELEASES: Final = {
    "1.62.1": {
        "chromium": ("1234", "151.0.7922.34"),
        "ffmpeg": ("1011", "not-applicable"),
    }
}
_PLAYWRIGHT_PLATFORMS: Final = frozenset({"macos-arm64", "ubuntu-24.04-x86_64"})
_PLAYWRIGHT_ARTIFACT_TRUST: Final = {
    ("1.62.1", "chromium", "macos-arm64"): (
        ("https://cdn.playwright.dev/builds/cft/151.0.7922.34/mac-arm64/chrome-mac-arm64.zip"),
        "01a23ef9501b2745e0c2944c2e583207e6f6132d8d91c3a87ff65b5079e438ef",
        187_406_357,
    ),
    ("1.62.1", "chromium", "ubuntu-24.04-x86_64"): (
        "https://cdn.playwright.dev/builds/cft/151.0.7922.34/linux64/chrome-linux64.zip",
        "ae8736ac28bc69278551500f219fc749575648263c43ec5990749eff43b9fcf8",
        193_282_658,
    ),
    ("1.62.1", "ffmpeg", "macos-arm64"): (
        (
            "https://cdn.playwright.dev/dbazure/download/playwright/builds/ffmpeg/1011/"
            "ffmpeg-mac-arm64.zip"
        ),
        "7d77eb0d44b59acc4065faa2476c0df1a242cc904c346f820626818c953c5277",
        1_097_141,
    ),
    ("1.62.1", "ffmpeg", "ubuntu-24.04-x86_64"): (
        (
            "https://cdn.playwright.dev/dbazure/download/playwright/builds/ffmpeg/1011/"
            "ffmpeg-linux.zip"
        ),
        "ebc74fc5b94830176a3c2914ae96bd8bc7f6a91f4f33890230f84a172ee61ccc",
        2_376_500,
    ),
}
_GNU_MAKE_RUNTIME_BY_PLATFORM: Final = {
    ("Darwin", "arm64"): "3.81",
    ("Linux", "x86_64"): "4.3",
}


class DependencyAuditError(RuntimeError):
    """A deterministic reason the dependency contract cannot be admitted."""


@dataclass(frozen=True, slots=True)
class InventoryEntry:
    """One exact, direct dependency declaration and its local resolution proof."""

    record_id: str
    name: str
    ecosystem: str
    scopes: tuple[str, ...]
    owners: tuple[str, ...]
    declared_spec: str
    resolved_version: str
    proof: str
    integrity: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _PythonDeclaration:
    normalized_name: str
    name: str
    version: str
    requirement: str
    scope: str
    owner: str


@dataclass(frozen=True, slots=True)
class _LockedJavascriptDependency:
    specifier: str
    version: str


@dataclass(frozen=True, slots=True)
class _EvidenceMetadataContext:
    source_commit: str
    source_files: tuple[Mapping[str, str], ...]
    generated_at_utc: str
    environment: Mapping[str, str]
    toolchain: Mapping[str, str]


@dataclass(slots=True)
class _PnpmIntegrityState:
    in_packages: bool = False
    current_package: str | None = None
    current_integrity: str | None = None
    resolution_seen: bool = False
    in_resolution_block: bool = False
    seen_packages: set[str] = dataclass_field(default_factory=set)
    package_integrities: dict[str, str] = dataclass_field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _PnpmPackageMetadata:
    conditions: Mapping[str, tuple[str, ...]]
    peer_dependencies: Mapping[str, tuple[str, bool]]


@dataclass(slots=True)
class _PnpmMetadataState:
    raw_conditions: dict[str, dict[str, tuple[str, ...]]]
    raw_peers: dict[str, dict[str, str]]
    optional_peers: dict[str, set[str]]
    seen_peer_metadata: dict[str, set[str]]
    in_packages: bool = False
    package: str | None = None
    section: str | None = None
    peer_meta_name: str | None = None
    peer_meta_optional_seen: bool = False


@dataclass(frozen=True, slots=True)
class _PlaywrightArtifact:
    name: str
    revision: str
    version: str
    platform: str
    url: str
    sha256: str
    byte_count: int


@dataclass(frozen=True, slots=True)
class _PythonPackageContext:
    package: Mapping[str, object]
    owner_id: str
    raw_name: str
    versions_by_name: Mapping[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class _JavascriptSnapshotContext:
    snapshot_keys: tuple[str, ...]
    snapshot_node_ids: Mapping[str, str]
    snapshot_nodes: Mapping[str, dict[str, object]]
    package_metadata: Mapping[str, _PnpmPackageMetadata]


@dataclass(slots=True)
class _StagedOutput:
    relative: Path
    directory_descriptor: int
    filename: str
    stage_name: str
    original_payload: bytes | None
    original_mode: int
    original_identity: tuple[int, int, int, int, int] | None
    backup_name: str
    promoted: bool = False
    promoted_identity: tuple[int, int, int, int, int] | None = None


def _open_parent_directory(path: Path, label: str) -> tuple[int, str]:
    absolute = path if path.is_absolute() else Path.cwd() / path
    parts = absolute.parts
    if len(parts) < _MINIMUM_ABSOLUTE_PATH_PARTS or parts[0] != os.sep:
        raise DependencyAuditError(f"required {label} path is not canonical")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor = os.open(os.sep, directory_flags)
    try:
        for component in parts[1:-1]:
            next_descriptor = os.open(component, directory_flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        return descriptor, parts[-1]
    except FileNotFoundError as exc:
        os.close(descriptor)
        raise DependencyAuditError(f"required {label} is absent: {path.name}") from exc
    except OSError as exc:
        os.close(descriptor)
        raise DependencyAuditError(
            f"required {label} has an unsafe or unreadable parent directory"
        ) from exc


def _open_regular_descriptor(path: Path, label: str) -> tuple[int, os.stat_result]:
    parent_descriptor, filename = _open_parent_directory(path, label)
    try:
        descriptor = os.open(
            filename,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_descriptor,
        )
    except FileNotFoundError as exc:
        raise DependencyAuditError(f"required {label} is absent: {path.name}") from exc
    except OSError as exc:
        raise DependencyAuditError(f"required {label} must be a regular, non-symlink file") from exc
    finally:
        os.close(parent_descriptor)
    file_stat = os.fstat(descriptor)
    if not stat.S_ISREG(file_stat.st_mode):
        os.close(descriptor)
        raise DependencyAuditError(f"required {label} must be a regular, non-symlink file")
    return descriptor, file_stat


def _read_regular_bytes(path: Path, label: str) -> bytes:
    descriptor, initial_stat = _open_regular_descriptor(path, label)
    try:
        if initial_stat.st_size > _MAXIMUM_SOURCE_FILE_BYTES:
            raise DependencyAuditError(f"required {label} exceeds the admitted size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(
                descriptor,
                min(1024 * 1024, _MAXIMUM_SOURCE_FILE_BYTES - total + 1),
            )
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAXIMUM_SOURCE_FILE_BYTES:
                raise DependencyAuditError(f"required {label} exceeds the admitted size limit")
        final_stat = os.fstat(descriptor)
    except OSError as exc:
        raise DependencyAuditError(f"required {label} cannot be read: {path.name}") from exc
    finally:
        os.close(descriptor)
    identity_before = (
        initial_stat.st_dev,
        initial_stat.st_ino,
        initial_stat.st_size,
        initial_stat.st_mtime_ns,
        initial_stat.st_ctime_ns,
    )
    identity_after = (
        final_stat.st_dev,
        final_stat.st_ino,
        final_stat.st_size,
        final_stat.st_mtime_ns,
        final_stat.st_ctime_ns,
    )
    payload = b"".join(chunks)
    if identity_before != identity_after or len(payload) != final_stat.st_size:
        raise DependencyAuditError(f"required {label} changed while it was read")
    return payload


def _decode_utf8(payload: bytes, label: str) -> str:
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DependencyAuditError(f"{label} must be UTF-8") from exc


def _read_toml(path: Path, label: str) -> dict[str, object]:
    payload = _read_regular_bytes(path, label)
    try:
        parsed = tomllib.loads(_decode_utf8(payload, label))
    except tomllib.TOMLDecodeError as exc:
        raise DependencyAuditError(f"{label} is not valid TOML") from exc
    return cast("dict[str, object]", parsed)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    parsed: dict[str, object] = {}
    for key, value in pairs:
        if key in parsed:
            raise DependencyAuditError(f"JSON manifest repeats key: {key}")
        parsed[key] = value
    return parsed


def _parse_json_object(payload: bytes, label: str) -> dict[str, object]:
    try:
        parsed: object = json.loads(
            _decode_utf8(payload, label),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except json.JSONDecodeError as exc:
        raise DependencyAuditError(f"{label} is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise DependencyAuditError(f"{label} root must be an object")
    return cast("dict[str, object]", parsed)


def _read_json(path: Path, label: str) -> dict[str, object]:
    return _parse_json_object(_read_regular_bytes(path, label), label)


def _mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise DependencyAuditError(f"{label} must be a table/object")
    return cast("Mapping[str, object]", value)


def _exact_mapping(
    value: object,
    fields: frozenset[str],
    label: str,
) -> Mapping[str, object]:
    mapping = _mapping(value, label)
    if set(mapping) != fields:
        raise DependencyAuditError(f"{label} fields do not match the exact schema")
    return mapping


def _string(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or any(ord(character) < _CONTROL_CODEPOINT_LIMIT for character in value)
    ):
        raise DependencyAuditError(f"{label} must be a non-empty string without control characters")
    return value


def _string_list(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise DependencyAuditError(f"{label} must be an array")
    strings: list[str] = []
    for index, item in enumerate(value):
        strings.append(_string(item, f"{label}[{index}]"))
    return tuple(strings)


def _python_normalized_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).casefold()


def _record_component(name: str) -> str:
    component = re.sub(r"[^a-z0-9]+", "-", name.casefold()).strip("-")
    if not component:
        raise DependencyAuditError(f"dependency name cannot form a stable record ID: {name}")
    return component


def _parse_python_requirement(
    requirement: str,
    *,
    scope: str,
    owner: str,
) -> _PythonDeclaration:
    match = _PYTHON_REQUIREMENT_PATTERN.fullmatch(requirement)
    if match is None:
        raise DependencyAuditError(
            f"Python dependency must use one exact NAME==VERSION declaration: {requirement}"
        )
    name = match.group("name")
    version = match.group("version")
    if "*" in version:
        raise DependencyAuditError(
            f"Python dependency version must not contain a wildcard: {requirement}"
        )
    return _PythonDeclaration(
        normalized_name=_python_normalized_name(name),
        name=name,
        version=version,
        requirement=requirement,
        scope=scope,
        owner=owner,
    )


def _python_declarations(pyproject: Mapping[str, object]) -> tuple[_PythonDeclaration, ...]:
    project = _mapping(pyproject.get("project"), "pyproject.toml [project]")
    optional_dependencies = _mapping(
        project.get("optional-dependencies", {}),
        "pyproject.toml [project].optional-dependencies",
    )
    if any(
        _string_list(value, f"optional dependency group {name}")
        for name, value in optional_dependencies.items()
    ):
        raise DependencyAuditError(
            "Python optional dependency groups are not admitted by the direct inventory schema"
        )
    dynamic = _string_list(project.get("dynamic", []), "pyproject.toml [project].dynamic")
    if {"dependencies", "optional-dependencies"}.intersection(dynamic):
        raise DependencyAuditError("Python dependency declarations must not be dynamic")
    declarations: list[_PythonDeclaration] = [
        _parse_python_requirement(
            requirement,
            scope="runtime",
            owner="pyproject.toml [project].dependencies",
        )
        for requirement in _string_list(
            project.get("dependencies", []),
            "pyproject.toml [project].dependencies",
        )
    ]

    raw_groups = pyproject.get("dependency-groups", {})
    groups = _mapping(raw_groups, "pyproject.toml [dependency-groups]")
    for group_name in sorted(groups):
        scope = "development" if group_name == "dev" else group_name
        owner = f"pyproject.toml [dependency-groups].{group_name}"
        declarations.extend(
            _parse_python_requirement(requirement, scope=scope, owner=owner)
            for requirement in _string_list(groups[group_name], owner)
        )

    build_system = _mapping(pyproject.get("build-system"), "pyproject.toml [build-system]")
    declarations.extend(
        _parse_python_requirement(
            requirement,
            scope="build-system",
            owner="pyproject.toml [build-system].requires",
        )
        for requirement in _string_list(
            build_system.get("requires", []),
            "pyproject.toml [build-system].requires",
        )
    )
    return tuple(declarations)


def _merge_python_declarations(
    declarations: Sequence[_PythonDeclaration],
) -> tuple[_PythonDeclaration, ...]:
    grouped: dict[str, list[_PythonDeclaration]] = {}
    for declaration in declarations:
        grouped.setdefault(declaration.normalized_name, []).append(declaration)

    merged: list[_PythonDeclaration] = []
    for normalized_name in sorted(grouped):
        group = grouped[normalized_name]
        if len(group) == 1:
            merged.append(group[0])
            continue
        versions = {declaration.version for declaration in group}
        scopes = {declaration.scope for declaration in group}
        if versions != {group[0].version}:
            raise DependencyAuditError(
                "duplicate normalized Python dependency has conflicting exact specs: "
                f"{normalized_name}"
            )
        if scopes != {"build", "build-system"} or len(group) != _EXPECTED_MIRRORED_DECLARATIONS:
            raise DependencyAuditError(
                f"duplicate normalized Python dependency declaration: {normalized_name}"
            )
        build_group = next(item for item in group if item.scope == "build")
        merged.append(
            replace(
                build_group,
                scope="build/build-system",
                owner="; ".join(sorted(item.owner for item in group)),
            )
        )
    return tuple(merged)


def _lock_dependency_names(value: object, label: str) -> frozenset[str]:
    if not isinstance(value, list):
        raise DependencyAuditError(f"{label} must be an array")
    names: set[str] = set()
    for index, item in enumerate(value):
        dependency = _mapping(item, f"{label}[{index}]")
        name = _string(dependency.get("name"), f"{label}[{index}].name")
        normalized = _python_normalized_name(name)
        if normalized in names:
            raise DependencyAuditError(f"{label} repeats normalized dependency: {normalized}")
        names.add(normalized)
    return frozenset(names)


def _lock_metadata_requirements(value: object, label: str) -> frozenset[tuple[str, str]]:
    if not isinstance(value, list):
        raise DependencyAuditError(f"{label} must be an array")
    requirements: set[tuple[str, str]] = set()
    for index, item in enumerate(value):
        requirement = _mapping(item, f"{label}[{index}]")
        name = _string(requirement.get("name"), f"{label}[{index}].name")
        specifier = _string(requirement.get("specifier"), f"{label}[{index}].specifier")
        normalized = _python_normalized_name(name)
        key = (normalized, specifier)
        if any(existing_name == normalized for existing_name, _specifier in requirements):
            raise DependencyAuditError(f"{label} repeats normalized dependency: {normalized}")
        requirements.add(key)
    return frozenset(requirements)


def _declarations_for_scope(
    declarations: Sequence[_PythonDeclaration], scope: str
) -> tuple[_PythonDeclaration, ...]:
    return tuple(declaration for declaration in declarations if declaration.scope == scope)


def _expected_lock_requirements(
    declarations: Iterable[_PythonDeclaration],
) -> frozenset[tuple[str, str]]:
    return frozenset(
        (declaration.normalized_name, f"=={declaration.version}") for declaration in declarations
    )


def _validated_https_url(value: object, label: str) -> str:
    url = _string(value, label)
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise DependencyAuditError(f"{label} must be a credential-free HTTPS URL")
    return url


def _validate_uv_artifact(value: object, label: str) -> None:
    artifact = _mapping(value, label)
    _validated_https_url(artifact.get("url"), f"{label}.url")
    artifact_hash = _string(artifact.get("hash"), f"{label}.hash")
    if _SHA256_HASH_PATTERN.fullmatch(artifact_hash) is None:
        raise DependencyAuditError(f"{label} must carry an immutable SHA-256 hash")


def _validate_uv_package_sources(
    packages: Sequence[Mapping[str, object]],
    *,
    project_name: str,
) -> None:
    root_packages = 0
    for index, package in enumerate(packages):
        raw_name = _string(package.get("name"), f"uv.lock package[{index}].name")
        normalized_name = _python_normalized_name(raw_name)
        source = _mapping(package.get("source"), f"uv.lock package[{index}].source")
        if normalized_name == project_name:
            root_packages += 1
            if source != {"editable": "."}:
                raise DependencyAuditError(
                    "uv.lock root package must be the repository editable source"
                )
            continue
        if set(source) != {"registry"}:
            raise DependencyAuditError(
                f"uv.lock package {raw_name} uses a mutable or unregistered source"
            )
        _validated_https_url(source["registry"], f"uv.lock package {raw_name} registry")
        _string(package.get("version"), f"uv.lock package {raw_name} version")
        _validate_uv_artifact(package.get("sdist"), f"uv.lock package {raw_name} sdist")
        wheels = package.get("wheels")
        if not isinstance(wheels, list) or not wheels:
            raise DependencyAuditError(f"uv.lock package {raw_name} must include hashed wheels")
        for wheel_index, wheel in enumerate(wheels):
            _validate_uv_artifact(
                wheel,
                f"uv.lock package {raw_name} wheel[{wheel_index}]",
            )
    if root_packages != 1:
        raise DependencyAuditError("uv.lock must contain exactly one root project package")


def _validate_uv_lock(  # noqa: C901, PLR0912
    pyproject: Mapping[str, object],
    lock: Mapping[str, object],
    declarations: Sequence[_PythonDeclaration],
) -> dict[str, str]:
    project = _mapping(pyproject.get("project"), "pyproject.toml [project]")
    project_name = _python_normalized_name(
        _string(project.get("name"), "pyproject.toml [project].name")
    )
    project_requires_python = _string(
        project.get("requires-python"), "pyproject.toml [project].requires-python"
    )
    locked_requires_python = _string(lock.get("requires-python"), "uv.lock requires-python")
    if locked_requires_python != project_requires_python:
        raise DependencyAuditError("uv.lock requires-python drifts from pyproject.toml")

    raw_packages = lock.get("package")
    if not isinstance(raw_packages, list):
        raise DependencyAuditError("uv.lock package must be an array")
    packages = tuple(
        _mapping(item, f"uv.lock package[{index}]") for index, item in enumerate(raw_packages)
    )
    _validate_uv_package_sources(packages, project_name=project_name)
    project_packages = [
        package
        for package in packages
        if _python_normalized_name(_string(package.get("name"), "uv.lock package name"))
        == project_name
    ]
    if len(project_packages) != 1:
        raise DependencyAuditError("uv.lock must contain exactly one root project package")
    locked_project = project_packages[0]

    all_raw_declarations = _python_declarations(pyproject)
    runtime = _declarations_for_scope(all_raw_declarations, "runtime")
    raw_groups = _mapping(pyproject.get("dependency-groups", {}), "dependency groups")
    locked_runtime = _lock_dependency_names(
        locked_project.get("dependencies", []),
        "uv.lock root dependencies",
    )
    if locked_runtime != frozenset(item.normalized_name for item in runtime):
        raise DependencyAuditError("uv.lock root dependencies drift from pyproject.toml")

    locked_groups = _mapping(
        locked_project.get("dev-dependencies", {}),
        "uv.lock root dev-dependencies",
    )
    if set(locked_groups) != set(raw_groups):
        raise DependencyAuditError("uv.lock dependency groups drift from pyproject.toml")
    for group_name in sorted(raw_groups):
        manifest_group = tuple(
            declaration
            for declaration in all_raw_declarations
            if declaration.scope == ("development" if group_name == "dev" else group_name)
        )
        locked_names = _lock_dependency_names(
            locked_groups[group_name],
            f"uv.lock root dev-dependencies.{group_name}",
        )
        if locked_names != frozenset(item.normalized_name for item in manifest_group):
            raise DependencyAuditError(
                f"uv.lock dependency group {group_name} drifts from pyproject.toml"
            )

    metadata = _mapping(locked_project.get("metadata"), "uv.lock root metadata")
    locked_runtime_metadata = _lock_metadata_requirements(
        metadata.get("requires-dist", []),
        "uv.lock root metadata.requires-dist",
    )
    if locked_runtime_metadata != _expected_lock_requirements(runtime):
        raise DependencyAuditError("uv.lock runtime specifiers drift from pyproject.toml")
    locked_metadata_groups = _mapping(
        metadata.get("requires-dev", {}),
        "uv.lock root metadata.requires-dev",
    )
    if set(locked_metadata_groups) != set(raw_groups):
        raise DependencyAuditError("uv.lock metadata dependency groups drift from pyproject.toml")
    for group_name in sorted(raw_groups):
        manifest_group = tuple(
            declaration
            for declaration in all_raw_declarations
            if declaration.scope == ("development" if group_name == "dev" else group_name)
        )
        locked_requirements = _lock_metadata_requirements(
            locked_metadata_groups[group_name],
            f"uv.lock root metadata.requires-dev.{group_name}",
        )
        if locked_requirements != _expected_lock_requirements(manifest_group):
            raise DependencyAuditError(
                f"uv.lock dependency group {group_name} specifiers drift from pyproject.toml"
            )

    versions_by_name: dict[str, set[str]] = {}
    for package in packages:
        name = _python_normalized_name(_string(package.get("name"), "uv.lock package name"))
        raw_version = package.get("version")
        if isinstance(raw_version, str):
            versions_by_name.setdefault(name, set()).add(raw_version)

    resolved: dict[str, str] = {}
    for declaration in declarations:
        versions = versions_by_name.get(declaration.normalized_name, set())
        if declaration.version not in versions:
            raise DependencyAuditError(
                "uv.lock does not resolve the exact manifest pin "
                f"{declaration.name}=={declaration.version}"
            )
        resolved[declaration.normalized_name] = declaration.version
    return resolved


def _python_entries(root: Path) -> tuple[InventoryEntry, ...]:
    pyproject = _read_toml(root / "pyproject.toml", "Python manifest")
    lock = _read_toml(root / "uv.lock", "Python lockfile")
    raw_declarations = _python_declarations(pyproject)
    declarations = _merge_python_declarations(raw_declarations)
    build_system_names = {
        declaration.normalized_name
        for declaration in raw_declarations
        if declaration.scope == "build-system"
    }
    build_group_names = {
        declaration.normalized_name
        for declaration in raw_declarations
        if declaration.scope == "build"
    }
    if build_system_names != build_group_names:
        raise DependencyAuditError(
            "every build-system requirement must be mirrored exactly in dependency-groups.build"
        )
    resolved = _validate_uv_lock(pyproject, lock, declarations)
    entries = [
        InventoryEntry(
            record_id=f"DEP-PYTHON-{_record_component(declaration.normalized_name)}",
            name=declaration.name,
            ecosystem="Python",
            scopes=tuple(declaration.scope.split("/")),
            owners=tuple(declaration.owner.split("; ")),
            declared_spec=declaration.requirement,
            resolved_version=resolved[declaration.normalized_name],
            proof="uv.lock exact package plus root metadata",
        )
        for declaration in declarations
    ]
    return tuple(entries)


def _parse_exact_javascript_version(value: object, label: str) -> str:
    version = _string(value, label)
    if _EXACT_VERSION_PATTERN.fullmatch(version) is None:
        raise DependencyAuditError(f"{label} must use an exact registry version")
    return version


def _javascript_manifest_dependencies(
    manifest: Mapping[str, object],
) -> tuple[tuple[str, str, str], ...]:
    declarations: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for key, scope in (("dependencies", "runtime"), ("devDependencies", "development")):
        dependencies = _mapping(manifest.get(key, {}), f"apps/web/package.json {key}")
        for name in sorted(dependencies):
            if _NPM_NAME_PATTERN.fullmatch(name) is None:
                raise DependencyAuditError(f"invalid JavaScript dependency name: {name}")
            normalized = name.casefold()
            if normalized in seen:
                raise DependencyAuditError(
                    f"duplicate normalized JavaScript dependency declaration: {normalized}"
                )
            seen.add(normalized)
            version = _parse_exact_javascript_version(
                dependencies[name],
                f"JavaScript dependency {name}",
            )
            declarations.append((name, version, scope))
    return tuple(declarations)


def _reject_unsupported_javascript_dependency_fields(
    manifest: Mapping[str, object],
    *,
    label: str,
    allowed: frozenset[str],
) -> None:
    for field in sorted(_JAVASCRIPT_DEPENDENCY_FIELDS - allowed):
        if field not in manifest:
            continue
        value = manifest[field]
        if isinstance(value, (dict, list)) and not value:
            continue
        raise DependencyAuditError(f"{label} has unsupported direct dependency field: {field}")


def _yaml_scalar(raw: str, label: str) -> str:
    value = raw.strip()
    if not value:
        raise DependencyAuditError(f"{label} must not be empty")
    if value.startswith("'"):
        if not value.endswith("'") or len(value) < _MINIMUM_QUOTED_SCALAR_LENGTH:
            raise DependencyAuditError(f"{label} has an invalid quoted YAML scalar")
        return value[1:-1].replace("''", "'")
    if value.startswith('"'):
        try:
            parsed: object = json.loads(value)
        except json.JSONDecodeError as exc:
            raise DependencyAuditError(f"{label} has an invalid quoted YAML scalar") from exc
        return _string(parsed, label)
    comment = value.find(" #")
    if comment >= 0:
        value = value[:comment].rstrip()
    return _string(value, label)


def _yaml_mapping_item(raw: str, label: str) -> tuple[str, str]:
    if ":" not in raw:
        raise DependencyAuditError(f"{label} must be a YAML mapping item")
    raw_key, raw_value = raw.split(":", 1)
    return _yaml_scalar(raw_key, label), raw_value.strip()


def _yaml_key(raw: str, label: str) -> str:
    key, raw_value = _yaml_mapping_item(raw, label)
    if raw_value:
        raise DependencyAuditError(f"{label} must be a block-style YAML mapping key")
    return key


def _parse_pnpm_importer(  # noqa: C901, PLR0912, PLR0915
    payload: bytes,
    *,
    importer_name: str,
) -> dict[str, dict[str, _LockedJavascriptDependency]]:
    text = _decode_utf8(payload, "pnpm lockfile")
    result: dict[str, dict[str, _LockedJavascriptDependency]] = {
        "dependencies": {},
        "devDependencies": {},
    }
    in_importers = False
    in_target = False
    target_seen = False
    section: str | None = None
    dependency_name: str | None = None
    raw_fields: dict[str, str] = {}

    def finish_dependency() -> None:
        nonlocal dependency_name, raw_fields
        if dependency_name is None:
            return
        if section is None:
            raise DependencyAuditError("pnpm lockfile dependency has no importer scope")
        if set(raw_fields) != {"specifier", "version"}:
            raise DependencyAuditError(
                f"pnpm lockfile entry {dependency_name} must have specifier and version"
            )
        if dependency_name in result[section]:
            raise DependencyAuditError(
                f"pnpm lockfile repeats importer dependency: {dependency_name}"
            )
        result[section][dependency_name] = _LockedJavascriptDependency(
            specifier=raw_fields["specifier"],
            version=raw_fields["version"],
        )
        dependency_name = None
        raw_fields = {}

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip())]:
            raise DependencyAuditError("pnpm lockfile indentation must use spaces")
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            finish_dependency()
            in_target = False
            section = None
            in_importers = stripped == "importers:"
            continue
        if not in_importers:
            continue
        if indent == _IMPORTER_INDENT:
            finish_dependency()
            section = None
            importer, importer_value = _yaml_mapping_item(
                stripped,
                f"pnpm lockfile line {line_number}",
            )
            if importer_value not in {"", "{}"}:
                raise DependencyAuditError("pnpm importer must be a block mapping or empty mapping")
            in_target = importer == importer_name
            target_seen = target_seen or in_target
            continue
        if not in_target:
            continue
        if indent == _IMPORTER_SECTION_INDENT:
            finish_dependency()
            parsed_section, section_value = _yaml_mapping_item(
                stripped,
                f"pnpm lockfile line {line_number}",
            )
            if section_value not in {"", "{}"}:
                raise DependencyAuditError("pnpm importer section must use a mapping")
            if parsed_section in _JAVASCRIPT_DEPENDENCY_FIELDS and parsed_section not in result:
                raise DependencyAuditError(
                    f"pnpm importer has unsupported direct dependency section: {parsed_section}"
                )
            section = parsed_section if parsed_section in result and not section_value else None
            continue
        if section is None:
            continue
        if indent == _IMPORTER_DEPENDENCY_INDENT:
            finish_dependency()
            dependency_name = _yaml_key(stripped, f"pnpm lockfile line {line_number}")
            continue
        if indent == _IMPORTER_FIELD_INDENT and dependency_name is not None:
            if ":" not in stripped:
                raise DependencyAuditError(f"pnpm lockfile line {line_number} is malformed")
            field, raw_value = stripped.split(":", 1)
            if field in raw_fields:
                raise DependencyAuditError(
                    f"pnpm lockfile repeats field {field} for {dependency_name}"
                )
            raw_fields[field] = _yaml_scalar(
                raw_value,
                f"pnpm lockfile {dependency_name}.{field}",
            )
    finish_dependency()
    if not target_seen:
        raise DependencyAuditError(f"pnpm lockfile has no {importer_name} importer")
    return result


def _pnpm_importer_names(payload: bytes) -> frozenset[str]:
    text = _decode_utf8(payload, "pnpm lockfile")
    in_importers = False
    names: set[str] = set()
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "---")):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_importers = stripped == "importers:"
            continue
        if in_importers and indent == _IMPORTER_INDENT:
            name, value = _yaml_mapping_item(
                stripped,
                f"pnpm lockfile line {line_number}",
            )
            if value not in {"", "{}"}:
                raise DependencyAuditError("pnpm importer must be a block mapping or empty mapping")
            if name in names:
                raise DependencyAuditError(f"pnpm lockfile repeats importer: {name}")
            names.add(name)
    return frozenset(names)


def _locked_javascript_version(raw_version: str, name: str) -> str:
    version = raw_version.split("(", 1)[0]
    if _EXACT_VERSION_PATTERN.fullmatch(version) is None:
        raise DependencyAuditError(f"pnpm lockfile resolves {name} to a non-registry version")
    return version


def _validate_sha512_integrity(value: str, label: str) -> None:
    prefix = "sha512-"
    if not value.startswith(prefix):
        raise DependencyAuditError(f"{label} must use SHA-512 integrity")
    try:
        digest = base64.b64decode(value.removeprefix(prefix), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DependencyAuditError(f"{label} SHA-512 integrity is not valid base64") from exc
    if len(digest) != _SHA512_BYTES:
        raise DependencyAuditError(f"{label} SHA-512 integrity must decode to 64 bytes")


def _finish_pnpm_integrity_package(state: _PnpmIntegrityState) -> None:
    package = state.current_package
    if package is None:
        return
    if state.current_integrity is None:
        raise DependencyAuditError(f"pnpm package snapshot lacks integrity: {package}")
    _validate_sha512_integrity(
        state.current_integrity,
        f"pnpm package snapshot {package}",
    )
    state.package_integrities[package] = state.current_integrity
    state.current_package = None
    state.current_integrity = None
    state.resolution_seen = False
    state.in_resolution_block = False


def _record_pnpm_integrity(state: _PnpmIntegrityState, raw_value: str) -> None:
    package = state.current_package
    if package is None:
        raise DependencyAuditError("pnpm package integrity has no package snapshot")
    if state.current_integrity is not None:
        raise DependencyAuditError(f"pnpm package snapshot repeats integrity: {package}")
    state.current_integrity = _yaml_scalar(
        raw_value,
        f"pnpm package snapshot {package} integrity",
    )


def _start_pnpm_integrity_package(
    state: _PnpmIntegrityState,
    stripped: str,
    line_number: int,
) -> None:
    _finish_pnpm_integrity_package(state)
    package = _yaml_key(stripped, f"pnpm lockfile line {line_number}")
    if package in state.seen_packages:
        raise DependencyAuditError(f"pnpm lockfile repeats package snapshot: {package}")
    state.seen_packages.add(package)
    state.current_package = package


def _consume_pnpm_resolution(
    state: _PnpmIntegrityState,
    without_comment: str,
    line_number: int,
) -> None:
    package = state.current_package
    if package is None:
        raise DependencyAuditError("pnpm packages content precedes a package snapshot key")
    field_name, raw_value = _yaml_mapping_item(
        without_comment,
        f"pnpm lockfile line {line_number}",
    )
    state.in_resolution_block = False
    if field_name != "resolution":
        if _PNPM_INTEGRITY_TOKEN_PATTERN.search(without_comment) is not None:
            raise DependencyAuditError(
                f"pnpm package snapshot integrity is outside resolution: {package}"
            )
        return
    if state.resolution_seen:
        raise DependencyAuditError(f"pnpm package snapshot repeats resolution: {package}")
    state.resolution_seen = True
    if raw_value == "":
        state.in_resolution_block = True
        return
    match = _PNPM_INLINE_RESOLUTION_PATTERN.fullmatch(raw_value)
    if match is None:
        raise DependencyAuditError(f"pnpm package snapshot resolution lacks integrity: {package}")
    _record_pnpm_integrity(state, match.group("value"))


def _consume_pnpm_resolution_child(
    state: _PnpmIntegrityState,
    without_comment: str,
    line_number: int,
) -> None:
    field_name, raw_value = _yaml_mapping_item(
        without_comment,
        f"pnpm lockfile line {line_number}",
    )
    if field_name != "integrity":
        raise DependencyAuditError(
            f"pnpm package snapshot resolution has an unsupported field: {field_name}"
        )
    _record_pnpm_integrity(state, raw_value)


def _consume_pnpm_integrity_line(
    state: _PnpmIntegrityState,
    raw_line: str,
    line_number: int,
) -> None:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return
    indent = len(raw_line) - len(raw_line.lstrip(" "))
    if indent == 0:
        _finish_pnpm_integrity_package(state)
        state.in_packages = stripped == "packages:"
        return
    if not state.in_packages:
        return
    if indent == _IMPORTER_INDENT:
        _start_pnpm_integrity_package(state, stripped, line_number)
        return
    if state.current_package is None:
        raise DependencyAuditError("pnpm packages content precedes a package snapshot key")
    without_comment = _strip_yaml_comment(stripped)
    if indent == _IMPORTER_SECTION_INDENT:
        _consume_pnpm_resolution(state, without_comment, line_number)
        return
    if indent == _IMPORTER_DEPENDENCY_INDENT and state.in_resolution_block:
        _consume_pnpm_resolution_child(state, without_comment, line_number)
        return
    if state.in_resolution_block and indent > _IMPORTER_DEPENDENCY_INDENT:
        raise DependencyAuditError("pnpm package snapshot resolution must not be nested")
    if _PNPM_INTEGRITY_TOKEN_PATTERN.search(without_comment) is not None:
        raise DependencyAuditError(
            f"pnpm package snapshot integrity is outside resolution: {state.current_package}"
        )


def _validate_pnpm_package_integrity(payload: bytes) -> dict[str, str]:
    state = _PnpmIntegrityState()
    text = _decode_utf8(payload, "pnpm lockfile")
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        _consume_pnpm_integrity_line(state, raw_line, line_number)
    _finish_pnpm_integrity_package(state)
    if not state.seen_packages:
        raise DependencyAuditError("pnpm lockfile must contain package snapshots with integrity")
    return dict(sorted(state.package_integrities.items()))


def _javascript_entries(root: Path) -> tuple[InventoryEntry, ...]:
    manifest = _read_json(root / "apps/web/package.json", "JavaScript application manifest")
    root_manifest = _read_json(root / "package.json", "root JavaScript manifest")
    _reject_unsupported_javascript_dependency_fields(
        root_manifest,
        label="package.json",
        allowed=frozenset(),
    )
    _reject_unsupported_javascript_dependency_fields(
        manifest,
        label="apps/web/package.json",
        allowed=frozenset({"dependencies", "devDependencies"}),
    )
    declarations = _javascript_manifest_dependencies(manifest)
    lock_payload = _read_regular_bytes(root / "pnpm-lock.yaml", "JavaScript lockfile")
    if _pnpm_importer_names(lock_payload) != frozenset({".", "apps/web"}):
        raise DependencyAuditError("pnpm lockfile importer set drifts from the admitted workspace")
    root_locked = _parse_pnpm_importer(lock_payload, importer_name=".")
    if any(root_locked[section] for section in root_locked):
        raise DependencyAuditError("pnpm root importer contains undeclared direct dependencies")
    locked = _parse_pnpm_importer(lock_payload, importer_name="apps/web")
    _validate_pnpm_package_integrity(lock_payload)
    expected_by_section = {
        "dependencies": {name for name, _version, scope in declarations if scope == "runtime"},
        "devDependencies": {
            name for name, _version, scope in declarations if scope == "development"
        },
    }
    for section, expected_names in expected_by_section.items():
        if set(locked[section]) != expected_names:
            raise DependencyAuditError(
                f"pnpm lockfile {section} importer entries drift from apps/web/package.json"
            )

    entries: list[InventoryEntry] = []
    for name, version, scope in declarations:
        section = "dependencies" if scope == "runtime" else "devDependencies"
        locked_dependency = locked[section][name]
        if locked_dependency.specifier != version:
            raise DependencyAuditError(
                f"pnpm lockfile specifier for {name} drifts from apps/web/package.json"
            )
        locked_version = _locked_javascript_version(locked_dependency.version, name)
        if locked_version != version:
            raise DependencyAuditError(
                f"pnpm lockfile resolution for {name} drifts from apps/web/package.json"
            )
        entries.append(
            InventoryEntry(
                record_id=f"DEP-JAVASCRIPT-{_record_component(name)}",
                name=name,
                ecosystem="JavaScript",
                scopes=(scope,),
                owners=(f"apps/web/package.json {section}",),
                declared_spec=version,
                resolved_version=locked_version,
                proof=f"pnpm-lock.yaml importer apps/web {section}",
            )
        )
    return tuple(entries)


def _exact_manifest_version(value: object, label: str) -> str:
    return _parse_exact_javascript_version(value, label)


def _validate_npmrc(root: Path) -> None:
    text = _decode_utf8(
        _read_regular_bytes(root / ".npmrc", "npm configuration"),
        "npm configuration",
    )
    settings: dict[str, str] = {}
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        key, separator, raw_value = line.partition("=")
        if not separator or not key or not raw_value or key != key.strip():
            raise DependencyAuditError(f".npmrc line {line_number} is not canonical key=value")
        value = raw_value.strip()
        if value != raw_value or key in settings:
            raise DependencyAuditError(f".npmrc line {line_number} is duplicated or noncanonical")
        normalized_key = key.casefold()
        if any(token in normalized_key for token in ("_auth", "password", "token")):
            raise DependencyAuditError(".npmrc must not contain registry credentials")
        settings[key] = _review_text(value, f".npmrc {key}")
    for key, expected in _REQUIRED_NPMRC_SETTINGS.items():
        if settings.get(key) != expected:
            raise DependencyAuditError(f".npmrc must set {key}={expected}")
    for key in ("store-dir", "virtual-store-dir"):
        if key in settings:
            _validate_repository_output_path(settings[key], f".npmrc {key}")


def _validate_repository_output_path(raw_path: str, label: str) -> None:
    if "\\" in raw_path or "%" in raw_path or "${" in raw_path:
        raise DependencyAuditError(f"{label} must be a canonical repository-relative path")
    relative = PurePosixPath(raw_path)
    if (
        relative.is_absolute()
        or not relative.parts
        or any(part in {"", ".", ".."} or part.startswith("~") for part in relative.parts)
        or relative.as_posix() != raw_path
    ):
        raise DependencyAuditError(f"{label} must be a canonical repository-relative path")


def _toolchain_entries(root: Path) -> tuple[InventoryEntry, ...]:
    _validate_npmrc(root)
    pyproject = _read_toml(root / "pyproject.toml", "Python manifest")
    root_package = _read_json(root / "package.json", "root JavaScript manifest")
    web_package = _read_json(root / "apps/web/package.json", "JavaScript application manifest")

    python_pin = _decode_utf8(
        _read_regular_bytes(root / ".python-version", "Python version pin"),
        "Python version pin",
    ).strip()
    if _EXACT_VERSION_PATTERN.fullmatch(python_pin) is None:
        raise DependencyAuditError(".python-version must contain one exact version")
    project = _mapping(pyproject.get("project"), "pyproject.toml [project]")
    requires_python = _string(
        project.get("requires-python"), "pyproject.toml [project].requires-python"
    )
    series_match = _PYTHON_SERIES_PATTERN.fullmatch(requires_python)
    exact_match = _PYTHON_EXACT_PATTERN.fullmatch(requires_python)
    python_parts = python_pin.split(".")
    compatible = (
        series_match is not None
        and python_parts[:2] == [series_match.group("major"), series_match.group("minor")]
    ) or (
        exact_match is not None
        and python_parts
        == [
            exact_match.group("major"),
            exact_match.group("minor"),
            exact_match.group("patch"),
        ]
    )
    if not compatible:
        raise DependencyAuditError(".python-version does not satisfy project.requires-python")

    tool = _mapping(pyproject.get("tool"), "pyproject.toml [tool]")
    uv = _mapping(tool.get("uv"), "pyproject.toml [tool.uv]")
    uv_spec = _string(uv.get("required-version"), "pyproject.toml tool.uv.required-version")
    uv_match = re.fullmatch(r"==(?P<version>[0-9]+(?:\.[0-9]+)+)", uv_spec)
    if uv_match is None:
        raise DependencyAuditError("tool.uv.required-version must be one exact version")
    uv_pin = uv_match.group("version")

    node_pin = _decode_utf8(
        _read_regular_bytes(root / ".node-version", "Node.js version pin"),
        "Node.js version pin",
    ).strip()
    if _EXACT_VERSION_PATTERN.fullmatch(node_pin) is None:
        raise DependencyAuditError(".node-version must contain one exact version")
    root_engines = _mapping(root_package.get("engines"), "package.json engines")
    web_engines = _mapping(web_package.get("engines"), "apps/web/package.json engines")
    root_node = _exact_manifest_version(root_engines.get("node"), "package.json engines.node")
    web_node = _exact_manifest_version(
        web_engines.get("node"),
        "apps/web/package.json engines.node",
    )
    if root_node != node_pin or web_node != node_pin:
        raise DependencyAuditError("Node.js pins drift across .node-version and package manifests")

    pnpm_engine = _exact_manifest_version(
        root_engines.get("pnpm"),
        "package.json engines.pnpm",
    )
    package_manager = _string(root_package.get("packageManager"), "package.json packageManager")
    trusted_digest = _PNPM_COREPACK_SHA512_BY_VERSION.get(pnpm_engine)
    if trusted_digest is None:
        raise DependencyAuditError("pnpm version has no reviewed registry integrity trust anchor")
    expected_package_manager = f"pnpm@{pnpm_engine}+sha512.{trusted_digest}"
    if package_manager != expected_package_manager:
        raise DependencyAuditError(
            "packageManager must equal the reviewed pnpm registry SHA-512 Corepack pin"
        )

    return (
        InventoryEntry(
            record_id="DEP-TOOL-python",
            name="Python",
            ecosystem="Toolchain",
            scopes=("toolchain",),
            owners=(".python-version", "pyproject.toml [project].requires-python"),
            declared_spec=python_pin,
            resolved_version=python_pin,
            proof="exact pin satisfies project interpreter series",
        ),
        InventoryEntry(
            record_id="DEP-TOOL-uv",
            name="uv",
            ecosystem="Toolchain",
            scopes=("toolchain",),
            owners=("pyproject.toml [tool.uv].required-version",),
            declared_spec=uv_spec,
            resolved_version=uv_pin,
            proof="exact required-version manifest pin",
        ),
        InventoryEntry(
            record_id="DEP-TOOL-node-js",
            name="Node.js",
            ecosystem="Toolchain",
            scopes=("toolchain",),
            owners=(
                ".node-version",
                "package.json engines.node",
                "apps/web/package.json engines.node",
            ),
            declared_spec=node_pin,
            resolved_version=node_pin,
            proof="identical exact version-file and engine pins",
        ),
        InventoryEntry(
            record_id="DEP-TOOL-pnpm",
            name="pnpm",
            ecosystem="Toolchain",
            scopes=("toolchain",),
            owners=("package.json engines.pnpm", "package.json packageManager"),
            declared_spec=pnpm_engine,
            resolved_version=pnpm_engine,
            proof="exact engine pin plus SHA-512 package-manager integrity",
        ),
    )


def _playwright_lock_package(
    root: Path,
    lock: Mapping[str, object],
) -> tuple[str, str, Mapping[str, tuple[str, str]]]:
    if lock["schema_version"] != "playwright-browser-lock/v1":
        raise DependencyAuditError("Playwright browser lock schema version is unsupported")
    if lock["install_command"] != PLAYWRIGHT_INSTALL_COMMAND:
        raise DependencyAuditError("Playwright browser lock install command drifts")
    installer = _read_regular_bytes(root / PLAYWRIGHT_INSTALLER_PATH, "Playwright installer")
    if not installer:
        raise DependencyAuditError("Playwright installer must not be empty")
    package = _exact_mapping(
        lock["package"],
        frozenset({"name", "version", "integrity"}),
        "Playwright browser lock package",
    )
    if package["name"] != "playwright-core":
        raise DependencyAuditError("Playwright browser lock package must be playwright-core")
    package_version = _parse_exact_javascript_version(
        package["version"],
        "Playwright browser lock package version",
    )
    package_integrity = _string(
        package["integrity"],
        "Playwright browser lock package integrity",
    )
    _validate_sha512_integrity(package_integrity, "Playwright browser lock package")
    pnpm_integrities = _validate_pnpm_package_integrity(
        _read_regular_bytes(root / "pnpm-lock.yaml", "JavaScript lockfile")
    )
    if pnpm_integrities.get(f"playwright-core@{package_version}") != package_integrity:
        raise DependencyAuditError("Playwright browser lock package integrity drifts from pnpm")
    expected_releases = _PLAYWRIGHT_BROWSER_RELEASES.get(package_version)
    if expected_releases is None:
        raise DependencyAuditError("Playwright version has no reviewed browser release mapping")
    return package_version, package_integrity, expected_releases


def _parse_playwright_artifact(
    raw_artifact: object,
    *,
    index: int,
    package_version: str,
    expected_releases: Mapping[str, tuple[str, str]],
) -> _PlaywrightArtifact:
    artifact = _exact_mapping(
        raw_artifact,
        frozenset({"name", "revision", "version", "platform", "url", "sha256", "bytes"}),
        f"Playwright browser lock artifact[{index}]",
    )
    name = _string(artifact["name"], f"Playwright artifact[{index}] name")
    platform_name = _string(
        artifact["platform"],
        f"Playwright artifact[{index}] platform",
    )
    expected_release = expected_releases.get(name)
    if expected_release is None or platform_name not in _PLAYWRIGHT_PLATFORMS:
        raise DependencyAuditError("Playwright browser lock contains an unknown artifact")
    revision = _string(artifact["revision"], f"Playwright artifact[{index}] revision")
    version = _string(artifact["version"], f"Playwright artifact[{index}] version")
    if (revision, version) != expected_release:
        raise DependencyAuditError(f"Playwright {name} release mapping drifts")
    url = _validated_https_url(artifact["url"], f"Playwright artifact[{index}] URL")
    digest = _string(artifact["sha256"], f"Playwright artifact[{index}] SHA-256")
    byte_count = artifact["bytes"]
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise DependencyAuditError("Playwright artifact digest must be lowercase SHA-256")
    if type(byte_count) is not int or byte_count <= 0:
        raise DependencyAuditError("Playwright artifact byte count must be positive")
    trusted_artifact = _PLAYWRIGHT_ARTIFACT_TRUST.get((package_version, name, platform_name))
    if trusted_artifact != (url, digest, byte_count):
        raise DependencyAuditError(
            f"Playwright {name} {platform_name} artifact drifts from the reviewed trust map"
        )
    return _PlaywrightArtifact(
        name=name,
        revision=revision,
        version=version,
        platform=platform_name,
        url=url,
        sha256=digest,
        byte_count=byte_count,
    )


def _playwright_lock_artifacts(
    root: Path,
) -> tuple[str, str, tuple[_PlaywrightArtifact, ...]]:
    raw_lock = _read_json(root / PLAYWRIGHT_BROWSER_LOCK_PATH, "Playwright browser lock")
    lock = _exact_mapping(
        raw_lock,
        frozenset({"schema_version", "package", "install_command", "artifacts"}),
        "Playwright browser lock",
    )
    package_version, package_integrity, expected_releases = _playwright_lock_package(root, lock)
    raw_artifacts = lock["artifacts"]
    if not isinstance(raw_artifacts, list):
        raise DependencyAuditError("Playwright browser lock artifacts must be an array")
    artifacts = tuple(
        _parse_playwright_artifact(
            raw_artifact,
            index=index,
            package_version=package_version,
            expected_releases=expected_releases,
        )
        for index, raw_artifact in enumerate(raw_artifacts)
    )
    pairs = [(artifact.name, artifact.platform) for artifact in artifacts]
    expected_pairs = sorted(
        (name, platform_name)
        for name in expected_releases
        for platform_name in _PLAYWRIGHT_PLATFORMS
    )
    if pairs != expected_pairs or len({artifact.url for artifact in artifacts}) != len(artifacts):
        raise DependencyAuditError("Playwright browser lock artifact set/order drifts")
    return package_version, package_integrity, artifacts


def _playwright_browser_entries(root: Path) -> tuple[InventoryEntry, ...]:
    package_version, package_integrity, artifacts = _playwright_lock_artifacts(root)
    artifacts_by_name = {
        name: tuple(artifact for artifact in artifacts if artifact.name == name)
        for name in sorted({artifact.name for artifact in artifacts})
    }
    entries: list[InventoryEntry] = []
    for name, named_artifacts in artifacts_by_name.items():
        revision = named_artifacts[0].revision
        browser_version = named_artifacts[0].version
        resolved_version = (
            f"{browser_version}+revision.{revision}"
            if browser_version != "not-applicable"
            else revision
        )
        entries.append(
            InventoryEntry(
                record_id=f"DEP-BROWSER-playwright-{name}",
                name=f"Playwright {name}",
                ecosystem="Browser binary",
                scopes=("development",),
                owners=(
                    PLAYWRIGHT_BROWSER_LOCK_PATH.as_posix(),
                    PLAYWRIGHT_INSTALLER_PATH.as_posix(),
                    "apps/web Playwright harness",
                ),
                declared_spec=f"playwright-core@{package_version}/{name}@{revision}",
                resolved_version=resolved_version,
                proof="reviewed per-platform archive verified before safe installation",
                integrity=tuple(
                    sorted(
                        [package_integrity]
                        + [f"sha256:{artifact.sha256}" for artifact in named_artifacts]
                    )
                ),
            )
        )
    return tuple(entries)


def _probe_gnu_make_version() -> str:
    make_executable = shutil.which("make")
    if make_executable is None:
        raise DependencyAuditError("GNU Make runtime is absent")
    try:
        resolved_make = Path(make_executable).resolve(strict=True)
        make_result = subprocess.run(  # noqa: S603
            (os.fspath(resolved_make), "--version"),
            check=False,
            capture_output=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DependencyAuditError("GNU Make runtime cannot be probed") from exc
    if make_result.returncode != 0:
        raise DependencyAuditError("GNU Make runtime version probe failed")
    lines = _decode_utf8(make_result.stdout, "GNU Make version output").splitlines()
    if not lines:
        raise DependencyAuditError("GNU Make runtime version probe returned no output")
    match = re.fullmatch(r"GNU Make (?P<version>[0-9]+(?:\.[0-9]+)+)", lines[0])
    if match is None:
        raise DependencyAuditError("GNU Make runtime version output is unsupported")
    return match.group("version")


def _system_entries(root: Path) -> tuple[InventoryEntry, ...]:
    adr = _decode_utf8(
        _read_regular_bytes(
            root / "adr/ADR-0001-python-fastapi-react-toolchain.md",
            "toolchain ADR",
        ),
        "toolchain ADR",
    )
    support_matrix = _decode_utf8(
        _read_regular_bytes(root / "SUPPORT_MATRIX.md", "support matrix"),
        "support matrix",
    )
    _read_regular_bytes(root / "Makefile", "canonical task runner")
    if "GNU Make compatible with macOS GNU Make `3.81`" not in adr:
        raise DependencyAuditError("ADR GNU Make compatibility floor is absent or drifted")
    if "GNU-Make-3.81-compatible root `Makefile`" not in support_matrix:
        raise DependencyAuditError(
            "support-matrix GNU Make compatibility floor is absent or drifted"
        )
    platform_key = (platform.system(), platform.machine())
    expected_runtime = _GNU_MAKE_RUNTIME_BY_PLATFORM.get(platform_key)
    if expected_runtime is None:
        raise DependencyAuditError("GNU Make runtime platform is outside the support matrix")
    if _probe_gnu_make_version() != expected_runtime:
        raise DependencyAuditError("GNU Make runtime drifts from the platform support matrix")
    runtime_matrix = ",".join(
        f"{system}/{architecture}={version}"
        for (system, architecture), version in sorted(_GNU_MAKE_RUNTIME_BY_PLATFORM.items())
    )
    return (
        InventoryEntry(
            record_id="DEP-SYSTEM-gnu-make-grammar",
            name="GNU Make command grammar",
            ecosystem="System tool",
            scopes=("toolchain",),
            owners=(
                "Makefile",
                "adr/ADR-0001-python-fastapi-react-toolchain.md",
                "SUPPORT_MATRIX.md SM-CMD-001",
            ),
            declared_spec="GNU-Make-3.81-compatible command grammar",
            resolved_version="3.81",
            proof="identical accepted ADR and support-matrix compatibility floor",
        ),
        InventoryEntry(
            record_id="DEP-SYSTEM-gnu-make-runtime-matrix",
            name="GNU Make runtime matrix",
            ecosystem="System tool",
            scopes=("toolchain",),
            owners=("SUPPORT_MATRIX.md SM-ENV-001/SM-ENV-002", "Makefile"),
            declared_spec=runtime_matrix,
            resolved_version=runtime_matrix,
            # Deliberately not the probed host version. This row is committed,
            # so naming the producing platform would make the generated block
            # disagree with itself between the development host and the release
            # runner. The probe above is the enforcement; this is the claim.
            proof="every declared platform runtime is probed against the support matrix",
        ),
    )


def _strip_yaml_comment(value: str) -> str:
    quote: str | None = None
    escaped = False
    for index, character in enumerate(value):
        if escaped:
            escaped = False
            continue
        if quote == '"' and character == "\\":
            escaped = True
            continue
        if character in {"'", '"'}:
            if quote is None:
                quote = character
            elif quote == character:
                quote = None
            continue
        if character == "#" and quote is None and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value.strip()


def _workflow_uses(root: Path) -> tuple[tuple[str, str], ...]:
    workflow_root = root / ".github/workflows"
    if not workflow_root.is_dir() or workflow_root.is_symlink():
        raise DependencyAuditError("required GitHub workflow directory is absent or unsafe")
    workflows = sorted((*workflow_root.glob("*.yml"), *workflow_root.glob("*.yaml")))
    if not workflows:
        raise DependencyAuditError("no GitHub workflow files were found")
    uses: list[tuple[str, str]] = []
    for workflow in workflows:
        relative = workflow.relative_to(root).as_posix()
        text = _decode_utf8(_read_regular_bytes(workflow, "GitHub workflow"), relative)
        for line_number, line in enumerate(text.splitlines(), start=1):
            match = _USES_LINE_PATTERN.fullmatch(line)
            if match is None:
                candidate = _strip_yaml_comment(line).strip()
                if candidate and _USES_TOKEN_PATTERN.search(candidate) is not None:
                    raise DependencyAuditError(
                        f"{relative}:{line_number} uses unsupported uses syntax"
                    )
                continue
            raw_value = _strip_yaml_comment(match.group("value"))
            value = _yaml_scalar(raw_value, f"{relative}:{line_number} uses")
            if value.startswith("./"):
                continue
            uses.append((value, f"{relative}:{line_number}"))
    return tuple(uses)


def _action_entries(root: Path) -> tuple[InventoryEntry, ...]:
    accumulated: dict[str, InventoryEntry] = {}
    for value, owner in _workflow_uses(root):
        if value.startswith("docker://"):
            reference = value.removeprefix("docker://")
            if "@" not in reference:
                raise DependencyAuditError(f"mutable Docker uses reference is forbidden: {value}")
            image, digest = reference.rsplit("@", 1)
            if not image or _DOCKER_DIGEST_PATTERN.fullmatch(digest) is None:
                raise DependencyAuditError(f"mutable Docker uses reference is forbidden: {value}")
            name = f"docker://{image}"
            version = digest
        else:
            if value.count("@") != 1:
                raise DependencyAuditError(
                    f"GitHub Action uses reference must have one SHA: {value}"
                )
            name, version = value.rsplit("@", 1)
            if (
                len(name.split("/")) < _MINIMUM_ACTION_PATH_PARTS
                or _ACTION_SHA_PATTERN.fullmatch(version) is None
            ):
                raise DependencyAuditError(
                    f"mutable GitHub Action uses reference is forbidden: {value}"
                )
        normalized = name.casefold()
        record_id = f"DEP-GITHUB-{_record_component(normalized)}"
        existing = accumulated.get(normalized)
        if existing is None:
            accumulated[normalized] = InventoryEntry(
                record_id=record_id,
                name=name,
                ecosystem="GitHub Action",
                scopes=("ci",),
                owners=(owner,),
                declared_spec=value,
                resolved_version=version,
                proof="immutable workflow uses reference",
            )
            continue
        if existing.resolved_version != version or existing.declared_spec != value:
            raise DependencyAuditError(
                f"GitHub Action is declared at conflicting immutable refs: {name}"
            )
        accumulated[normalized] = replace(
            existing,
            owners=tuple(sorted({*existing.owners, owner})),
        )
    return tuple(accumulated[name] for name in sorted(accumulated))


def _entry_sort_key(entry: InventoryEntry) -> tuple[int, str, str]:
    scope_rank = min(_SCOPE_ORDER.get(scope, 50) for scope in entry.scopes)
    ecosystem_rank = {
        "Python": 0,
        "JavaScript": 1,
        "Toolchain": 2,
        "System tool": 3,
        "Browser binary": 4,
        "GitHub Action": 5,
    }.get(entry.ecosystem, 99)
    return ecosystem_rank * 100 + scope_rank, entry.name.casefold(), entry.record_id


def build_inventory(root: Path = REPOSITORY_ROOT) -> tuple[InventoryEntry, ...]:
    """Load manifests and locks and return the validated, sorted direct inventory."""
    entries = [
        *_python_entries(root),
        *_javascript_entries(root),
        *_toolchain_entries(root),
        *_playwright_browser_entries(root),
        *_system_entries(root),
        *_action_entries(root),
    ]
    seen_ids: set[str] = set()
    for entry in entries:
        if entry.record_id in seen_ids:
            raise DependencyAuditError(f"duplicate normalized dependency record: {entry.record_id}")
        seen_ids.add(entry.record_id)
    return tuple(sorted(entries, key=_entry_sort_key))


def _resolve_python_lock_target(
    dependency: Mapping[str, object],
    versions_by_name: Mapping[str, tuple[str, ...]],
    label: str,
) -> str:
    name = _python_normalized_name(_string(dependency.get("name"), f"{label}.name"))
    raw_version = dependency.get("version")
    if isinstance(raw_version, str):
        version = raw_version
    else:
        versions = versions_by_name.get(name, ())
        if len(versions) != 1:
            raise DependencyAuditError(f"{label} has an ambiguous locked target version")
        version = versions[0]
    return f"python:{name}@{version}"


def _python_dependency_extras(dependency: Mapping[str, object], label: str) -> tuple[str, ...]:
    raw_extras = dependency.get("extra", [])
    extras = _string_list(raw_extras, f"{label}.extra")
    if len(set(extras)) != len(extras):
        raise DependencyAuditError(f"{label} repeats an activated extra")
    return extras


def _python_edge_marker(marker: object, extras: Sequence[str], label: str) -> str | None:
    if marker is not None and not isinstance(marker, str):
        raise DependencyAuditError(f"{label} marker must be a string")
    components = []
    if marker is not None:
        components.append(f"marker={marker}")
    if extras:
        components.append(f"extras={','.join(extras)}")
    return ";".join(components) or None


def _python_lock_packages(root: Path) -> tuple[Mapping[str, object], ...]:
    lock = _read_toml(root / "uv.lock", "Python lockfile")
    raw_packages = lock.get("package")
    if not isinstance(raw_packages, list):
        raise DependencyAuditError("uv.lock package must be an array")
    return tuple(
        _mapping(item, f"uv.lock package[{index}]") for index, item in enumerate(raw_packages)
    )


def _python_versions_by_name(
    packages: Sequence[Mapping[str, object]],
) -> dict[str, tuple[str, ...]]:
    versions: dict[str, list[str]] = {}
    for package in packages:
        name = _python_normalized_name(_string(package.get("name"), "uv.lock package name"))
        version = _string(package.get("version"), f"uv.lock package {name} version")
        versions.setdefault(name, []).append(version)
    return {name: tuple(sorted(values)) for name, values in versions.items()}


def _python_dependency_list(value: object, label: str) -> tuple[Mapping[str, object], ...]:
    if not isinstance(value, list):
        raise DependencyAuditError(f"{label} must be an array")
    return tuple(_mapping(item, f"{label}[{index}]") for index, item in enumerate(value))


def _python_dependency_groups(
    package: Mapping[str, object],
    field_name: str,
    label: str,
) -> Mapping[str, object]:
    return _mapping(package.get(field_name, {}), f"{label} {field_name}")


def _python_activated_extras(
    packages: Sequence[Mapping[str, object]],
    versions_by_name: Mapping[str, tuple[str, ...]],
) -> dict[str, set[str]]:
    activated: dict[str, set[str]] = {}
    for package_index, package in enumerate(packages):
        package_name = _string(
            package.get("name"),
            f"uv.lock package[{package_index}].name",
        )
        collections = [
            _python_dependency_list(
                package.get("dependencies", []),
                f"uv.lock package {package_name} dependencies",
            )
        ]
        dev_groups = _python_dependency_groups(
            package,
            "dev-dependencies",
            f"uv.lock package {package_name}",
        )
        collections.extend(
            _python_dependency_list(
                dependencies,
                f"uv.lock package {package_name} dev group {group_name}",
            )
            for group_name, dependencies in sorted(dev_groups.items())
        )
        for dependencies in collections:
            for dependency_index, dependency in enumerate(dependencies):
                label = f"uv.lock package {package_name} dependency[{dependency_index}]"
                target = _resolve_python_lock_target(
                    dependency,
                    versions_by_name,
                    label,
                )
                activated.setdefault(target, set()).update(
                    _python_dependency_extras(dependency, label)
                )
    return activated


def _python_package_source(
    package: Mapping[str, object],
    raw_name: str,
) -> tuple[str, list[str]]:
    source = _mapping(package.get("source"), f"uv.lock package {raw_name} source")
    if set(source) == {"editable"} and source["editable"] == ".":
        return "editable:.", []
    if set(source) != {"registry"}:
        raise DependencyAuditError(f"uv.lock package {raw_name} source is unsupported")
    source_value = _string(source["registry"], f"uv.lock package {raw_name} registry")
    sdist = _mapping(package.get("sdist"), f"uv.lock package {raw_name} sdist")
    wheels = package.get("wheels")
    if not isinstance(wheels, list):
        raise DependencyAuditError(f"uv.lock package {raw_name} wheels must be an array")
    integrity = [_string(sdist.get("hash"), f"uv.lock package {raw_name} sdist hash")]
    integrity.extend(
        _string(
            _mapping(wheel, f"uv.lock package {raw_name} wheel").get("hash"),
            f"uv.lock package {raw_name} wheel hash",
        )
        for wheel in wheels
    )
    return source_value, integrity


def _python_dependency_edge(
    *,
    owner_id: str,
    dependency: Mapping[str, object],
    versions_by_name: Mapping[str, tuple[str, ...]],
    kind: str,
    label: str,
) -> dict[str, object]:
    extras = _python_dependency_extras(dependency, label)
    return {
        "ecosystem": "python",
        "from": owner_id,
        "to": _resolve_python_lock_target(dependency, versions_by_name, label),
        "kind": kind,
        "marker": _python_edge_marker(dependency.get("marker"), extras, label),
    }


def _python_group_edges(
    context: _PythonPackageContext,
    *,
    field_name: str,
    kind_prefix: str,
    active_groups: set[str] | None = None,
) -> list[dict[str, object]]:
    groups = _python_dependency_groups(
        context.package,
        field_name,
        f"uv.lock package {context.raw_name}",
    )
    selected_groups = set(groups) if active_groups is None else active_groups
    unknown_groups = selected_groups - set(groups)
    if unknown_groups:
        raise DependencyAuditError(
            f"uv.lock package {context.raw_name} activates an unknown optional dependency group"
        )
    edges: list[dict[str, object]] = []
    for group_name in sorted(selected_groups):
        dependencies = _python_dependency_list(
            groups[group_name],
            f"uv.lock package {context.raw_name} {field_name} group {group_name}",
        )
        edges.extend(
            _python_dependency_edge(
                owner_id=context.owner_id,
                dependency=dependency,
                versions_by_name=context.versions_by_name,
                kind=f"{kind_prefix}:{group_name}",
                label=(
                    f"uv.lock package {context.raw_name} {field_name} group "
                    f"{group_name}[{dependency_index}]"
                ),
            )
            for dependency_index, dependency in enumerate(dependencies)
        )
    return edges


def _python_package_graph(
    package: Mapping[str, object],
    *,
    package_index: int,
    versions_by_name: Mapping[str, tuple[str, ...]],
    activated_extras: Mapping[str, set[str]],
) -> tuple[dict[str, object], list[dict[str, object]], bool]:
    raw_name = _string(package.get("name"), f"uv.lock package[{package_index}].name")
    name = _python_normalized_name(raw_name)
    version = _string(package.get("version"), f"uv.lock package {raw_name} version")
    source_value, integrity = _python_package_source(package, raw_name)
    node_id = f"python:{name}@{version}"
    node: dict[str, object] = {
        "id": node_id,
        "ecosystem": "python",
        "name": raw_name,
        "version": version,
        "source": source_value,
        "integrity": sorted(integrity),
        "conditions": {"markers": [], "platform": {}},
        "direct_record_ids": [],
    }
    dependencies = _python_dependency_list(
        package.get("dependencies", []),
        f"uv.lock package {raw_name} dependencies",
    )
    edges = [
        _python_dependency_edge(
            owner_id=node_id,
            dependency=dependency,
            versions_by_name=versions_by_name,
            kind="runtime",
            label=f"uv.lock package {raw_name} dependency[{dependency_index}]",
        )
        for dependency_index, dependency in enumerate(dependencies)
    ]
    context = _PythonPackageContext(
        package=package,
        owner_id=node_id,
        raw_name=raw_name,
        versions_by_name=versions_by_name,
    )
    edges.extend(
        _python_group_edges(
            context,
            field_name="dev-dependencies",
            kind_prefix="dependency-group",
        )
    )
    edges.extend(
        _python_group_edges(
            context,
            field_name="optional-dependencies",
            kind_prefix="optional-extra",
            active_groups=activated_extras.get(node_id, set()),
        )
    )
    return node, edges, source_value == "editable:."


def _python_closure(
    root: Path,
) -> tuple[list[dict[str, object]], list[dict[str, object]], str]:
    packages = _python_lock_packages(root)
    versions_by_name = _python_versions_by_name(packages)
    activated_extras = _python_activated_extras(packages, versions_by_name)
    nodes: list[dict[str, object]] = []
    edges: list[dict[str, object]] = []
    root_ids: list[str] = []
    for package_index, package in enumerate(packages):
        node, package_edges, is_root = _python_package_graph(
            package,
            package_index=package_index,
            versions_by_name=versions_by_name,
            activated_extras=activated_extras,
        )
        nodes.append(node)
        edges.extend(package_edges)
        if is_root:
            root_ids.append(cast("str", node["id"]))
    nodes.sort(key=lambda node: cast("str", node["id"]))
    edges.sort(
        key=lambda edge: (
            cast("str", edge["from"]),
            cast("str", edge["to"]),
            cast("str", edge["kind"]),
            cast("str | None", edge["marker"]) or "",
        )
    )
    if len(root_ids) != 1:
        raise DependencyAuditError("Python closure must contain exactly one editable root")
    return nodes, edges, root_ids[0]


def _pnpm_name_version(key: str, label: str) -> tuple[str, str]:
    base = key.split("(", 1)[0]
    separator = base.rfind("@")
    if separator <= 0 or separator == len(base) - 1:
        raise DependencyAuditError(f"{label} is not a canonical pnpm package key")
    return base[:separator], base[separator + 1 :]


def _pnpm_section_keys(payload: bytes, section_name: str) -> tuple[str, ...]:
    text = _decode_utf8(payload, "pnpm lockfile")
    in_section = False
    keys: list[str] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_section = stripped == f"{section_name}:"
            continue
        if not in_section or indent != _IMPORTER_INDENT:
            continue
        key, raw_value = _yaml_mapping_item(
            stripped,
            f"pnpm lockfile line {line_number}",
        )
        if raw_value not in {"", "{}"}:
            raise DependencyAuditError(f"pnpm {section_name} entry must be a mapping")
        if key in keys:
            raise DependencyAuditError(f"pnpm lockfile repeats {section_name} entry: {key}")
        keys.append(key)
    if not keys:
        raise DependencyAuditError(f"pnpm lockfile must contain {section_name} entries")
    return tuple(keys)


def _pnpm_snapshot_dependencies(payload: bytes) -> tuple[tuple[str, str, str, str], ...]:
    text = _decode_utf8(payload, "pnpm lockfile")
    in_snapshots = False
    snapshot: str | None = None
    section: str | None = None
    dependencies: list[tuple[str, str, str, str]] = []
    accepted_sections = {
        "dependencies": "runtime",
        "optionalDependencies": "optional",
    }
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_snapshots = stripped == "snapshots:"
            snapshot = None
            section = None
            continue
        if not in_snapshots:
            continue
        if indent == _IMPORTER_INDENT:
            snapshot, raw_value = _yaml_mapping_item(
                stripped,
                f"pnpm lockfile line {line_number}",
            )
            if raw_value not in {"", "{}"}:
                raise DependencyAuditError("pnpm snapshot must be a block or empty mapping")
            section = None
            continue
        if snapshot is None:
            raise DependencyAuditError("pnpm snapshot content precedes its package key")
        if indent == _IMPORTER_SECTION_INDENT:
            candidate, raw_value = _yaml_mapping_item(
                stripped,
                f"pnpm lockfile line {line_number}",
            )
            section = accepted_sections.get(candidate) if not raw_value else None
            continue
        if indent == _IMPORTER_DEPENDENCY_INDENT and section is not None:
            name, raw_value = _yaml_mapping_item(
                stripped,
                f"pnpm lockfile line {line_number}",
            )
            dependencies.append(
                (
                    snapshot,
                    name,
                    _yaml_scalar(raw_value, f"pnpm snapshot dependency {name}"),
                    section,
                )
            )
    return tuple(dependencies)


def _yaml_inline_string_list(raw_value: str, label: str) -> tuple[str, ...]:
    value = raw_value.strip()
    if not value.startswith("[") or not value.endswith("]"):
        raise DependencyAuditError(f"{label} must be an inline YAML string array")
    content = value[1:-1].strip()
    if not content:
        raise DependencyAuditError(f"{label} must not be empty")
    values = tuple(
        _yaml_scalar(item, f"{label}[{index}]") for index, item in enumerate(content.split(","))
    )
    if len(set(values)) != len(values):
        raise DependencyAuditError(f"{label} repeats a platform condition")
    return values


def _finish_pnpm_peer_metadata(state: _PnpmMetadataState) -> None:
    peer_name = state.peer_meta_name
    package = state.package
    if peer_name is None:
        return
    if package is None:
        raise DependencyAuditError("pnpm peer metadata has no package")
    if not state.peer_meta_optional_seen:
        raise DependencyAuditError(
            f"pnpm package {package} peer metadata must declare optional: true"
        )
    if peer_name in state.seen_peer_metadata[package]:
        raise DependencyAuditError(f"pnpm package {package} repeats peer metadata for {peer_name}")
    state.seen_peer_metadata[package].add(peer_name)
    state.optional_peers[package].add(peer_name)
    state.peer_meta_name = None
    state.peer_meta_optional_seen = False


def _start_pnpm_metadata_package(
    state: _PnpmMetadataState,
    stripped: str,
    line_number: int,
) -> None:
    _finish_pnpm_peer_metadata(state)
    package, raw_value = _yaml_mapping_item(
        stripped,
        f"pnpm lockfile line {line_number}",
    )
    if package not in state.raw_conditions or raw_value not in {"", "{}"}:
        raise DependencyAuditError("pnpm package metadata has an unknown or invalid package")
    state.package = package
    state.section = None


def _consume_pnpm_metadata_field(
    state: _PnpmMetadataState,
    stripped: str,
    line_number: int,
) -> None:
    _finish_pnpm_peer_metadata(state)
    package = state.package
    if package is None:
        raise DependencyAuditError("pnpm package metadata precedes its package key")
    field_name, raw_value = _yaml_mapping_item(
        _strip_yaml_comment(stripped),
        f"pnpm lockfile line {line_number}",
    )
    state.section = None
    if field_name in {"cpu", "os", "libc"}:
        if field_name in state.raw_conditions[package]:
            raise DependencyAuditError(
                f"pnpm package {package} repeats platform condition {field_name}"
            )
        state.raw_conditions[package][field_name] = _yaml_inline_string_list(
            raw_value,
            f"pnpm package {package} {field_name}",
        )
        return
    if field_name in {"peerDependencies", "peerDependenciesMeta"}:
        if raw_value:
            raise DependencyAuditError(
                f"pnpm package {package} {field_name} must be a block mapping"
            )
        state.section = field_name


def _consume_pnpm_peer(
    state: _PnpmMetadataState,
    stripped: str,
    line_number: int,
) -> None:
    package = state.package
    if package is None:
        raise DependencyAuditError("pnpm peer dependency has no package")
    peer_name, raw_value = _yaml_mapping_item(
        _strip_yaml_comment(stripped),
        f"pnpm lockfile line {line_number}",
    )
    if peer_name in state.raw_peers[package]:
        raise DependencyAuditError(f"pnpm package {package} repeats peer {peer_name}")
    state.raw_peers[package][peer_name] = _yaml_scalar(
        raw_value,
        f"pnpm package {package} peer {peer_name}",
    )


def _start_pnpm_peer_metadata(
    state: _PnpmMetadataState,
    stripped: str,
    line_number: int,
) -> None:
    _finish_pnpm_peer_metadata(state)
    state.peer_meta_name = _yaml_key(
        _strip_yaml_comment(stripped),
        f"pnpm lockfile line {line_number}",
    )


def _consume_pnpm_peer_metadata_value(
    state: _PnpmMetadataState,
    stripped: str,
    line_number: int,
) -> None:
    package = state.package
    if package is None or state.peer_meta_name is None:
        raise DependencyAuditError("pnpm peer metadata value has no owner")
    field_name, raw_value = _yaml_mapping_item(
        _strip_yaml_comment(stripped),
        f"pnpm lockfile line {line_number}",
    )
    if (
        state.peer_meta_optional_seen
        or field_name != "optional"
        or _yaml_scalar(raw_value, f"pnpm package {package} peer metadata") != "true"
    ):
        raise DependencyAuditError(
            f"pnpm package {package} peer metadata must declare optional: true"
        )
    state.peer_meta_optional_seen = True


def _consume_pnpm_metadata_line(
    state: _PnpmMetadataState,
    raw_line: str,
    line_number: int,
) -> None:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return
    indent = len(raw_line) - len(raw_line.lstrip(" "))
    if indent == 0:
        _finish_pnpm_peer_metadata(state)
        state.in_packages = stripped == "packages:"
        state.package = None
        state.section = None
        return
    if not state.in_packages:
        return
    if indent == _IMPORTER_INDENT:
        _start_pnpm_metadata_package(state, stripped, line_number)
    elif indent == _IMPORTER_SECTION_INDENT:
        _consume_pnpm_metadata_field(state, stripped, line_number)
    elif indent == _IMPORTER_DEPENDENCY_INDENT and state.section == "peerDependencies":
        _consume_pnpm_peer(state, stripped, line_number)
    elif indent == _IMPORTER_DEPENDENCY_INDENT and state.section == "peerDependenciesMeta":
        _start_pnpm_peer_metadata(state, stripped, line_number)
    elif indent == _IMPORTER_FIELD_INDENT and state.peer_meta_name is not None:
        _consume_pnpm_peer_metadata_value(state, stripped, line_number)


def _pnpm_package_metadata(payload: bytes) -> dict[str, _PnpmPackageMetadata]:
    package_keys = _pnpm_section_keys(payload, "packages")
    state = _PnpmMetadataState(
        raw_conditions={key: {} for key in package_keys},
        raw_peers={key: {} for key in package_keys},
        optional_peers={key: set() for key in package_keys},
        seen_peer_metadata={key: set() for key in package_keys},
    )
    text = _decode_utf8(payload, "pnpm lockfile")
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        _consume_pnpm_metadata_line(state, raw_line, line_number)
    _finish_pnpm_peer_metadata(state)
    metadata: dict[str, _PnpmPackageMetadata] = {}
    for package_key in package_keys:
        unknown_optional = state.optional_peers[package_key] - set(state.raw_peers[package_key])
        if unknown_optional:
            raise DependencyAuditError(
                f"pnpm package {package_key} has metadata for an unknown peer"
            )
        metadata[package_key] = _PnpmPackageMetadata(
            conditions=dict(sorted(state.raw_conditions[package_key].items())),
            peer_dependencies={
                name: (constraint, name in state.optional_peers[package_key])
                for name, constraint in sorted(state.raw_peers[package_key].items())
            },
        )
    return metadata


def _resolve_pnpm_snapshot_target(
    snapshot_node_ids: Mapping[str, str],
    name: str,
    raw_version: str,
    label: str,
) -> str:
    target_key = f"{name}@{raw_version}"
    exact = snapshot_node_ids.get(target_key)
    if exact is not None:
        return exact
    target_base = target_key.split("(", 1)[0]
    candidates = [
        node_id
        for snapshot_key, node_id in snapshot_node_ids.items()
        if snapshot_key.split("(", 1)[0] == target_base
    ]
    if len(candidates) != 1:
        raise DependencyAuditError(f"{label} has no unique pnpm snapshot target: {target_key}")
    return candidates[0]


def _validate_pnpm_artifact_snapshot_sets(
    integrities: Mapping[str, str],
    snapshot_keys: Sequence[str],
) -> None:
    artifacts_with_snapshots: set[str] = set()
    for snapshot_key in snapshot_keys:
        artifact_key = snapshot_key.split("(", 1)[0]
        if artifact_key not in integrities:
            raise DependencyAuditError(f"pnpm snapshot lacks package artifact: {snapshot_key}")
        artifacts_with_snapshots.add(artifact_key)
    orphan_artifacts = sorted(set(integrities) - artifacts_with_snapshots)
    if orphan_artifacts:
        raise DependencyAuditError(f"pnpm package artifact lacks snapshot: {orphan_artifacts[0]}")


def _javascript_artifact_nodes(
    integrities: Mapping[str, str],
    package_metadata: Mapping[str, _PnpmPackageMetadata],
) -> tuple[list[dict[str, object]], dict[str, str]]:
    nodes: list[dict[str, object]] = []
    node_ids: dict[str, str] = {}
    for artifact_key, integrity in sorted(integrities.items()):
        name, version = _pnpm_name_version(artifact_key, f"pnpm package {artifact_key}")
        node_id = f"javascript-artifact:{artifact_key}"
        node_ids[artifact_key] = node_id
        nodes.append(
            {
                "id": node_id,
                "ecosystem": "javascript-artifact",
                "name": name,
                "version": version,
                "source": "https://registry.npmjs.org",
                "integrity": [integrity],
                "conditions": {
                    "platform": dict(package_metadata[artifact_key].conditions),
                    "optional_peers_absent": [],
                },
                "direct_record_ids": [],
            }
        )
    return nodes, node_ids


def _javascript_snapshot_graph(
    snapshot_keys: Sequence[str],
    artifact_node_ids: Mapping[str, str],
    package_metadata: Mapping[str, _PnpmPackageMetadata],
) -> tuple[
    list[dict[str, object]],
    list[dict[str, object]],
    dict[str, str],
    dict[str, dict[str, object]],
]:
    nodes: list[dict[str, object]] = []
    edges: list[dict[str, object]] = []
    node_ids: dict[str, str] = {}
    nodes_by_snapshot: dict[str, dict[str, object]] = {}
    for snapshot_key in snapshot_keys:
        name, version = _pnpm_name_version(snapshot_key, f"pnpm snapshot {snapshot_key}")
        artifact_key = snapshot_key.split("(", 1)[0]
        node_id = f"javascript-snapshot:{snapshot_key}"
        node: dict[str, object] = {
            "id": node_id,
            "ecosystem": "javascript-snapshot",
            "name": name,
            "version": version,
            "source": "pnpm-lock.yaml#snapshots",
            "integrity": [],
            "conditions": {
                "platform": dict(package_metadata[artifact_key].conditions),
                "optional_peers_absent": [],
            },
            "direct_record_ids": [],
        }
        node_ids[snapshot_key] = node_id
        nodes_by_snapshot[snapshot_key] = node
        nodes.append(node)
        edges.append(
            {
                "ecosystem": "javascript",
                "from": node_id,
                "to": artifact_node_ids[artifact_key],
                "kind": "artifact",
                "marker": None,
            }
        )
    return nodes, edges, node_ids, nodes_by_snapshot


def _javascript_project_graph(
    root: Path,
    payload: bytes,
    snapshot_node_ids: Mapping[str, str],
) -> tuple[dict[str, object], list[dict[str, object]], str]:
    manifest = _read_json(root / "apps/web/package.json", "JavaScript application manifest")
    app_name = _string(manifest.get("name"), "apps/web/package.json name")
    app_version = _string(manifest.get("version"), "apps/web/package.json version")
    app_id = f"javascript-project:{app_name}@{app_version}"
    node: dict[str, object] = {
        "id": app_id,
        "ecosystem": "javascript-project",
        "name": app_name,
        "version": app_version,
        "source": "workspace:apps/web",
        "integrity": [],
        "conditions": {"platform": {}, "optional_peers_absent": []},
        "direct_record_ids": [],
    }
    edges: list[dict[str, object]] = []
    importer = _parse_pnpm_importer(payload, importer_name="apps/web")
    for section, kind in (("dependencies", "runtime"), ("devDependencies", "development")):
        for name, locked in sorted(importer[section].items()):
            target = _resolve_pnpm_snapshot_target(
                snapshot_node_ids,
                name,
                locked.version,
                "pnpm importer dependency",
            )
            edges.append(
                {
                    "ecosystem": "javascript",
                    "from": app_id,
                    "to": target,
                    "kind": kind,
                    "marker": None,
                }
            )
    return node, edges, app_id


def _javascript_snapshot_dependency_edges(
    snapshot_dependencies: Sequence[tuple[str, str, str, str]],
    snapshot_node_ids: Mapping[str, str],
) -> tuple[list[dict[str, object]], dict[str, dict[str, tuple[str, str]]]]:
    dependencies_by_snapshot: dict[str, dict[str, tuple[str, str]]] = {
        snapshot_key: {} for snapshot_key in snapshot_node_ids
    }
    edges: list[dict[str, object]] = []
    for snapshot, name, raw_version, dependency_kind in snapshot_dependencies:
        dependencies = dependencies_by_snapshot.get(snapshot)
        if dependencies is None:
            raise DependencyAuditError(f"pnpm dependency has unknown snapshot owner: {snapshot}")
        if name in dependencies:
            raise DependencyAuditError(f"pnpm snapshot {snapshot} repeats dependency: {name}")
        dependencies[name] = (raw_version, dependency_kind)
        target = _resolve_pnpm_snapshot_target(
            snapshot_node_ids,
            name,
            raw_version,
            f"pnpm snapshot {snapshot} dependency",
        )
        edges.append(
            {
                "ecosystem": "javascript",
                "from": snapshot_node_ids[snapshot],
                "to": target,
                "kind": dependency_kind,
                "marker": None,
            }
        )
    return edges, dependencies_by_snapshot


def _record_optional_peer_absence(
    node: dict[str, object],
    peer_name: str,
    constraint: str,
) -> None:
    conditions = cast("dict[str, object]", node["conditions"])
    absent = cast("list[dict[str, str]]", conditions["optional_peers_absent"])
    absent.append({"name": peer_name, "constraint": constraint})


def _javascript_peer_edges(
    context: _JavascriptSnapshotContext,
    dependencies_by_snapshot: Mapping[str, Mapping[str, tuple[str, str]]],
) -> list[dict[str, object]]:
    edges: list[dict[str, object]] = []
    for snapshot_key in context.snapshot_keys:
        artifact_key = snapshot_key.split("(", 1)[0]
        peer_dependencies = context.package_metadata[artifact_key].peer_dependencies
        for peer_name, (constraint, optional) in peer_dependencies.items():
            resolved = dependencies_by_snapshot[snapshot_key].get(peer_name)
            if resolved is None:
                if not optional:
                    raise DependencyAuditError(
                        f"pnpm snapshot {snapshot_key} lacks required peer {peer_name}"
                    )
                _record_optional_peer_absence(
                    context.snapshot_nodes[snapshot_key],
                    peer_name,
                    constraint,
                )
                continue
            raw_version, _dependency_kind = resolved
            target = _resolve_pnpm_snapshot_target(
                context.snapshot_node_ids,
                peer_name,
                raw_version,
                f"pnpm snapshot {snapshot_key} peer",
            )
            edges.append(
                {
                    "ecosystem": "javascript",
                    "from": context.snapshot_node_ids[snapshot_key],
                    "to": target,
                    "kind": "peer-optional" if optional else "peer",
                    "marker": f"constraint={constraint}",
                }
            )
    return edges


def _javascript_closure(
    root: Path,
) -> tuple[list[dict[str, object]], list[dict[str, object]], str]:
    payload = _read_regular_bytes(root / "pnpm-lock.yaml", "JavaScript lockfile")
    integrities = _validate_pnpm_package_integrity(payload)
    snapshot_keys = _pnpm_section_keys(payload, "snapshots")
    package_metadata = _pnpm_package_metadata(payload)
    if set(package_metadata) != set(integrities):
        raise DependencyAuditError("pnpm package metadata and integrity sets drift")
    _validate_pnpm_artifact_snapshot_sets(integrities, snapshot_keys)
    artifact_nodes, artifact_node_ids = _javascript_artifact_nodes(
        integrities,
        package_metadata,
    )
    snapshot_nodes, artifact_edges, snapshot_node_ids, nodes_by_snapshot = (
        _javascript_snapshot_graph(
            snapshot_keys,
            artifact_node_ids,
            package_metadata,
        )
    )
    project_node, project_edges, app_id = _javascript_project_graph(
        root,
        payload,
        snapshot_node_ids,
    )
    dependency_edges, dependencies_by_snapshot = _javascript_snapshot_dependency_edges(
        _pnpm_snapshot_dependencies(payload),
        snapshot_node_ids,
    )
    peer_edges = _javascript_peer_edges(
        _JavascriptSnapshotContext(
            snapshot_keys=snapshot_keys,
            snapshot_node_ids=snapshot_node_ids,
            snapshot_nodes=nodes_by_snapshot,
            package_metadata=package_metadata,
        ),
        dependencies_by_snapshot,
    )
    nodes = [*artifact_nodes, *snapshot_nodes, project_node]
    edges = [*artifact_edges, *project_edges, *dependency_edges, *peer_edges]
    nodes.sort(key=lambda node: cast("str", node["id"]))
    edges.sort(
        key=lambda edge: (
            cast("str", edge["from"]),
            cast("str", edge["to"]),
            cast("str", edge["kind"]),
        )
    )
    return nodes, edges, app_id


_DEPENDENCY_ROOT_NODE_ID: Final = "repository:dependency-inventory"


def _direct_node_for_entry(
    entry: InventoryEntry,
    nodes_by_id: Mapping[str, dict[str, object]],
    edges: Sequence[dict[str, object]],
    *,
    javascript_root: str,
) -> str | None:
    if entry.ecosystem == "Python":
        return f"python:{_python_normalized_name(entry.name)}@{entry.resolved_version}"
    if entry.ecosystem != "JavaScript":
        return None
    candidates = [
        cast("str", edge["to"])
        for edge in edges
        if edge["from"] == javascript_root
        and edge["kind"] in {"runtime", "development"}
        and cast("Mapping[str, object]", nodes_by_id[cast("str", edge["to"])])["name"] == entry.name
        and cast("Mapping[str, object]", nodes_by_id[cast("str", edge["to"])])["version"]
        == entry.resolved_version
    ]
    if len(candidates) != 1:
        raise DependencyAuditError(
            f"direct JavaScript record has no unique importer snapshot: {entry.record_id}"
        )
    return candidates[0]


def _append_nonpackage_direct_nodes(
    entries: Sequence[InventoryEntry],
    nodes: list[dict[str, object]],
    edges: list[dict[str, object]],
    browser_artifacts: Sequence[_PlaywrightArtifact],
) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for entry in entries:
        if entry.ecosystem in {"Python", "JavaScript"}:
            continue
        prefix = {
            "Toolchain": "toolchain",
            "GitHub Action": "github-action",
            "System tool": "system-tool",
            "Browser binary": "browser-binary",
        }.get(entry.ecosystem)
        if prefix is None:
            raise DependencyAuditError(
                f"direct dependency ecosystem has no closure model: {entry.ecosystem}"
            )
        node_id = f"{prefix}:{entry.record_id}@{entry.resolved_version}"
        nodes.append(
            {
                "id": node_id,
                "ecosystem": prefix,
                "name": entry.name,
                "version": entry.resolved_version,
                "source": "; ".join(entry.owners),
                "integrity": (
                    list(entry.integrity)
                    if entry.integrity
                    else ([entry.resolved_version] if entry.ecosystem == "GitHub Action" else [])
                ),
                "conditions": {"platform": {}, "markers": []},
                "direct_record_ids": [entry.record_id],
            }
        )
        edges.append(
            {
                "ecosystem": prefix,
                "from": _DEPENDENCY_ROOT_NODE_ID,
                "to": node_id,
                "kind": "direct",
                "marker": None,
            }
        )
        if entry.ecosystem == "Browser binary":
            _append_browser_archive_nodes(
                entry,
                node_id,
                browser_artifacts,
                nodes,
                edges,
            )
        mapped[entry.record_id] = node_id
    return mapped


def _append_browser_archive_nodes(
    entry: InventoryEntry,
    parent_id: str,
    artifacts: Sequence[_PlaywrightArtifact],
    nodes: list[dict[str, object]],
    edges: list[dict[str, object]],
) -> None:
    browser_name = entry.name.removeprefix("Playwright ")
    matching = [artifact for artifact in artifacts if artifact.name == browser_name]
    if {artifact.platform for artifact in matching} != _PLAYWRIGHT_PLATFORMS:
        raise DependencyAuditError(f"browser closure artifact set drifts: {entry.record_id}")
    for artifact in matching:
        node_id = (
            f"browser-archive:playwright-{artifact.name}-{artifact.platform}@{artifact.revision}"
        )
        nodes.append(
            {
                "id": node_id,
                "ecosystem": "browser-archive",
                "name": f"Playwright {artifact.name} archive",
                "version": artifact.version,
                "source": artifact.url,
                "integrity": [f"sha256:{artifact.sha256}"],
                "conditions": {
                    "platform": {"target": artifact.platform},
                    "archive": {
                        "bytes": artifact.byte_count,
                        "revision": artifact.revision,
                    },
                },
                "direct_record_ids": [],
            }
        )
        edges.append(
            {
                "ecosystem": "browser-binary",
                "from": parent_id,
                "to": node_id,
                "kind": "archive",
                "marker": f"platform={artifact.platform}",
            }
        )


def _closure_node_index(
    nodes: Sequence[dict[str, object]],
) -> dict[str, dict[str, object]]:
    expected_fields = {
        "id",
        "ecosystem",
        "name",
        "version",
        "source",
        "integrity",
        "conditions",
        "direct_record_ids",
    }
    indexed: dict[str, dict[str, object]] = {}
    for node in nodes:
        if set(node) != expected_fields:
            raise DependencyAuditError("dependency closure node fields drift from the graph schema")
        node_id = _string(node["id"], "dependency closure node id")
        _string(node["ecosystem"], f"dependency closure node {node_id} ecosystem")
        _string(node["name"], f"dependency closure node {node_id} name")
        _string(node["version"], f"dependency closure node {node_id} version")
        _string(node["source"], f"dependency closure node {node_id} source")
        _string_list(node["integrity"], f"dependency closure node {node_id} integrity")
        _validate_closure_node_conditions(
            node_id,
            cast("str", node["ecosystem"]),
            node["conditions"],
        )
        record_ids = _string_list(
            node["direct_record_ids"],
            f"dependency closure node {node_id} direct records",
        )
        if node_id in indexed or len(record_ids) != len(set(record_ids)):
            raise DependencyAuditError("dependency closure contains duplicate node IDs or records")
        indexed[node_id] = node
    if _DEPENDENCY_ROOT_NODE_ID not in indexed:
        raise DependencyAuditError("dependency closure root node is absent")
    return indexed


def _validate_closure_node_conditions(
    node_id: str,
    ecosystem: str,
    raw_conditions: object,
) -> None:
    conditions = _mapping(raw_conditions, f"dependency closure node {node_id} conditions")
    expected_fields = (
        {"platform", "optional_peers_absent"}
        if ecosystem in {"javascript-artifact", "javascript-snapshot", "javascript-project"}
        else {"platform", "archive"}
        if ecosystem == "browser-archive"
        else {"platform", "markers"}
    )
    if set(conditions) != expected_fields:
        raise DependencyAuditError(
            f"dependency closure node conditions drift from schema: {node_id}"
        )
    _mapping(conditions["platform"], f"dependency closure node {node_id} platform")
    list_field = "optional_peers_absent" if "optional_peers_absent" in conditions else "markers"
    if list_field in conditions and not isinstance(conditions[list_field], list):
        raise DependencyAuditError(
            f"dependency closure node {node_id} {list_field} must be an array"
        )
    if ecosystem == "browser-archive":
        archive = _exact_mapping(
            conditions["archive"],
            frozenset({"bytes", "revision"}),
            f"dependency closure node {node_id} archive",
        )
        if type(archive["bytes"]) is not int or archive["bytes"] <= 0:
            raise DependencyAuditError(f"dependency closure node {node_id} bytes are invalid")
        _string(archive["revision"], f"dependency closure node {node_id} revision")


def _closure_edge_indexes(
    edges: Sequence[dict[str, object]],
    nodes: Mapping[str, dict[str, object]],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    node_ids = set(nodes)
    expected_fields = {"ecosystem", "from", "to", "kind", "marker"}
    edge_keys: set[tuple[str, str, str, str, str]] = set()
    adjacency: dict[str, set[str]] = {node_id: set() for node_id in node_ids}
    incoming_kinds: dict[str, set[str]] = {node_id: set() for node_id in node_ids}
    for edge in edges:
        if set(edge) != expected_fields:
            raise DependencyAuditError("dependency closure edge fields drift from the graph schema")
        ecosystem = _string(edge["ecosystem"], "dependency closure edge ecosystem")
        source = _string(edge["from"], "dependency closure edge source")
        target = _string(edge["to"], "dependency closure edge target")
        kind = _string(edge["kind"], "dependency closure edge kind")
        marker_value = edge["marker"]
        if marker_value is not None and not isinstance(marker_value, str):
            raise DependencyAuditError("dependency closure edge marker must be a string or null")
        if source not in node_ids or target not in node_ids:
            raise DependencyAuditError(
                f"dependency closure contains dangling edge: {source} -> {target}"
            )
        _validate_closure_edge_semantics(
            ecosystem,
            source,
            target,
            kind,
            nodes,
        )
        edge_key = (ecosystem, source, target, kind, marker_value or "")
        if edge_key in edge_keys:
            raise DependencyAuditError(f"dependency closure repeats edge: {source} -> {target}")
        edge_keys.add(edge_key)
        adjacency[source].add(target)
        incoming_kinds[target].add(kind)
    return adjacency, incoming_kinds


def _validate_closure_edge_semantics(
    ecosystem: str,
    source: str,
    target: str,
    kind: str,
    nodes: Mapping[str, dict[str, object]],
) -> None:
    source_ecosystem = cast("str", nodes[source]["ecosystem"])
    target_ecosystem = cast("str", nodes[target]["ecosystem"])
    valid = False
    if kind == "ecosystem-root":
        expected_target = "python" if ecosystem == "python" else "javascript-project"
        valid = (
            ecosystem in {"python", "javascript"}
            and source_ecosystem == "repository"
            and target_ecosystem == expected_target
        )
    elif kind == "direct":
        valid = (
            source_ecosystem == "repository"
            and target_ecosystem in {"toolchain", "github-action", "system-tool", "browser-binary"}
            and ecosystem == target_ecosystem
        )
    elif kind == "artifact":
        valid = (
            ecosystem == "javascript"
            and source_ecosystem == "javascript-snapshot"
            and target_ecosystem == "javascript-artifact"
        )
    elif kind == "archive":
        valid = (
            ecosystem == "browser-binary"
            and source_ecosystem == "browser-binary"
            and target_ecosystem == "browser-archive"
        )
    elif ecosystem == "python":
        valid = source_ecosystem == target_ecosystem == "python" and (
            kind == "runtime" or kind.startswith(("dependency-group:", "optional-extra:"))
        )
    elif ecosystem == "javascript":
        valid = (
            source_ecosystem in {"javascript-project", "javascript-snapshot"}
            and target_ecosystem == "javascript-snapshot"
            and kind in {"runtime", "development", "optional", "peer", "peer-optional"}
        )
    if not valid:
        raise DependencyAuditError(
            f"dependency closure edge has invalid ecosystem/kind semantics: {source} -> {target}"
        )


def _reachable_closure_nodes(adjacency: Mapping[str, set[str]]) -> set[str]:
    reachable: set[str] = set()
    pending = [_DEPENDENCY_ROOT_NODE_ID]
    while pending:
        node_id = pending.pop()
        if node_id in reachable:
            continue
        reachable.add(node_id)
        pending.extend(sorted(adjacency[node_id] - reachable))
    return reachable


def _validate_closure_direct_records(
    nodes: Sequence[dict[str, object]],
    entries: Sequence[InventoryEntry],
) -> None:
    direct_record_ids = [
        record_id for node in nodes for record_id in cast("list[str]", node["direct_record_ids"])
    ]
    expected_record_ids = sorted(entry.record_id for entry in entries)
    if sorted(direct_record_ids) != expected_record_ids or len(direct_record_ids) != len(
        set(direct_record_ids)
    ):
        raise DependencyAuditError(
            "dependency closure direct-record mapping is incomplete or duplicated"
        )


def _validate_platform_condition_edges(
    nodes: Sequence[dict[str, object]],
    incoming_kinds: Mapping[str, set[str]],
) -> None:
    optional_kinds = {"optional", "peer-optional"}
    for node in nodes:
        if node["ecosystem"] != "javascript-snapshot":
            continue
        conditions = cast("Mapping[str, object]", node["conditions"])
        platform_conditions = cast("Mapping[str, object]", conditions["platform"])
        node_id = cast("str", node["id"])
        incoming = incoming_kinds[node_id]
        if platform_conditions and (not incoming or not incoming.issubset(optional_kinds)):
            raise DependencyAuditError(
                f"platform-conditioned pnpm snapshot is not optional: {node_id}"
            )


def _validate_closure_graph(
    nodes: Sequence[dict[str, object]],
    edges: Sequence[dict[str, object]],
    entries: Sequence[InventoryEntry],
) -> None:
    indexed = _closure_node_index(nodes)
    adjacency, incoming_kinds = _closure_edge_indexes(edges, indexed)
    orphans = sorted(set(indexed) - _reachable_closure_nodes(adjacency))
    if orphans:
        raise DependencyAuditError(f"dependency closure contains orphan node: {orphans[0]}")
    _validate_closure_direct_records(nodes, entries)
    _validate_platform_condition_edges(nodes, incoming_kinds)


def _dependency_closure(
    root: Path,
    entries: Sequence[InventoryEntry],
) -> dict[str, object]:
    python_nodes, python_edges, python_root = _python_closure(root)
    javascript_nodes, javascript_edges, javascript_root = _javascript_closure(root)
    nodes: list[dict[str, object]] = [
        {
            "id": _DEPENDENCY_ROOT_NODE_ID,
            "ecosystem": "repository",
            "name": "dependency inventory root",
            "version": PRODUCER_VERSION,
            "source": "repository",
            "integrity": [],
            "conditions": {"platform": {}, "markers": []},
            "direct_record_ids": [],
        },
        *python_nodes,
        *javascript_nodes,
    ]
    edges: list[dict[str, object]] = [
        {
            "ecosystem": "python",
            "from": _DEPENDENCY_ROOT_NODE_ID,
            "to": python_root,
            "kind": "ecosystem-root",
            "marker": None,
        },
        {
            "ecosystem": "javascript",
            "from": _DEPENDENCY_ROOT_NODE_ID,
            "to": javascript_root,
            "kind": "ecosystem-root",
            "marker": None,
        },
        *python_edges,
        *javascript_edges,
    ]
    nodes_by_id = {cast("str", node["id"]): node for node in nodes}
    _package_version, _package_integrity, browser_artifacts = _playwright_lock_artifacts(root)
    direct_mapping = _append_nonpackage_direct_nodes(
        entries,
        nodes,
        edges,
        browser_artifacts,
    )
    nodes_by_id = {cast("str", node["id"]): node for node in nodes}
    for entry in entries:
        target = _direct_node_for_entry(
            entry,
            nodes_by_id,
            edges,
            javascript_root=javascript_root,
        )
        if target is None:
            if entry.record_id not in direct_mapping:
                raise DependencyAuditError(
                    f"direct record is absent from dependency closure: {entry.record_id}"
                )
            continue
        if target not in nodes_by_id:
            raise DependencyAuditError(f"direct record maps to a missing node: {entry.record_id}")
        record_ids = cast("list[str]", nodes_by_id[target]["direct_record_ids"])
        record_ids.append(entry.record_id)
    nodes.sort(key=lambda node: cast("str", node["id"]))
    edges.sort(
        key=lambda edge: (
            cast("str", edge["ecosystem"]),
            cast("str", edge["from"]),
            cast("str", edge["to"]),
            cast("str", edge["kind"]),
            cast("str | None", edge["marker"]) or "",
        )
    )
    _validate_closure_graph(nodes, edges, entries)
    return {"root": _DEPENDENCY_ROOT_NODE_ID, "nodes": nodes, "edges": edges}


def _code(value: str) -> str:
    if "`" in value or "\n" in value or "\r" in value or "|" in value:
        raise DependencyAuditError("inventory value is not safe for deterministic Markdown")
    return f"`{value}`"


def render_inventory(entries: Sequence[InventoryEntry]) -> str:
    """Render the exact generated Markdown block, including ownership markers."""
    lines = [
        BEGIN_MARKER,
        "",
        "<!-- Generated by scripts/dependency_audit.py; edit only with --update. -->",
        "",
        f"**Audit state:** {len(entries)} exact direct dependency and tool pins validated.",
        "",
        (
            "| Record ID | Name | Ecosystem/scope | Owner | Declared exact spec | "
            "Resolved pin | Lock/ref proof | Manual review |"
        ),
        "|---|---|---|---|---|---|---|---|",
    ]
    for entry in entries:
        scopes = ", ".join(entry.scopes)
        owners = "; ".join(entry.owners)
        lines.append(
            "| "
            + " | ".join(
                (
                    _code(entry.record_id),
                    _code(entry.name),
                    f"{entry.ecosystem} / {scopes}",
                    _code(owners),
                    _code(entry.declared_spec),
                    _code(entry.resolved_version),
                    entry.proof,
                    f"See {_code(entry.record_id)} outside this generated block",
                )
            )
            + " |"
        )
    lines.extend(("", END_MARKER))
    return "\n".join(lines)


def _split_register(payload: bytes) -> tuple[bytes, bytes, bytes]:
    begin = BEGIN_MARKER.encode()
    end = END_MARKER.encode()
    if payload.count(begin) != 1 or payload.count(end) != 1:
        raise DependencyAuditError("dependency register must contain exactly one marker pair")
    start = payload.index(begin)
    finish = payload.index(end)
    if finish < start:
        raise DependencyAuditError("dependency register markers are out of order")
    finish += len(end)
    return payload[:start], payload[start:finish], payload[finish:]


def _markdown_cells(line: str, label: str) -> tuple[str, ...]:
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        raise DependencyAuditError(f"{label} must be one pipe-delimited Markdown row")
    cells = tuple(cell.strip() for cell in stripped[1:-1].split("|"))
    if any(not cell for cell in cells):
        raise DependencyAuditError(f"{label} contains a blank field")
    return cells


def _unquote_code_cell(value: str, label: str) -> str:
    if value.startswith("`") or value.endswith("`"):
        if not (
            value.startswith("`")
            and value.endswith("`")
            and value.count("`") == _EXPECTED_MARKDOWN_BACKTICKS
        ):
            raise DependencyAuditError(f"{label} has malformed Markdown code quoting")
        value = value[1:-1]
    return _review_text(value, label)


def _review_text(value: str, label: str) -> str:
    normalized = value.strip()
    if normalized.casefold() in _PLACEHOLDER_VALUES:
        raise DependencyAuditError(f"{label} must not be blank, unknown, or a placeholder")
    if any(ord(character) < _CONTROL_CODEPOINT_LIMIT for character in normalized):
        raise DependencyAuditError(f"{label} contains control characters")
    return normalized


def _key_value_fields(
    value: str,
    *,
    expected: frozenset[str],
    label: str,
) -> Mapping[str, str]:
    fields: dict[str, str] = {}
    for raw_part in value.split(";"):
        key, separator, raw_field = raw_part.strip().partition("=")
        if not separator or not key:
            raise DependencyAuditError(f"{label} must use semicolon-delimited key=value fields")
        if key not in expected:
            raise DependencyAuditError(f"{label} contains unknown field: {key}")
        if key in fields:
            raise DependencyAuditError(f"{label} repeats field: {key}")
        fields[key] = _review_text(raw_field, f"{label}.{key}")
    if set(fields) != expected:
        missing = ", ".join(sorted(expected - set(fields)))
        raise DependencyAuditError(f"{label} is missing required fields: {missing}")
    return fields


def _validate_review_date(value: str, label: str) -> date:
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise DependencyAuditError(f"{label} must be a real ISO YYYY-MM-DD date") from exc
    if parsed.isoformat() != value:
        raise DependencyAuditError(f"{label} must use canonical ISO YYYY-MM-DD form")
    return parsed


def _validate_state_narrative(
    value: str,
    *,
    states: frozenset[str],
    label: str,
) -> tuple[str, str]:
    state, separator, narrative = value.partition(":")
    if not separator or state not in states:
        allowed = ", ".join(sorted(states))
        raise DependencyAuditError(f"{label} must be STATE: narrative; allowed states: {allowed}")
    return state, _review_text(narrative, f"{label} narrative")


def _validate_repository_path(root: Path, raw_path: str, label: str) -> None:
    if "\\" in raw_path or "%" in raw_path:
        raise DependencyAuditError(f"{label} is not a canonical repository-relative path")
    relative = PurePosixPath(raw_path)
    if (
        relative.is_absolute()
        or not relative.parts
        or any(part in {"", ".", ".."} or part.startswith("~") for part in relative.parts)
        or relative.as_posix() != raw_path
    ):
        raise DependencyAuditError(f"{label} is not a canonical repository-relative path")
    candidate = root.joinpath(*relative.parts)
    try:
        _read_regular_bytes(candidate, label)
        tracked = _decode_utf8(
            _git_command(root, "ls-files", "--error-unmatch", "--", raw_path),
            f"{label} Git path",
        ).splitlines()
    except (DependencyAuditError, OSError) as exc:
        raise DependencyAuditError(f"{label} does not identify committed review evidence") from exc
    if tracked != [raw_path]:
        raise DependencyAuditError(f"{label} does not identify committed review evidence")


def _validate_review_source(root: Path, source: str, label: str) -> None:
    for index, raw_reference in enumerate(source.split(",")):
        reference = _review_text(raw_reference, f"{label}[{index}]")
        if reference.startswith("https://"):
            _validated_https_url(reference, f"{label}[{index}]")
        else:
            _validate_repository_path(root, reference, f"{label}[{index}]")


def _validate_evidence_proof(value: str, label: str) -> Mapping[str, str]:
    proof = _key_value_fields(
        value,
        expected=frozenset({"command", "report"}),
        label=label,
    )
    if proof["command"] != PRODUCER_COMMAND:
        raise DependencyAuditError(f"{label} must name the exact dependency evidence producer")
    if proof["report"] != DEPENDENCY_EVIDENCE_JSON.as_posix():
        raise DependencyAuditError(f"{label} must name the canonical dependency evidence report")
    return proof


def _validate_utc_timestamp(value: str, label: str) -> str:
    pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
    if re.fullmatch(pattern, value) is None:
        raise DependencyAuditError(f"{label} must be a second-precision UTC timestamp")
    try:
        datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise DependencyAuditError(f"{label} must be a real UTC timestamp") from exc
    return value


def _validate_security_finding(
    root: Path,
    value: str,
    *,
    historical: bool,
    label: str,
) -> tuple[dict[str, object], bool]:
    states = _HISTORICAL_SECURITY_STATES if historical else _EXACT_SECURITY_STATES
    state, narrative = _validate_state_narrative(value, states=states, label=label)
    if historical:
        fields = _key_value_fields(
            narrative,
            expected=frozenset({"sources", "assessed", "advisories", "note"}),
            label=label,
        )
        _validate_review_source(root, fields["sources"], f"{label} sources")
        assessed = _validate_review_date(fields["assessed"], f"{label} assessed")
        return (
            {
                "status": state,
                "sources": [item.strip() for item in fields["sources"].split(",")],
                "assessed": assessed.isoformat(),
                "advisories": fields["advisories"],
                "note": fields["note"],
            },
            state != "none-known",
        )

    base_expected = {"sources", "assessment_snapshot_utc", "advisories"}
    expected = (
        base_expected | {"severity", "exploitable", "remediation"}
        if state == "affected"
        else base_expected | {"note"}
    )
    fields = _key_value_fields(narrative, expected=frozenset(expected), label=label)
    _validate_review_source(root, fields["sources"], f"{label} sources")
    result: dict[str, object] = {
        "status": state,
        "sources": [item.strip() for item in fields["sources"].split(",")],
        "assessment_snapshot_utc": _validate_utc_timestamp(
            fields["assessment_snapshot_utc"],
            f"{label} assessment_snapshot_utc",
        ),
        "advisories": fields["advisories"],
    }
    if state == "affected":
        if fields["severity"] not in _SECURITY_SEVERITIES:
            raise DependencyAuditError(f"{label} has invalid advisory severity")
        if fields["exploitable"] not in _EXPLOITABILITY_STATES:
            raise DependencyAuditError(f"{label} has invalid exploitability state")
        result.update(
            severity=fields["severity"],
            exploitable=fields["exploitable"],
            remediation=fields["remediation"],
        )
        if fields["severity"] in {"high", "critical"} and fields["exploitable"] == "yes":
            raise DependencyAuditError(f"{label} has a blocking exploitable high-severity advisory")
    else:
        result["note"] = fields["note"]
    return result, state != "clear"


def _validate_cost_measurement(value: str, label: str) -> dict[str, object]:
    state, narrative = _validate_state_narrative(value, states=_COST_STATES, label=label)
    expected = (
        frozenset({"duration_ms", "bytes", "note"})
        if state == "measured"
        else frozenset({"reason"})
    )
    fields = _key_value_fields(narrative, expected=expected, label=label)
    if state in {"not-applicable", "unmeasured"}:
        return {"status": state, "reason": fields["reason"]}
    measurements: dict[str, object] = {"status": state, "note": fields["note"]}
    for metric in ("duration_ms", "bytes"):
        try:
            measured = int(fields[metric])
        except ValueError as exc:
            raise DependencyAuditError(f"{label}.{metric} must be a non-negative integer") from exc
        if measured < 0 or str(measured) != fields[metric]:
            raise DependencyAuditError(f"{label}.{metric} must be a non-negative integer")
        measurements[metric] = measured
    return measurements


def _validate_manual_review(  # noqa: C901, PLR0912, PLR0915
    root: Path,
    entry: InventoryEntry,
    cells: Sequence[str],
) -> dict[str, object]:
    values = dict(zip(_MANUAL_REVIEW_HEADERS, cells, strict=True))
    record_id = _unquote_code_cell(values["Record ID"], "manual review Record ID")
    if record_id != entry.record_id:
        raise DependencyAuditError(f"manual review record ID does not match {entry.record_id}")
    name = _unquote_code_cell(values["Name"], f"manual review {record_id} Name")
    if name != entry.name:
        raise DependencyAuditError(f"manual review {record_id} name drifts from the manifest")
    reviewed_version = _unquote_code_cell(
        values["Reviewed version"],
        f"manual review {record_id} Reviewed version",
    )
    if reviewed_version != entry.resolved_version:
        raise DependencyAuditError(f"manual review {record_id} version drifts from the lock/ref")

    review_date = _validate_review_date(
        values["Review date"],
        f"manual review {record_id} Review date",
    )
    expiry = _validate_review_date(
        values["Review expiry"],
        f"manual review {record_id} Review expiry",
    )
    today = datetime.now(tz=UTC).date()
    if review_date > today:
        raise DependencyAuditError(f"manual review {record_id} date is in the future")
    if expiry < review_date or expiry < today:
        raise DependencyAuditError(f"manual review {record_id} has expired or invalid expiry")
    reviewer = _review_text(values["Reviewer"], f"manual review {record_id} Reviewer")
    purpose = _review_text(values["Purpose"], f"manual review {record_id} Purpose")

    manifest_proof = _key_value_fields(
        values["Manifest/integrity/source"],
        expected=frozenset({"manifests", "integrity", "sources"}),
        label=f"manual review {record_id} Manifest/integrity/source",
    )
    manifest_paths = [item.strip() for item in manifest_proof["manifests"].split(",")]
    for index, raw_path in enumerate(manifest_paths):
        _validate_repository_path(
            root,
            _review_text(raw_path, f"manual review {record_id} manifest path[{index}]"),
            f"manual review {record_id} manifest path[{index}]",
        )
    _review_text(manifest_proof["integrity"], f"manual review {record_id} integrity proof")
    _validate_review_source(
        root,
        manifest_proof["sources"],
        f"manual review {record_id} package sources",
    )
    package_sources = [item.strip() for item in manifest_proof["sources"].split(",")]

    transitive_proof = _validate_evidence_proof(
        values["Transitive closure proof"],
        f"manual review {record_id} Transitive closure proof",
    )

    licence = _key_value_fields(
        values["Licence"],
        expected=frozenset({"SPDX", "source", "obligations", "compatibility"}),
        label=f"manual review {record_id} Licence",
    )
    if re.fullmatch(r"[A-Za-z0-9.+() -]+", licence["SPDX"]) is None:
        raise DependencyAuditError(f"manual review {record_id} has invalid SPDX syntax")
    compatibility = licence["compatibility"]
    if compatibility not in _LICENCE_COMPATIBILITY_STATES:
        raise DependencyAuditError(f"manual review {record_id} has invalid licence compatibility")
    if compatibility == "incompatible":
        raise DependencyAuditError(f"manual review {record_id} has an incompatible licence")
    _validate_review_source(root, licence["source"], f"manual review {record_id} licence source")
    licence_finding: dict[str, object] = {
        "SPDX": licence["SPDX"],
        "sources": [item.strip() for item in licence["source"].split(",")],
        "obligations": licence["obligations"],
        "compatibility": compatibility,
    }

    maintenance = values["Maintenance"]
    if maintenance not in _MAINTENANCE_STATES:
        raise DependencyAuditError(f"manual review {record_id} has invalid maintenance state")
    if maintenance == "replace":
        raise DependencyAuditError(f"manual review {record_id} requires dependency replacement")

    exact_security, exact_security_risk = _validate_security_finding(
        root,
        values["Exact-version security"],
        historical=False,
        label=f"manual review {record_id} Exact-version security",
    )
    historical_security, historical_risk = _validate_security_finding(
        root,
        values["Historical security"],
        historical=True,
        label=f"manual review {record_id} Historical security",
    )
    native_state, native_finding = _validate_state_narrative(
        values["Native/binary"],
        states=_NATIVE_STATES,
        label=f"manual review {record_id} Native/binary",
    )
    cost_measurements = {
        "build_install": _validate_cost_measurement(
            values["Build/install cost"],
            f"manual review {record_id} Build/install cost",
        ),
        "runtime": _validate_cost_measurement(
            values["Runtime cost"],
            f"manual review {record_id} Runtime cost",
        ),
        "bundle": _validate_cost_measurement(
            values["Bundle cost"],
            f"manual review {record_id} Bundle cost",
        ),
    }
    network = dict(
        _key_value_fields(
            values["Network/install behavior"],
            expected=frozenset(
                {
                    "install_targets",
                    "runtime_targets",
                    "telemetry",
                    "writes",
                    "subprocesses",
                    "env_reads",
                }
            ),
            label=f"manual review {record_id} Network/install behavior",
        )
    )
    if network["telemetry"] not in {"yes", "no"}:
        raise DependencyAuditError(f"manual review {record_id} has invalid telemetry state")

    adapter = _key_value_fields(
        values["Adapter boundary"],
        expected=frozenset({"owner", "contract"}),
        label=f"manual review {record_id} Adapter boundary",
    )
    adapter_paths = [item.strip() for item in adapter["owner"].split(",")]
    for index, raw_path in enumerate(adapter_paths):
        _validate_repository_path(
            root,
            _review_text(raw_path, f"manual review {record_id} adapter owner[{index}]"),
            f"manual review {record_id} adapter owner[{index}]",
        )
    adapter_boundary: dict[str, object] = {
        "owners": adapter_paths,
        "contract": adapter["contract"],
    }
    alternatives = dict(
        _key_value_fields(
            values["Alternatives"],
            expected=frozenset({"stdlib", "maintained"}),
            label=f"manual review {record_id} Alternatives",
        )
    )

    admission = values["Admission decision"]
    if admission not in _ADMISSION_STATES:
        raise DependencyAuditError(f"manual review {record_id} has invalid admission decision")
    if admission == "rejected":
        raise DependencyAuditError(f"manual review {record_id} rejects an installed dependency")
    conditions = values["Conditions"]
    needs_conditions = (
        compatibility == "conditional"
        or maintenance == "watch"
        or exact_security_risk
        or historical_risk
        or any(measurement["status"] == "unmeasured" for measurement in cost_measurements.values())
    )
    if admission == "accepted":
        if conditions != "none":
            raise DependencyAuditError(
                f"manual review {record_id} accepted decision must have Conditions=none"
            )
        if needs_conditions:
            raise DependencyAuditError(
                f"manual review {record_id} cannot accept unresolved review conditions"
            )
    else:
        _review_text(conditions, f"manual review {record_id} Conditions")
        if expiry <= today:
            raise DependencyAuditError(
                f"manual review {record_id} conditional decision needs a future expiry"
            )

    evidence = _validate_evidence_proof(
        values["Evidence"],
        f"manual review {record_id} Evidence",
    )
    if evidence != transitive_proof:
        raise DependencyAuditError(
            f"manual review {record_id} evidence must bind the transitive-closure proof"
        )

    return {
        "record_id": record_id,
        "name": name,
        "reviewed_version": reviewed_version,
        "review": {
            "date": review_date.isoformat(),
            "reviewer": reviewer,
            "expiry": expiry.isoformat(),
            "purpose": purpose,
            "admission_decision": admission,
            "conditions": conditions,
        },
        "manifest_integrity_source": {
            "manifests": manifest_paths,
            "integrity": manifest_proof["integrity"],
            "sources": package_sources,
        },
        "licence_finding": licence_finding,
        "maintenance": maintenance,
        "advisory_results": {
            "exact_version": exact_security,
            "historical": historical_security,
        },
        "native_binary_finding": {"status": native_state, "finding": native_finding},
        "cost_measurements": cost_measurements,
        "network_install_findings": network,
        "adapter_boundary": adapter_boundary,
        "alternatives": alternatives,
    }


def _validate_manual_reviews(  # noqa: C901, PLR0912
    root: Path,
    entries: Sequence[InventoryEntry],
    prefix: bytes,
    suffix: bytes,
) -> tuple[dict[str, object], ...]:
    outside = _decode_utf8(
        prefix + b"\n" + suffix,
        "dependency register outside generated block",
    )
    lines = outside.splitlines()
    section_headers = [
        index for index, line in enumerate(lines) if line.strip() == "## Manual reviews"
    ]
    if len(section_headers) > 1:
        raise DependencyAuditError("dependency register repeats the manual review section")
    search_start = section_headers[0] + 1 if section_headers else 0
    search_end = len(lines)
    if section_headers:
        search_end = next(
            (index for index in range(search_start, len(lines)) if lines[index].startswith("## ")),
            len(lines),
        )
    candidates: list[int] = []
    for index in range(search_start, search_end):
        line = lines[index]
        if not line.strip().startswith("|"):
            continue
        try:
            cells = _markdown_cells(line, f"manual review table line {index + 1}")
        except DependencyAuditError:
            continue
        if cells and cells[0] == "Record ID":
            candidates.append(index)
    if len(candidates) != 1:
        raise DependencyAuditError("dependency register must contain one manual review table")
    header_index = candidates[0]
    header = _markdown_cells(lines[header_index], "manual review table header")
    if header != _MANUAL_REVIEW_HEADERS:
        raise DependencyAuditError("manual review table has an unknown or incomplete schema")
    if header_index + 1 >= len(lines):
        raise DependencyAuditError("manual review table is missing its divider")
    divider = _markdown_cells(lines[header_index + 1], "manual review table divider")
    if divider != tuple("---" for _header in _MANUAL_REVIEW_HEADERS):
        raise DependencyAuditError("manual review table divider does not match its schema")

    expected = {entry.record_id: entry for entry in entries}
    reviews: dict[str, tuple[str, ...]] = {}
    for line_number in range(header_index + 2, len(lines)):
        line = lines[line_number]
        if not line.strip() or not line.strip().startswith("|"):
            break
        cells = _markdown_cells(line, f"manual review table line {line_number + 1}")
        if len(cells) != len(_MANUAL_REVIEW_HEADERS):
            raise DependencyAuditError("manual review row has an incomplete or unknown schema")
        record_id = _unquote_code_cell(cells[0], "manual review Record ID")
        if record_id in reviews:
            raise DependencyAuditError(f"manual review table repeats record: {record_id}")
        if record_id not in expected:
            raise DependencyAuditError(f"manual review table contains unknown record: {record_id}")
        reviews[record_id] = cells

    missing = sorted(set(expected) - set(reviews))
    if missing:
        raise DependencyAuditError(
            "direct dependencies lack complete manual review records: " + ", ".join(missing)
        )
    return tuple(
        _validate_manual_review(root, expected[record_id], reviews[record_id])
        for record_id in sorted(reviews)
    )


def _git_directory(root: Path) -> Path:
    marker = root / ".git"
    if marker.is_dir() and not marker.is_symlink():
        return marker
    payload = _decode_utf8(_read_regular_bytes(marker, "Git metadata pointer"), "Git metadata")
    prefix = "gitdir: "
    if not payload.strip().startswith(prefix):
        raise DependencyAuditError("Git metadata pointer is malformed")
    git_directory = Path(payload.strip().removeprefix(prefix))
    if not git_directory.is_absolute():
        git_directory = (root / git_directory).resolve()
    if not git_directory.is_dir() or git_directory.is_symlink():
        raise DependencyAuditError("Git metadata directory is absent or unsafe")
    return git_directory


def _source_commit(root: Path) -> str:
    git_directory = _git_directory(root)
    head = _decode_utf8(
        _read_regular_bytes(git_directory / "HEAD", "Git HEAD"),
        "Git HEAD",
    ).strip()
    if head.startswith("ref: "):
        reference = head.removeprefix("ref: ")
        if not reference.startswith("refs/") or ".." in PurePosixPath(reference).parts:
            raise DependencyAuditError("Git HEAD reference is unsafe")
        loose_reference = git_directory.joinpath(*PurePosixPath(reference).parts)
        if loose_reference.is_file() and not loose_reference.is_symlink():
            commit = _decode_utf8(
                _read_regular_bytes(loose_reference, "Git HEAD reference"),
                "Git HEAD reference",
            ).strip()
        else:
            packed = _decode_utf8(
                _read_regular_bytes(git_directory / "packed-refs", "Git packed refs"),
                "Git packed refs",
            )
            matches = [
                line.split(" ", 1)[0]
                for line in packed.splitlines()
                if line and not line.startswith(("#", "^")) and line.endswith(f" {reference}")
            ]
            if len(matches) != 1:
                raise DependencyAuditError("Git HEAD reference cannot be resolved exactly")
            commit = matches[0]
    else:
        commit = head
    if _ACTION_SHA_PATTERN.fullmatch(commit) is None:
        raise DependencyAuditError("Git source commit must be a full lowercase SHA")
    return commit


def _source_input_commit(root: Path, source_files: Sequence[Mapping[str, str]]) -> str:
    """Return the newest commit that changed a recorded dependency source input.

    HEAD cannot be used for this field. The evidence records the value, so the
    commit that admits the evidence would always contradict what the evidence
    says, and no sequence of committed commands could leave `--check` green.
    Binding the field to the inputs the evidence actually describes keeps the
    provenance exact while making the gate satisfiable: admitting regenerated
    evidence changes nothing under `evidence/`'s own paths, and touching any
    recorded input moves the value and forces regeneration.
    """
    paths = sorted({str(entry["path"]) for entry in source_files})
    if not paths:
        raise DependencyAuditError("dependency evidence records no source input")
    commit = _decode_utf8(
        _git_command(root, "rev-list", "--max-count=1", "HEAD", "--", *paths),
        "Git source input revision",
    ).strip()
    if _ACTION_SHA_PATTERN.fullmatch(commit) is None:
        raise DependencyAuditError("recorded dependency source inputs have no commit")
    return commit


def _source_file_digests(
    root: Path,
    *,
    final_register: bytes,
) -> tuple[list[dict[str, str]], str]:
    repository_producer = _read_regular_bytes(
        root / "scripts/dependency_audit.py",
        "repository dependency evidence producer",
    )
    executing_producer = _read_regular_bytes(Path(__file__), "executing dependency producer")
    if repository_producer != executing_producer:
        raise DependencyAuditError(
            "dependency evidence producer bytes differ from the repository source"
        )
    paths = [
        Path("pyproject.toml"),
        Path("uv.lock"),
        Path("package.json"),
        Path("apps/web/package.json"),
        PLAYWRIGHT_BROWSER_LOCK_PATH,
        Path("pnpm-lock.yaml"),
        Path("pnpm-workspace.yaml"),
        Path(".python-version"),
        Path(".node-version"),
        Path(".npmrc"),
        Path("Makefile"),
        Path("SUPPORT_MATRIX.md"),
        Path("adr/ADR-0001-python-fastapi-react-toolchain.md"),
        Path("scripts/dependency_audit.py"),
        PLAYWRIGHT_INSTALLER_PATH,
        Path("scripts/toolchain.sh"),
        REGISTER_RELATIVE_PATH,
        *sorted(
            path.relative_to(root)
            for pattern in ("*.yml", "*.yaml")
            for path in (root / ".github/workflows").glob(pattern)
        ),
    ]
    seen: set[str] = set()
    digests: list[dict[str, str]] = []
    for relative in paths:
        canonical = relative.as_posix()
        if canonical in seen:
            continue
        seen.add(canonical)
        payload = (
            final_register
            if relative == REGISTER_RELATIVE_PATH
            else _read_regular_bytes(root / relative, f"source input {canonical}")
        )
        digests.append({"path": canonical, "sha256": hashlib.sha256(payload).hexdigest()})
    digests.sort(key=lambda item: item["path"])
    encoded = json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()
    return digests, hashlib.sha256(encoded).hexdigest()


def _git_command(root: Path, *arguments: str) -> bytes:
    git_executable = shutil.which("git")
    if git_executable is None:
        raise DependencyAuditError("Git source state cannot be verified")
    try:
        completed = subprocess.run(  # noqa: S603
            (git_executable, "-C", os.fspath(root), *arguments),
            check=False,
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DependencyAuditError("Git source state cannot be verified") from exc
    if completed.returncode != 0:
        raise DependencyAuditError("Git source state cannot be verified")
    return completed.stdout


def _git_status_paths(payload: bytes) -> tuple[str, ...]:
    records = payload.split(b"\0")
    paths: list[str] = []
    index = 0
    while index < len(records):
        record = records[index]
        index += 1
        if not record:
            continue
        if len(record) < _MINIMUM_GIT_STATUS_RECORD_BYTES or record[2:3] != b" ":
            raise DependencyAuditError("Git source status is malformed")
        try:
            status = record[:2].decode("ascii")
            path = record[3:].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DependencyAuditError("Git source status is not canonical UTF-8") from exc
        paths.append(path)
        if "R" in status or "C" in status:
            if index >= len(records) or not records[index]:
                raise DependencyAuditError("Git rename status is malformed")
            try:
                paths.append(records[index].decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise DependencyAuditError("Git source status is not canonical UTF-8") from exc
            index += 1
    return tuple(paths)


def _register_outside_generated_block(payload: bytes) -> bytes:
    prefix, _generated, suffix = _split_register(payload)
    return prefix + b"\n" + suffix


def _require_clean_source_tree(root: Path, final_register: bytes, source_commit: str) -> None:
    """Require HEAD-bound source while permitting generated evidence and inventory bytes."""
    head = _decode_utf8(
        _git_command(root, "rev-parse", "--verify", "HEAD"),
        "Git source revision",
    ).strip()
    if head != source_commit:
        raise DependencyAuditError(
            "Git source revision changed during dependency evidence generation"
        )
    status_paths = _git_status_paths(
        _git_command(
            root,
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignored=no",
        )
    )
    register_path = REGISTER_RELATIVE_PATH.as_posix()
    owned_evidence_paths = {
        path.as_posix() for path in (*_EVIDENCE_PRIMARY_PATHS, *_EVIDENCE_METADATA_PATHS)
    }
    register_seen = False
    for raw_path in status_paths:
        if raw_path in owned_evidence_paths:
            continue
        if raw_path == register_path:
            register_seen = True
            continue
        raise DependencyAuditError(f"dependency evidence requires a clean source tree: {raw_path}")
    if not register_seen:
        return
    committed_register = _git_command(root, "show", f"HEAD:{register_path}")
    if _register_outside_generated_block(committed_register) != _register_outside_generated_block(
        final_register
    ):
        raise DependencyAuditError("dependency evidence requires committed manual reviews")


def _evidence_environment() -> dict[str, str]:
    """Describe the environments this evidence holds for, not the host that ran it.

    The inventory, closure and oracle are pure functions of committed manifests
    and locks, so the artifact is byte-identical on every admitted platform.
    Recording the producing host instead would make the committed evidence
    disagree with itself between the development host and the release runner,
    and the gate could only ever pass on whichever machine happened to write it.
    The producing host is still required to be inside the support matrix.
    """
    system = platform.system()
    if system not in {"Darwin", "Linux"}:
        raise DependencyAuditError("dependency evidence environment is outside the support matrix")
    machine = platform.machine().casefold()
    architecture = {"aarch64": "arm64", "amd64": "x86_64"}.get(machine, machine)
    if (system, architecture) not in _GNU_MAKE_RUNTIME_BY_PLATFORM:
        raise DependencyAuditError("dependency evidence environment is outside the support matrix")
    return {
        "support_matrix_id": "SM-ENV-001,SM-ENV-002",
        "os": "platform-independent",
        "architecture": "platform-independent",
    }


def _evidence_toolchain(entries: Sequence[InventoryEntry]) -> dict[str, str]:
    versions = {entry.record_id: entry.resolved_version for entry in entries}
    python_version = versions["DEP-TOOL-python"]
    actual_python = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if actual_python != python_version:
        raise DependencyAuditError(
            "dependency evidence must run under the exact repository Python interpreter"
        )
    return {
        "python": python_version,
        "uv": versions["DEP-TOOL-uv"],
        "node": "not-used",
        "pnpm": "not-used",
    }


def _evidence_generated_at(reviews: Sequence[Mapping[str, object]]) -> str:
    assessment_snapshots: list[str] = []
    for review in reviews:
        advisory_results = cast("Mapping[str, object]", review["advisory_results"])
        exact_version = cast("Mapping[str, object]", advisory_results["exact_version"])
        assessment_snapshot_utc = exact_version["assessment_snapshot_utc"]
        if not isinstance(assessment_snapshot_utc, str):
            raise DependencyAuditError("dependency advisory snapshot evidence is malformed")
        assessment_snapshots.append(assessment_snapshot_utc)
    if not assessment_snapshots:
        raise DependencyAuditError("dependency evidence requires reviewed direct dependencies")
    return max(assessment_snapshots)


def _metadata_path(primary: Path) -> Path:
    return Path(f"{primary.as_posix()}{EVIDENCE_METADATA_SUFFIX}")


def _evidence_root_relative(primary: Path) -> str:
    try:
        return primary.relative_to("evidence").as_posix()
    except ValueError as exc:
        raise DependencyAuditError(
            "dependency evidence output is outside the evidence root"
        ) from exc


def _metadata_payload(
    primary: Path,
    payload: bytes,
    context: _EvidenceMetadataContext,
) -> bytes:
    metadata = {
        "schema_version": _EVIDENCE_METADATA_SCHEMA,
        "claim_ids": list(_DEPENDENCY_CLAIM_IDS),
        "producer_command": PRODUCER_COMMAND,
        "producer_exit_code": 0,
        "source_commit": context.source_commit,
        "source_tree": "clean",
        "generated_at_utc": context.generated_at_utc,
        "environment": dict(context.environment),
        "toolchain": dict(context.toolchain),
        "seed": {
            "value": "none",
            "reason_if_none": (
                "The dependency audit is deterministic and consumes no random source."
            ),
        },
        "inputs": [dict(source_file) for source_file in context.source_files],
        "outputs": [
            {
                "path": _evidence_root_relative(primary),
                "media_type": _EVIDENCE_MEDIA_TYPES[primary],
                "sha256": hashlib.sha256(payload).hexdigest(),
                "bytes": len(payload),
            }
        ],
        "threshold_or_oracle": _DEPENDENCY_AUDIT_ORACLE,
        "sanitization": {"command": PRODUCER_COMMAND, "result": "passed"},
    }
    return (
        json.dumps(metadata, ensure_ascii=False, indent=2, sort_keys=True, separators=(",", ": "))
        + "\n"
    ).encode()


def _validate_sanitized_outputs(root: Path, outputs: Mapping[Path, bytes]) -> None:
    prohibited_paths = {os.fspath(root.resolve()), os.fspath(Path.home().resolve())}
    for relative, payload in outputs.items():
        text = _decode_utf8(payload, f"generated dependency evidence {relative.name}")
        if any(character < " " and character not in "\t\n\r" for character in text):
            raise DependencyAuditError("dependency evidence contains unsafe control characters")
        if any(path and path in text for path in prohibited_paths):
            raise DependencyAuditError("dependency evidence contains a prohibited absolute path")
        if _PROHIBITED_EVIDENCE_PATTERN.search(text) is not None:
            raise DependencyAuditError("dependency evidence contains credential-shaped content")


def _build_evidence_outputs(
    root: Path,
    entries: Sequence[InventoryEntry],
    reviews: Sequence[Mapping[str, object]],
    *,
    prefix: bytes,
    suffix: bytes,
) -> Mapping[Path, bytes]:
    final_register = prefix + render_inventory(entries).encode() + suffix
    source_files, tree_digest = _source_file_digests(
        root,
        final_register=final_register,
    )
    _require_clean_source_tree(root, final_register, _source_commit(root))
    source_commit = _source_input_commit(root, source_files)
    closure = _dependency_closure(root, entries)
    nodes = closure["nodes"]
    edges = closure["edges"]
    if not isinstance(nodes, list) or not nodes or not isinstance(edges, list) or not edges:
        raise DependencyAuditError("dependency closure evidence must contain nodes and edges")
    lockfiles = [
        {
            "path": lock_path,
            "sha256": hashlib.sha256(
                _read_regular_bytes(root / lock_path, f"lockfile {lock_path}")
            ).hexdigest(),
        }
        for lock_path in ("uv.lock", "pnpm-lock.yaml")
    ]
    conditional_records = sum(
        cast("Mapping[str, object]", review["review"])["admission_decision"] == "conditional"
        for review in reviews
    )
    evidence = {
        "schema_version": _DEPENDENCY_EVIDENCE_SCHEMA,
        "producer": {"command": PRODUCER_COMMAND, "version": PRODUCER_VERSION},
        "source": {
            "commit": source_commit,
            "tree_sha256": tree_digest,
            "files": source_files,
            "lockfiles": lockfiles,
        },
        "closure": closure,
        "reviews": list(reviews),
        "inventory": [
            {
                "record_id": entry.record_id,
                "name": entry.name,
                "ecosystem": entry.ecosystem,
                "scopes": list(entry.scopes),
                "owners": list(entry.owners),
                "declared_spec": entry.declared_spec,
                "resolved_version": entry.resolved_version,
            }
            for entry in entries
        ],
        "oracle": {
            "policy_version": "dependency-audit/oracle-v1",
            "result": ("conditional-local-bootstrap" if conditional_records else "passed"),
            "release_admitted": conditional_records == 0,
            "conditional_records": conditional_records,
            "exact_direct_records": len(entries),
            "reviewed_records": len(reviews),
            "closure_nodes": len(nodes),
            "closure_edges": len(edges),
        },
    }
    json_payload = (
        json.dumps(evidence, ensure_ascii=False, indent=2, sort_keys=True, separators=(",", ": "))
        + "\n"
    ).encode()
    source = cast("Mapping[str, object]", evidence["source"])
    markdown_lines = [
        "# Direct dependency audit evidence",
        "",
        f"- Producer: `{PRODUCER_COMMAND}`",
        f"- Producer version: `{PRODUCER_VERSION}`",
        f"- Source commit: `{source['commit']}`",
        f"- Source tree SHA-256: `{source['tree_sha256']}`",
        f"- Closure: {len(nodes)} nodes and {len(edges)} edges",
        f"- Reviewed direct records: {len(reviews)}",
        f"- Conditional records: {conditional_records}",
        f"- Release admitted: {'no' if conditional_records else 'yes'}",
        "",
        "| Record ID | Version | Admission | Review expiry |",
        "|---|---|---|---|",
    ]
    for review in reviews:
        review_details = cast("Mapping[str, object]", review["review"])
        markdown_lines.append(
            f"| `{review['record_id']}` | `{review['reviewed_version']}` | "
            f"{review_details['admission_decision']} | `{review_details['expiry']}` |"
        )
    markdown_payload = ("\n".join(markdown_lines) + "\n").encode()
    digest_payload = (
        f"{hashlib.sha256(json_payload).hexdigest()}  {DEPENDENCY_EVIDENCE_JSON.name}\n"
        f"{hashlib.sha256(markdown_payload).hexdigest()}  {DEPENDENCY_EVIDENCE_MARKDOWN.name}\n"
    ).encode()
    primary_outputs = {
        DEPENDENCY_EVIDENCE_JSON: json_payload,
        DEPENDENCY_EVIDENCE_MARKDOWN: markdown_payload,
        DEPENDENCY_EVIDENCE_DIGESTS: digest_payload,
    }
    _validate_sanitized_outputs(root, primary_outputs)
    metadata_context = _EvidenceMetadataContext(
        source_commit=source_commit,
        source_files=tuple(source_files),
        generated_at_utc=_evidence_generated_at(reviews),
        environment=_evidence_environment(),
        toolchain=_evidence_toolchain(entries),
    )
    sidecars = {
        _metadata_path(primary): _metadata_payload(
            primary,
            payload,
            metadata_context,
        )
        for primary, payload in primary_outputs.items()
    }
    return {**primary_outputs, **sidecars}


def _check_evidence_outputs(root: Path, expected: Mapping[Path, bytes]) -> None:
    for relative, expected_payload in expected.items():
        actual = _read_regular_bytes(root / relative, f"dependency evidence {relative.name}")
        if actual != expected_payload:
            raise DependencyAuditError(f"dependency evidence is stale or altered: {relative}")


def check_register(root: Path = REPOSITORY_ROOT) -> tuple[InventoryEntry, ...]:
    """Fail without mutation unless manifests, locks, reviews, and inventory agree."""
    entries = build_inventory(root)
    register_path = root / REGISTER_RELATIVE_PATH
    payload = _read_regular_bytes(register_path, "dependency register")
    prefix, current, suffix = _split_register(payload)
    reviews = _validate_manual_reviews(root, entries, prefix, suffix)
    evidence_outputs = _build_evidence_outputs(
        root,
        entries,
        reviews,
        prefix=prefix,
        suffix=suffix,
    )
    _check_evidence_outputs(root, evidence_outputs)
    expected = render_inventory(entries).encode()
    if current != expected:
        raise DependencyAuditError(
            "generated dependency inventory is stale; run dependency_audit.py --update"
        )
    return entries


def preflight(root: Path = REPOSITORY_ROOT) -> tuple[InventoryEntry, ...]:
    """Validate reviewed admission, locks, and complete closure before install."""
    entries = build_inventory(root)
    register = _read_regular_bytes(root / REGISTER_RELATIVE_PATH, "dependency register")
    prefix, current, suffix = _split_register(register)
    _validate_manual_reviews(root, entries, prefix, suffix)
    if current != render_inventory(entries).encode():
        raise DependencyAuditError(
            "generated dependency inventory is stale; admission preflight cannot proceed"
        )
    _dependency_closure(root, entries)
    return entries


def _sha256_regular_file(path: Path, *, expected_bytes: int, label: str) -> str:
    descriptor, initial_stat = _open_regular_descriptor(path, label)
    try:
        if initial_stat.st_size != expected_bytes:
            raise DependencyAuditError(f"{label} byte count does not match the browser lock")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, expected_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > expected_bytes:
                raise DependencyAuditError(f"{label} grew beyond its locked byte count")
            digest.update(chunk)
        final_stat = os.fstat(descriptor)
    except OSError as exc:
        raise DependencyAuditError(f"{label} cannot be read") from exc
    finally:
        os.close(descriptor)
    identity_before = (
        initial_stat.st_dev,
        initial_stat.st_ino,
        initial_stat.st_size,
        initial_stat.st_mtime_ns,
        initial_stat.st_ctime_ns,
    )
    identity_after = (
        final_stat.st_dev,
        final_stat.st_ino,
        final_stat.st_size,
        final_stat.st_mtime_ns,
        final_stat.st_ctime_ns,
    )
    if total != expected_bytes or identity_before != identity_after:
        raise DependencyAuditError(f"{label} changed while it was verified")
    return digest.hexdigest()


def verify_browser_artifact(
    archive: Path,
    *,
    browser_name: str,
    browser_platform: str,
    root: Path = REPOSITORY_ROOT,
) -> _PlaywrightArtifact:
    """Verify one downloaded archive against the lock and reviewed trust anchor."""
    _package_version, _package_integrity, artifacts = _playwright_lock_artifacts(root)
    candidates = [
        artifact
        for artifact in artifacts
        if artifact.name == browser_name and artifact.platform == browser_platform
    ]
    if len(candidates) != 1:
        raise DependencyAuditError("requested Playwright browser artifact is not admitted")
    artifact = candidates[0]
    actual_digest = _sha256_regular_file(
        archive,
        expected_bytes=artifact.byte_count,
        label="Playwright browser archive",
    )
    if actual_digest != artifact.sha256:
        raise DependencyAuditError("Playwright browser archive SHA-256 does not match the lock")
    return artifact


def _open_directory_descriptor(path: Path, label: str) -> int:
    parent_descriptor, name = _open_parent_directory(path, label)
    try:
        return os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_descriptor,
        )
    except OSError as exc:
        raise DependencyAuditError(f"{label} must be a real, non-symlink directory") from exc
    finally:
        os.close(parent_descriptor)


def _relative_output_parent(
    root_descriptor: int,
    relative: Path,
) -> tuple[int, str]:
    canonical = relative.as_posix()
    _validate_repository_output_path(canonical, f"generated output {canonical}")
    parts = PurePosixPath(canonical).parts
    descriptor = os.dup(root_descriptor)
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        for component in parts[:-1]:
            try:
                next_descriptor = os.open(component, directory_flags, dir_fd=descriptor)
            except FileNotFoundError:
                os.mkdir(component, mode=0o755, dir_fd=descriptor)
                os.fsync(descriptor)
                next_descriptor = os.open(component, directory_flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        return descriptor, parts[-1]
    except OSError as exc:
        os.close(descriptor)
        raise DependencyAuditError(
            f"generated output parent is unsafe or cannot be created: {relative.parent}"
        ) from exc


def _file_identity(file_stat: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        file_stat.st_dev,
        file_stat.st_ino,
        file_stat.st_size,
        file_stat.st_mtime_ns,
        file_stat.st_ctime_ns,
    )


def _read_existing_output(
    directory_descriptor: int,
    filename: str,
    label: str,
) -> tuple[bytes, int, tuple[int, int, int, int, int]] | None:
    try:
        descriptor = os.open(
            filename,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=directory_descriptor,
        )
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise DependencyAuditError(f"{label} must be a regular, non-symlink file") from exc
    try:
        initial_stat = os.fstat(descriptor)
        if not stat.S_ISREG(initial_stat.st_mode):
            raise DependencyAuditError(f"{label} must be a regular, non-symlink file")
        if initial_stat.st_size > _MAXIMUM_SOURCE_FILE_BYTES:
            raise DependencyAuditError(f"{label} exceeds the admitted size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(
                descriptor,
                min(1024 * 1024, _MAXIMUM_SOURCE_FILE_BYTES - total + 1),
            )
            if not chunk:
                break
            total += len(chunk)
            if total > _MAXIMUM_SOURCE_FILE_BYTES:
                raise DependencyAuditError(f"{label} exceeds the admitted size limit")
            chunks.append(chunk)
        final_stat = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    payload = b"".join(chunks)
    if (
        _file_identity(initial_stat) != _file_identity(final_stat)
        or len(payload) != final_stat.st_size
    ):
        raise DependencyAuditError(f"{label} changed while it was staged")
    return payload, stat.S_IMODE(final_stat.st_mode), _file_identity(final_stat)


def _stage_output_bytes(
    directory_descriptor: int,
    filename: str,
    payload: bytes,
    mode: int,
) -> str:
    stage_name = f".{filename}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    descriptor = -1
    try:
        descriptor = os.open(
            stage_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            mode,
            dir_fd=directory_descriptor,
        )
        os.fchmod(descriptor, mode)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            _require_write_progress(written)
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(stage_name, dir_fd=directory_descriptor)
        raise
    return stage_name


def _require_write_progress(written: int) -> None:
    if written <= 0:
        raise OSError("generated output write made no progress")


def _assert_output_unchanged(staged: _StagedOutput) -> None:
    try:
        current_stat = os.stat(
            staged.filename,
            dir_fd=staged.directory_descriptor,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        if staged.original_identity is None:
            return
        raise DependencyAuditError(
            f"generated output changed concurrently: {staged.relative}"
        ) from None
    if staged.original_identity is None or _file_identity(current_stat) != staged.original_identity:
        raise DependencyAuditError(f"generated output changed concurrently: {staged.relative}")


def _promote_staged_output(staged: _StagedOutput) -> None:
    os.replace(
        staged.stage_name,
        staged.filename,
        src_dir_fd=staged.directory_descriptor,
        dst_dir_fd=staged.directory_descriptor,
    )
    staged.stage_name = ""
    staged.promoted = True
    promoted_stat = os.stat(
        staged.filename,
        dir_fd=staged.directory_descriptor,
        follow_symlinks=False,
    )
    if not stat.S_ISREG(promoted_stat.st_mode):
        raise DependencyAuditError(f"promoted output is not regular: {staged.relative}")
    staged.promoted_identity = _file_identity(promoted_stat)


def _assert_promoted_output_unchanged(staged: _StagedOutput) -> None:
    if staged.promoted_identity is None:
        raise DependencyAuditError(f"promoted output identity is absent: {staged.relative}")
    current_stat = os.stat(
        staged.filename,
        dir_fd=staged.directory_descriptor,
        follow_symlinks=False,
    )
    if _file_identity(current_stat) != staged.promoted_identity:
        raise DependencyAuditError(f"promoted output changed before rollback: {staged.relative}")


def _rollback_staged_outputs(staged_outputs: Sequence[_StagedOutput]) -> None:
    for staged in reversed(staged_outputs):
        if not staged.promoted:
            continue
        _assert_promoted_output_unchanged(staged)
        if staged.original_payload is None:
            os.unlink(staged.filename, dir_fd=staged.directory_descriptor)
            continue
        if not staged.backup_name:
            raise DependencyAuditError(f"generated output backup is absent: {staged.relative}")
        os.replace(
            staged.backup_name,
            staged.filename,
            src_dir_fd=staged.directory_descriptor,
            dst_dir_fd=staged.directory_descriptor,
        )
        staged.backup_name = ""
    for staged in staged_outputs:
        os.fsync(staged.directory_descriptor)


def _stage_transaction_output(
    root_descriptor: int,
    relative: Path,
    payload: bytes,
) -> _StagedOutput:
    directory_descriptor, filename = _relative_output_parent(root_descriptor, relative)
    existing = _read_existing_output(
        directory_descriptor,
        filename,
        f"generated output {relative}",
    )
    original_payload, original_mode, original_identity = (
        existing if existing is not None else (None, 0o644, None)
    )
    stage_name = ""
    try:
        stage_name = _stage_output_bytes(
            directory_descriptor,
            filename,
            payload,
            original_mode,
        )
        backup_name = (
            _stage_output_bytes(
                directory_descriptor,
                filename,
                original_payload,
                original_mode,
            )
            if original_payload is not None
            else ""
        )
    except BaseException:
        if stage_name:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(stage_name, dir_fd=directory_descriptor)
        os.close(directory_descriptor)
        raise
    return _StagedOutput(
        relative=relative,
        directory_descriptor=directory_descriptor,
        filename=filename,
        stage_name=stage_name,
        original_payload=original_payload,
        original_mode=original_mode,
        original_identity=original_identity,
        backup_name=backup_name,
    )


def _stage_transaction_outputs(
    root_descriptor: int,
    outputs: Mapping[Path, bytes],
) -> list[_StagedOutput]:
    staged_outputs: list[_StagedOutput] = []
    try:
        for relative, payload in sorted(outputs.items(), key=lambda item: item[0].as_posix()):
            staged_outputs.append(_stage_transaction_output(root_descriptor, relative, payload))
        for staged in staged_outputs:
            os.fsync(staged.directory_descriptor)
    except BaseException:
        _cleanup_transaction_outputs(staged_outputs)
        raise
    return staged_outputs


def _promote_transaction_outputs(staged_outputs: Sequence[_StagedOutput]) -> None:
    for staged in staged_outputs:
        _assert_output_unchanged(staged)
        _promote_staged_output(staged)
    for staged in staged_outputs:
        os.fsync(staged.directory_descriptor)


def _cleanup_transaction_outputs(staged_outputs: Sequence[_StagedOutput]) -> None:
    for staged in staged_outputs:
        if staged.stage_name:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(staged.stage_name, dir_fd=staged.directory_descriptor)
        if staged.backup_name:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(staged.backup_name, dir_fd=staged.directory_descriptor)
        os.close(staged.directory_descriptor)


def _transactional_replace(root: Path, outputs: Mapping[Path, bytes]) -> None:
    root_descriptor = _open_directory_descriptor(root, "repository root")
    staged_outputs: list[_StagedOutput] = []
    try:
        staged_outputs = _stage_transaction_outputs(root_descriptor, outputs)
        _promote_transaction_outputs(staged_outputs)
    except BaseException as exc:
        try:
            _rollback_staged_outputs(staged_outputs)
        except BaseException as rollback_exc:
            raise DependencyAuditError(
                "generated output transaction rollback failed"
            ) from rollback_exc
        if isinstance(exc, OSError):
            raise DependencyAuditError("generated output transaction failed atomically") from exc
        raise
    finally:
        _cleanup_transaction_outputs(staged_outputs)
        os.close(root_descriptor)


def _atomic_replace(path: Path, payload: bytes) -> None:
    _transactional_replace(path.parent, {Path(path.name): payload})


def update_register(root: Path = REPOSITORY_ROOT) -> tuple[InventoryEntry, ...]:
    """Atomically refresh generated evidence and the owned inventory block."""
    entries = build_inventory(root)
    register_path = root / REGISTER_RELATIVE_PATH
    payload = _read_regular_bytes(register_path, "dependency register")
    prefix, _current, suffix = _split_register(payload)
    reviews = _validate_manual_reviews(root, entries, prefix, suffix)
    evidence_outputs = _build_evidence_outputs(
        root,
        entries,
        reviews,
        prefix=prefix,
        suffix=suffix,
    )
    updated = prefix + render_inventory(entries).encode() + suffix
    outputs = dict(evidence_outputs)
    outputs[REGISTER_RELATIVE_PATH] = updated
    _transactional_replace(root, outputs)
    return entries


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="verify without modifying files")
    mode.add_argument(
        "--update", action="store_true", help="atomically refresh the generated block"
    )
    mode.add_argument(
        "--preflight",
        action="store_true",
        help="verify admitted manifests and complete lock closure before installation",
    )
    mode.add_argument(
        "--verify-browser-artifact",
        type=Path,
        metavar="PATH",
        help="verify one downloaded Playwright archive without installing it",
    )
    parser.add_argument(
        "--browser-name",
        choices=sorted({name for _version, name, _platform in _PLAYWRIGHT_ARTIFACT_TRUST}),
    )
    parser.add_argument("--browser-platform", choices=sorted(_PLAYWRIGHT_PLATFORMS))
    parser.add_argument(
        "--root",
        type=Path,
        default=REPOSITORY_ROOT,
        help=argparse.SUPPRESS,
    )
    return parser


def _browser_cli_selection(
    archive: Path | None,
    browser_name: str | None,
    browser_platform: str | None,
) -> tuple[Path, str, str] | None:
    if archive is not None:
        if browser_name is None or browser_platform is None:
            raise DependencyAuditError(
                "browser verification requires --browser-name and --browser-platform"
            )
        return archive, browser_name, browser_platform
    if browser_name is not None or browser_platform is not None:
        raise DependencyAuditError("browser selector arguments require --verify-browser-artifact")
    return None


def main(argv: Sequence[str] | None = None) -> int:
    """Run the selected non-mutating check or explicit atomic update mode."""
    arguments = _parser().parse_args(argv)
    try:
        browser_selection = _browser_cli_selection(
            arguments.verify_browser_artifact,
            arguments.browser_name,
            arguments.browser_platform,
        )
        if browser_selection is not None:
            archive, browser_name, browser_platform = browser_selection
            artifact = verify_browser_artifact(
                archive,
                browser_name=browser_name,
                browser_platform=browser_platform,
                root=arguments.root,
            )
            verified = {
                "schema_version": "playwright-browser-artifact-verification/v1",
                "name": artifact.name,
                "platform": artifact.platform,
                "revision": artifact.revision,
                "version": artifact.version,
                "url": artifact.url,
                "sha256": artifact.sha256,
                "bytes": artifact.byte_count,
            }
            sys.stdout.write(json.dumps(verified, sort_keys=True, separators=(",", ":")) + "\n")
            return 0
        if arguments.preflight:
            entries = preflight(arguments.root)
            mode = "preflight verified"
        elif arguments.update:
            entries = update_register(arguments.root)
            mode = "updated"
        else:
            entries = check_register(arguments.root)
            mode = "verified"
    except (DependencyAuditError, OSError) as exc:
        sys.stderr.write(f"dependency audit error: {exc}\n")
        return 1
    sys.stdout.write(f"[ok] dependency audit: {len(entries)} direct pins {mode}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
