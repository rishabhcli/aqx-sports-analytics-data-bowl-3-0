"""Contract and failure tests for the artifact API foundation."""

from __future__ import annotations

import os
from http import HTTPStatus
from ipaddress import IPv4Address
from pathlib import Path
from typing import Final

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from services.api.app import artifact_store_is_ready, create_app
from services.api.config import ApiSettings, RuntimeEnvironment
from services.api.models import RepositoryStatusResponse

UUID_HEX_LENGTH = 32
TEST_INSTANCE_ID: Final = "test-run-0001"
PRIVATE_MODE: Final = 0o700
EXPECTED_API_PORT: Final = 4130


@pytest.fixture
def repository_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Provide an isolated directory standing in for the fixed repository root."""
    root = tmp_path / "repository"
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    monkeypatch.setattr("services.api.config.REPOSITORY_ROOT", root)
    return root


def _artifact_root(repository_root: Path, *, create: bool) -> Path:
    private_root = repository_root / ".dev"
    artifact_root = private_root / "artifacts"
    if create:
        private_root.mkdir(mode=PRIVATE_MODE, exist_ok=True)
        private_root.chmod(PRIVATE_MODE)
        artifact_root.mkdir(mode=PRIVATE_MODE, exist_ok=True)
        artifact_root.chmod(PRIVATE_MODE)
    return artifact_root


def _settings(repository_root: Path) -> ApiSettings:
    return ApiSettings(
        environment=RuntimeEnvironment.TEST,
        artifact_root=_artifact_root(repository_root, create=False),
        instance_id=TEST_INSTANCE_ID,
    )


def _client(repository_root: Path) -> TestClient:
    settings = _settings(repository_root)
    return TestClient(
        create_app(lambda: settings),
        base_url=f"http://{settings.bind_host}:{settings.port}",
    )


def test_liveness_does_not_overstate_readiness(repository_root: Path) -> None:
    """Liveness remains green while readiness names a missing dependency."""
    with _client(repository_root) as client:
        live = client.get("/health/live")
        ready = client.get("/health/ready")

    assert live.status_code == HTTPStatus.OK
    assert live.json() == {
        "schema_version": "1.0.0",
        "service": "artifact-api",
        "status": "alive",
        "port": 4130,
        "instance_id": TEST_INSTANCE_ID,
    }
    assert ready.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert ready.json() == {
        "error": {
            "schema_version": "1.0.0",
            "code": "ARTIFACT_STORE_NOT_READY",
            "message": "The artifact store is not readable.",
            "retryable": True,
        }
    }


def test_readiness_is_bound_to_expected_port_and_instance(repository_root: Path) -> None:
    """Readiness identifies the exact service run rather than a generic listener."""
    _artifact_root(repository_root, create=True)

    with _client(repository_root) as client:
        ready = client.get("/health/ready")

    assert ready.status_code == HTTPStatus.OK
    assert ready.json() == {
        "schema_version": "1.0.0",
        "service": "artifact-api",
        "status": "ready",
        "artifact_store": "readable",
        "port": 4130,
        "instance_id": TEST_INSTANCE_ID,
    }


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_unaccepted_framework_discovery_surfaces_are_disabled(
    repository_root: Path,
    path: str,
) -> None:
    """Keep framework-generated public contracts absent until explicitly accepted."""
    with _client(repository_root) as client:
        response = client.get(path)

    assert response.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.parametrize("symlink_component", ["private-root", "artifact-root"])
def test_readiness_rejects_symlinked_artifact_parent_chain(
    repository_root: Path,
    symlink_component: str,
) -> None:
    """A symlink cannot redirect either private directory outside the repository."""
    outside = repository_root.parent / f"outside-{symlink_component}"
    outside.mkdir(mode=PRIVATE_MODE)
    outside.chmod(PRIVATE_MODE)
    private_root = repository_root / ".dev"
    if symlink_component == "private-root":
        private_root.symlink_to(outside, target_is_directory=True)
    else:
        private_root.mkdir(mode=PRIVATE_MODE)
        private_root.chmod(PRIVATE_MODE)
        (private_root / "artifacts").symlink_to(outside, target_is_directory=True)

    with _client(repository_root) as client:
        response = client.get("/health/ready")

    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["error"]["code"] == "ARTIFACT_STORE_NOT_READY"


@pytest.mark.parametrize(
    ("component", "unsafe_mode"),
    [("repository", 0o777), ("private-root", 0o755), ("artifact-root", 0o750)],
)
def test_readiness_rejects_unsafe_parent_chain_modes(
    repository_root: Path,
    component: str,
    unsafe_mode: int,
) -> None:
    """Require a non-writable repository and owner-private runtime directories."""
    artifact_root = _artifact_root(repository_root, create=True)
    targets = {
        "repository": repository_root,
        "private-root": artifact_root.parent,
        "artifact-root": artifact_root,
    }
    targets[component].chmod(unsafe_mode)

    with _client(repository_root) as client:
        response = client.get("/health/ready")

    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["error"]["code"] == "ARTIFACT_STORE_NOT_READY"


def test_artifact_capability_rejects_a_foreign_owner(repository_root: Path) -> None:
    """Bind readiness to directories owned by the effective service identity."""
    artifact_root = _artifact_root(repository_root, create=True)

    assert artifact_store_is_ready(artifact_root)
    assert not artifact_store_is_ready(artifact_root, expected_uid=os.geteuid() + 1)


def test_readiness_detects_artifact_directory_replacement(
    repository_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Refuse a path swapped after descriptor validation but before response."""
    artifact_root = _artifact_root(repository_root, create=True)

    def replace_opened_directory(_: int) -> bool:
        artifact_root.rename(artifact_root.with_name("artifacts-opened"))
        artifact_root.mkdir(mode=PRIVATE_MODE)
        artifact_root.chmod(PRIVATE_MODE)
        return True

    monkeypatch.setattr(
        "services.api.app._descriptor_is_readable",
        replace_opened_directory,
    )

    with _client(repository_root) as client:
        response = client.get("/health/ready")

    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["error"]["code"] == "ARTIFACT_STORE_NOT_READY"


def test_empty_status_excludes_malformed_symlink_and_non_json_artifacts(
    repository_root: Path,
) -> None:
    """Unsupported files cannot create a published-artifact claim."""
    artifact_root = _artifact_root(repository_root, create=True)
    (artifact_root / "malformed.json").write_text("{", encoding="utf-8")
    (artifact_root / "unversioned.json").write_text("{}", encoding="utf-8")
    (artifact_root / "notes.txt").write_text("not an artifact", encoding="utf-8")
    valid_target = repository_root.parent / "outside.json"
    valid_target.write_text(
        '{"schema_version":"analysis-artifact/v1"}',
        encoding="utf-8",
    )
    (artifact_root / "link.json").symlink_to(valid_target)

    with _client(repository_root) as client:
        response = client.get("/api/v1/system/status", headers={"x-request-id": "request-1234"})

    assert response.status_code == HTTPStatus.OK
    assert response.headers["x-request-id"] == "request-1234"
    assert response.json() == {
        "schema_version": "1.0.0",
        "service": "artifact-api",
        "production_status": "not_yet_in_production",
        "artifact_state": "empty",
        "analysis_artifact_count": 0,
        "detail": "No versioned analysis artifacts have been published.",
    }


def test_schema_looking_json_is_not_counted_before_artifact_contract_exists(
    repository_root: Path,
) -> None:
    """A version-looking JSON file is not enough to claim a published artifact."""
    artifact_root = _artifact_root(repository_root, create=True)
    (artifact_root / "first.json").write_text(
        '{"schema_version":"analysis-artifact/v1","payload":{}}',
        encoding="utf-8",
    )

    with _client(repository_root) as client:
        response = client.get("/api/v1/system/status")

    assert response.status_code == HTTPStatus.OK
    assert response.json() == {
        "schema_version": "1.0.0",
        "service": "artifact-api",
        "production_status": "not_yet_in_production",
        "artifact_state": "empty",
        "analysis_artifact_count": 0,
        "detail": "No versioned analysis artifacts have been published.",
    }


def test_repository_status_model_rejects_a_positive_count() -> None:
    """The only supported state cannot contradict its no-artifacts detail."""
    with pytest.raises(ValidationError):
        RepositoryStatusResponse(analysis_artifact_count=1)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "host",
    ["", "localhost:4130", "127.0.0.1:4131", "example.invalid:4130"],
)
def test_missing_or_foreign_host_is_rejected_with_stable_error(
    repository_root: Path,
    host: str,
) -> None:
    """Loopback does not make arbitrary Host routing trustworthy."""
    with _client(repository_root) as client:
        response = client.get("/health/live", headers={"host": host})

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json() == {
        "error": {
            "schema_version": "1.0.0",
            "code": "INVALID_HOST",
            "message": "The request Host header is not allowed.",
            "retryable": False,
        }
    }


def test_duplicate_host_headers_are_rejected(repository_root: Path) -> None:
    """A valid first Host value cannot conceal a second routing value."""
    with _client(repository_root) as client:
        response = client.get(
            "/health/live",
            headers=[
                ("host", "127.0.0.1:4130"),
                ("host", "example.invalid:4130"),
            ],
        )

    assert response.status_code == HTTPStatus.BAD_REQUEST
    assert response.json()["error"]["code"] == "INVALID_HOST"


def test_untrusted_request_id_is_replaced(repository_root: Path) -> None:
    """Request metadata cannot inject content into structured telemetry."""
    with _client(repository_root) as client:
        response = client.get("/health/live", headers={"x-request-id": "bad\nlog-injection"})

    assert response.status_code == HTTPStatus.OK
    assert response.headers["x-request-id"] != "bad\nlog-injection"
    assert len(response.headers["x-request-id"]) == UUID_HEX_LENGTH


@pytest.mark.parametrize("environment", list(RuntimeEnvironment))
@pytest.mark.parametrize("host", ["0.0.0.0", "127.0.0.2"])  # noqa: S104
def test_every_environment_refuses_non_loopback_bind(
    repository_root: Path,
    environment: RuntimeEnvironment,
    host: str,
) -> None:
    """No environment label can turn configuration alone into a public listener."""
    with pytest.raises(ValidationError, match=r"must bind to 127\.0\.0\.1|not implemented"):
        ApiSettings(
            environment=environment,
            bind_host=IPv4Address(host),
            artifact_root=_artifact_root(repository_root, create=False),
        )


@pytest.mark.parametrize(
    "environment",
    [RuntimeEnvironment.STAGING, RuntimeEnvironment.PRODUCTION],
)
def test_unimplemented_deployment_environments_refuse_even_loopback(
    repository_root: Path,
    environment: RuntimeEnvironment,
) -> None:
    """Staging and production require a new public-boundary ADR before startup."""
    with pytest.raises(ValidationError, match="not implemented"):
        ApiSettings(
            environment=environment,
            artifact_root=_artifact_root(repository_root, create=False),
        )


def test_configuration_refuses_foreign_port(repository_root: Path) -> None:
    """The API cannot consume a reserved service port or a framework default."""
    artifact_root = _artifact_root(repository_root, create=False)
    with pytest.raises(ValidationError):
        ApiSettings(port=4134, artifact_root=artifact_root)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        ApiSettings(port=8000, artifact_root=artifact_root)  # type: ignore[arg-type]


def test_supervised_environment_port_string_is_accepted(
    repository_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The supervisor can only export text, so the exact port must parse from a string."""
    monkeypatch.setenv("AQX_PORT", "4130")

    settings = ApiSettings(
        environment=RuntimeEnvironment.TEST,
        artifact_root=_artifact_root(repository_root, create=False),
    )

    assert settings.port == EXPECTED_API_PORT


@pytest.mark.parametrize(
    "port_text",
    [
        "4131",
        "4133",
        "8000",
        "0",
        "65536",
        "04130",
        "+4130",
        "-4130",
        " 4130",
        "4130 ",
        "4130.0",
        "0x1022",
        "4_130",
        "",
        "٤١٣٠",
    ],
)
def test_environment_port_string_outside_the_exact_contract_is_refused(
    repository_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    port_text: str,
) -> None:
    """String parsing admits one canonical port; it never widens the exact-port rule."""
    monkeypatch.setenv("AQX_PORT", port_text)

    with pytest.raises(ValidationError):
        ApiSettings(
            environment=RuntimeEnvironment.TEST,
            artifact_root=_artifact_root(repository_root, create=False),
        )


def test_configuration_canonicalizes_only_private_artifact_root(repository_root: Path) -> None:
    """Bind relative and default configuration to this repository's private root."""
    relative = ApiSettings(
        environment=RuntimeEnvironment.TEST,
        artifact_root=Path(".dev/artifacts"),
    )
    default = ApiSettings(environment=RuntimeEnvironment.TEST)

    assert relative.artifact_root == repository_root / ".dev/artifacts"
    assert default.artifact_root == repository_root / ".dev/artifacts"


def test_configuration_rejects_outside_or_lookalike_artifact_roots(
    repository_root: Path,
) -> None:
    """Reject absolute, traversal, and lookalike paths outside the exact contract."""
    rejected_paths = [
        repository_root / "artifacts",
        repository_root.parent / ".dev/artifacts",
        Path("artifacts"),
        Path(".dev/other"),
        Path(".dev/temporary/../artifacts"),
    ]

    for rejected_path in rejected_paths:
        with pytest.raises(ValidationError, match=r"repository-private \.dev/artifacts"):
            ApiSettings(
                environment=RuntimeEnvironment.TEST,
                artifact_root=rejected_path,
            )


def test_configuration_reads_supervisor_instance_id(
    repository_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AQX_DEV_INSTANCE_ID is the environment contract for run identity."""
    monkeypatch.setenv("AQX_DEV_INSTANCE_ID", "environment-run-0001")

    settings = ApiSettings(
        environment=RuntimeEnvironment.TEST,
        artifact_root=_artifact_root(repository_root, create=False),
    )

    assert settings.instance_id == "environment-run-0001"


def test_configuration_refuses_an_empty_supervisor_instance_id(
    repository_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Readiness identity cannot silently degrade to an empty value."""
    monkeypatch.setenv("AQX_DEV_INSTANCE_ID", "")

    with pytest.raises(ValidationError):
        ApiSettings(
            environment=RuntimeEnvironment.TEST,
            artifact_root=_artifact_root(repository_root, create=False),
        )
