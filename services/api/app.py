"""Fail-closed FastAPI foundation for immutable analysis artifacts."""

from __future__ import annotations

import json
import logging
import os
import re
import stat as stat_module
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final
from uuid import uuid4

from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse

from services.api.config import ApiSettings
from services.api.models import (
    ErrorBody,
    ErrorResponse,
    LivenessResponse,
    ReadinessResponse,
    RepositoryStatusResponse,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable
    from pathlib import Path

LOGGER = logging.getLogger("aqx.artifact_api")
REQUEST_ID_PATTERN: Final = re.compile(r"^[A-Za-z0-9-]{8,64}$")
PRIVATE_DIRECTORY_MODE: Final = 0o700
DIRECTORY_OPEN_FLAGS: Final = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@dataclass(frozen=True, slots=True)
class _OpenedDirectory:
    """One no-follow directory descriptor and its admitted identity."""

    descriptor: int
    metadata: os.stat_result
    private: bool


@dataclass(frozen=True, slots=True)
class _ArtifactStoreCapability:
    """Descriptor chain binding the repository to its private artifact store."""

    repository: _OpenedDirectory
    private_root: _OpenedDirectory
    artifact_root: _OpenedDirectory

    def close(self) -> bool:
        """Close every descriptor and report whether cleanup was complete."""
        succeeded = True
        for descriptor in (
            self.artifact_root.descriptor,
            self.private_root.descriptor,
            self.repository.descriptor,
        ):
            try:
                os.close(descriptor)
            except OSError:
                succeeded = False
        return succeeded


def _configure_logging() -> None:
    """Install a deterministic structured log handler once per process."""
    if LOGGER.handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    LOGGER.addHandler(handler)
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False


def _event(name: str, **fields: object) -> None:
    """Emit a JSON event containing only explicitly supplied safe fields."""
    LOGGER.info(json.dumps({"event": name, **fields}, sort_keys=True, separators=(",", ":")))


def _readiness_error() -> JSONResponse:
    """Build the stable dependency-not-ready response."""
    body = ErrorResponse(
        error=ErrorBody(
            code="ARTIFACT_STORE_NOT_READY",
            message="The artifact store is not readable.",
            retryable=True,
        )
    )
    return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=body.model_dump())


def _invalid_host_error() -> JSONResponse:
    """Build the stable response for missing or foreign Host headers."""
    body = ErrorResponse(
        error=ErrorBody(
            code="INVALID_HOST",
            message="The request Host header is not allowed.",
            retryable=False,
        )
    )
    return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content=body.model_dump())


def _directory_metadata_is_safe(
    metadata: os.stat_result,
    *,
    expected_uid: int,
    private: bool,
) -> bool:
    """Validate directory type, ownership, and the applicable permission policy."""
    if not stat_module.S_ISDIR(metadata.st_mode) or metadata.st_uid != expected_uid:
        return False
    permissions = stat_module.S_IMODE(metadata.st_mode)
    if private:
        return permissions == PRIVATE_DIRECTORY_MODE
    owner_has_full_access = permissions & PRIVATE_DIRECTORY_MODE == PRIVATE_DIRECTORY_MODE
    group_or_other_can_write = bool(permissions & 0o022)
    return owner_has_full_access and not group_or_other_can_write


def _close_failed_open(descriptor: int) -> None:
    """Best-effort close for a descriptor that will never become a capability."""
    try:
        os.close(descriptor)
    except OSError:
        _event("artifact_api.artifact_store_descriptor_close_failed")


def _open_owned_directory(
    path: str | Path,
    *,
    parent_descriptor: int | None,
    expected_uid: int,
    private: bool,
) -> _OpenedDirectory | None:
    """Open and validate one directory without following its terminal component."""
    try:
        descriptor = os.open(path, DIRECTORY_OPEN_FLAGS, dir_fd=parent_descriptor)
    except OSError:
        return None
    try:
        metadata = os.fstat(descriptor)
    except OSError:
        _close_failed_open(descriptor)
        return None
    if not _directory_metadata_is_safe(
        metadata,
        expected_uid=expected_uid,
        private=private,
    ):
        _close_failed_open(descriptor)
        return None
    return _OpenedDirectory(descriptor=descriptor, metadata=metadata, private=private)


def _open_artifact_store_capability(
    artifact_root: Path,
    *,
    expected_uid: int,
) -> _ArtifactStoreCapability | None:
    """Bind the exact repository/.dev/artifacts chain to no-follow descriptors."""
    if artifact_root.name != "artifacts" or artifact_root.parent.name != ".dev":
        return None
    repository_path = artifact_root.parent.parent
    repository = _open_owned_directory(
        repository_path,
        parent_descriptor=None,
        expected_uid=expected_uid,
        private=False,
    )
    if repository is None:
        return None
    private_root = _open_owned_directory(
        ".dev",
        parent_descriptor=repository.descriptor,
        expected_uid=expected_uid,
        private=True,
    )
    if private_root is None:
        _close_failed_open(repository.descriptor)
        return None
    opened_artifact_root = _open_owned_directory(
        "artifacts",
        parent_descriptor=private_root.descriptor,
        expected_uid=expected_uid,
        private=True,
    )
    if opened_artifact_root is None:
        _close_failed_open(private_root.descriptor)
        _close_failed_open(repository.descriptor)
        return None
    return _ArtifactStoreCapability(
        repository=repository,
        private_root=private_root,
        artifact_root=opened_artifact_root,
    )


def _entry_still_names_directory(
    parent: _OpenedDirectory,
    name: str,
    child: _OpenedDirectory,
    *,
    expected_uid: int,
) -> bool:
    """Prove a parent entry still names the opened safe child directory."""
    metadata = os.stat(name, dir_fd=parent.descriptor, follow_symlinks=False)
    return (
        metadata.st_dev == child.metadata.st_dev
        and metadata.st_ino == child.metadata.st_ino
        and _directory_metadata_is_safe(
            metadata,
            expected_uid=expected_uid,
            private=child.private,
        )
    )


def _capability_is_current(
    capability: _ArtifactStoreCapability,
    *,
    expected_uid: int,
) -> bool:
    """Revalidate ownership, modes, identities, and both descriptor edges."""
    try:
        for opened_directory in (
            capability.repository,
            capability.private_root,
            capability.artifact_root,
        ):
            current = os.fstat(opened_directory.descriptor)
            if (
                current.st_dev != opened_directory.metadata.st_dev
                or current.st_ino != opened_directory.metadata.st_ino
                or not _directory_metadata_is_safe(
                    current,
                    expected_uid=expected_uid,
                    private=opened_directory.private,
                )
            ):
                return False
        return _entry_still_names_directory(
            capability.repository,
            ".dev",
            capability.private_root,
            expected_uid=expected_uid,
        ) and _entry_still_names_directory(
            capability.private_root,
            "artifacts",
            capability.artifact_root,
            expected_uid=expected_uid,
        )
    except OSError:
        return False


def _descriptor_is_readable(descriptor: int) -> bool:
    """Probe directory enumeration through the admitted descriptor only."""
    try:
        with os.scandir(descriptor) as entries:
            next(entries, None)
    except OSError:
        return False
    return True


def artifact_store_is_ready(artifact_root: Path, *, expected_uid: int | None = None) -> bool:
    """Validate the private store through a current, no-follow descriptor chain."""
    owner_uid = os.geteuid() if expected_uid is None else expected_uid
    capability = _open_artifact_store_capability(artifact_root, expected_uid=owner_uid)
    if capability is None:
        return False
    try:
        ready = (
            _capability_is_current(capability, expected_uid=owner_uid)
            and _descriptor_is_readable(capability.artifact_root.descriptor)
            and _capability_is_current(capability, expected_uid=owner_uid)
        )
    finally:
        closed = capability.close()
    return ready and closed


async def _dispatch_validated_host(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
    *,
    expected_host: str,
) -> Response:
    """Dispatch only requests addressed to this exact loopback listener."""
    if request.headers.getlist("host") != [expected_host]:
        return _invalid_host_error()
    return await call_next(request)


def create_app(settings_factory: Callable[[], ApiSettings] = ApiSettings) -> FastAPI:
    """Create an API whose startup validates configuration and artifact storage."""
    _configure_logging()
    settings = settings_factory()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        _event(
            "artifact_api.started",
            environment=settings.environment.value,
            schema_version=settings.schema_version,
        )
        yield
        _event("artifact_api.stopped")

    application = FastAPI(
        title="Football back-line analysis artifact API",
        version=settings.schema_version,
        lifespan=lifespan,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    application.state.settings = settings
    expected_host = f"127.0.0.1:{settings.port}"

    @application.middleware("http")
    async def observe_request(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        raw_request_id = request.headers.get("x-request-id", "")
        request_id = raw_request_id if REQUEST_ID_PATTERN.fullmatch(raw_request_id) else uuid4().hex
        started = time.perf_counter()
        try:
            response = await _dispatch_validated_host(
                request,
                call_next,
                expected_host=expected_host,
            )
        except Exception:
            _event(
                "artifact_api.request_failed",
                method=request.method,
                path=request.url.path,
                request_id=request_id,
            )
            raise
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        response.headers["x-request-id"] = request_id
        _event(
            "artifact_api.request_completed",
            duration_ms=duration_ms,
            method=request.method,
            path=request.url.path,
            request_id=request_id,
            status_code=response.status_code,
        )
        return response

    @application.get("/health/live", response_model=LivenessResponse)
    async def health_live() -> LivenessResponse:
        return LivenessResponse(port=settings.port, instance_id=settings.instance_id)

    @application.get(
        "/health/ready",
        response_model=ReadinessResponse,
        responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ErrorResponse}},
    )
    async def health_ready() -> ReadinessResponse | JSONResponse:
        if not artifact_store_is_ready(settings.artifact_root):
            return _readiness_error()
        return ReadinessResponse(port=settings.port, instance_id=settings.instance_id)

    @application.get("/api/v1/system/status", response_model=RepositoryStatusResponse)
    async def system_status() -> RepositoryStatusResponse | JSONResponse:
        ready = await health_ready()
        if isinstance(ready, JSONResponse):
            return ready
        return RepositoryStatusResponse()

    return application


app = create_app()
