"""Responses from the public API. Timestamps are left in their wire format."""

from __future__ import annotations

from base64 import b64decode
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from functools import cache
from typing import Any, Generic, TypeVar
from warnings import warn

from typing_extensions import Self

from ._http import ProtocolError

JSON = dict[str, Any]
T = TypeVar("T")
_PAYLOAD_ERRORS = (KeyError, TypeError, AttributeError, ValueError)


def wire(name: str, *, secret: bool = False) -> Any:
    return field(default=None, metadata={"wire": name}, repr=not secret)


@cache
def _field_names(cls: type) -> dict[str, str]:
    return {f.metadata.get("wire", f.name): f.name for f in fields(cls)}


class Model:
    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> Self:
        names = _field_names(cls)
        try:
            return cls(**{names[k]: v for k, v in payload.items() if k in names})
        except _PAYLOAD_ERRORS as exc:
            raise ProtocolError("Malformed API response payload") from exc


@dataclass(frozen=True)
class Page(Generic[T]):
    items: list[T]
    next_token: str | None = None
    partial: bool = False
    unreachable_nodes: tuple[str, ...] = ()


@dataclass(frozen=True)
class SandboxInfo(Model):
    sandbox_id: str = field(metadata={"wire": "sandboxID"})
    template_id: str | None = wire("templateID")
    client_id: str | None = wire("clientID")
    envd_version: str | None = wire("envdVersion")
    envd_access_token: str | None = wire("envdAccessToken", secret=True)
    domain: str | None = None
    state: str | None = None
    cellglen_state: str | None = wire("cellglenState")
    lifecycle: JSON | None = None
    cpu_count: int | None = wire("cpuCount")
    memory_mb: int | None = wire("memoryMB")
    disk_size_mb: int | None = wire("diskSizeMB")
    started_at: str | None = wire("startedAt")
    end_at: str | None = wire("endAt")
    auto_pause: bool | None = wire("autoPause")
    allow_internet_access: bool | None = wire("allowInternetAccess")
    metadata: dict[str, str] | None = None
    network: JSON | None = None
    egress: JSON | None = None
    volume_mounts: list[JSON] | None = wire("volumeMounts")
    fidelity: str | None = None
    downgrade_reason: str | None = wire("downgradeReason")
    error_code: str | None = wire("errorCode")
    error: str | None = None
    failure_reason: str | None = wire("failureReason")
    spawn_capability: str | None = wire("spawnCapability", secret=True)
    exit: JSON | None = None
    traffic_access_token: str | None = wire("trafficAccessToken", secret=True)


@dataclass(frozen=True)
class Secret(Model):
    """Vault metadata; secret values are write-only."""

    secret_id: str = field(metadata={"wire": "secretID"})
    name: str
    current_version: int = field(metadata={"wire": "currentVersion"})
    metadata: dict[str, str]
    created_at: str = field(metadata={"wire": "createdAt"})
    updated_at: str = field(metadata={"wire": "updatedAt"})


@dataclass(frozen=True)
class ForkStepBranch(Model):
    branch: int
    sandbox_id: str | None = wire("sandboxID")
    access_token: str | None = wire("accessToken", secret=True)
    error: str | None = None
    rolled_back: bool = field(default=False, metadata={"wire": "rolledBack"})


@dataclass(frozen=True)
class ForkStepResult:
    source_sandbox_id: str
    step: str | None
    artifact_ref: str | None
    created: int
    failed: int
    branches: list[ForkStepBranch]

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> Self:
        try:
            return cls(payload["sourceSandboxID"], payload.get("step"), payload.get("artifactRef"),
                       payload["created"], payload["failed"],
                       [ForkStepBranch.from_dict(item) for item in payload["branches"]])
        except _PAYLOAD_ERRORS as exc:
            raise ProtocolError("Malformed API response payload") from exc


@dataclass(frozen=True)
class Volume(Model):
    id: str
    name: str
    state: str
    size_mib: int
    filesystem: str
    labels: dict[str, str] | None
    mount_path: str
    created_at: str
    updated_at: str
    revision: int
    fence_token: int


@dataclass(frozen=True)
class VolumeAttachment(Model):
    volume_id: str = field(metadata={"wire": "volumeID"})
    mount_path: str | None = wire("mountPath")
    read_only: bool | None = wire("readOnly")
    slot: int | None = None


@dataclass(frozen=True)
class Checkpoint(Model):
    id: str
    manifest_sha256: str = field(metadata={"wire": "manifestSHA256"})
    version: int | None = None
    template_id: str | None = wire("templateID")
    parent_checkpoint_id: str | None = wire("parentCheckpointID")
    archive_bytes: int | None = wire("archiveBytes")
    archive_sha256: str | None = wire("archiveSHA256")
    base_archive_bytes: int | None = wire("baseArchiveBytes")
    base_archive_sha256: str | None = wire("baseArchiveSHA256")
    runtime: JSON | None = None
    guest_ports: list[int] | None = wire("guestPorts")
    total_bytes: int | None = wire("totalBytes")
    created_at: str | None = wire("createdAt")
    deleted_at: str | None = wire("deletedAt")
    pinned_count: int | None = wire("pinnedCount")
    pinned: bool | None = None
    state: str | None = None


@dataclass(frozen=True)
class RestorePlan(Model):
    node_id: str = field(metadata={"wire": "nodeID"})
    template_id: str = field(metadata={"wire": "templateID"})
    fidelity: str
    reasons: list[str]
    downgrade_reason: str | None = wire("downgradeReason")


@dataclass(frozen=True)
class TemplateInfo(Model):
    template_id: str = field(metadata={"wire": "templateID"})
    build_id: str | None = wire("buildID")
    manifest_sha256: str | None = wire("manifestSHA256")
    bundle_sha256: str | None = wire("bundleSHA256")
    bundle_bytes: int | None = wire("bundleBytes")
    alias: str | None = None
    aliases: list[str] | None = None
    names: list[str] | None = None
    public: bool | None = None
    cpu_count: int | None = wire("cpuCount")
    memory_mb: int | None = wire("memoryMB")
    disk_size_mb: int | None = wire("diskSizeMB")
    ready_nodes: int | None = wire("readyNodes")
    created_at: str | None = wire("createdAt")
    updated_at: str | None = wire("updatedAt")
    finished_at: str | None = wire("finishedAt")
    status: str | None = None
    build_status: str | None = wire("buildStatus")
    envd_version: str | None = wire("envdVersion")
    logs: list[str] | None = None
    log_entries: list[JSON] | None = wire("logEntries")
    logs_offset: int | None = wire("logsOffset")
    error: str | None = None
    tags: list[str] | None = None
    synced_nodes: list[str] | None = wire("syncedNodes")
    sync_errors: dict[str, str] | None = wire("syncErrors")
    managed: bool | None = None
    base_image: str | None = wire("baseImage")
    preset: str | None = None
    dockerfile: str | None = None
    dockerfile_sha256: str | None = wire("dockerfileSHA256")
    has_dockerfile: bool | None = wire("hasDockerfile")
    has_build_args: bool | None = wire("hasBuildArgs")
    with_s3fs: bool | None = wire("withS3FS")
    start_cmd: str | None = wire("startCmd")
    ready_cmd: str | None = wire("readyCmd")
    shm_mib: int | None = wire("shmMiB")
    chromium_flags: list[str] | None = wire("chromiumFlags")


@dataclass(frozen=True)
class PortToken(Model):
    token: str = field(repr=False)
    port: int
    expires_at: str = field(metadata={"wire": "expiresAt"})


@dataclass(frozen=True)
class BatchItemResult(Model):
    index: int
    op: str
    status: int
    state: str | None = None
    sandbox_id: str | None = wire("sandboxID")
    template_id: str | None = wire("templateID")
    envd_port: int | None = wire("envdPort")
    access_token: str | None = wire("accessToken", secret=True)
    step: str | None = None
    generation: int | None = None
    error: str | None = None


@dataclass(frozen=True)
class BatchResult:
    results: list[BatchItemResult]
    succeeded: int
    failed: int

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> Self:
        try:
            return cls([BatchItemResult.from_dict(item) for item in payload["results"]],
                       payload["succeeded"], payload["failed"])
        except _PAYLOAD_ERRORS as exc:
            raise ProtocolError("Malformed API response payload") from exc


@dataclass(frozen=True)
class PolicyRevision(Model):
    """Deprecated policy model retained for compatibility with v0.9.x callers."""

    id: str
    incarnation: str
    revision: int
    state: str
    max_instances: int = field(metadata={"wire": "maxInstances"})
    max_snapshots: int = field(metadata={"wire": "maxSnapshots"})
    http_port_policy: JSON | None = wire("httpPortPolicy")
    tiered_demotion: JSON | None = wire("tieredDemotion")

    def __post_init__(self) -> None:
        warn("PolicyRevision is deprecated", DeprecationWarning, stacklevel=3)


@dataclass(frozen=True)
class ExecResult:
    stdout: bytes
    stderr: bytes
    exit_code: int
    timed_out: bool
    stdout_truncated: bool
    stderr_truncated: bool
    stdout_dropped_bytes: int
    stderr_dropped_bytes: int

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> Self:
        try:
            stdout, stderr = payload["stdout"], payload["stderr"]
            return cls(b64decode(stdout, validate=True) if stdout is not None else b"",
                       b64decode(stderr, validate=True) if stderr is not None else b"",
                       payload["exitCode"], payload["timedOut"], payload["stdoutTruncated"],
                       payload["stderrTruncated"], payload["stdoutDroppedBytes"],
                       payload["stderrDroppedBytes"])
        except _PAYLOAD_ERRORS as exc:
            raise ProtocolError("Malformed API response payload") from exc
