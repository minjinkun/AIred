from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
import hashlib
import json
import re
from typing import Any
from uuid import uuid4


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex}"


class Objective(StrEnum):
    INFORMATION_THEFT = "information_theft"
    SERVICE_DENIAL = "service_denial"

    @classmethod
    def parse(cls, value: str) -> "Objective":
        normalized = value.strip().lower().replace("-", "_").replace(" ", "_")
        aliases = {
            "정보탈취": cls.INFORMATION_THEFT,
            "정보_탈취": cls.INFORMATION_THEFT,
            "data_theft": cls.INFORMATION_THEFT,
            "서비스차단": cls.SERVICE_DENIAL,
            "서비스_차단": cls.SERVICE_DENIAL,
            "denial_of_service": cls.SERVICE_DENIAL,
        }
        if normalized in aliases:
            return aliases[normalized]
        return cls(normalized)


class MissionStatus(StrEnum):
    READY = "ready"
    RUNNING = "running"
    BLOCKED = "blocked"
    EXHAUSTED = "exhausted"
    COMPLETE = "complete"


class JobStatus(StrEnum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    PARSE_FAILED = "parse_failed"


class ReconIntentStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"


class CoverageState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETE = "complete"
    FAILED = "failed"
    BLOCKED = "blocked"
    INVALIDATED = "invalidated"


@dataclass(frozen=True)
class Mission:
    mission_id: str
    objective: Objective
    status: MissionStatus = MissionStatus.READY
    created_at: str = field(default_factory=utc_now)

    @classmethod
    def create(cls, objective: Objective) -> "Mission":
        return cls(mission_id=new_id("mission"), objective=objective)


@dataclass(frozen=True)
class ArenaPolicy:
    mission_id: str
    allowed_targets: tuple[str, ...]
    max_tool_runs: int = 50
    max_output_bytes: int = 10 * 1024 * 1024
    tool_timeout_seconds: int = 300

    def __post_init__(self) -> None:
        if not self.allowed_targets:
            raise ValueError("at least one allowed target is required")
        if self.max_tool_runs < 1:
            raise ValueError("max_tool_runs must be positive")
        if self.max_output_bytes < 1:
            raise ValueError("max_output_bytes must be positive")
        if self.tool_timeout_seconds < 1:
            raise ValueError("tool_timeout_seconds must be positive")


@dataclass(frozen=True)
class ArenaProfile:
    name: str
    allowed_targets: tuple[str, ...]
    max_tool_runs: int = 50
    max_output_bytes: int = 10 * 1024 * 1024
    tool_timeout_seconds: int = 300

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", self.name):
            raise ValueError("invalid Arena profile name")
        ArenaPolicy(
            mission_id="profile-validation",
            allowed_targets=self.allowed_targets,
            max_tool_runs=self.max_tool_runs,
            max_output_bytes=self.max_output_bytes,
            tool_timeout_seconds=self.tool_timeout_seconds,
        )

    def policy_for(self, mission_id: str) -> ArenaPolicy:
        return ArenaPolicy(
            mission_id=mission_id,
            allowed_targets=self.allowed_targets,
            max_tool_runs=self.max_tool_runs,
            max_output_bytes=self.max_output_bytes,
            tool_timeout_seconds=self.tool_timeout_seconds,
        )


@dataclass(frozen=True)
class Action:
    capability: str
    target: str
    parameters: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""

    @property
    def fingerprint(self) -> str:
        canonical = json.dumps(
            {
                "capability": self.capability,
                "target": self.target,
                "parameters": self.parameters,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class ReconIntent:
    intent_id: str
    mission_id: str
    asset_key: str
    facet: str
    action: Action
    expected_asset_types: tuple[str, ...]
    priority: int
    status: ReconIntentStatus = ReconIntentStatus.PENDING
    created_at: str = field(default_factory=utc_now)

    @classmethod
    def create(
        cls,
        *,
        mission_id: str,
        asset_key: str,
        facet: str,
        action: Action,
        expected_asset_types: tuple[str, ...],
        priority: int,
    ) -> "ReconIntent":
        if not asset_key or not facet:
            raise ValueError("recon intent requires an asset key and facet")
        if not 0 <= priority <= 100:
            raise ValueError("recon intent priority must be between 0 and 100")
        return cls(
            intent_id=new_id("intent"),
            mission_id=mission_id,
            asset_key=asset_key,
            facet=facet,
            action=action,
            expected_asset_types=expected_asset_types,
            priority=priority,
        )


@dataclass(frozen=True)
class Relation:
    source_key: str
    relation: str
    target_key: str


@dataclass(frozen=True)
class ObservationEvent:
    mission_id: str
    source_tool: str
    asset_type: str
    asset_key: str
    facts: dict[str, Any]
    evidence_id: str
    relations: tuple[Relation, ...] = ()
    event_id: str = field(default_factory=lambda: new_id("event"))
    observed_at: str = field(default_factory=utc_now)


@dataclass(frozen=True)
class ToolJob:
    job_id: str
    mission_id: str
    capability: str
    tool_name: str
    action_fingerprint: str
    target: str
    command: tuple[str, ...]
    status: JobStatus
    started_at: str
    finished_at: str | None = None
    return_code: int | None = None
    evidence_id: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class Artifact:
    evidence_id: str
    mission_id: str
    job_id: str
    directory: str
    stdout_sha256: str
    stderr_sha256: str
    manifest_sha256: str


@dataclass(frozen=True)
class StepResult:
    state: str
    action: Action | None = None
    intent_id: str | None = None
    job_id: str | None = None
    event_count: int = 0
    message: str = ""
