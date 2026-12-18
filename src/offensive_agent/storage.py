from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable

from offensive_agent.models import (
    Action,
    Artifact,
    JobStatus,
    Mission,
    MissionStatus,
    Objective,
    ObservationEvent,
    Relation,
    ToolJob,
)


SCHEMA = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS missions (
    mission_id TEXT PRIMARY KEY,
    objective TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_jobs (
    job_id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(mission_id) ON DELETE CASCADE,
    capability TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    action_fingerprint TEXT NOT NULL,
    target TEXT NOT NULL,
    command_json TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    return_code INTEGER,
    evidence_id TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_mission ON tool_jobs(mission_id);
CREATE INDEX IF NOT EXISTS idx_jobs_fingerprint ON tool_jobs(mission_id, action_fingerprint);

CREATE TABLE IF NOT EXISTS action_attempts (
    attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL REFERENCES missions(mission_id) ON DELETE CASCADE,
    action_fingerprint TEXT NOT NULL,
    capability TEXT NOT NULL,
    target TEXT NOT NULL,
    state TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_fingerprint
    ON action_attempts(mission_id, action_fingerprint);

CREATE TABLE IF NOT EXISTS artifacts (
    evidence_id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(mission_id) ON DELETE CASCADE,
    job_id TEXT NOT NULL REFERENCES tool_jobs(job_id) ON DELETE CASCADE,
    directory TEXT NOT NULL,
    stdout_sha256 TEXT NOT NULL,
    stderr_sha256 TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    event_id TEXT PRIMARY KEY,
    mission_id TEXT NOT NULL REFERENCES missions(mission_id) ON DELETE CASCADE,
    source_tool TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    asset_key TEXT NOT NULL,
    facts_json TEXT NOT NULL,
    evidence_id TEXT NOT NULL REFERENCES artifacts(evidence_id),
    relations_json TEXT NOT NULL,
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_observations_mission ON observations(mission_id);

CREATE TABLE IF NOT EXISTS assets (
    mission_id TEXT NOT NULL REFERENCES missions(mission_id) ON DELETE CASCADE,
    asset_key TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    facts_json TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    first_observed_at TEXT NOT NULL,
    last_observed_at TEXT NOT NULL,
    PRIMARY KEY (mission_id, asset_key)
);
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(mission_id, asset_type);

CREATE TABLE IF NOT EXISTS relations (
    mission_id TEXT NOT NULL REFERENCES missions(mission_id) ON DELETE CASCADE,
    source_key TEXT NOT NULL,
    relation TEXT NOT NULL,
    target_key TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    PRIMARY KEY (mission_id, source_key, relation, target_key)
);
"""


class SQLiteStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.path)
        self._connection.row_factory = sqlite3.Row
        self._connection.executescript(SCHEMA)

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "SQLiteStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def create_mission(self, mission: Mission) -> None:
        with self._connection:
            self._connection.execute(
                "INSERT INTO missions VALUES (?, ?, ?, ?)",
                (mission.mission_id, mission.objective.value, mission.status.value, mission.created_at),
            )

    def get_mission(self, mission_id: str) -> Mission:
        row = self._connection.execute(
            "SELECT * FROM missions WHERE mission_id = ?", (mission_id,)
        ).fetchone()
        if row is None:
            raise KeyError(f"unknown mission: {mission_id}")
        return Mission(
            mission_id=row["mission_id"],
            objective=Objective(row["objective"]),
            status=MissionStatus(row["status"]),
            created_at=row["created_at"],
        )

    def set_mission_status(self, mission_id: str, status: MissionStatus) -> None:
        with self._connection:
            self._connection.execute(
                "UPDATE missions SET status = ? WHERE mission_id = ?",
                (status.value, mission_id),
            )

    def record_job(self, job: ToolJob) -> None:
        with self._connection:
            self._connection.execute(
                """INSERT INTO tool_jobs (
                       job_id, mission_id, capability, tool_name,
                       action_fingerprint, target, command_json, status,
                       started_at, finished_at, return_code, evidence_id, error
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    job.job_id,
                    job.mission_id,
                    job.capability,
                    job.tool_name,
                    job.action_fingerprint,
                    job.target,
                    json.dumps(job.command),
                    job.status.value,
                    job.started_at,
                    job.finished_at,
                    job.return_code,
                    job.evidence_id,
                    job.error,
                ),
            )

    def finish_job(
        self,
        job_id: str,
        *,
        status: JobStatus,
        finished_at: str,
        return_code: int | None,
        evidence_id: str | None,
        error: str | None = None,
    ) -> None:
        with self._connection:
            self._connection.execute(
                """UPDATE tool_jobs
                   SET status = ?, finished_at = ?, return_code = ?, evidence_id = ?, error = ?
                   WHERE job_id = ?""",
                (status.value, finished_at, return_code, evidence_id, error, job_id),
            )

    def count_jobs(self, mission_id: str) -> int:
        row = self._connection.execute(
            "SELECT COUNT(*) AS count FROM tool_jobs WHERE mission_id = ?", (mission_id,)
        ).fetchone()
        return int(row["count"])

    def has_action(self, mission_id: str, fingerprint: str) -> bool:
        row = self._connection.execute(
            """SELECT 1 FROM (
                   SELECT action_fingerprint FROM tool_jobs WHERE mission_id = ?
                   UNION ALL
                   SELECT action_fingerprint FROM action_attempts WHERE mission_id = ?
               ) WHERE action_fingerprint = ? LIMIT 1""",
            (mission_id, mission_id, fingerprint),
        ).fetchone()
        return row is not None

    def record_attempt(
        self,
        mission_id: str,
        action: Action,
        *,
        state: str,
        reason: str,
        created_at: str,
    ) -> None:
        with self._connection:
            self._connection.execute(
                """INSERT INTO action_attempts (
                       mission_id, action_fingerprint, capability, target,
                       state, reason, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    mission_id,
                    action.fingerprint,
                    action.capability,
                    action.target,
                    state,
                    reason,
                    created_at,
                ),
            )

    def count_attempts(self, mission_id: str) -> int:
        row = self._connection.execute(
            "SELECT COUNT(*) AS count FROM action_attempts WHERE mission_id = ?",
            (mission_id,),
        ).fetchone()
        return int(row["count"])

    def list_attempts(self, mission_id: str) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            """SELECT capability, target, state, reason, created_at
               FROM action_attempts
               WHERE mission_id = ?
               ORDER BY attempt_id""",
            (mission_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def record_artifact(self, artifact: Artifact) -> None:
        with self._connection:
            self._connection.execute(
                "INSERT INTO artifacts VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    artifact.evidence_id,
                    artifact.mission_id,
                    artifact.job_id,
                    artifact.directory,
                    artifact.stdout_sha256,
                    artifact.stderr_sha256,
                    artifact.manifest_sha256,
                ),
            )

    def record_events(self, events: Iterable[ObservationEvent]) -> int:
        event_list = list(events)
        with self._connection:
            for event in event_list:
                self._insert_event(event)
                self._project_asset(event)
                for relation in event.relations:
                    self._project_relation(event, relation)
        return len(event_list)

    def _insert_event(self, event: ObservationEvent) -> None:
        self._connection.execute(
            """INSERT INTO observations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event.event_id,
                event.mission_id,
                event.source_tool,
                event.asset_type,
                event.asset_key,
                json.dumps(event.facts, ensure_ascii=False, sort_keys=True),
                event.evidence_id,
                json.dumps([asdict(item) for item in event.relations], sort_keys=True),
                event.observed_at,
            ),
        )

    def _project_asset(self, event: ObservationEvent) -> None:
        existing = self._connection.execute(
            "SELECT * FROM assets WHERE mission_id = ? AND asset_key = ?",
            (event.mission_id, event.asset_key),
        ).fetchone()
        if existing is None:
            self._connection.execute(
                "INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    event.mission_id,
                    event.asset_key,
                    event.asset_type,
                    json.dumps(event.facts, ensure_ascii=False, sort_keys=True),
                    json.dumps([event.evidence_id]),
                    event.observed_at,
                    event.observed_at,
                ),
            )
            return

        if existing["asset_type"] != event.asset_type:
            raise ValueError(
                f"asset type conflict for {event.asset_key}: "
                f"{existing['asset_type']} != {event.asset_type}"
            )
        facts = json.loads(existing["facts_json"])
        facts.update(event.facts)
        evidence_ids = json.loads(existing["evidence_ids_json"])
        if event.evidence_id not in evidence_ids:
            evidence_ids.append(event.evidence_id)
        self._connection.execute(
            """UPDATE assets SET facts_json = ?, evidence_ids_json = ?, last_observed_at = ?
               WHERE mission_id = ? AND asset_key = ?""",
            (
                json.dumps(facts, ensure_ascii=False, sort_keys=True),
                json.dumps(evidence_ids),
                event.observed_at,
                event.mission_id,
                event.asset_key,
            ),
        )

    def _project_relation(self, event: ObservationEvent, relation: Relation) -> None:
        existing = self._connection.execute(
            """SELECT evidence_ids_json FROM relations
               WHERE mission_id = ? AND source_key = ? AND relation = ? AND target_key = ?""",
            (event.mission_id, relation.source_key, relation.relation, relation.target_key),
        ).fetchone()
        if existing is None:
            self._connection.execute(
                "INSERT INTO relations VALUES (?, ?, ?, ?, ?)",
                (
                    event.mission_id,
                    relation.source_key,
                    relation.relation,
                    relation.target_key,
                    json.dumps([event.evidence_id]),
                ),
            )
            return
        evidence_ids = json.loads(existing["evidence_ids_json"])
        if event.evidence_id not in evidence_ids:
            evidence_ids.append(event.evidence_id)
        self._connection.execute(
            """UPDATE relations SET evidence_ids_json = ?
               WHERE mission_id = ? AND source_key = ? AND relation = ? AND target_key = ?""",
            (
                json.dumps(evidence_ids),
                event.mission_id,
                relation.source_key,
                relation.relation,
                relation.target_key,
            ),
        )

    def list_assets(self, mission_id: str, asset_type: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM assets WHERE mission_id = ?"
        parameters: tuple[Any, ...] = (mission_id,)
        if asset_type is not None:
            query += " AND asset_type = ?"
            parameters += (asset_type,)
        query += " ORDER BY asset_type, asset_key"
        rows = self._connection.execute(query, parameters).fetchall()
        return [
            {
                "asset_key": row["asset_key"],
                "asset_type": row["asset_type"],
                "facts": json.loads(row["facts_json"]),
                "evidence_ids": json.loads(row["evidence_ids_json"]),
                "first_observed_at": row["first_observed_at"],
                "last_observed_at": row["last_observed_at"],
            }
            for row in rows
        ]

    def list_jobs(self, mission_id: str) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            "SELECT * FROM tool_jobs WHERE mission_id = ? ORDER BY started_at", (mission_id,)
        ).fetchall()
        return [dict(row) for row in rows]

    def summary(self, mission_id: str) -> dict[str, Any]:
        mission = self.get_mission(mission_id)
        assets = self.list_assets(mission_id)
        counts: dict[str, int] = {}
        for asset in assets:
            counts[asset["asset_type"]] = counts.get(asset["asset_type"], 0) + 1
        return {
            "mission_id": mission_id,
            "objective": mission.objective.value,
            "status": mission.status.value,
            "jobs": self.count_jobs(mission_id),
            "rejected_actions": self.count_attempts(mission_id),
            "assets": counts,
        }
