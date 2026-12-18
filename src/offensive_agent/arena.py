from __future__ import annotations

import json
from pathlib import Path
import sqlite3

from offensive_agent.models import ArenaPolicy, ArenaProfile


ARENA_SCHEMA = """
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS policies (
    mission_id TEXT PRIMARY KEY,
    allowed_targets_json TEXT NOT NULL,
    max_tool_runs INTEGER NOT NULL,
    max_output_bytes INTEGER NOT NULL,
    tool_timeout_seconds INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    name TEXT PRIMARY KEY,
    allowed_targets_json TEXT NOT NULL,
    max_tool_runs INTEGER NOT NULL,
    max_output_bytes INTEGER NOT NULL,
    tool_timeout_seconds INTEGER NOT NULL
);
"""


class ArenaStore:
    """Trusted control-plane state that is never exposed to a planner."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.path)
        self._connection.row_factory = sqlite3.Row
        self._connection.executescript(ARENA_SCHEMA)

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "ArenaStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def configure(self, policy: ArenaPolicy) -> None:
        with self._connection:
            self._connection.execute(
                """INSERT INTO policies (
                       mission_id, allowed_targets_json, max_tool_runs,
                       max_output_bytes, tool_timeout_seconds
                   ) VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(mission_id) DO UPDATE SET
                       allowed_targets_json = excluded.allowed_targets_json,
                       max_tool_runs = excluded.max_tool_runs,
                       max_output_bytes = excluded.max_output_bytes,
                       tool_timeout_seconds = excluded.tool_timeout_seconds""",
                (
                    policy.mission_id,
                    json.dumps(policy.allowed_targets),
                    policy.max_tool_runs,
                    policy.max_output_bytes,
                    policy.tool_timeout_seconds,
                ),
            )

    def configure_profile(self, profile: ArenaProfile) -> None:
        with self._connection:
            self._connection.execute(
                """INSERT INTO profiles (
                       name, allowed_targets_json, max_tool_runs,
                       max_output_bytes, tool_timeout_seconds
                   ) VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(name) DO UPDATE SET
                       allowed_targets_json = excluded.allowed_targets_json,
                       max_tool_runs = excluded.max_tool_runs,
                       max_output_bytes = excluded.max_output_bytes,
                       tool_timeout_seconds = excluded.tool_timeout_seconds""",
                (
                    profile.name,
                    json.dumps(profile.allowed_targets),
                    profile.max_tool_runs,
                    profile.max_output_bytes,
                    profile.tool_timeout_seconds,
                ),
            )

    def get_profile(self, name: str) -> ArenaProfile:
        row = self._connection.execute(
            "SELECT * FROM profiles WHERE name = ?", (name,)
        ).fetchone()
        if row is None:
            raise KeyError(f"Arena profile not found: {name}")
        return ArenaProfile(
            name=row["name"],
            allowed_targets=tuple(json.loads(row["allowed_targets_json"])),
            max_tool_runs=row["max_tool_runs"],
            max_output_bytes=row["max_output_bytes"],
            tool_timeout_seconds=row["tool_timeout_seconds"],
        )

    def assign_profile(self, mission_id: str, profile_name: str) -> ArenaPolicy:
        policy = self.get_profile(profile_name).policy_for(mission_id)
        self.configure(policy)
        return policy

    def get_policy(self, mission_id: str) -> ArenaPolicy:
        row = self._connection.execute(
            "SELECT * FROM policies WHERE mission_id = ?", (mission_id,)
        ).fetchone()
        if row is None:
            raise KeyError(f"arena policy not found for mission: {mission_id}")
        return ArenaPolicy(
            mission_id=mission_id,
            allowed_targets=tuple(json.loads(row["allowed_targets_json"])),
            max_tool_runs=row["max_tool_runs"],
            max_output_bytes=row["max_output_bytes"],
            tool_timeout_seconds=row["tool_timeout_seconds"],
        )
