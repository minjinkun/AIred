from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import sys

from offensive_agent.adapters import HttpxAdapter, NmapAdapter
from offensive_agent.evidence import EvidenceStore
from offensive_agent.engine import ReconEngine
from offensive_agent.models import ArenaPolicy, Mission, Objective
from offensive_agent.registry import ToolRegistry
from offensive_agent.storage import SQLiteStore


def build_registry() -> ToolRegistry:
    return ToolRegistry([NmapAdapter(), HttpxAdapter()])


def _print(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aired")
    parser.add_argument("--db", default="var/state.db", help="SQLite state path")
    parser.add_argument(
        "--artifacts", default="var/artifacts", help="raw artifact directory"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create a mission")
    init_parser.add_argument("--objective", required=True)
    init_parser.add_argument("--seed", action="append", required=True)
    init_parser.add_argument("--scope", action="append", required=True)
    init_parser.add_argument("--max-tool-runs", type=int, default=50)
    init_parser.add_argument("--max-output-bytes", type=int, default=10 * 1024 * 1024)
    init_parser.add_argument("--tool-timeout", type=int, default=300)

    step_parser = subparsers.add_parser("step", help="execute one control-loop step")
    step_parser.add_argument("--mission", required=True)

    run_parser = subparsers.add_parser("run", help="execute until blocked or frontier exhausted")
    run_parser.add_argument("--mission", required=True)
    run_parser.add_argument("--max-steps", type=int, default=10)

    status_parser = subparsers.add_parser("status", help="show mission state")
    status_parser.add_argument("--mission", required=True)
    status_parser.add_argument("--assets", action="store_true")

    subparsers.add_parser("doctor", help="show tool availability")
    return parser


def _make_engine(args: argparse.Namespace, store: SQLiteStore) -> ReconEngine:
    return ReconEngine(
        store=store,
        evidence_store=EvidenceStore(args.artifacts),
        registry=build_registry(),
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "doctor":
        _print({"tools": build_registry().capabilities()})
        return 0

    try:
        with SQLiteStore(args.db) as store:
            if args.command == "init":
                mission = Mission.create(Objective.parse(args.objective))
                policy = ArenaPolicy(
                    mission_id=mission.mission_id,
                    seed_targets=tuple(args.seed),
                    allowed_targets=tuple(args.scope),
                    max_tool_runs=args.max_tool_runs,
                    max_output_bytes=args.max_output_bytes,
                    tool_timeout_seconds=args.tool_timeout,
                )
                for seed in policy.seed_targets:
                    from offensive_agent.scope import ScopeGuard

                    ScopeGuard(policy.allowed_targets).validate(seed)
                store.create_mission(mission, policy)
                _print(
                    {
                        "mission_id": mission.mission_id,
                        "objective": mission.objective.value,
                        "status": mission.status.value,
                    }
                )
                return 0

            engine = _make_engine(args, store)
            if args.command == "step":
                _print(asdict(engine.step(args.mission)))
                return 0

            if args.command == "run":
                results = []
                for _ in range(args.max_steps):
                    result = engine.step(args.mission)
                    results.append(asdict(result))
                    if result.state != "succeeded":
                        break
                _print({"steps": results, "summary": store.summary(args.mission)})
                return 0

            if args.command == "status":
                result = store.summary(args.mission)
                if args.assets:
                    result["asset_details"] = store.list_assets(args.mission)
                _print(result)
                return 0
    except (KeyError, ValueError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 1
