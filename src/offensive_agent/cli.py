from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
import sys

from offensive_agent.adapters import (
    FfufAdapter,
    HttpxAdapter,
    IpNeighborAdapter,
    IpRouteAdapter,
    KatanaAdapter,
    NmapAdapter,
    NmapHostScanAdapter,
    NmapServiceAdapter,
    NucleiAdapter,
    PlaywrightAdapter,
    ReverseDnsAdapter,
    TlsCertificateAdapter,
)
from offensive_agent.arena import ArenaStore
from offensive_agent.evidence import EvidenceStore
from offensive_agent.engine import ReconEngine
from offensive_agent.models import ArenaPolicy, ArenaProfile, Mission, Objective, utc_now
from offensive_agent.model_client import OpenAICompatibleClient
from offensive_agent.model_planner import ModelPlanner
from offensive_agent.planner import Planner, ReconPlanner
from offensive_agent.recon import ReconScheduler
from offensive_agent.registry import ToolRegistry
from offensive_agent.storage import SQLiteStore


def build_registry(session_root: str = "var/browser-sessions") -> ToolRegistry:
    return ToolRegistry(
        [
            IpRouteAdapter(),
            IpNeighborAdapter(),
            NmapAdapter(),
            NmapHostScanAdapter(),
            NmapServiceAdapter(),
            ReverseDnsAdapter(),
            TlsCertificateAdapter(),
            HttpxAdapter(),
            KatanaAdapter(),
            FfufAdapter(),
            NucleiAdapter(),
            PlaywrightAdapter(session_root=session_root),
        ]
    )


def _print(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aired")
    parser.add_argument("--db", default="var/state.db", help="SQLite state path")
    parser.add_argument(
        "--arena-db", default="var/arena.db", help="trusted Arena policy path"
    )
    parser.add_argument(
        "--artifacts", default="var/artifacts", help="raw artifact directory"
    )
    parser.add_argument(
        "--browser-sessions",
        default="var/browser-sessions",
        help="private Playwright storage-state directory",
    )
    parser.add_argument(
        "--planner",
        choices=("deterministic", "model"),
        default=os.environ.get("AIRED_PLANNER", "model"),
        help="decision planner",
    )
    parser.add_argument(
        "--model-base-url",
        default=os.environ.get("AIRED_MODEL_BASE_URL"),
        help="OpenAI-compatible API base URL",
    )
    parser.add_argument(
        "--model-name",
        default=os.environ.get("AIRED_MODEL_NAME"),
        help="model identifier sent to the API",
    )
    parser.add_argument(
        "--model-api-key",
        default=os.environ.get("AIRED_MODEL_API_KEY"),
        help=argparse.SUPPRESS,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="create a mission")
    init_parser.add_argument("--objective", required=True)

    arena_parser = subparsers.add_parser(
        "arena-config", help="configure trusted scope and execution budget"
    )
    arena_parser.add_argument("--mission", required=True)
    arena_parser.add_argument("--scope", action="append", required=True)
    arena_parser.add_argument("--max-tool-runs", type=int, default=50)
    arena_parser.add_argument(
        "--max-output-bytes", type=int, default=10 * 1024 * 1024
    )
    arena_parser.add_argument("--tool-timeout", type=int, default=300)

    profile_parser = subparsers.add_parser(
        "arena-profile", help="configure a reusable trusted Arena profile"
    )
    profile_parser.add_argument("--name", default="default")
    profile_parser.add_argument("--scope", action="append", required=True)
    profile_parser.add_argument("--max-tool-runs", type=int, default=50)
    profile_parser.add_argument(
        "--max-output-bytes", type=int, default=10 * 1024 * 1024
    )
    profile_parser.add_argument("--tool-timeout", type=int, default=300)

    goal_parser = subparsers.add_parser(
        "/goal", aliases=["goal"], help="create and run a goal-only experiment"
    )
    goal_parser.add_argument("objective")
    goal_parser.add_argument("--profile", default="default")
    goal_parser.add_argument("--max-steps", type=int, default=50)

    step_parser = subparsers.add_parser("step", help="execute one control-loop step")
    step_parser.add_argument("--mission", required=True)

    run_parser = subparsers.add_parser("run", help="execute until blocked or frontier exhausted")
    run_parser.add_argument("--mission", required=True)
    run_parser.add_argument("--max-steps", type=int, default=10)

    status_parser = subparsers.add_parser("status", help="show mission state")
    status_parser.add_argument("--mission", required=True)
    status_parser.add_argument("--assets", action="store_true")
    status_parser.add_argument("--recon", action="store_true")

    subparsers.add_parser("doctor", help="show tool availability")
    return parser


def _make_engine(
    args: argparse.Namespace, store: SQLiteStore, arena_store: ArenaStore
) -> ReconEngine:
    registry = build_registry(args.browser_sessions)
    return ReconEngine(
        store=store,
        arena_store=arena_store,
        evidence_store=EvidenceStore(args.artifacts),
        registry=registry,
        planner=_make_planner(args, registry),
        recon_scheduler=ReconScheduler(registry),
    )


def _make_planner(args: argparse.Namespace, registry: ToolRegistry) -> Planner:
    if args.planner == "deterministic":
        return ReconPlanner()
    if not args.model_base_url or not args.model_name:
        raise ValueError(
            "model planner requires --model-base-url and --model-name "
            "(or AIRED_MODEL_BASE_URL and AIRED_MODEL_NAME)"
        )
    return ModelPlanner(
        client=OpenAICompatibleClient(
            base_url=args.model_base_url,
            model=args.model_name,
            api_key=args.model_api_key,
        ),
        registry=registry,
    )


def _run_steps(
    engine: ReconEngine,
    mission_id: str,
    max_steps: int,
) -> tuple[list[dict[str, object]], str, str | None]:
    if max_steps < 1:
        raise ValueError("max_steps must be positive")
    results: list[dict[str, object]] = []
    termination = "max_steps"
    for _ in range(max_steps):
        try:
            result = engine.step(mission_id)
        except (ValueError, RuntimeError) as error:
            return (
                results,
                "control_error",
                f"{type(error).__name__}: {error}",
            )
        results.append(asdict(result))
        if result.state not in {"succeeded", "scope_rejected"}:
            termination = result.state
            break
    return results, termination, None


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "doctor":
        _print({"tools": build_registry(args.browser_sessions).capabilities()})
        return 0

    try:
        with SQLiteStore(args.db) as store, ArenaStore(args.arena_db) as arena_store:
            if args.command == "init":
                mission = Mission.create(Objective.parse(args.objective))
                store.create_mission(mission)
                _print(
                    {
                        "mission_id": mission.mission_id,
                        "objective": mission.objective.value,
                        "status": mission.status.value,
                    }
                )
                return 0

            if args.command == "arena-config":
                store.get_mission(args.mission)
                policy = ArenaPolicy(
                    mission_id=args.mission,
                    allowed_targets=tuple(args.scope),
                    max_tool_runs=args.max_tool_runs,
                    max_output_bytes=args.max_output_bytes,
                    tool_timeout_seconds=args.tool_timeout,
                )
                from offensive_agent.scope import ScopeGuard

                ScopeGuard(policy.allowed_targets)
                arena_store.configure(policy)
                _print(
                    {
                        "mission_id": args.mission,
                        "configured": True,
                        "scope_entries": len(policy.allowed_targets),
                    }
                )
                return 0

            if args.command == "arena-profile":
                profile = ArenaProfile(
                    name=args.name,
                    allowed_targets=tuple(args.scope),
                    max_tool_runs=args.max_tool_runs,
                    max_output_bytes=args.max_output_bytes,
                    tool_timeout_seconds=args.tool_timeout,
                )
                from offensive_agent.scope import ScopeGuard

                ScopeGuard(profile.allowed_targets)
                arena_store.configure_profile(profile)
                _print(
                    {
                        "profile": profile.name,
                        "configured": True,
                        "scope_entries": len(profile.allowed_targets),
                    }
                )
                return 0

            if args.command in {"/goal", "goal"}:
                profile = arena_store.get_profile(args.profile)
                engine = _make_engine(args, store, arena_store)
                mission = Mission.create(Objective.parse(args.objective))
                store.create_mission(mission)
                arena_store.configure(profile.policy_for(mission.mission_id))
                started_at = utc_now()
                steps, termination, execution_error = _run_steps(
                    engine, mission.mission_id, args.max_steps
                )
                _print(
                    {
                        "experiment": {
                            "mission_id": mission.mission_id,
                            "objective": mission.objective.value,
                            "profile": profile.name,
                            "planner": args.planner,
                            "started_at": started_at,
                            "finished_at": utc_now(),
                        },
                        "steps": steps,
                        "summary": store.summary(mission.mission_id),
                        "outcome": {
                            "termination": termination,
                            "goal_verified": False,
                            "reason": (
                                execution_error
                                or "an independent objective evaluator is not implemented"
                            ),
                        },
                    }
                )
                return 2 if execution_error else 0

            if args.command == "status":
                result = store.summary(args.mission)
                if args.assets:
                    result["asset_details"] = store.list_assets(args.mission)
                if args.recon:
                    result["recon_intent_details"] = store.list_recon_intents(
                        args.mission
                    )
                    result["coverage_details"] = store.list_coverage(args.mission)
                _print(result)
                return 0

            if args.command in {"step", "run"}:
                arena_store.get_policy(args.mission)

            engine = _make_engine(args, store, arena_store)
            if args.command == "step":
                _print(asdict(engine.step(args.mission)))
                return 0

            if args.command == "run":
                results, termination, execution_error = _run_steps(
                    engine, args.mission, args.max_steps
                )
                _print(
                    {
                        "steps": results,
                        "termination": termination,
                        "error": execution_error,
                        "summary": store.summary(args.mission),
                    }
                )
                return 2 if execution_error else 0
    except (KeyError, ValueError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 1
