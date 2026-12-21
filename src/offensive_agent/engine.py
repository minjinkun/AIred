from __future__ import annotations

from datetime import UTC, datetime, timedelta
import subprocess

from offensive_agent.adapters.base import ToolExecutionContext
from offensive_agent.arena import ArenaStore
from offensive_agent.evidence import EvidenceStore
from offensive_agent.models import (
    Action,
    JobStatus,
    MissionStatus,
    ReconIntentStatus,
    StepResult,
    ToolJob,
    new_id,
    utc_now,
)
from offensive_agent.planner import Planner, ReconPlanner
from offensive_agent.registry import ToolRegistry
from offensive_agent.recon import ReconScheduler
from offensive_agent.runner import OutputLimitExceeded, SubprocessRunner
from offensive_agent.scope import BudgetExceeded, BudgetGuard, ScopeGuard, ScopeViolation
from offensive_agent.storage import SQLiteStore


class ReconEngine:
    def __init__(
        self,
        *,
        store: SQLiteStore,
        arena_store: ArenaStore,
        evidence_store: EvidenceStore,
        registry: ToolRegistry,
        planner: Planner | None = None,
        runner: SubprocessRunner | None = None,
        recon_scheduler: ReconScheduler | None = None,
        worker_id: str | None = None,
    ) -> None:
        self.store = store
        self.arena_store = arena_store
        self.evidence_store = evidence_store
        self.registry = registry
        self.planner = planner or ReconPlanner()
        self.runner = runner or SubprocessRunner()
        self.recon_scheduler = recon_scheduler
        self.worker_id = worker_id or new_id("worker")

    def step(self, mission_id: str) -> StepResult:
        self.store.get_mission(mission_id)
        policy = self.arena_store.get_policy(mission_id)
        self.store.requeue_expired_recon_intents(mission_id, now=utc_now())
        if self.recon_scheduler is not None:
            self.recon_scheduler.refresh(self.store, mission_id)
        action = self.planner.next_action(self.store, mission_id)
        if action is None:
            active = self.store.list_recon_intents(mission_id, status="running")
            if active:
                return StepResult(
                    state="waiting_for_workers",
                    message=f"{len(active)} recon intents are still leased",
                )
            unresolved = [
                item
                for item in self.store.list_coverage(mission_id)
                if item["state"] != "complete"
            ]
            if unresolved:
                self.store.set_mission_status(mission_id, MissionStatus.BLOCKED)
                return StepResult(
                    state="recon_incomplete",
                    message=(
                        f"{len(unresolved)} coverage facets remain incomplete; "
                        "inspect status --recon"
                    ),
                )
            self.store.set_mission_status(mission_id, MissionStatus.COMPLETE)
            return StepResult(state="complete", message="남은 정찰 frontier가 없다.")

        claimed_at = utc_now()
        lease_expires_at = (
            datetime.now(UTC)
            + timedelta(seconds=policy.tool_timeout_seconds + 30)
        ).isoformat()
        intent_id, intent_exists = self.store.claim_recon_intent(
            mission_id,
            action.fingerprint,
            worker_id=self.worker_id,
            now=claimed_at,
            lease_expires_at=lease_expires_at,
        )
        if intent_exists and intent_id is None:
            return StepResult(
                state="intent_unavailable",
                action=action,
                message="recon intent is already leased or finished",
            )

        adapter = self.registry.get(action.capability)
        try:
            BudgetGuard(self.store).validate(policy)
            if adapter.scope_required:
                ScopeGuard(policy.allowed_targets).validate_action(action)
        except ScopeViolation as error:
            self.store.record_attempt(
                mission_id,
                action,
                state="scope_rejected",
                reason=str(error),
                created_at=utc_now(),
            )
            self.store.finish_recon_intent(
                intent_id,
                worker_id=self.worker_id,
                status=ReconIntentStatus.BLOCKED,
                updated_at=utc_now(),
                error=str(error),
            )
            self.store.set_mission_status(mission_id, MissionStatus.READY)
            return StepResult(
                state="scope_rejected",
                action=action,
                intent_id=intent_id,
                message=str(error),
            )
        except BudgetExceeded as error:
            self.store.finish_recon_intent(
                intent_id,
                worker_id=self.worker_id,
                status=ReconIntentStatus.BLOCKED,
                updated_at=utc_now(),
                error=str(error),
            )
            self.store.set_mission_status(mission_id, MissionStatus.EXHAUSTED)
            return StepResult(
                state="budget_exhausted",
                action=action,
                intent_id=intent_id,
                message=str(error),
            )

        if not adapter.available():
            availability_error = (
                adapter.availability_reason()
                or f"{adapter.tool_name} is not available"
            )
            self.store.finish_recon_intent(
                intent_id,
                worker_id=self.worker_id,
                status=ReconIntentStatus.BLOCKED,
                updated_at=utc_now(),
                error=availability_error,
            )
            self.store.set_mission_status(mission_id, MissionStatus.BLOCKED)
            return StepResult(
                state="tool_unavailable",
                action=action,
                intent_id=intent_id,
                message=availability_error,
            )

        job_id = new_id("job")
        command = tuple(
            adapter.build_execution_command(
                action,
                ToolExecutionContext(mission_id=mission_id, job_id=job_id),
            )
        )
        tool_provenance = adapter.provenance()
        started_at = utc_now()
        job = ToolJob(
            job_id=job_id,
            mission_id=mission_id,
            capability=action.capability,
            tool_name=adapter.tool_name,
            action_fingerprint=action.fingerprint,
            target=action.target,
            command=command,
            status=JobStatus.RUNNING,
            started_at=started_at,
        )
        self.store.record_job(job)
        self.store.set_mission_status(mission_id, MissionStatus.RUNNING)

        try:
            result = self.runner.run(
                command,
                timeout_seconds=policy.tool_timeout_seconds,
                max_output_bytes=policy.max_output_bytes,
            )
            stdout, stderr, return_code = result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired as error:
            stdout = error.stdout or b""
            stderr = error.stderr or b""
            return_code = -1
            return self._finish_failed(
                mission_id=mission_id,
                job=job,
                action=action,
                command=command,
                started_at=started_at,
                stdout=stdout,
                stderr=stderr,
                return_code=return_code,
                error=f"tool timeout after {policy.tool_timeout_seconds}s",
                tool_provenance=tool_provenance,
                intent_id=intent_id,
            )
        except OutputLimitExceeded as error:
            return self._finish_failed(
                mission_id=mission_id,
                job=job,
                action=action,
                command=command,
                started_at=started_at,
                stdout=error.stdout,
                stderr=error.stderr,
                return_code=error.return_code,
                error=str(error),
                tool_provenance=tool_provenance,
                truncated=True,
                intent_id=intent_id,
            )

        finished_at = utc_now()
        artifact = self.evidence_store.save(
            mission_id=mission_id,
            job_id=job_id,
            command=command,
            return_code=return_code,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            finished_at=finished_at,
            tool_provenance=tool_provenance,
        )
        self.store.record_artifact(artifact)

        if return_code != 0:
            self.store.finish_job(
                job_id,
                status=JobStatus.FAILED,
                finished_at=finished_at,
                return_code=return_code,
                evidence_id=artifact.evidence_id,
                error=f"tool exited with code {return_code}",
            )
            self.store.finish_recon_intent(
                intent_id,
                worker_id=self.worker_id,
                status=ReconIntentStatus.FAILED,
                updated_at=finished_at,
                evidence_id=artifact.evidence_id,
                error=f"tool exited with code {return_code}",
            )
            self.store.set_mission_status(mission_id, MissionStatus.BLOCKED)
            return StepResult(
                state="failed",
                action=action,
                intent_id=intent_id,
                job_id=job_id,
                message=f"tool exited with code {return_code}",
            )

        try:
            events = adapter.parse(
                mission_id=mission_id,
                evidence_id=artifact.evidence_id,
                stdout=stdout,
                stderr=stderr,
            )
            event_count = self.store.record_events(events)
        except Exception as error:
            self.store.finish_job(
                job_id,
                status=JobStatus.PARSE_FAILED,
                finished_at=finished_at,
                return_code=return_code,
                evidence_id=artifact.evidence_id,
                error=f"{type(error).__name__}: {error}",
            )
            self.store.finish_recon_intent(
                intent_id,
                worker_id=self.worker_id,
                status=ReconIntentStatus.FAILED,
                updated_at=finished_at,
                evidence_id=artifact.evidence_id,
                error=f"{type(error).__name__}: {error}",
            )
            self.store.set_mission_status(mission_id, MissionStatus.BLOCKED)
            return StepResult(
                state="parse_failed",
                action=action,
                intent_id=intent_id,
                job_id=job_id,
                message=f"{type(error).__name__}: {error}",
            )

        self.store.finish_job(
            job_id,
            status=JobStatus.SUCCEEDED,
            finished_at=finished_at,
            return_code=return_code,
            evidence_id=artifact.evidence_id,
        )
        self.store.finish_recon_intent(
            intent_id,
            worker_id=self.worker_id,
            status=ReconIntentStatus.COMPLETED,
            updated_at=finished_at,
            evidence_id=artifact.evidence_id,
        )
        self.store.set_mission_status(mission_id, MissionStatus.READY)
        return StepResult(
            state="succeeded",
            action=action,
            intent_id=intent_id,
            job_id=job_id,
            event_count=event_count,
            message=f"{event_count} observation events recorded",
        )

    def _finish_failed(
        self,
        *,
        mission_id: str,
        job: ToolJob,
        action: Action,
        command: tuple[str, ...],
        started_at: str,
        stdout: bytes,
        stderr: bytes,
        return_code: int,
        error: str,
        tool_provenance: dict[str, str | None] | None = None,
        truncated: bool = False,
        intent_id: str | None = None,
    ) -> StepResult:
        finished_at = utc_now()
        artifact = self.evidence_store.save(
            mission_id=mission_id,
            job_id=job.job_id,
            command=command,
            return_code=return_code,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            finished_at=finished_at,
            tool_provenance=tool_provenance,
            execution_error=error,
            truncated=truncated,
        )
        self.store.record_artifact(artifact)
        self.store.finish_job(
            job.job_id,
            status=JobStatus.FAILED,
            finished_at=finished_at,
            return_code=return_code,
            evidence_id=artifact.evidence_id,
            error=error,
        )
        self.store.finish_recon_intent(
            intent_id,
            worker_id=self.worker_id,
            status=ReconIntentStatus.FAILED,
            updated_at=finished_at,
            evidence_id=artifact.evidence_id,
            error=error,
        )
        self.store.set_mission_status(mission_id, MissionStatus.BLOCKED)
        return StepResult(
            state="failed",
            action=action,
            intent_id=intent_id,
            job_id=job.job_id,
            message=error,
        )
