"""
pipeline_monitor.py
-------------------
Monitors CI/CD pipeline health and security gate compliance.
Tracks deployment frequency, change failure rate, and pipeline stage status.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional, Dict


class PipelineStatus(Enum):
    PASSING = "passing"
    FAILING = "failing"
    BLOCKED = "blocked"       # security gate blocked
    RUNNING = "running"
    UNKNOWN = "unknown"


class GateStatus(Enum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    PENDING = "pending"


@dataclass
class PipelineStage:
    name: str
    status: GateStatus = GateStatus.PENDING
    duration_seconds: float = 0.0
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    failure_reason: Optional[str] = None

    @property
    def is_security_gate(self) -> bool:
        security_keywords = {"scan", "security", "sast", "dast", "compliance", "policy", "secret"}
        return any(kw in self.name.lower() for kw in security_keywords)

    def mark_passed(self) -> None:
        self.status = GateStatus.PASSED
        self.completed_at = datetime.now(timezone.utc)

    def mark_failed(self, reason: str) -> None:
        self.status = GateStatus.FAILED
        self.failure_reason = reason
        self.completed_at = datetime.now(timezone.utc)


@dataclass
class PipelineRun:
    pipeline_id: str
    branch: str
    commit_sha: str
    triggered_at: datetime
    stages: List[PipelineStage] = field(default_factory=list)
    status: PipelineStatus = PipelineStatus.RUNNING
    environment: str = "unknown"

    @property
    def duration_seconds(self) -> float:
        if not self.stages:
            return 0.0
        return sum(s.duration_seconds for s in self.stages)

    @property
    def security_gate_failures(self) -> List[PipelineStage]:
        return [s for s in self.stages if s.is_security_gate and s.status == GateStatus.FAILED]

    @property
    def all_gates_passed(self) -> bool:
        security_stages = [s for s in self.stages if s.is_security_gate]
        return all(s.status == GateStatus.PASSED for s in security_stages)

    def add_stage(self, stage: PipelineStage) -> None:
        self.stages.append(stage)

    def finalize(self) -> None:
        failed = [s for s in self.stages if s.status == GateStatus.FAILED]
        security_blocked = [s for s in failed if s.is_security_gate]
        if security_blocked:
            self.status = PipelineStatus.BLOCKED
        elif failed:
            self.status = PipelineStatus.FAILING
        else:
            self.status = PipelineStatus.PASSING


class PipelineMonitor:
    """
    Monitors pipeline runs and tracks reliability metrics.
    Calculates deployment frequency, change failure rate, and security compliance.
    """

    def __init__(self, window_hours: int = 24) -> None:
        self.window_hours = window_hours
        self._runs: List[PipelineRun] = []

    def record_run(self, run: PipelineRun) -> None:
        """Record a completed pipeline run."""
        self._runs.append(run)

    def get_runs_in_window(self) -> List[PipelineRun]:
        """Return runs within the configured time window."""
        cutoff = time.time() - (self.window_hours * 3600)
        return [
            r for r in self._runs
            if r.triggered_at.timestamp() >= cutoff
        ]

    def deployment_frequency(self) -> float:
        """Deployments per hour in the current window."""
        runs = self.get_runs_in_window()
        successful = [r for r in runs if r.status == PipelineStatus.PASSING]
        if self.window_hours == 0:
            return 0.0
        return len(successful) / self.window_hours

    def change_failure_rate(self) -> float:
        """Fraction of pipeline runs that failed (excluding security blocks)."""
        runs = self.get_runs_in_window()
        if not runs:
            return 0.0
        failed = [r for r in runs if r.status == PipelineStatus.FAILING]
        return len(failed) / len(runs)

    def security_block_rate(self) -> float:
        """Fraction of pipeline runs blocked by security gates."""
        runs = self.get_runs_in_window()
        if not runs:
            return 0.0
        blocked = [r for r in runs if r.status == PipelineStatus.BLOCKED]
        return len(blocked) / len(runs)

    def compliance_score(self) -> float:
        """
        Percentage of runs where all security gates passed.
        Returns value between 0.0 and 1.0.
        """
        runs = [r for r in self.get_runs_in_window() if r.status != PipelineStatus.RUNNING]
        if not runs:
            return 1.0
        compliant = [r for r in runs if r.all_gates_passed]
        return len(compliant) / len(runs)

    def summary(self) -> Dict[str, object]:
        """Return a summary dict of all pipeline health metrics."""
        return {
            "window_hours": self.window_hours,
            "total_runs": len(self.get_runs_in_window()),
            "deployment_frequency_per_hour": round(self.deployment_frequency(), 4),
            "change_failure_rate": round(self.change_failure_rate(), 4),
            "security_block_rate": round(self.security_block_rate(), 4),
            "compliance_score": round(self.compliance_score(), 4),
        }
