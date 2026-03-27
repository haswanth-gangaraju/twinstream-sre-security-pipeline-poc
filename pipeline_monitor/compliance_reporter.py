"""
compliance_reporter.py
----------------------
Generates audit-ready pipeline compliance reports.
Aggregates gate results into structured reports for operations and audit teams.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Optional

from pipeline_monitor.security_gates import GateResult


@dataclass
class ComplianceReport:
    pipeline_id: str
    report_generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    gate_results: List[GateResult] = field(default_factory=list)
    environment: str = "unknown"
    commit_sha: str = ""

    @property
    def overall_compliant(self) -> bool:
        return all(g.passed for g in self.gate_results)

    @property
    def failed_gates(self) -> List[GateResult]:
        return [g for g in self.gate_results if not g.passed]

    @property
    def compliance_score(self) -> float:
        if not self.gate_results:
            return 1.0
        passed = sum(1 for g in self.gate_results if g.passed)
        return passed / len(self.gate_results)

    def add_gate_result(self, result: GateResult) -> None:
        self.gate_results.append(result)

    def to_dict(self) -> Dict[str, object]:
        return {
            "pipeline_id": self.pipeline_id,
            "report_generated_at": self.report_generated_at.isoformat(),
            "environment": self.environment,
            "commit_sha": self.commit_sha,
            "overall_compliant": self.overall_compliant,
            "compliance_score": round(self.compliance_score, 4),
            "gates_total": len(self.gate_results),
            "gates_passed": sum(1 for g in self.gate_results if g.passed),
            "gates_failed": len(self.failed_gates),
            "failed_gates": [
                {
                    "gate": g.gate_name,
                    "violations": g.violations,
                    "metadata": g.metadata,
                }
                for g in self.failed_gates
            ],
        }

    def to_text(self) -> str:
        lines = [
            "=" * 60,
            f"PIPELINE COMPLIANCE REPORT",
            f"Pipeline:    {self.pipeline_id}",
            f"Environment: {self.environment}",
            f"Commit:      {self.commit_sha or 'N/A'}",
            f"Generated:   {self.report_generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"Compliant:   {'YES' if self.overall_compliant else 'NO'}",
            f"Score:       {self.compliance_score:.1%}",
            "=" * 60,
        ]

        for gate in self.gate_results:
            status = "PASS" if gate.passed else "FAIL"
            lines.append(f"\n[{status}] {gate.gate_name}")
            if gate.violations:
                for v in gate.violations:
                    lines.append(f"  - {v}")

        lines.append("\n" + "=" * 60)
        return "\n".join(lines)


class ComplianceReporter:
    """
    Builds and stores compliance reports across pipeline runs.
    Provides trend analysis over multiple reports.
    """

    def __init__(self) -> None:
        self._reports: List[ComplianceReport] = []

    def add_report(self, report: ComplianceReport) -> None:
        self._reports.append(report)

    def latest_report(self, pipeline_id: str) -> Optional[ComplianceReport]:
        pipeline_reports = [r for r in self._reports if r.pipeline_id == pipeline_id]
        if not pipeline_reports:
            return None
        return max(pipeline_reports, key=lambda r: r.report_generated_at)

    def compliance_trend(self, pipeline_id: str, last_n: int = 10) -> List[float]:
        """Return compliance scores for the last N reports for a pipeline."""
        pipeline_reports = sorted(
            [r for r in self._reports if r.pipeline_id == pipeline_id],
            key=lambda r: r.report_generated_at
        )
        return [r.compliance_score for r in pipeline_reports[-last_n:]]

    def non_compliant_pipelines(self) -> List[str]:
        """Return pipeline IDs whose most recent report is non-compliant."""
        pipeline_ids = {r.pipeline_id for r in self._reports}
        result = []
        for pid in pipeline_ids:
            latest = self.latest_report(pid)
            if latest and not latest.overall_compliant:
                result.append(pid)
        return sorted(result)
