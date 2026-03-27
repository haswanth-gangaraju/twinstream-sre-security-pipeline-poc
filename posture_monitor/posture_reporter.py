"""
posture_reporter.py
-------------------
Generates structured security posture reports for operations and audit teams.
Aggregates scan results and RBAC violations into readable, actionable reports.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Optional

from posture_monitor.posture_scanner import PostureScanResult, FindingSeverity
from posture_monitor.rbac_auditor import RBACViolation


@dataclass
class PostureReport:
    report_id: str
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    scan_results: List[PostureScanResult] = field(default_factory=list)
    rbac_violations: List[RBACViolation] = field(default_factory=list)
    scope_description: str = "Hybrid on-premises and cloud infrastructure"

    @property
    def overall_score(self) -> float:
        if not self.scan_results:
            return 1.0
        return sum(r.posture_score for r in self.scan_results) / len(self.scan_results)

    @property
    def critical_count(self) -> int:
        count = sum(len(r.critical_findings) for r in self.scan_results)
        count += sum(1 for v in self.rbac_violations if v.severity == "critical")
        return count

    @property
    def targets_scanned(self) -> List[str]:
        return [r.target for r in self.scan_results]

    def to_dict(self) -> Dict[str, object]:
        return {
            "report_id": self.report_id,
            "generated_at": self.generated_at.isoformat(),
            "scope": self.scope_description,
            "overall_posture_score": round(self.overall_score, 4),
            "targets_scanned": self.targets_scanned,
            "total_checks": sum(len(r.findings) for r in self.scan_results),
            "total_passed": sum(len(r.passed_checks) for r in self.scan_results),
            "total_failed": sum(len(r.failed_checks) for r in self.scan_results),
            "critical_findings": self.critical_count,
            "rbac_violations": len(self.rbac_violations),
            "scan_results": [r.to_dict() for r in self.scan_results],
        }

    def to_text(self) -> str:
        lines = [
            "=" * 70,
            f"INFRASTRUCTURE SECURITY POSTURE REPORT",
            f"Report ID:   {self.report_id}",
            f"Generated:   {self.generated_at.strftime('%Y-%m-%d %H:%M UTC')}",
            f"Scope:       {self.scope_description}",
            f"Score:       {self.overall_score:.1%}",
            f"Criticals:   {self.critical_count}",
            "=" * 70,
        ]

        for result in self.scan_results:
            lines.append(f"\nTarget: {result.target} ({result.target_type.value})")
            lines.append(f"  Score: {result.posture_score:.1%} | Checks: {len(result.findings)} | Failed: {len(result.failed_checks)}")
            for f in result.critical_findings:
                lines.append(f"  [CRITICAL] {f.check_id}: {f.title}")
                lines.append(f"    Remediation: {f.remediation}")

        if self.rbac_violations:
            lines.append(f"\nRBAC Violations: {len(self.rbac_violations)}")
            for v in self.rbac_violations[:5]:  # show first 5
                lines.append(f"  [{v.severity.upper()}] {v.violation_type.value}: {v.description}")

        lines.append("\n" + "=" * 70)
        return "\n".join(lines)


class PostureReporter:
    """Builds and stores posture reports over time."""

    def __init__(self) -> None:
        self._reports: List[PostureReport] = []

    def build_report(
        self,
        report_id: str,
        scan_results: List[PostureScanResult],
        rbac_violations: Optional[List[RBACViolation]] = None,
        scope: str = "Hybrid infrastructure",
    ) -> PostureReport:
        report = PostureReport(
            report_id=report_id,
            scan_results=scan_results,
            rbac_violations=rbac_violations or [],
            scope_description=scope,
        )
        self._reports.append(report)
        return report

    def latest_report(self) -> Optional[PostureReport]:
        if not self._reports:
            return None
        return max(self._reports, key=lambda r: r.generated_at)

    def posture_trend(self, last_n: int = 5) -> List[float]:
        sorted_reports = sorted(self._reports, key=lambda r: r.generated_at)
        return [round(r.overall_score, 4) for r in sorted_reports[-last_n:]]

    def all_reports(self) -> List[PostureReport]:
        return list(self._reports)
