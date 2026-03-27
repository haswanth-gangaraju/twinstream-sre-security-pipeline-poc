"""
security_gates.py
-----------------
Security gate validation engine for CI/CD pipelines.
Checks container image policies, dependency vulnerability thresholds,
and pipeline configuration standards before allowing deployments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Dict, Set


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


@dataclass
class Vulnerability:
    cve_id: str
    severity: Severity
    package: str
    version: str
    fixed_in: Optional[str] = None

    @property
    def is_fixable(self) -> bool:
        return self.fixed_in is not None


@dataclass
class ImagePolicy:
    """Policy rules for container image validation."""
    allowed_base_images: Set[str] = field(default_factory=set)
    max_critical_vulns: int = 0
    max_high_vulns: int = 5
    max_medium_vulns: int = 20
    require_non_root: bool = True
    require_readonly_rootfs: bool = False
    blocked_packages: Set[str] = field(default_factory=set)

    def is_base_image_allowed(self, image: str) -> bool:
        if not self.allowed_base_images:
            return True  # no allowlist configured = permissive
        return any(image.startswith(allowed) for allowed in self.allowed_base_images)


@dataclass
class ImageScanResult:
    image_name: str
    image_tag: str
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    base_image: str = ""
    runs_as_root: bool = False
    readonly_rootfs: bool = False

    def count_by_severity(self, severity: Severity) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == severity)

    @property
    def critical_count(self) -> int:
        return self.count_by_severity(Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return self.count_by_severity(Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return self.count_by_severity(Severity.MEDIUM)


@dataclass
class GateResult:
    gate_name: str
    passed: bool
    violations: List[str] = field(default_factory=list)
    metadata: Dict[str, object] = field(default_factory=dict)

    def add_violation(self, message: str) -> None:
        self.violations.append(message)
        self.passed = False


class ImageSecurityGate:
    """
    Validates a container image scan result against a policy.
    Blocks deployment if policy thresholds are exceeded.
    """

    def __init__(self, policy: ImagePolicy) -> None:
        self.policy = policy

    def evaluate(self, scan_result: ImageScanResult) -> GateResult:
        result = GateResult(gate_name="image_security_scan", passed=True)

        # Check base image allowlist
        if not self.policy.is_base_image_allowed(scan_result.base_image):
            result.add_violation(
                f"Base image '{scan_result.base_image}' is not in the allowed list."
            )

        # Check vulnerability thresholds
        if scan_result.critical_count > self.policy.max_critical_vulns:
            result.add_violation(
                f"Critical vulnerabilities: {scan_result.critical_count} "
                f"(max allowed: {self.policy.max_critical_vulns})"
            )

        if scan_result.high_count > self.policy.max_high_vulns:
            result.add_violation(
                f"High vulnerabilities: {scan_result.high_count} "
                f"(max allowed: {self.policy.max_high_vulns})"
            )

        if scan_result.medium_count > self.policy.max_medium_vulns:
            result.add_violation(
                f"Medium vulnerabilities: {scan_result.medium_count} "
                f"(max allowed: {self.policy.max_medium_vulns})"
            )

        # Check runtime security settings
        if self.policy.require_non_root and scan_result.runs_as_root:
            result.add_violation("Container runs as root — policy requires non-root user.")

        if self.policy.require_readonly_rootfs and not scan_result.readonly_rootfs:
            result.add_violation("Container does not use read-only root filesystem.")

        # Check for blocked packages
        for vuln in scan_result.vulnerabilities:
            if vuln.package in self.policy.blocked_packages:
                result.add_violation(
                    f"Blocked package detected: '{vuln.package}' is on the blocked list."
                )

        result.metadata = {
            "image": f"{scan_result.image_name}:{scan_result.image_tag}",
            "critical_vulns": scan_result.critical_count,
            "high_vulns": scan_result.high_count,
            "medium_vulns": scan_result.medium_count,
            "violation_count": len(result.violations),
        }

        return result


class DependencySecurityGate:
    """
    Validates software dependency manifests against vulnerability thresholds.
    Supports requirements.txt, package.json style dependency lists.
    """

    def __init__(self, max_critical: int = 0, max_high: int = 3) -> None:
        self.max_critical = max_critical
        self.max_high = max_high

    def evaluate(self, vulnerabilities: List[Vulnerability]) -> GateResult:
        result = GateResult(gate_name="dependency_security_scan", passed=True)
        critical_count = sum(1 for v in vulnerabilities if v.severity == Severity.CRITICAL)
        high_count = sum(1 for v in vulnerabilities if v.severity == Severity.HIGH)

        if critical_count > self.max_critical:
            result.add_violation(
                f"Dependency critical vulnerabilities: {critical_count} (max: {self.max_critical})"
            )
        if high_count > self.max_high:
            result.add_violation(
                f"Dependency high vulnerabilities: {high_count} (max: {self.max_high})"
            )

        result.metadata = {
            "critical_count": critical_count,
            "high_count": high_count,
            "total_vulnerabilities": len(vulnerabilities),
        }
        return result


class PipelineConfigGate:
    """
    Validates CI/CD pipeline configuration against security standards.
    Checks for required stages: SAST, secret scanning, dependency scanning.
    """

    REQUIRED_STAGES = {"sast", "secret_scan", "dependency_scan", "image_scan"}

    def __init__(self, required_stages: Optional[Set[str]] = None) -> None:
        self.required_stages = required_stages or self.REQUIRED_STAGES

    def evaluate(self, configured_stages: Set[str]) -> GateResult:
        result = GateResult(gate_name="pipeline_config_compliance", passed=True)
        missing = self.required_stages - configured_stages

        for stage in sorted(missing):
            result.add_violation(f"Required security stage missing from pipeline: '{stage}'")

        result.metadata = {
            "required_stages": sorted(self.required_stages),
            "configured_stages": sorted(configured_stages),
            "missing_stages": sorted(missing),
        }
        return result
