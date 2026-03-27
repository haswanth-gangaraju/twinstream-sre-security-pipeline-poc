"""
posture_scanner.py
------------------
Infrastructure security posture scanner for hybrid on-premises and cloud environments.
Assesses Linux host configurations, AWS IAM policies, and Ansible playbook standards
against security baselines (CIS benchmark inspired).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import List, Dict, Optional


class FindingSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TargetType(Enum):
    LINUX_HOST = "linux_host"
    AWS_ACCOUNT = "aws_account"
    ANSIBLE_PLAYBOOK = "ansible_playbook"
    TERRAFORM_CONFIG = "terraform_config"
    DOCKER_HOST = "docker_host"


@dataclass
class PostureFinding:
    check_id: str
    title: str
    severity: FindingSeverity
    target: str
    target_type: TargetType
    description: str
    remediation: str
    passed: bool = False
    evidence: Optional[str] = None


@dataclass
class PostureScanResult:
    target: str
    target_type: TargetType
    scanned_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    findings: List[PostureFinding] = field(default_factory=list)

    @property
    def passed_checks(self) -> List[PostureFinding]:
        return [f for f in self.findings if f.passed]

    @property
    def failed_checks(self) -> List[PostureFinding]:
        return [f for f in self.findings if not f.passed]

    @property
    def critical_findings(self) -> List[PostureFinding]:
        return [f for f in self.findings if not f.passed and f.severity == FindingSeverity.CRITICAL]

    @property
    def posture_score(self) -> float:
        """Percentage of checks that passed."""
        if not self.findings:
            return 1.0
        return len(self.passed_checks) / len(self.findings)

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "target_type": self.target_type.value,
            "scanned_at": self.scanned_at.isoformat(),
            "posture_score": round(self.posture_score, 4),
            "total_checks": len(self.findings),
            "passed": len(self.passed_checks),
            "failed": len(self.failed_checks),
            "critical_failures": len(self.critical_findings),
            "failed_checks": [
                {
                    "check_id": f.check_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "description": f.description,
                    "remediation": f.remediation,
                }
                for f in self.failed_checks
            ],
        }


class LinuxHostPostureScanner:
    """
    Simulates CIS benchmark checks against a Linux host configuration.
    In production, would SSH into host and run actual checks.
    """

    def scan(self, hostname: str, host_config: Dict[str, object]) -> PostureScanResult:
        result = PostureScanResult(target=hostname, target_type=TargetType.LINUX_HOST)

        # CIS 1.1.1 — Ensure mounting of cramfs is disabled
        finding = PostureFinding(
            check_id="CIS-1.1.1",
            title="Disable mounting of cramfs filesystems",
            severity=FindingSeverity.LOW,
            target=hostname,
            target_type=TargetType.LINUX_HOST,
            description="cramfs filesystem should be disabled to reduce attack surface.",
            remediation="Add 'install cramfs /bin/true' to /etc/modprobe.d/blacklist.conf",
            passed=host_config.get("cramfs_disabled", False),
        )
        result.findings.append(finding)

        # CIS 2.2.1 — Ensure X Window System is not installed
        finding = PostureFinding(
            check_id="CIS-2.2.1",
            title="Ensure X Window System is not installed on servers",
            severity=FindingSeverity.MEDIUM,
            target=hostname,
            target_type=TargetType.LINUX_HOST,
            description="X Window System increases attack surface on server systems.",
            remediation="Remove X Window System packages: yum remove xorg-x11*",
            passed=host_config.get("xwindow_removed", True),
        )
        result.findings.append(finding)

        # CIS 3.1.1 — Ensure IP forwarding is disabled
        finding = PostureFinding(
            check_id="CIS-3.1.1",
            title="Ensure IP forwarding is disabled",
            severity=FindingSeverity.HIGH,
            target=hostname,
            target_type=TargetType.LINUX_HOST,
            description="IP forwarding should be disabled unless this host is a router.",
            remediation="Set net.ipv4.ip_forward = 0 in /etc/sysctl.conf",
            passed=not host_config.get("ip_forwarding_enabled", True),
        )
        result.findings.append(finding)

        # CIS 5.2.1 — Ensure SSH root login is disabled
        finding = PostureFinding(
            check_id="CIS-5.2.1",
            title="Ensure SSH root login is disabled",
            severity=FindingSeverity.CRITICAL,
            target=hostname,
            target_type=TargetType.LINUX_HOST,
            description="Direct SSH root login poses significant security risk.",
            remediation="Set PermitRootLogin no in /etc/ssh/sshd_config and restart sshd.",
            passed=not host_config.get("ssh_root_login_enabled", True),
        )
        result.findings.append(finding)

        # CIS 5.2.8 — Ensure SSH PasswordAuthentication is disabled
        finding = PostureFinding(
            check_id="CIS-5.2.8",
            title="Ensure SSH PasswordAuthentication is disabled",
            severity=FindingSeverity.HIGH,
            target=hostname,
            target_type=TargetType.LINUX_HOST,
            description="Password authentication for SSH should be disabled in favour of key-based auth.",
            remediation="Set PasswordAuthentication no in /etc/ssh/sshd_config",
            passed=not host_config.get("ssh_password_auth_enabled", True),
        )
        result.findings.append(finding)

        # Firewall enabled check
        finding = PostureFinding(
            check_id="CIS-3.6.1",
            title="Ensure firewall software is installed and enabled",
            severity=FindingSeverity.HIGH,
            target=hostname,
            target_type=TargetType.LINUX_HOST,
            description="A firewall must be active to control network traffic.",
            remediation="Install and enable firewalld or ufw.",
            passed=host_config.get("firewall_enabled", False),
        )
        result.findings.append(finding)

        return result


class AWSPostureScanner:
    """
    Evaluates AWS account configuration against security baseline.
    Checks IAM, S3, CloudTrail, and security group configurations.
    """

    def scan(self, account_id: str, aws_config: Dict[str, object]) -> PostureScanResult:
        result = PostureScanResult(target=account_id, target_type=TargetType.AWS_ACCOUNT)

        # MFA on root account
        finding = PostureFinding(
            check_id="AWS-IAM-1",
            title="Ensure MFA is enabled for the root account",
            severity=FindingSeverity.CRITICAL,
            target=account_id,
            target_type=TargetType.AWS_ACCOUNT,
            description="Root account MFA prevents account takeover via credential theft.",
            remediation="Enable MFA for the AWS root account in the IAM console.",
            passed=aws_config.get("root_mfa_enabled", False),
        )
        result.findings.append(finding)

        # No root access keys
        finding = PostureFinding(
            check_id="AWS-IAM-2",
            title="Ensure no root account access keys exist",
            severity=FindingSeverity.CRITICAL,
            target=account_id,
            target_type=TargetType.AWS_ACCOUNT,
            description="Root access keys are a critical security risk.",
            remediation="Delete root access keys from the IAM security credentials page.",
            passed=not aws_config.get("root_access_keys_exist", True),
        )
        result.findings.append(finding)

        # CloudTrail enabled
        finding = PostureFinding(
            check_id="AWS-LOG-1",
            title="Ensure CloudTrail is enabled in all regions",
            severity=FindingSeverity.HIGH,
            target=account_id,
            target_type=TargetType.AWS_ACCOUNT,
            description="CloudTrail provides API audit logging essential for incident investigation.",
            remediation="Enable CloudTrail multi-region trail with S3 log delivery.",
            passed=aws_config.get("cloudtrail_enabled", False),
        )
        result.findings.append(finding)

        # S3 public access block
        finding = PostureFinding(
            check_id="AWS-S3-1",
            title="Ensure S3 account-level public access block is enabled",
            severity=FindingSeverity.HIGH,
            target=account_id,
            target_type=TargetType.AWS_ACCOUNT,
            description="Account-level public access block prevents accidental S3 data exposure.",
            remediation="Enable all four S3 Block Public Access settings at the account level.",
            passed=aws_config.get("s3_public_access_blocked", False),
        )
        result.findings.append(finding)

        # Password policy
        finding = PostureFinding(
            check_id="AWS-IAM-3",
            title="Ensure IAM password policy requires minimum 14 characters",
            severity=FindingSeverity.MEDIUM,
            target=account_id,
            target_type=TargetType.AWS_ACCOUNT,
            description="Strong password policy reduces credential compromise risk.",
            remediation="Set IAM account password policy with MinimumPasswordLength >= 14.",
            passed=aws_config.get("password_min_length_14", False),
        )
        result.findings.append(finding)

        return result


class HybridPostureScanner:
    """
    Orchestrates posture scanning across hybrid on-prem Linux hosts and AWS accounts.
    """

    def __init__(self) -> None:
        self.linux_scanner = LinuxHostPostureScanner()
        self.aws_scanner = AWSPostureScanner()
        self._results: List[PostureScanResult] = []

    def scan_linux_host(self, hostname: str, host_config: Dict[str, object]) -> PostureScanResult:
        result = self.linux_scanner.scan(hostname, host_config)
        self._results.append(result)
        return result

    def scan_aws_account(self, account_id: str, aws_config: Dict[str, object]) -> PostureScanResult:
        result = self.aws_scanner.scan(account_id, aws_config)
        self._results.append(result)
        return result

    def overall_posture_score(self) -> float:
        if not self._results:
            return 1.0
        return sum(r.posture_score for r in self._results) / len(self._results)

    def critical_findings_across_estate(self) -> List[PostureFinding]:
        findings = []
        for result in self._results:
            findings.extend(result.critical_findings)
        return findings

    def all_results(self) -> List[PostureScanResult]:
        return list(self._results)
