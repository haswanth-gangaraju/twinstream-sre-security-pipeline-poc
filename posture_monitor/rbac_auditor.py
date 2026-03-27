"""
rbac_auditor.py
---------------
RBAC and access control auditor.
Identifies over-privileged roles, stale accounts, and least-privilege violations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import List, Dict, Set, Optional


class ViolationType(Enum):
    OVER_PRIVILEGED = "over_privileged"
    STALE_ACCOUNT = "stale_account"
    SHARED_CREDENTIALS = "shared_credentials"
    MISSING_MFA = "missing_mfa"
    EXCESSIVE_ADMIN = "excessive_admin"
    WILDCARD_PERMISSIONS = "wildcard_permissions"


@dataclass
class Permission:
    resource: str           # e.g. "s3:*", "ec2:DescribeInstances"
    effect: str = "Allow"   # Allow or Deny

    @property
    def is_wildcard(self) -> bool:
        return "*" in self.resource


@dataclass
class Role:
    role_id: str
    name: str
    permissions: List[Permission] = field(default_factory=list)
    is_admin: bool = False
    service_account: bool = False

    @property
    def has_wildcard_permissions(self) -> bool:
        return any(p.is_wildcard and p.effect == "Allow" for p in self.permissions)

    @property
    def permission_count(self) -> int:
        return len(self.permissions)


@dataclass
class Principal:
    principal_id: str
    name: str
    roles: List[Role] = field(default_factory=list)
    last_active: Optional[datetime] = None
    mfa_enabled: bool = False
    is_human: bool = True

    @property
    def is_admin(self) -> bool:
        return any(r.is_admin for r in self.roles)

    @property
    def total_permissions(self) -> int:
        # Approximate deduplicated permissions
        perms: Set[str] = set()
        for role in self.roles:
            for p in role.permissions:
                perms.add(p.resource)
        return len(perms)


@dataclass
class RBACViolation:
    violation_id: str
    violation_type: ViolationType
    principal: Principal
    description: str
    severity: str = "medium"
    remediation: str = ""


class RBACAuditor:
    """
    Audits principals and their role assignments for least-privilege violations.
    """

    STALE_DAYS = 90          # inactive for 90+ days = stale
    MAX_ADMIN_RATIO = 0.10   # max 10% of principals should have admin access
    MAX_PERMISSIONS_HUMAN = 50
    MAX_PERMISSIONS_SERVICE = 20

    def __init__(self) -> None:
        self._violations: List[RBACViolation] = []

    def audit_principal(self, principal: Principal) -> List[RBACViolation]:
        violations = []

        # Check for stale account
        if principal.last_active:
            inactive_days = (datetime.now(timezone.utc) - principal.last_active).days
            if inactive_days >= self.STALE_DAYS:
                v = RBACViolation(
                    violation_id=f"stale-{principal.principal_id}",
                    violation_type=ViolationType.STALE_ACCOUNT,
                    principal=principal,
                    description=f"Account '{principal.name}' has been inactive for {inactive_days} days.",
                    severity="medium",
                    remediation="Disable or delete the account, or review whether it is still needed.",
                )
                violations.append(v)

        # Check for missing MFA on human accounts
        if principal.is_human and not principal.mfa_enabled:
            v = RBACViolation(
                violation_id=f"mfa-{principal.principal_id}",
                violation_type=ViolationType.MISSING_MFA,
                principal=principal,
                description=f"Human principal '{principal.name}' does not have MFA enabled.",
                severity="high",
                remediation="Enforce MFA enrollment for all human users.",
            )
            violations.append(v)

        # Check for over-privileged accounts
        max_perms = self.MAX_PERMISSIONS_HUMAN if principal.is_human else self.MAX_PERMISSIONS_SERVICE
        if principal.total_permissions > max_perms:
            v = RBACViolation(
                violation_id=f"overpriv-{principal.principal_id}",
                violation_type=ViolationType.OVER_PRIVILEGED,
                principal=principal,
                description=(
                    f"Principal '{principal.name}' has {principal.total_permissions} permissions "
                    f"(max recommended: {max_perms})."
                ),
                severity="high",
                remediation="Apply least-privilege review and remove unused permissions.",
            )
            violations.append(v)

        # Check for wildcard permissions
        for role in principal.roles:
            if role.has_wildcard_permissions:
                v = RBACViolation(
                    violation_id=f"wildcard-{principal.principal_id}-{role.role_id}",
                    violation_type=ViolationType.WILDCARD_PERMISSIONS,
                    principal=principal,
                    description=(
                        f"Role '{role.name}' assigned to '{principal.name}' contains wildcard permissions."
                    ),
                    severity="critical",
                    remediation="Replace wildcard permissions with explicit resource-level grants.",
                )
                violations.append(v)

        self._violations.extend(violations)
        return violations

    def audit_all(self, principals: List[Principal]) -> List[RBACViolation]:
        all_violations = []
        for principal in principals:
            all_violations.extend(self.audit_principal(principal))

        # Check admin ratio
        admin_count = sum(1 for p in principals if p.is_admin)
        if principals and (admin_count / len(principals)) > self.MAX_ADMIN_RATIO:
            for p in principals:
                if p.is_admin:
                    v = RBACViolation(
                        violation_id=f"excess-admin-{p.principal_id}",
                        violation_type=ViolationType.EXCESSIVE_ADMIN,
                        principal=p,
                        description=(
                            f"{admin_count}/{len(principals)} principals have admin access "
                            f"(threshold: {self.MAX_ADMIN_RATIO:.0%})."
                        ),
                        severity="high",
                        remediation="Review and reduce the number of admin-privileged accounts.",
                    )
                    all_violations.append(v)

        return all_violations

    def violation_summary(self) -> Dict[str, int]:
        summary: Dict[str, int] = {}
        for v in self._violations:
            key = v.violation_type.value
            summary[key] = summary.get(key, 0) + 1
        return summary
