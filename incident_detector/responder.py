"""
responder.py
------------
Automated incident response playbooks.
Executes pre-defined response actions based on incident category and severity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import List, Dict, Callable, Optional

from incident_detector.detector import Incident, IncidentCategory, IncidentSeverity


class ResponseAction(Enum):
    ISOLATE_HOST = "isolate_host"
    REVOKE_CREDENTIALS = "revoke_credentials"
    DISABLE_PIPELINE = "disable_pipeline"
    COLLECT_EVIDENCE = "collect_evidence"
    NOTIFY_ON_CALL = "notify_on_call"
    CREATE_TICKET = "create_ticket"
    BLOCK_IP = "block_ip"
    ROTATE_SECRETS = "rotate_secrets"


@dataclass
class ResponseResult:
    action: ResponseAction
    success: bool
    executed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    details: str = ""
    error: Optional[str] = None


@dataclass
class PlaybookExecution:
    incident_id: str
    playbook_name: str
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    results: List[ResponseResult] = field(default_factory=list)

    @property
    def all_succeeded(self) -> bool:
        return all(r.success for r in self.results)

    @property
    def failed_actions(self) -> List[ResponseResult]:
        return [r for r in self.results if not r.success]

    def add_result(self, result: ResponseResult) -> None:
        self.results.append(result)


class MockActionExecutor:
    """
    Simulates response action execution for POC/testing.
    In production, each action would call real infrastructure APIs.
    """

    def execute(self, action: ResponseAction, context: Dict[str, object]) -> ResponseResult:
        # Simulate different outcomes based on action type
        simulated_details = {
            ResponseAction.ISOLATE_HOST: f"Host '{context.get('resource', 'unknown')}' isolated from network via firewall rule.",
            ResponseAction.REVOKE_CREDENTIALS: f"Credentials for '{context.get('user', 'unknown')}' revoked via IAM API.",
            ResponseAction.DISABLE_PIPELINE: f"Pipeline '{context.get('resource', 'unknown')}' disabled pending review.",
            ResponseAction.COLLECT_EVIDENCE: f"Evidence collected: logs, process list, network state for '{context.get('resource', 'unknown')}'.",
            ResponseAction.NOTIFY_ON_CALL: f"On-call engineer notified via PagerDuty webhook for incident '{context.get('incident_id', 'unknown')}'.",
            ResponseAction.CREATE_TICKET: f"Incident ticket created in ops tracker for '{context.get('incident_id', 'unknown')}'.",
            ResponseAction.BLOCK_IP: f"IP '{context.get('source_ip', 'unknown')}' blocked at network perimeter.",
            ResponseAction.ROTATE_SECRETS: f"Secrets rotation triggered for resource '{context.get('resource', 'unknown')}'.",
        }
        return ResponseResult(
            action=action,
            success=True,
            details=simulated_details.get(action, f"Action {action.value} executed.")
        )


class IncidentResponder:
    """
    Executes automated response playbooks based on incident type and severity.
    Maps incident categories to sequences of response actions.
    """

    PLAYBOOKS: Dict[IncidentCategory, List[ResponseAction]] = {
        IncidentCategory.PRIVILEGE_ESCALATION: [
            ResponseAction.COLLECT_EVIDENCE,
            ResponseAction.REVOKE_CREDENTIALS,
            ResponseAction.NOTIFY_ON_CALL,
            ResponseAction.CREATE_TICKET,
        ],
        IncidentCategory.ANOMALOUS_ACCESS: [
            ResponseAction.COLLECT_EVIDENCE,
            ResponseAction.BLOCK_IP,
            ResponseAction.NOTIFY_ON_CALL,
            ResponseAction.CREATE_TICKET,
        ],
        IncidentCategory.PIPELINE_TAMPERING: [
            ResponseAction.COLLECT_EVIDENCE,
            ResponseAction.DISABLE_PIPELINE,
            ResponseAction.NOTIFY_ON_CALL,
            ResponseAction.CREATE_TICKET,
            ResponseAction.ROTATE_SECRETS,
        ],
        IncidentCategory.LATERAL_MOVEMENT: [
            ResponseAction.ISOLATE_HOST,
            ResponseAction.COLLECT_EVIDENCE,
            ResponseAction.REVOKE_CREDENTIALS,
            ResponseAction.NOTIFY_ON_CALL,
            ResponseAction.CREATE_TICKET,
        ],
        IncidentCategory.NETWORK_ANOMALY: [
            ResponseAction.COLLECT_EVIDENCE,
            ResponseAction.BLOCK_IP,
            ResponseAction.NOTIFY_ON_CALL,
            ResponseAction.CREATE_TICKET,
        ],
        IncidentCategory.CONFIGURATION_CHANGE: [
            ResponseAction.COLLECT_EVIDENCE,
            ResponseAction.CREATE_TICKET,
            ResponseAction.NOTIFY_ON_CALL,
        ],
    }

    def __init__(self, executor: Optional[MockActionExecutor] = None) -> None:
        self.executor = executor or MockActionExecutor()
        self._executions: List[PlaybookExecution] = []

    def respond(self, incident: Incident) -> PlaybookExecution:
        """Execute the appropriate playbook for the given incident."""
        playbook_name = f"{incident.category.value}_response"
        execution = PlaybookExecution(
            incident_id=incident.incident_id,
            playbook_name=playbook_name,
        )

        actions = self.PLAYBOOKS.get(incident.category, [ResponseAction.CREATE_TICKET])

        # For CRITICAL incidents, always isolate first
        if incident.severity == IncidentSeverity.CRITICAL:
            if ResponseAction.ISOLATE_HOST not in actions:
                actions = [ResponseAction.ISOLATE_HOST] + list(actions)

        context = {
            "incident_id": incident.incident_id,
            "resource": incident.affected_resource,
            "severity": incident.severity.value,
        }
        if incident.source_events:
            first = incident.source_events[0]
            context["user"] = first.user or "unknown"
            context["source_ip"] = first.source_ip or "unknown"

        for action in actions:
            result = self.executor.execute(action, context)
            execution.add_result(result)

        self._executions.append(execution)
        incident.acknowledge()
        return execution

    def execution_history(self) -> List[PlaybookExecution]:
        return list(self._executions)
