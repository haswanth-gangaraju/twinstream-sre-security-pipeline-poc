"""
detector.py
-----------
Security incident detection engine.
Detects anomalous access patterns, privilege escalations,
and unexpected infrastructure changes in real-time.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional, Dict, Callable


class IncidentSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IncidentCategory(Enum):
    PRIVILEGE_ESCALATION = "privilege_escalation"
    ANOMALOUS_ACCESS = "anomalous_access"
    LATERAL_MOVEMENT = "lateral_movement"
    CONFIGURATION_CHANGE = "configuration_change"
    NETWORK_ANOMALY = "network_anomaly"
    PIPELINE_TAMPERING = "pipeline_tampering"


@dataclass
class SecurityEvent:
    """Raw event from infrastructure or pipeline monitoring."""
    event_id: str
    timestamp: datetime
    source: str                 # hostname, service name, or pipeline ID
    event_type: str
    details: Dict[str, object] = field(default_factory=dict)
    user: Optional[str] = None
    source_ip: Optional[str] = None


@dataclass
class Incident:
    """Detected security incident derived from one or more events."""
    incident_id: str
    severity: IncidentSeverity
    category: IncidentCategory
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    source_events: List[SecurityEvent] = field(default_factory=list)
    description: str = ""
    affected_resource: str = ""
    acknowledged: bool = False
    resolved: bool = False

    def acknowledge(self) -> None:
        self.acknowledged = True

    def resolve(self) -> None:
        self.resolved = True
        self.acknowledged = True

    def to_dict(self) -> Dict[str, object]:
        return {
            "incident_id": self.incident_id,
            "severity": self.severity.value,
            "category": self.category.value,
            "detected_at": self.detected_at.isoformat(),
            "description": self.description,
            "affected_resource": self.affected_resource,
            "acknowledged": self.acknowledged,
            "resolved": self.resolved,
            "source_event_count": len(self.source_events),
        }


DetectionRule = Callable[[SecurityEvent], Optional[Incident]]


class PrivilegeEscalationDetector:
    """Detects privilege escalation events from security event stream."""

    ESCALATION_EVENT_TYPES = {
        "sudo_usage",
        "su_command",
        "setuid_execution",
        "capability_added",
        "root_login",
    }

    def detect(self, event: SecurityEvent) -> Optional[Incident]:
        if event.event_type not in self.ESCALATION_EVENT_TYPES:
            return None

        severity = IncidentSeverity.HIGH
        if event.event_type == "root_login":
            severity = IncidentSeverity.CRITICAL

        return Incident(
            incident_id=f"priv-esc-{event.event_id}",
            severity=severity,
            category=IncidentCategory.PRIVILEGE_ESCALATION,
            source_events=[event],
            description=f"Privilege escalation detected: {event.event_type} by user '{event.user}' on {event.source}",
            affected_resource=event.source,
        )


class AnomalousAccessDetector:
    """Detects anomalous access patterns based on time-of-day and frequency."""

    def __init__(self, off_hours_start: int = 22, off_hours_end: int = 6) -> None:
        self.off_hours_start = off_hours_start
        self.off_hours_end = off_hours_end
        self._access_counts: Dict[str, int] = {}
        self.access_threshold = 50  # accesses per monitoring window

    def _is_off_hours(self, ts: datetime) -> bool:
        hour = ts.hour
        if self.off_hours_start > self.off_hours_end:
            return hour >= self.off_hours_start or hour < self.off_hours_end
        return self.off_hours_start <= hour < self.off_hours_end

    def detect(self, event: SecurityEvent) -> Optional[Incident]:
        if event.event_type != "resource_access":
            return None

        user = event.user or "unknown"
        self._access_counts[user] = self._access_counts.get(user, 0) + 1

        # Off-hours access from unusual source
        if self._is_off_hours(event.timestamp):
            return Incident(
                incident_id=f"anomalous-access-{event.event_id}",
                severity=IncidentSeverity.MEDIUM,
                category=IncidentCategory.ANOMALOUS_ACCESS,
                source_events=[event],
                description=(
                    f"Off-hours resource access by '{user}' at "
                    f"{event.timestamp.strftime('%H:%M')} UTC from {event.source_ip or 'unknown IP'}"
                ),
                affected_resource=event.source,
            )

        # High-frequency access
        if self._access_counts[user] > self.access_threshold:
            self._access_counts[user] = 0  # reset after alert
            return Incident(
                incident_id=f"high-freq-access-{event.event_id}",
                severity=IncidentSeverity.HIGH,
                category=IncidentCategory.ANOMALOUS_ACCESS,
                source_events=[event],
                description=f"High-frequency access detected for user '{user}' — possible credential abuse.",
                affected_resource=event.source,
            )

        return None


class PipelineTamperingDetector:
    """Detects pipeline configuration tampering or bypass attempts."""

    TAMPERING_EVENTS = {
        "pipeline_config_modified",
        "security_gate_disabled",
        "approval_bypassed",
        "force_push_to_protected_branch",
    }

    def detect(self, event: SecurityEvent) -> Optional[Incident]:
        if event.event_type not in self.TAMPERING_EVENTS:
            return None

        severity = (
            IncidentSeverity.CRITICAL
            if event.event_type in {"security_gate_disabled", "approval_bypassed"}
            else IncidentSeverity.HIGH
        )

        return Incident(
            incident_id=f"tampering-{event.event_id}",
            severity=severity,
            category=IncidentCategory.PIPELINE_TAMPERING,
            source_events=[event],
            description=f"Pipeline tampering detected: {event.event_type} in pipeline '{event.source}'",
            affected_resource=event.source,
        )


class IncidentDetectionEngine:
    """
    Orchestrates all detectors against incoming security events.
    Returns a list of detected incidents for each event processed.
    """

    def __init__(self) -> None:
        self.detectors = [
            PrivilegeEscalationDetector(),
            AnomalousAccessDetector(),
            PipelineTamperingDetector(),
        ]
        self._incidents: List[Incident] = []

    def process_event(self, event: SecurityEvent) -> List[Incident]:
        """Run all detectors against an event and collect resulting incidents."""
        detected = []
        for detector in self.detectors:
            incident = detector.detect(event)
            if incident:
                incident.source_events.append(event)
                self._incidents.append(incident)
                detected.append(incident)
        return detected

    def open_incidents(self) -> List[Incident]:
        return [i for i in self._incidents if not i.resolved]

    def critical_incidents(self) -> List[Incident]:
        return [i for i in self._incidents if i.severity == IncidentSeverity.CRITICAL and not i.resolved]

    def total_count(self) -> int:
        return len(self._incidents)
