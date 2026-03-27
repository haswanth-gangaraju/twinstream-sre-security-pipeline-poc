"""
escalation.py
-------------
On-call escalation and alerting integration.
Routes incidents to on-call engineers via PagerDuty-compatible webhook format.
Supports multi-tier escalation based on severity and acknowledgement timeout.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import List, Optional, Dict


class EscalationTier(Enum):
    PRIMARY = "primary"
    SECONDARY = "secondary"
    MANAGER = "manager"


class NotificationChannel(Enum):
    PAGERDUTY = "pagerduty"
    SLACK = "slack"
    EMAIL = "email"
    SMS = "sms"


@dataclass
class OnCallContact:
    name: str
    tier: EscalationTier
    channels: List[NotificationChannel] = field(default_factory=list)
    contact_info: Dict[str, str] = field(default_factory=dict)


@dataclass
class EscalationPolicy:
    policy_name: str
    contacts: List[OnCallContact] = field(default_factory=list)
    ack_timeout_minutes: int = 15
    escalation_timeout_minutes: int = 30

    def get_tier(self, tier: EscalationTier) -> List[OnCallContact]:
        return [c for c in self.contacts if c.tier == tier]


@dataclass
class AlertPayload:
    """PagerDuty-compatible alert payload."""
    incident_id: str
    severity: str
    summary: str
    source: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    details: Dict[str, object] = field(default_factory=dict)
    dedup_key: Optional[str] = None

    def to_pagerduty_dict(self) -> Dict[str, object]:
        return {
            "routing_key": "<pagerduty_integration_key>",
            "event_action": "trigger",
            "dedup_key": self.dedup_key or self.incident_id,
            "payload": {
                "summary": self.summary,
                "source": self.source,
                "severity": self.severity,
                "timestamp": self.timestamp.isoformat(),
                "custom_details": self.details,
            },
        }

    def to_slack_dict(self) -> Dict[str, object]:
        emoji = {"critical": ":rotating_light:", "high": ":warning:", "medium": ":yellow_circle:", "low": ":information_source:"}.get(self.severity, ":bell:")
        return {
            "text": f"{emoji} *SECURITY INCIDENT* [{self.severity.upper()}]",
            "attachments": [
                {
                    "color": "danger" if self.severity == "critical" else "warning",
                    "fields": [
                        {"title": "Incident ID", "value": self.incident_id, "short": True},
                        {"title": "Severity", "value": self.severity.upper(), "short": True},
                        {"title": "Summary", "value": self.summary, "short": False},
                        {"title": "Source", "value": self.source, "short": True},
                        {"title": "Detected At", "value": self.timestamp.strftime("%Y-%m-%d %H:%M UTC"), "short": True},
                    ],
                }
            ],
        }


@dataclass
class EscalationRecord:
    incident_id: str
    tier_notified: EscalationTier
    channel: NotificationChannel
    notified_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    acknowledged_at: Optional[datetime] = None
    payload: Optional[AlertPayload] = None

    @property
    def is_acknowledged(self) -> bool:
        return self.acknowledged_at is not None

    def acknowledge(self) -> None:
        self.acknowledged_at = datetime.now(timezone.utc)

    def time_to_ack_seconds(self) -> Optional[float]:
        if not self.acknowledged_at:
            return None
        return (self.acknowledged_at - self.notified_at).total_seconds()


class EscalationManager:
    """
    Manages multi-tier escalation for security incidents.
    Tracks notification state and supports acknowledgement workflows.
    """

    def __init__(self, policy: EscalationPolicy) -> None:
        self.policy = policy
        self._records: List[EscalationRecord] = []

    def _build_payload(self, incident_id: str, severity: str, summary: str, source: str) -> AlertPayload:
        return AlertPayload(
            incident_id=incident_id,
            severity=severity,
            summary=summary,
            source=source,
            dedup_key=f"{incident_id}-{severity}",
        )

    def notify_primary(self, incident_id: str, severity: str, summary: str, source: str) -> List[EscalationRecord]:
        """Notify primary on-call tier."""
        payload = self._build_payload(incident_id, severity, summary, source)
        records = []
        for contact in self.policy.get_tier(EscalationTier.PRIMARY):
            for channel in contact.channels:
                record = EscalationRecord(
                    incident_id=incident_id,
                    tier_notified=EscalationTier.PRIMARY,
                    channel=channel,
                    payload=payload,
                )
                self._records.append(record)
                records.append(record)
        return records

    def escalate_to_secondary(self, incident_id: str, severity: str, summary: str, source: str) -> List[EscalationRecord]:
        """Escalate to secondary tier when primary hasn't acknowledged."""
        payload = self._build_payload(incident_id, severity, summary, source)
        records = []
        for contact in self.policy.get_tier(EscalationTier.SECONDARY):
            for channel in contact.channels:
                record = EscalationRecord(
                    incident_id=incident_id,
                    tier_notified=EscalationTier.SECONDARY,
                    channel=channel,
                    payload=payload,
                )
                self._records.append(record)
                records.append(record)
        return records

    def needs_escalation(self, incident_id: str) -> bool:
        """Check whether primary notification is unacknowledged past timeout."""
        primary_records = [
            r for r in self._records
            if r.incident_id == incident_id and r.tier_notified == EscalationTier.PRIMARY
        ]
        if not primary_records:
            return False
        latest = max(primary_records, key=lambda r: r.notified_at)
        if latest.is_acknowledged:
            return False
        timeout = timedelta(minutes=self.policy.ack_timeout_minutes)
        return datetime.now(timezone.utc) - latest.notified_at > timeout

    def acknowledge(self, incident_id: str) -> bool:
        """Acknowledge all open records for an incident."""
        found = False
        for record in self._records:
            if record.incident_id == incident_id and not record.is_acknowledged:
                record.acknowledge()
                found = True
        return found

    def records_for(self, incident_id: str) -> List[EscalationRecord]:
        return [r for r in self._records if r.incident_id == incident_id]

    def mean_time_to_ack(self) -> Optional[float]:
        """Mean time to acknowledgement in seconds across all records."""
        ack_times = [r.time_to_ack_seconds() for r in self._records if r.time_to_ack_seconds() is not None]
        if not ack_times:
            return None
        return sum(ack_times) / len(ack_times)
