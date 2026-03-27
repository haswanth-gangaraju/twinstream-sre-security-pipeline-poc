"""
metrics_collector.py
--------------------
Prometheus metrics exposition for pipeline and posture data.
Exposes SLO/SLI metrics, pipeline compliance scores, and incident counts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional


@dataclass
class MetricSample:
    """A single metric data point."""
    name: str
    value: float
    labels: Dict[str, str] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    help_text: str = ""
    metric_type: str = "gauge"  # gauge, counter, histogram

    def to_prometheus_line(self) -> str:
        """Format as Prometheus text exposition line."""
        label_str = ""
        if self.labels:
            parts = [f'{k}="{v}"' for k, v in sorted(self.labels.items())]
            label_str = "{" + ",".join(parts) + "}"
        ts_ms = int(self.timestamp.timestamp() * 1000)
        return f"{self.name}{label_str} {self.value} {ts_ms}"


class MetricsRegistry:
    """Collects and stores metric samples in a Prometheus-compatible format."""

    def __init__(self) -> None:
        self._samples: List[MetricSample] = []
        self._help: Dict[str, str] = {}
        self._types: Dict[str, str] = {}

    def record(self, sample: MetricSample) -> None:
        self._samples.append(sample)
        self._help[sample.name] = sample.help_text
        self._types[sample.name] = sample.metric_type

    def gauge(self, name: str, value: float, labels: Optional[Dict[str, str]] = None, help_text: str = "") -> None:
        self.record(MetricSample(
            name=name, value=value, labels=labels or {},
            help_text=help_text, metric_type="gauge"
        ))

    def counter(self, name: str, value: float, labels: Optional[Dict[str, str]] = None, help_text: str = "") -> None:
        self.record(MetricSample(
            name=name, value=value, labels=labels or {},
            help_text=help_text, metric_type="counter"
        ))

    def get_samples(self, name: Optional[str] = None) -> List[MetricSample]:
        if name:
            return [s for s in self._samples if s.name == name]
        return list(self._samples)

    def latest(self, name: str, labels: Optional[Dict[str, str]] = None) -> Optional[MetricSample]:
        """Return the most recent sample for a given metric name and label set."""
        candidates = self.get_samples(name)
        if labels:
            candidates = [
                s for s in candidates
                if all(s.labels.get(k) == v for k, v in labels.items())
            ]
        if not candidates:
            return None
        return max(candidates, key=lambda s: s.timestamp)

    def to_prometheus_text(self) -> str:
        """Render all metrics in Prometheus text format."""
        lines = []
        seen_names: set = set()
        for sample in self._samples:
            if sample.name not in seen_names:
                if self._help.get(sample.name):
                    lines.append(f"# HELP {sample.name} {self._help[sample.name]}")
                lines.append(f"# TYPE {sample.name} {self._types.get(sample.name, 'gauge')}")
                seen_names.add(sample.name)
            lines.append(sample.to_prometheus_line())
        return "\n".join(lines)

    def clear(self) -> None:
        self._samples.clear()


class SREMetricsCollector:
    """
    Collects SRE-relevant metrics from pipeline monitor and posture scanner results.
    Records metrics into a MetricsRegistry for Prometheus scraping.
    """

    def __init__(self, registry: Optional[MetricsRegistry] = None) -> None:
        self.registry = registry or MetricsRegistry()

    def record_pipeline_metrics(
        self,
        pipeline_id: str,
        compliance_score: float,
        deployment_frequency: float,
        change_failure_rate: float,
        security_block_rate: float,
    ) -> None:
        base_labels = {"pipeline_id": pipeline_id}

        self.registry.gauge(
            "sre_pipeline_compliance_score",
            compliance_score,
            labels=base_labels,
            help_text="Fraction of pipeline runs where all security gates passed (0-1).",
        )
        self.registry.gauge(
            "sre_deployment_frequency_per_hour",
            deployment_frequency,
            labels=base_labels,
            help_text="Number of successful deployments per hour.",
        )
        self.registry.gauge(
            "sre_change_failure_rate",
            change_failure_rate,
            labels=base_labels,
            help_text="Fraction of deployments that caused a failure.",
        )
        self.registry.gauge(
            "sre_security_block_rate",
            security_block_rate,
            labels=base_labels,
            help_text="Fraction of pipeline runs blocked by security gates.",
        )

    def record_posture_metrics(
        self,
        target: str,
        target_type: str,
        posture_score: float,
        critical_findings: int,
        failed_checks: int,
    ) -> None:
        base_labels = {"target": target, "target_type": target_type}

        self.registry.gauge(
            "sre_posture_score",
            posture_score,
            labels=base_labels,
            help_text="Security posture score for the target (0-1).",
        )
        self.registry.gauge(
            "sre_posture_critical_findings",
            critical_findings,
            labels=base_labels,
            help_text="Number of critical security findings for the target.",
        )
        self.registry.gauge(
            "sre_posture_failed_checks",
            failed_checks,
            labels=base_labels,
            help_text="Number of failed security checks for the target.",
        )

    def record_incident_metrics(
        self,
        open_incidents: int,
        critical_incidents: int,
        mean_time_to_ack_seconds: Optional[float],
    ) -> None:
        self.registry.gauge(
            "sre_open_incidents_total",
            open_incidents,
            help_text="Total number of open (unresolved) security incidents.",
        )
        self.registry.gauge(
            "sre_critical_incidents_total",
            critical_incidents,
            help_text="Total number of critical unresolved security incidents.",
        )
        if mean_time_to_ack_seconds is not None:
            self.registry.gauge(
                "sre_mean_time_to_ack_seconds",
                mean_time_to_ack_seconds,
                help_text="Mean time to acknowledge incidents in seconds.",
            )
