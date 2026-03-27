"""
influxdb_writer.py
------------------
InfluxDB time-series metric ingestion.
Writes SRE metrics as InfluxDB line protocol for Grafana dashboard consumption.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Optional, Any


@dataclass
class InfluxPoint:
    """
    Represents a single InfluxDB data point in line protocol format.
    measurement,tag1=val1,tag2=val2 field1=val1,field2=val2 timestamp_ns
    """
    measurement: str
    tags: Dict[str, str] = field(default_factory=dict)
    fields: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_line_protocol(self) -> str:
        """Render as InfluxDB line protocol string."""
        tag_str = ""
        if self.tags:
            tag_parts = [f"{k}={v}" for k, v in sorted(self.tags.items())]
            tag_str = "," + ",".join(tag_parts)

        field_parts = []
        for k, v in self.fields.items():
            if isinstance(v, bool):
                field_parts.append(f"{k}={str(v).lower()}")
            elif isinstance(v, int):
                field_parts.append(f"{k}={v}i")
            elif isinstance(v, float):
                field_parts.append(f"{k}={v}")
            elif isinstance(v, str):
                field_parts.append(f'{k}="{v}"')
            else:
                field_parts.append(f"{k}={v}")

        field_str = ",".join(field_parts)
        ts_ns = int(self.timestamp.timestamp() * 1_000_000_000)

        return f"{self.measurement}{tag_str} {field_str} {ts_ns}"


class InfluxDBBuffer:
    """
    In-memory buffer that accumulates InfluxDB points before batch write.
    Simulates the influxdb-client write API without requiring a live connection.
    """

    def __init__(self, bucket: str = "sre_metrics", org: str = "twinstream") -> None:
        self.bucket = bucket
        self.org = org
        self._buffer: List[InfluxPoint] = []
        self._flushed_batches: List[List[InfluxPoint]] = []

    def write_point(self, point: InfluxPoint) -> None:
        self._buffer.append(point)

    def flush(self) -> List[str]:
        """Flush buffer and return line protocol strings."""
        lines = [p.to_line_protocol() for p in self._buffer]
        self._flushed_batches.append(list(self._buffer))
        self._buffer.clear()
        return lines

    def buffer_size(self) -> int:
        return len(self._buffer)

    def total_points_written(self) -> int:
        return sum(len(batch) for batch in self._flushed_batches)

    def all_flushed_points(self) -> List[InfluxPoint]:
        points = []
        for batch in self._flushed_batches:
            points.extend(batch)
        return points


class SREInfluxWriter:
    """
    Writes SRE metrics to InfluxDB via the buffer layer.
    Provides convenience methods for common SRE metric writes.
    """

    def __init__(self, buffer: Optional[InfluxDBBuffer] = None) -> None:
        self.buffer = buffer or InfluxDBBuffer()

    def write_pipeline_health(
        self,
        pipeline_id: str,
        compliance_score: float,
        deployment_freq: float,
        change_failure_rate: float,
        security_block_rate: float,
    ) -> None:
        point = InfluxPoint(
            measurement="pipeline_health",
            tags={"pipeline_id": pipeline_id},
            fields={
                "compliance_score": compliance_score,
                "deployment_frequency": deployment_freq,
                "change_failure_rate": change_failure_rate,
                "security_block_rate": security_block_rate,
            },
        )
        self.buffer.write_point(point)

    def write_posture_score(
        self,
        target: str,
        target_type: str,
        posture_score: float,
        critical_count: int,
        failed_count: int,
    ) -> None:
        point = InfluxPoint(
            measurement="infrastructure_posture",
            tags={"target": target, "target_type": target_type},
            fields={
                "posture_score": posture_score,
                "critical_findings": critical_count,
                "failed_checks": failed_count,
            },
        )
        self.buffer.write_point(point)

    def write_incident_metrics(
        self,
        open_count: int,
        critical_count: int,
        mtta_seconds: Optional[float] = None,
    ) -> None:
        fields: Dict[str, Any] = {
            "open_incidents": open_count,
            "critical_incidents": critical_count,
        }
        if mtta_seconds is not None:
            fields["mtta_seconds"] = mtta_seconds

        point = InfluxPoint(
            measurement="security_incidents",
            tags={"environment": "production"},
            fields=fields,
        )
        self.buffer.write_point(point)

    def write_slo_status(
        self,
        service: str,
        availability: float,
        latency_p99_ms: float,
        error_rate: float,
        slo_met: bool,
    ) -> None:
        point = InfluxPoint(
            measurement="slo_status",
            tags={"service": service},
            fields={
                "availability": availability,
                "latency_p99_ms": latency_p99_ms,
                "error_rate": error_rate,
                "slo_met": slo_met,
            },
        )
        self.buffer.write_point(point)

    def flush(self) -> List[str]:
        return self.buffer.flush()
