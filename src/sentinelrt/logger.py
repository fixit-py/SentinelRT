from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .data import FeatureRecord
from .model import Prediction


@dataclass(slots=True)
class LogEntry:
    timestamp: str
    prediction: str
    confidence: float
    latency_ms: float
    source_timestamp: str
    raw_label: str | None


class EventLogger:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: FeatureRecord, prediction: Prediction) -> LogEntry:
        entry = LogEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            prediction=prediction.label,
            confidence=prediction.confidence,
            latency_ms=prediction.latency_ms,
            source_timestamp=record.timestamp,
            raw_label=record.label,
        )
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(asdict(entry), separators=(",", ":")) + "\n")
        return entry

