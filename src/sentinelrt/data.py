from __future__ import annotations

import csv
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .importer import resolve_dataset_source


@dataclass(slots=True)
class FeatureRecord:
    timestamp: str
    features: dict[str, float]
    label: str | None = None
    source: str = "dataset"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def iter_records(path: Path) -> Iterable[FeatureRecord]:
    if not path.exists():
        if os.environ.get("SENTINELRT_ALLOW_SYNTHETIC") == "1":
            yield from synthetic_records()
            return
        raise FileNotFoundError(f"Dataset source not found: {path}")
    resolved = resolve_dataset_source(path, Path.home() / ".cache" / "sentinelrt")
    yield from _iter_csv_records(resolved)


def _iter_csv_records(path: Path) -> Iterable[FeatureRecord]:
    with path.open(newline="", encoding="utf-8") as handle:
        yield from _iter_dict_records(csv.DictReader(handle), source="csv")


def _iter_dict_records(reader: csv.DictReader, source: str) -> Iterable[FeatureRecord]:
    for row in reader:
        timestamp = row.get("Timestamp") or row.get("timestamp") or _now_iso()
        label = row.get("class1") or row.get("class2") or row.get("class3") or row.get("label") or row.get("attack")
        features: dict[str, float] = {}
        for key, value in row.items():
            if key in {"timestamp", "Timestamp", "Date", "label", "attack", "class", "class1", "class2", "class3"}:
                continue
            coerced = _coerce_value(value)
            if coerced is None:
                continue
            features[key] = coerced
        yield FeatureRecord(timestamp=timestamp, features=features, label=label, source=source)


def _coerce_value(value: str | None) -> float | None:
    if value in ("", None):
        return None
    if value.upper() == "TRUE":
        return 1.0
    if value.upper() == "FALSE":
        return 0.0
    try:
        return float(value)
    except ValueError:
        return None


def replay_stream(records: Iterable[FeatureRecord]) -> Iterable[FeatureRecord]:
    for record in records:
        yield record


def synthetic_records() -> list[FeatureRecord]:
    base = [
        ("normal", {"duration_ms": 12, "src_bytes": 24, "dst_bytes": 30, "pps": 1, "syn_rate": 0.02, "fin_rate": 0.01}),
        ("ddos", {"duration_ms": 4, "src_bytes": 1200, "dst_bytes": 80, "pps": 96, "syn_rate": 0.91, "fin_rate": 0.02}),
        ("probe", {"duration_ms": 28, "src_bytes": 62, "dst_bytes": 16, "pps": 14, "syn_rate": 0.21, "fin_rate": 0.03}),
        ("dos", {"duration_ms": 7, "src_bytes": 430, "dst_bytes": 18, "pps": 70, "syn_rate": 0.68, "fin_rate": 0.01}),
        ("ransomware", {"duration_ms": 55, "src_bytes": 280, "dst_bytes": 260, "pps": 9, "syn_rate": 0.12, "fin_rate": 0.08}),
        ("backdoor", {"duration_ms": 19, "src_bytes": 88, "dst_bytes": 140, "pps": 8, "syn_rate": 0.08, "fin_rate": 0.10}),
        ("injection", {"duration_ms": 13, "src_bytes": 148, "dst_bytes": 200, "pps": 5, "syn_rate": 0.15, "fin_rate": 0.05}),
        ("scanning", {"duration_ms": 10, "src_bytes": 45, "dst_bytes": 12, "pps": 19, "syn_rate": 0.33, "fin_rate": 0.02}),
    ]
    timestamp = _now_iso()
    return [FeatureRecord(timestamp=timestamp, features=features, label=label, source="synthetic") for label, features in base]
