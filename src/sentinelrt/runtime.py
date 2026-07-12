from __future__ import annotations

import json
import queue
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path

from .config import AppConfig
from .data import FeatureRecord, iter_records
from .importer import resolve_dataset_source
from .logger import EventLogger
from .model import Prediction, load_model, train_centroid_model, train_tensorflow_model


@dataclass(slots=True)
class RuntimeSnapshot:
    status: str = "idle"
    current_prediction: str = "-"
    current_confidence: float = 0.0
    current_latency_ms: float = 0.0
    processed_records: int = 0
    attack_distribution: dict[str, int] = field(default_factory=dict)
    predicted_distribution: dict[str, int] = field(default_factory=dict)
    recent_events: list[dict[str, object]] = field(default_factory=list)
    last_update: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "current_prediction": self.current_prediction,
            "current_confidence": self.current_confidence,
            "current_latency_ms": self.current_latency_ms,
            "processed_records": self.processed_records,
            "attack_distribution": self.attack_distribution,
            "predicted_distribution": self.predicted_distribution,
            "recent_events": self.recent_events,
            "last_update": self.last_update,
        }


class SentinelRuntime:
    def __init__(self, config: AppConfig):
        self.config = config
        self.dataset_path = resolve_dataset_source(config.data_path, config.cache_dir)
        self._ensure_model()
        self.model = load_model(config.model_path, config.attack_classes)
        self.logger = EventLogger(config.log_path)
        self.state = RuntimeSnapshot()
        self._events: list[queue.Queue[str]] = []
        self._state_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._distribution = Counter()
        self._predicted_distribution = Counter()
        self._recent = deque(maxlen=20)

    def _ensure_model(self) -> None:
        if self.config.model_path.exists() or self.config.fallback_model_path.exists():
            return
        try:
            train_tensorflow_model(self.config.data_path, self.config.model_path, self.config.attack_classes)
        except Exception:
            train_centroid_model(self.config.data_path, self.config.fallback_model_path, self.config.attack_classes)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="sentinelrt-replay", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=2.0)

    def subscribe(self) -> queue.Queue[str]:
        channel: queue.Queue[str] = queue.Queue()
        self._events.append(channel)
        return channel

    def snapshot(self) -> dict[str, object]:
        with self._state_lock:
            return self.state.to_dict()

    def _broadcast(self, payload: dict[str, object]) -> None:
        message = json.dumps(payload, separators=(",", ":"))
        for channel in list(self._events):
            try:
                channel.put_nowait(message)
            except Exception:
                continue

    def _update_state(self, record: FeatureRecord, prediction: Prediction) -> None:
        event = {
            "timestamp": record.timestamp,
            "prediction": prediction.label,
            "confidence": prediction.confidence,
            "latency_ms": prediction.latency_ms,
            "source": record.source,
            "raw_label": record.label,
        }
        if record.label:
            self._distribution[record.label] += 1
        self._predicted_distribution[prediction.label] += 1
        self._recent.appendleft(event)
        with self._state_lock:
            self.state.status = "running"
            self.state.current_prediction = prediction.label
            self.state.current_confidence = prediction.confidence
            self.state.current_latency_ms = prediction.latency_ms
            self.state.processed_records += 1
            self.state.attack_distribution = dict(self._distribution)
            self.state.predicted_distribution = dict(self._predicted_distribution)
            self.state.recent_events = list(self._recent)
            self.state.last_update = record.timestamp
        self._broadcast({"type": "event", "event": event, "state": self.snapshot()})

    def _run(self) -> None:
        with self._state_lock:
            self.state.status = "running"
        self._broadcast({"type": "state", "state": self.snapshot()})
        while not self._stop_event.is_set():
            for record in iter_records(self.dataset_path):
                if self._stop_event.is_set():
                    break
                prediction = self.model.predict(record)
                self.logger.write(record, prediction)
                self._update_state(record, prediction)
                time.sleep(self.config.replay_delay_seconds)
        with self._state_lock:
            self.state.status = "stopped"
        self._broadcast({"type": "state", "state": self.snapshot()})
