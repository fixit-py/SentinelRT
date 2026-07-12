from __future__ import annotations

import csv
import json
import math
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .data import FeatureRecord, _coerce_value
from .importer import resolve_dataset_source


TF_MAX_ROWS = int(os.environ.get("SENTINELRT_TF_MAX_ROWS", "25000"))
TF_EPOCHS = int(os.environ.get("SENTINELRT_TF_EPOCHS", "4"))


@dataclass(slots=True)
class Prediction:
    label: str
    confidence: float
    latency_ms: float


class LocalModel(Protocol):
    def predict(self, record: FeatureRecord) -> Prediction:
        ...


def _softmax(values: list[float]) -> list[float]:
    if not values:
        return []
    peak = max(values)
    exps = [math.exp(v - peak) for v in values]
    total = sum(exps) or 1.0
    return [value / total for value in exps]


def _load_tensorflow():
    try:
        import tensorflow as tf  # type: ignore

        return tf
    except Exception as exc:  # pragma: no cover - exercised only when tf missing
        raise ImportError("TensorFlow is not installed") from exc


class PrototypeModel:
    def __init__(self, attack_classes: tuple[str, ...]):
        self.attack_classes = attack_classes
        self.weights: dict[str, dict[str, float]] = {
            "BruteForce": {"total_packets": 0.08, "Login_attempt": 1.2, "Scr_pkts": 0.01},
            "C&C": {"Des_bytes": 0.015, "Scr_bytes": 0.004, "is_with_payload": 0.8},
            "Dictionary": {"Login_attempt": 1.1, "Succesful_login": -0.6, "Scr_pkts": 0.008},
            "Discovering_resources": {"Scr_pkts": 0.04, "paket_rate": 0.002},
            "Exfiltration": {"Des_bytes": 0.02, "byte_rate": 0.00002, "Scr_bytes": -0.002},
            "Fake_notification": {"OSSEC_alert": 0.6, "OSSEC_alert_level": 0.8},
            "False_data_injection": {"is_privileged": 0.8, "Process_activity": 0.6},
            "Generic_scanning": {"Scr_pkts": 0.03, "Scr_port": 0.001, "Des_port": -0.0005},
            "MQTT_cloud_broker_subscription": {"Service": 0.2, "Protocol": 0.2},
            "MitM": {"Des_bytes": 0.009, "Scr_bytes": 0.009, "FIN or RST": 0.7},
            "Modbus_register_reading": {"Des_port": 0.01, "Service": 0.2, "Scr_pkts": 0.01},
            "Normal": {"byte_rate": -0.00001, "paket_rate": -0.002},
            "RDOS": {"Scr_pkts": 0.02, "Scr_bytes": 0.002, "total_packets": 0.04},
            "Reverse_shell": {"Process_activity": 0.8, "File_activity": 0.6, "is_privileged": 0.7},
            "Scanning_vulnerability": {"Scr_pkts": 0.05, "Des_port": 0.002, "paket_rate": 0.002},
            "TCP Relay": {"Scr_bytes": 0.01, "Des_bytes": 0.01, "total_bytes": 0.002},
            "crypto-ransomware": {"File_activity": 0.9, "Process_activity": 0.8},
            "fuzzing": {"Scr_pkts": 0.05, "missed_bytes": 0.01},
            "insider_malcious": {"is_privileged": 0.9, "read_write_physical.process": 0.6},
        }

    def predict(self, record: FeatureRecord) -> Prediction:
        start = time.perf_counter()
        scores = []
        for label in self.attack_classes:
            weights = self.weights.get(label, {})
            score = 0.0
            for key, weight in weights.items():
                score += weight * record.features.get(key, 0.0)
            scores.append(score)
        probabilities = _softmax(scores)
        best_index = max(range(len(probabilities)), key=probabilities.__getitem__)
        latency_ms = (time.perf_counter() - start) * 1000.0
        return Prediction(
            label=self.attack_classes[best_index],
            confidence=round(probabilities[best_index], 4),
            latency_ms=round(latency_ms, 3),
        )


@dataclass(slots=True)
class CentroidClassStats:
    count: int
    mean: dict[str, float]
    variance: dict[str, float]


class CentroidModel:
    def __init__(self, model_path: Path, attack_classes: tuple[str, ...]):
        self.model_path = model_path
        self.attack_classes = attack_classes
        artifact = json.loads(model_path.read_text(encoding="utf-8"))
        self.feature_names: list[str] = artifact["feature_names"]
        self.class_priors: dict[str, float] = artifact["class_priors"]
        self.class_stats: dict[str, CentroidClassStats] = {
            label: CentroidClassStats(
                count=stats["count"],
                mean=stats["mean"],
                variance=stats["variance"],
            )
            for label, stats in artifact["classes"].items()
        }

    def predict(self, record: FeatureRecord) -> Prediction:
        start = time.perf_counter()
        scores: list[float] = []
        for label in self.attack_classes:
            stats = self.class_stats.get(label)
            if stats is None:
                scores.append(-1e9)
                continue
            distance = 0.0
            for name in self.feature_names:
                value = record.features.get(name, 0.0)
                mean = stats.mean.get(name, 0.0)
                variance = max(stats.variance.get(name, 1.0), 1e-6)
                distance += ((value - mean) ** 2) / variance
            prior = self.class_priors.get(label, 1e-9)
            scores.append(-0.5 * distance + math.log(prior))
        probabilities = _softmax(scores)
        best_index = max(range(len(probabilities)), key=probabilities.__getitem__)
        latency_ms = (time.perf_counter() - start) * 1000.0
        return Prediction(
            label=self.attack_classes[best_index],
            confidence=round(probabilities[best_index], 4),
            latency_ms=round(latency_ms, 3),
        )


class TensorFlowModel:
    def __init__(self, model_path: Path):
        tf = _load_tensorflow()
        self._tf = tf
        self.model_path = model_path
        self.model = tf.keras.models.load_model(model_path)
        metadata_path = model_path.with_suffix(".meta.json")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        self.attack_classes: tuple[str, ...] = tuple(metadata["attack_classes"])
        self.feature_names: list[str] = list(metadata["feature_names"])

    def predict(self, record: FeatureRecord) -> Prediction:
        start = time.perf_counter()
        feature_vector = [record.features.get(name, 0.0) for name in self.feature_names]
        tensor = self._tf.convert_to_tensor([feature_vector], dtype=self._tf.float32)
        outputs = self.model(tensor, training=False).numpy()[0].tolist()
        probabilities = _softmax(outputs)
        best_index = max(range(len(probabilities)), key=probabilities.__getitem__)
        latency_ms = (time.perf_counter() - start) * 1000.0
        return Prediction(
            label=self.attack_classes[best_index],
            confidence=round(probabilities[best_index], 4),
            latency_ms=round(latency_ms, 3),
        )


def _feature_columns(fieldnames: list[str]) -> list[str]:
    excluded = {
        "Date",
        "Timestamp",
        "Scr_IP",
        "Scr_port",
        "Des_IP",
        "Des_port",
        "Protocol",
        "Service",
        "Conn_state",
        "class1",
        "class2",
        "class3",
    }
    return [name for name in fieldnames if name not in excluded]


def _stream_training_rows(
    csv_path: Path,
    feature_names: list[str],
    attack_classes: tuple[str, ...],
    limit: int,
) -> tuple[list[list[float]], list[int]]:
    label_to_index = {label: index for index, label in enumerate(attack_classes)}
    features: list[list[float]] = []
    labels: list[int] = []
    with csv_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            label = row.get("class1") or row.get("class2") or row.get("class3")
            if label not in label_to_index:
                continue
            vector: list[float] = []
            for name in feature_names:
                vector.append(_coerce_value(row.get(name)) or 0.0)
            features.append(vector)
            labels.append(label_to_index[label])
            if limit and len(features) >= limit:
                break
    return features, labels


def train_tensorflow_model(dataset_path: Path, model_path: Path, attack_classes: tuple[str, ...]) -> Path:
    tf = _load_tensorflow()
    resolved = resolve_dataset_source(dataset_path, model_path.parent)
    with resolved.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        feature_names = _feature_columns(reader.fieldnames or [])

    x, y = _stream_training_rows(resolved, feature_names, attack_classes, TF_MAX_ROWS)
    if not x:
        raise ValueError("No training rows found for TensorFlow model")

    feature_count = len(feature_names)
    num_classes = len(attack_classes)
    split_index = max(1, int(len(x) * 0.8))
    x_train, x_val = x[:split_index], x[split_index:] or x[:1]
    y_train, y_val = y[:split_index], y[split_index:] or y[:1]

    normalizer = tf.keras.layers.Normalization()
    normalizer.adapt(x_train)

    model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=(feature_count,)),
            normalizer,
            tf.keras.layers.Dense(128, activation="relu"),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(64, activation="relu"),
            tf.keras.layers.Dense(num_classes, activation="softmax"),
        ]
    )
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=1e-3),
        loss="sparse_categorical_crossentropy",
        metrics=["accuracy"],
    )
    model.fit(x_train, y_train, validation_data=(x_val, y_val), epochs=TF_EPOCHS, verbose=0)

    model_path.parent.mkdir(parents=True, exist_ok=True)
    model.save(model_path)
    model_path.with_suffix(".meta.json").write_text(
        json.dumps(
            {
                "attack_classes": list(attack_classes),
                "feature_names": feature_names,
                "feature_count": feature_count,
                "training_rows": len(x),
                "tf_epochs": TF_EPOCHS,
                "source_path": str(resolved),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return model_path


def train_centroid_model(dataset_path: Path, model_path: Path, attack_classes: tuple[str, ...]) -> Path:
    resolved = resolve_dataset_source(dataset_path, model_path.parent)
    with resolved.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames or []
        feature_names = _feature_columns(fieldnames)
        class_sums: dict[str, dict[str, float]] = {label: {name: 0.0 for name in feature_names} for label in attack_classes}
        class_sumsq: dict[str, dict[str, float]] = {label: {name: 0.0 for name in feature_names} for label in attack_classes}
        class_counts: dict[str, int] = {label: 0 for label in attack_classes}

        for row in reader:
            label = row.get("class1") or row.get("class2") or row.get("class3")
            if label not in attack_classes:
                continue
            class_counts[label] += 1
            for name in feature_names:
                coerced = _coerce_value(row.get(name))
                if coerced is None:
                    continue
                class_sums[label][name] += coerced
                class_sumsq[label][name] += coerced * coerced

    total = sum(class_counts.values()) or 1
    artifact = {
        "feature_names": feature_names,
        "class_priors": {label: class_counts[label] / total for label in attack_classes if class_counts[label] > 0},
        "classes": {},
    }
    for label in attack_classes:
        count = class_counts[label]
        if count == 0:
            continue
        means = {name: class_sums[label][name] / count for name in feature_names}
        variance = {
            name: max(class_sumsq[label][name] / count - means[name] ** 2, 1e-6)
            for name in feature_names
        }
        artifact["classes"][label] = {
            "count": count,
            "mean": means,
            "variance": variance,
        }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    model_path.write_text(json.dumps(artifact, separators=(",", ":")), encoding="utf-8")
    return model_path


def load_model(model_path: Path, attack_classes: tuple[str, ...]) -> LocalModel:
    try:
        if model_path.exists():
            if model_path.suffix.lower() == ".keras":
                return TensorFlowModel(model_path)
            return CentroidModel(model_path, attack_classes)
    except Exception:
        pass

    fallback = model_path.with_name("xiiotid-centroid-model.json")
    if fallback.exists():
        return CentroidModel(fallback, attack_classes)
    return PrototypeModel(attack_classes)

