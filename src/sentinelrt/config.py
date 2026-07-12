from dataclasses import dataclass, field
from pathlib import Path
import os


@dataclass(slots=True)
class AppConfig:
    host: str = "127.0.0.1"
    port: int = 10000
    replay_delay_seconds: float = 0.2
    data_path: Path = Path(
        os.environ.get(
            "SENTINELRT_DATA_PATH",
            str(Path.home() / "Downloads" / "xiiotid-iiot-intrusion-dataset.zip"),
        )
    )
    cache_dir: Path = Path(
        os.environ.get(
            "SENTINELRT_CACHE_DIR",
            str(Path.home() / ".cache" / "sentinelrt"),
        )
    )
    log_path: Path = Path("logs/inference.jsonl")
    model_path: Path = Path(
        os.environ.get(
            "SENTINELRT_MODEL_PATH",
            str(Path.home() / ".cache" / "sentinelrt" / "xiiotid-model.keras"),
        )
    )
    fallback_model_path: Path = Path(
        os.environ.get(
            "SENTINELRT_FALLBACK_MODEL_PATH",
            str(Path.home() / ".cache" / "sentinelrt" / "xiiotid-centroid-model.json"),
        )
    )
    attack_classes: tuple[str, ...] = (
        "BruteForce",
        "C&C",
        "Dictionary",
        "Discovering_resources",
        "Exfiltration",
        "Fake_notification",
        "False_data_injection",
        "Generic_scanning",
        "MQTT_cloud_broker_subscription",
        "MitM",
        "Modbus_register_reading",
        "Normal",
        "RDOS",
        "Reverse_shell",
        "Scanning_vulnerability",
        "TCP Relay",
        "crypto-ransomware",
        "fuzzing",
        "insider_malcious",
    )

    dashboard_title: str = "SentinelRT"
    dashboard_subtitle: str = "QNX local AI intrusion detection prototype"
    extra_metadata: dict[str, str] = field(default_factory=dict)
