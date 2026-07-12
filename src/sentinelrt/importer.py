from __future__ import annotations

import csv
import io
import json
import shutil
import zipfile
from pathlib import Path


def resolve_dataset_source(source: Path, cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    if not source.exists():
        raise FileNotFoundError(f"Dataset source not found: {source}")
    if source.suffix.lower() != ".zip":
        return source
    return extract_dataset_zip(source, cache_dir)


def extract_dataset_zip(zip_path: Path, cache_dir: Path) -> Path:
    extracted_csv = cache_dir / "X-IIoTID dataset.csv"
    marker = cache_dir / ".import-manifest.json"
    zip_stat = zip_path.stat()
    if extracted_csv.exists() and marker.exists():
        try:
            manifest = json.loads(marker.read_text(encoding="utf-8"))
            if manifest.get("source_size") == zip_stat.st_size and manifest.get("source_mtime_ns") == zip_stat.st_mtime_ns:
                return extracted_csv
        except Exception:
            pass

    with zipfile.ZipFile(zip_path) as archive:
        member = next((name for name in archive.namelist() if name.lower().endswith(".csv")), None)
        if member is None:
            raise FileNotFoundError(f"No CSV found in archive: {zip_path}")
        with archive.open(member) as raw_handle, extracted_csv.open("wb") as out_handle:
            shutil.copyfileobj(raw_handle, out_handle)

    marker.write_text(
        json.dumps(
            {
                "source_path": str(zip_path),
                "source_size": zip_stat.st_size,
                "source_mtime_ns": zip_stat.st_mtime_ns,
                "member": member,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return extracted_csv

