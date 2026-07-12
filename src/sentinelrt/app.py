from __future__ import annotations

from .config import AppConfig
from .server import serve


def main() -> None:
    config = AppConfig()
    serve(config)
