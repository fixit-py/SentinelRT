from src.sentinelrt import __version__
from src.sentinelrt.app import main as _main

__all__ = ["__version__", "main"]


def main() -> None:
    _main()
