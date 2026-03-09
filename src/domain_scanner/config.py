from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


TLD_OPTIONS = ("it", "com", "net", "org", "io", "ai")
DEFAULT_LETTERS = "abcdefghijklmnopqrstuvwxyz"


@dataclass(frozen=True)
class ScanConfig:
    max_concurrency: int = 120
    timeout_seconds: float = 4.0
    bootstrap_url: str = "https://data.iana.org/rdap/dns.json"
    db_path: Path = Path("data") / "domain_scanner.db"
