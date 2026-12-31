"""Runtime configuration for Qwerty Patch Audit."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class QwertyConfig:
    """Paths and network options shared by all analysis stages."""

    root: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)
    osv_api: str = "https://api.osv.dev/v1"
    github_raw: str = "https://github.com"
    timeout: float = 20.0
    verify_tls: bool = field(
        default_factory=lambda: os.getenv("QWERTY_TLS_VERIFY", "1") != "0"
    )
    user_agent: str = "qwerty-patch-audit/0.1.0"
    max_solver_ms: int = 5000

    @property
    def data_dir(self) -> Path:
        return self.root / "data"

    @property
    def patch_dir(self) -> Path:
        return self.data_dir / "patches"

    @property
    def catalog_path(self) -> Path:
        return self.data_dir / "catalog.json"

    @property
    def results_dir(self) -> Path:
        return self.root / "results"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.patch_dir, self.results_dir):
            d.mkdir(parents=True, exist_ok=True)
