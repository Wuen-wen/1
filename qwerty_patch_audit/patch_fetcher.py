"""Cache-first downloader for GitHub commit patches."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional

import requests
import urllib3

from .config import QwertyConfig
from .models import Advisory

SUBJECT_RE = re.compile(r"^Subject:\s*\[PATCH[^\]]*\]\s*(.*)$", re.M)


class QwertyPatchFetcher:
    """Load cached `.patch` snapshots or fetch them from GitHub on demand."""

    def __init__(self, config: Optional[QwertyConfig] = None, session=None):
        self.config = config or QwertyConfig()
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", self.config.user_agent)
        if not self.config.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @staticmethod
    def subject_from_patch(text: str) -> str:
        m = SUBJECT_RE.search(text)
        return m.group(1).strip() if m else ""

    def cache_path(self, sha: str) -> Path:
        return self.config.patch_dir / f"{sha}.patch"

    def load_cached(self, sha: str) -> Optional[str]:
        path = self.cache_path(sha)
        if not path.is_file():
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
        return text if "diff --git" in text else None

    def fetch(self, repo: str, sha: str, refresh: bool = False) -> str:
        if not refresh:
            cached = self.load_cached(sha)
            if cached is not None:
                return cached
        url = f"{self.config.github_raw}/{repo}/commit/{sha}.patch"
        resp = self.session.get(url, timeout=self.config.timeout, verify=self.config.verify_tls)
        resp.raise_for_status()
        text = resp.text
        if "diff --git" not in text:
            raise ValueError(f"patch response contains no diff: {url}")
        self.save(sha, text)
        return text

    def save(self, sha: str, text: str) -> Path:
        self.config.patch_dir.mkdir(parents=True, exist_ok=True)
        path = self.cache_path(sha)
        path.write_text(text, encoding="utf-8")
        return path

    def load_catalog(self, path: Optional[Path] = None) -> List[Advisory]:
        catalog_file = path or self.config.catalog_path
        data = json.loads(catalog_file.read_text(encoding="utf-8"))
        out = []
        for entry in data.get("advisories", []):
            adv = Advisory.from_dict(entry)
            adv.validate()
            if not adv.patch_subject:
                cached = self.load_cached(adv.commit)
                if cached:
                    adv.patch_subject = self.subject_from_patch(cached)
            out.append(adv)
        return out

    def fetch_subject(self, repo: str, sha: str) -> str:
        return self.subject_from_patch(self.fetch(repo, sha))

    def status(self, advisories: List[Advisory]) -> Dict[str, int]:
        cached = sum(1 for a in advisories if self.load_cached(a.commit) is not None)
        return {"total": len(advisories), "cached": cached, "missing": len(advisories) - cached}
