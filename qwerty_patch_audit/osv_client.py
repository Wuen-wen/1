"""OSV advisory retrieval and fix-commit reference extraction."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests
import urllib3

from .config import QwertyConfig
from .models import Advisory

COMMIT_URL = re.compile(
    r"https?://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)"
    r"/commit/(?P<sha>[0-9a-f]{40})"
)
REPO_URL = re.compile(
    r"https?://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/?"
)


class QwertyOsvClient:
    """Thin client for the OSV.dev REST API."""

    def __init__(self, config: Optional[QwertyConfig] = None, session=None):
        self.config = config or QwertyConfig()
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", self.config.user_agent)
        if not self.config.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _get(self, path: str) -> Dict[str, Any]:
        url = f"{self.config.osv_api}{path}"
        resp = self.session.get(url, timeout=self.config.timeout, verify=self.config.verify_tls)
        resp.raise_for_status()
        return resp.json()

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.config.osv_api}{path}"
        resp = self.session.post(
            url, json=payload, timeout=self.config.timeout, verify=self.config.verify_tls
        )
        resp.raise_for_status()
        return resp.json()

    def get_vuln(self, vuln_id: str) -> Dict[str, Any]:
        return self._get(f"/vulns/{vuln_id}")

    def query_package(self, name: str, ecosystem: str = "PyPI") -> List[Dict[str, Any]]:
        data = self._post("/query", {"package": {"name": name, "ecosystem": ecosystem}})
        return data.get("vulns", [])

    @staticmethod
    def extract_fix_commits(references: Iterable[Dict[str, Any]]) -> List[Tuple[str, str, str, str]]:
        """Return (owner/repo, sha, full_url, reference_type) tuples."""
        out: List[Tuple[str, str, str, str]] = []
        seen = set()
        for ref in references:
            url = ref.get("url", "")
            m = COMMIT_URL.search(url)
            if not m:
                continue
            slug = f"{m.group('owner')}/{m.group('repo')}"
            sha = m.group("sha")
            if (slug, sha) in seen:
                continue
            seen.add((slug, sha))
            out.append((slug, sha, url, ref.get("type", "")))
        return out

    @staticmethod
    def extract_repo(references: Iterable[Dict[str, Any]]) -> str:
        for ref in references:
            if ref.get("type") == "PACKAGE":
                m = REPO_URL.search(ref.get("url", ""))
                if m:
                    return f"{m.group('owner')}/{m.group('repo')}"
        return ""

    @classmethod
    def advisory_from_osv(cls, raw: Dict[str, Any], package: str) -> Optional[Advisory]:
        refs = raw.get("references", [])
        commits = cls.extract_fix_commits(refs)
        if not commits:
            return None
        repo, sha, url, _ = commits[0]
        fixed: List[str] = []
        for aff in raw.get("affected", []):
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev:
                        fixed.append(ev["fixed"])
        aliases = raw.get("aliases", [])
        cves = [a for a in aliases if a.startswith("CVE-")]
        return Advisory(
            id=raw.get("id", ""),
            package=package,
            summary=raw.get("summary", ""),
            details=raw.get("details", ""),
            ecosystem="PyPI",
            cve_ids=cves,
            fixed_versions=sorted(set(fixed)),
            severity=(raw.get("database_specific") or {}).get("severity", ""),
            published=raw.get("published", ""),
            repo=repo or cls.extract_repo(refs),
            commit=sha,
            source_url=url,
        )
