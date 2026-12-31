#!/usr/bin/env python3
"""Build a reproducible offline OSV advisory catalog with fix-commit links."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from qwerty_patch_audit.config import QwertyConfig
from qwerty_patch_audit.osv_client import QwertyOsvClient

DEFAULT_PACKAGES = [
    "jinja2", "werkzeug", "requests", "urllib3", "pyyaml", "pillow",
    "django", "flask", "aiohttp", "cryptography", "tornado", "starlette",
    "lxml", "setuptools", "paramiko", "httpx", "sqlalchemy", "celery",
]


def build_catalog(packages, limit_per_package, config):
    client = QwertyOsvClient(config)
    advisories = []
    seen_ids = set()
    seen_commits = set()
    for pkg in packages:
        try:
            vulns = client.query_package(pkg)
        except Exception as exc:  # keep going on a single package failure
            print(f"[warn] OSV query failed for {pkg}: {exc}", file=sys.stderr)
            continue
        taken = 0
        for raw in vulns:
            if taken >= limit_per_package:
                break
            vid = raw.get("id", "")
            if not vid.startswith("GHSA-") or vid in seen_ids:
                continue
            adv = QwertyOsvClient.advisory_from_osv(raw, pkg)
            if adv is None or not adv.summary or (adv.repo, adv.commit) in seen_commits:
                continue
            seen_ids.add(vid)
            seen_commits.add((adv.repo, adv.commit))
            advisories.append(adv)
            taken += 1
        print(f"[osv] {pkg}: {taken} advisories retained")
    config.ensure_dirs()
    payload = {
        "source": "https://api.osv.dev/v1",
        "packages": list(packages),
        "count": len(advisories),
        "advisories": [a.to_dict() for a in advisories],
    }
    config.catalog_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[osv] wrote {len(advisories)} entries to {config.catalog_path}")
    return advisories


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", nargs="+", default=DEFAULT_PACKAGES)
    parser.add_argument("--limit-per-package", type=int, default=2)
    parser.add_argument("--tls-verify", action="store_true", default=False)
    args = parser.parse_args(argv)
    config = QwertyConfig(verify_tls=args.tls_verify)
    build_catalog(args.packages, args.limit_per_package, config)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
