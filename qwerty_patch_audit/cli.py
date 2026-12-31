"""Command line interface for Qwerty Patch Audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import QwertyConfig
from .metrics import QwertyMetrics
from .patch_fetcher import QwertyPatchFetcher
from .report import QwertyReportExporter


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qwerty-patch-audit",
        description="Classify OSV security fix patches and verify symbolic trigger coverage.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="show catalog and patch cache status")
    p_status.add_argument("--catalog", type=Path, default=None)

    p_fetch = sub.add_parser("fetch", help="refresh OSV catalog and cached fix patches")
    p_fetch.add_argument("--limit-per-package", type=int, default=2)
    p_fetch.add_argument("--tls-verify", action="store_true", default=False)

    p_analyze = sub.add_parser("analyze", help="run the full analysis and export results")
    p_analyze.add_argument("--limit", type=int, default=None)
    p_analyze.add_argument("--out", type=Path, default=None)

    p_verify = sub.add_parser("verify", help="analyze one advisory by ID")
    p_verify.add_argument("advisory_id", help="e.g. GHSA-cpwx-vrp4-4pq7")

    return parser


def _cmd_status(args, config):
    fetcher = QwertyPatchFetcher(config)
    advisories = fetcher.load_catalog(args.catalog)
    info = fetcher.status(advisories)
    info["packages"] = len({a.package for a in advisories})
    print(json.dumps(info, indent=2))


def _cmd_fetch(args, config):
    from scripts.fetch_osv_snapshot import DEFAULT_PACKAGES, build_catalog

    advisories = build_catalog(DEFAULT_PACKAGES, args.limit_per_package, config)
    fetcher = QwertyPatchFetcher(config)
    fetched = 0
    for adv in advisories:
        try:
            text = fetcher.fetch(adv.repo, adv.commit, refresh=True)
            adv.patch_subject = fetcher.subject_from_patch(text)
            fetched += 1
        except Exception as exc:
            print(f"[warn] {adv.id}: {exc}", file=sys.stderr)
    import json as _json
    payload = _json.loads(config.catalog_path.read_text(encoding="utf-8"))
    subjects = {a.id: a.patch_subject for a in advisories}
    for entry in payload["advisories"]:
        entry["patch_subject"] = subjects.get(entry["id"], "")
    config.catalog_path.write_text(_json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"advisories": len(advisories), "patches_fetched": fetched}))


def _cmd_analyze(args, config):
    from .pipeline import QwertyPatchAuditor

    auditor = QwertyPatchAuditor(config)
    records = auditor.analyze_all(limit=args.limit)
    out = args.out or config.results_dir
    paths = QwertyReportExporter().export_all(records, out)
    summary = QwertyMetrics.summarize(records)
    (out / "metrics.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "metrics.md").write_text(QwertyMetrics.to_markdown(summary), encoding="utf-8")
    print(json.dumps({"version": __version__, "exports": [str(p) for p in paths], "metrics": summary},
                     indent=2, ensure_ascii=False))


def _cmd_verify(args, config):
    from .pipeline import QwertyPatchAuditor

    auditor = QwertyPatchAuditor(config)
    matches = [a for a in auditor.load_advisories() if a.id.lower() == args.advisory_id.lower()]
    if not matches:
        raise SystemExit(f"advisory not found in catalog: {args.advisory_id}")
    rec = auditor.analyze(matches[0])
    print(json.dumps(rec.to_dict(), indent=2, ensure_ascii=False))


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    config = QwertyConfig(verify_tls=args.tls_verify if hasattr(args, "tls_verify") else True)
    commands = {
        "status": _cmd_status,
        "fetch": _cmd_fetch,
        "analyze": _cmd_analyze,
        "verify": _cmd_verify,
    }
    commands[args.command](args, config)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
