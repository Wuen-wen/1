#!/usr/bin/env python3
"""Run the full offline experiment and export all result artifacts."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from qwerty_patch_audit import QwertyPatchAuditor, __version__
from qwerty_patch_audit.metrics import QwertyMetrics
from qwerty_patch_audit.report import QwertyReportExporter


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--out", type=Path, default=ROOT / "results")
    args = parser.parse_args(argv)

    started = time.perf_counter()
    auditor = QwertyPatchAuditor()
    records = auditor.analyze_all(limit=args.limit)
    elapsed = round(time.perf_counter() - started, 3)

    paths = QwertyReportExporter().export_all(records, args.out)
    summary = QwertyMetrics.summarize(records)
    summary["elapsed_seconds"] = elapsed
    summary["version"] = __version__
    (args.out / "metrics.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    (args.out / "metrics.md").write_text(QwertyMetrics.to_markdown(summary), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print("artifacts:", ", ".join(str(p) for p in paths))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
