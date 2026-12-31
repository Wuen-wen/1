"""JSON, CSV, Markdown and SQLite exporters for analysis results."""

from __future__ import annotations

import csv
import json
import sqlite3
from pathlib import Path
from typing import Iterable, List

from .models import AnalysisRecord

CSV_COLUMNS = [
    "id", "package", "repo", "commit", "summary", "primary_pattern",
    "trigger_family", "verdict", "patch_effect", "modeled_guards",
    "unmodeled_guards", "touched_source_files", "added_source_lines",
    "top_score", "top_confidence", "commit_subject",
]


def _row(rec: AnalysisRecord) -> dict:
    top = max(rec.classifications, key=lambda h: h.score, default=None)
    cov = rec.coverage
    return {
        "id": rec.advisory.id,
        "package": rec.advisory.package,
        "repo": rec.advisory.repo,
        "commit": rec.advisory.commit,
        "summary": rec.advisory.summary,
        "primary_pattern": rec.primary_pattern,
        "trigger_family": cov.trigger_family if cov else "",
        "verdict": cov.verdict if cov else "INCONCLUSIVE",
        "patch_effect": cov.patch_effect if cov else "INCONCLUSIVE",
        "modeled_guards": cov.modeled_guards if cov else 0,
        "unmodeled_guards": cov.unmodeled_guards if cov else 0,
        "touched_source_files": rec.touched_source_files,
        "added_source_lines": rec.added_source_lines,
        "top_score": top.score if top else 0.0,
        "top_confidence": top.confidence if top else 0.0,
        "commit_subject": rec.commit_subject,
    }


class QwertyReportExporter:
    """Persist structured results for downstream inspection and statistics."""

    def write_json(self, records: Iterable[AnalysisRecord], path: Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = [rec.to_dict() for rec in records]
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    def write_csv(self, records: Iterable[AnalysisRecord], path: Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            for rec in records:
                writer.writerow(_row(rec))
        return path

    def write_markdown(self, records: Iterable[AnalysisRecord], path: Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = [_row(r) for r in records]
        lines = [
            "# Patch Analysis Results",
            "",
            f"Total advisories: {len(rows)}",
            "",
            "| Advisory | Package | Pattern | Trigger Family | Verdict | Modeled/Unmodeled Guards |",
            "|---|---|---|---|---|---|",
        ]
        for r in rows:
            lines.append(
                f"| {r['id']} | {r['package']} | {r['primary_pattern']} | "
                f"{r['trigger_family']} | {r['verdict']} | "
                f"{r['modeled_guards']}/{r['unmodeled_guards']} |"
            )
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def write_sqlite(self, records: Iterable[AnalysisRecord], path: Path) -> Path:
        """Store results in the `qwerty` table for relational queries."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        numeric = {"modeled_guards", "unmodeled_guards", "touched_source_files",
                   "added_source_lines", "top_score", "top_confidence"}
        cols = ", ".join(
            f'"{c}" {"NUMERIC" if c in numeric else "TEXT"}' for c in CSV_COLUMNS
        )
        quoted = ", ".join(f'"{c}"' for c in CSV_COLUMNS)
        with sqlite3.connect(str(path)) as conn:
            conn.execute(f'CREATE TABLE IF NOT EXISTS qwerty ({cols}, PRIMARY KEY ("id"))')
            placeholders = ", ".join("?" for _ in CSV_COLUMNS)
            for rec in records:
                row = _row(rec)
                conn.execute(
                    f"INSERT OR REPLACE INTO qwerty ({quoted}) VALUES ({placeholders})",
                    [row[c] for c in CSV_COLUMNS],
                )
            conn.commit()
        return path

    def export_all(self, records: Iterable[AnalysisRecord], out_dir: Path) -> List[Path]:
        records = list(records)
        out_dir = Path(out_dir)
        return [
            self.write_json(records, out_dir / "analysis.json"),
            self.write_csv(records, out_dir / "analysis.csv"),
            self.write_markdown(records, out_dir / "analysis.md"),
            self.write_sqlite(records, out_dir / "qwerty.sqlite3"),
        ]
