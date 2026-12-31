"""Integration tests for the full analysis pipeline, exporters and CLI."""

import json
import sqlite3

from qwerty_patch_audit import QwertyPatchAuditor, __version__
from qwerty_patch_audit.cli import main as cli_main
from qwerty_patch_audit.metrics import QwertyMetrics
from qwerty_patch_audit.report import QwertyReportExporter


def test_pipeline_on_cached_catalog():
    auditor = QwertyPatchAuditor()
    advisories = auditor.load_advisories()
    assert len(advisories) == 35
    records = auditor.analyze_all(limit=3, progress=False)
    assert len(records) == 3
    for rec in records:
        assert rec.coverage is not None
        assert rec.coverage.differential_checked is True
        assert rec.coverage.pre_patch_satisfiable is True
        assert rec.coverage.verdict in ("COVERED", "PARTIAL_COVERED", "UNCOVERED", "INCONCLUSIVE")
        assert rec.advisory.commit in rec.advisory.source_url


def test_exporters_and_metrics(tmp_path):
    auditor = QwertyPatchAuditor()
    records = auditor.analyze_all(limit=2, progress=False)
    paths = QwertyReportExporter().export_all(records, tmp_path)
    assert len(paths) == 4
    with sqlite3.connect(str(tmp_path / "qwerty.sqlite3")) as conn:
        assert conn.execute("SELECT COUNT(*) FROM qwerty").fetchone()[0] == 2
    summary = QwertyMetrics.summarize(records)
    assert summary["total_advisories"] == 2
    assert "COVERED" in QwertyMetrics.to_markdown(summary) or "Verdict" in QwertyMetrics.to_markdown(summary)


def test_cli_status_and_verify(capsys):
    assert cli_main(["status"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["total"] == 35
    assert cli_main(["verify", "GHSA-cpwx-vrp4-4pq7"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["advisory"]["id"] == "GHSA-cpwx-vrp4-4pq7"
    assert data["coverage"]["trigger_family"] == "SANDBOX_ESCAPE"
    assert __version__ == "2.0.0"
