"""Aggregate statistics over a batch of AnalysisRecord objects."""

from __future__ import annotations

from collections import Counter
from typing import Dict, Iterable, List

from .models import AnalysisRecord


class QwertyMetrics:
    """Compute descriptive statistics for experiment reporting."""

    @staticmethod
    def summarize(records: Iterable[AnalysisRecord]) -> Dict[str, object]:
        records: List[AnalysisRecord] = list(records)
        total = len(records)
        patterns = Counter(r.primary_pattern for r in records)
        families = Counter(r.coverage.trigger_family if r.coverage else "UNKNOWN" for r in records)
        verdicts = Counter(r.coverage.verdict if r.coverage else "INCONCLUSIVE" for r in records)
        effects = Counter(r.coverage.patch_effect if r.coverage else "INCONCLUSIVE" for r in records)
        modeled = sum(r.coverage.modeled_guards if r.coverage else 0 for r in records)
        unmodeled = sum(r.coverage.unmodeled_guards if r.coverage else 0 for r in records)
        analyzable = sum(1 for r in records if r.coverage and r.coverage.modeled_guards > 0)
        return {
            "total_advisories": total,
            "packages": len({r.advisory.package for r in records}),
            "pattern_distribution": dict(patterns.most_common()),
            "trigger_family_distribution": dict(families.most_common()),
            "verdict_distribution": dict(verdicts.most_common()),
            "patch_effect_distribution": dict(effects.most_common()),
            "total_modeled_guards": modeled,
            "total_unmodeled_guards": unmodeled,
            "guard_translation_ratio": round(modeled / (modeled + unmodeled), 4) if (modeled + unmodeled) else 0.0,
            "modelable_patch_ratio": round(analyzable / total, 4) if total else 0.0,
            "avg_added_source_lines": round(sum(r.added_source_lines for r in records) / total, 2) if total else 0.0,
            "avg_touched_source_files": round(sum(r.touched_source_files for r in records) / total, 2) if total else 0.0,
        }

    @staticmethod
    def to_markdown(summary: Dict[str, object]) -> str:
        lines = [
            "# Experiment Metrics",
            "",
            f"- Advisories: {summary['total_advisories']} across {summary['packages']} PyPI packages",
            f"- Modelable patch ratio: {summary['modelable_patch_ratio']:.1%}",
            f"- Guard translation ratio: {summary['guard_translation_ratio']:.1%} "
            f"({summary['total_modeled_guards']} modeled / {summary['total_unmodeled_guards']} unmodeled)",
            f"- Average added source lines: {summary['avg_added_source_lines']}",
            "",
            "## Pattern Distribution",
            "",
            "| Pattern | Count |",
            "|---|---:|",
        ]
        for k, v in summary["pattern_distribution"].items():
            lines.append(f"| {k} | {v} |")
        lines += ["", "## Coverage Verdict Distribution", "", "| Verdict | Count |", "|---|---:|"]
        for k, v in summary["verdict_distribution"].items():
            lines.append(f"| {k} | {v} |")
        return "\n".join(lines) + "\n"
