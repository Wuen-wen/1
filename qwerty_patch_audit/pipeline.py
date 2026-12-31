"""End-to-end advisory -> patch -> pattern -> coverage analysis pipeline."""

from __future__ import annotations

import sys
from typing import List, Optional, Sequence

from .ast_analyzer import QwertyAstAnalyzer
from .classifier import QwertyPatternClassifier
from .config import QwertyConfig
from .coverage import QwertyCoverageVerifier
from .diff_parser import parse_patch
from .models import Advisory, AnalysisRecord, CoverageResult
from .noise_filter import QwertyNoiseFilter
from .patch_fetcher import QwertyPatchFetcher


class QwertyPatchAuditor:
    """Orchestrate every stage of fix-patch classification and coverage checking."""

    def __init__(self, config: Optional[QwertyConfig] = None):
        self.config = config or QwertyConfig()
        self.fetcher = QwertyPatchFetcher(self.config)
        self.parser = parse_patch
        self.noise_filter = QwertyNoiseFilter()
        self.ast_analyzer = QwertyAstAnalyzer()
        self.classifier = QwertyPatternClassifier(noise_filter=self.noise_filter)
        self.verifier = QwertyCoverageVerifier(config=self.config)

    def load_advisories(self) -> List[Advisory]:
        return self.fetcher.load_catalog()

    def analyze(self, advisory: Advisory) -> AnalysisRecord:
        try:
            patch_text = self.fetcher.fetch(advisory.repo, advisory.commit)
        except Exception as exc:
            cov = CoverageResult(
                trigger_family=self.verifier.model.infer_family(advisory),
                trigger_formula="", guard_formula="",
                verdict="INCONCLUSIVE", patch_effect="INCONCLUSIVE",
                notes=[f"patch unavailable: {exc}"],
            )
            return AnalysisRecord(advisory=advisory, coverage=cov)

        files = self.parser(patch_text)
        source_files, _ = self.noise_filter.filter_files(files)
        lines, _ = self.noise_filter.clean_added_lines(source_files)
        features = self.ast_analyzer.features(lines)
        hits = self.classifier.classify(features, advisory)
        guards = self.ast_analyzer.guard_conditions(lines)
        coverage = self.verifier.verify_differential(advisory, guards)
        return AnalysisRecord(
            advisory=advisory,
            classifications=hits,
            primary_pattern=self.classifier.primary(hits),
            trigger_family=coverage.trigger_family,
            coverage=coverage,
            commit_subject=advisory.patch_subject or self.fetcher.subject_from_patch(patch_text),
            touched_source_files=len(source_files),
            added_source_lines=len(lines),
        )

    def analyze_all(
        self,
        advisories: Optional[Sequence[Advisory]] = None,
        limit: Optional[int] = None,
        progress: bool = True,
    ) -> List[AnalysisRecord]:
        items = list(advisories if advisories is not None else self.load_advisories())
        if limit is not None:
            items = items[:limit]
        records: List[AnalysisRecord] = []
        for idx, adv in enumerate(items, 1):
            try:
                records.append(self.analyze(adv))
            except Exception as exc:  # isolate failures per advisory
                cov = CoverageResult(
                    trigger_family=self.verifier.model.infer_family(adv),
                    trigger_formula="", guard_formula="",
                    verdict="INCONCLUSIVE", patch_effect="INCONCLUSIVE",
                    notes=[f"analysis error: {type(exc).__name__}: {exc}"],
                )
                records.append(AnalysisRecord(advisory=adv, coverage=cov))
            if progress:
                print(f"[{idx}/{len(items)}] {adv.id} -> {records[-1].primary_pattern} / "
                      f"{records[-1].coverage.verdict if records[-1].coverage else 'NONE'}",
                      file=sys.stderr)
        return records
