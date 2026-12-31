"""Multi-label patch pattern classifier with advisory semantic priors."""

from __future__ import annotations

from typing import Iterable, List, Optional, Sequence

from .ast_analyzer import LineFeature
from .models import Advisory, PatternHit
from .noise_filter import QwertyNoiseFilter
from .patterns import ADVISORY_PRIORS, score_features


class QwertyPatternClassifier:
    """Combine AST evidence with weak advisory-text priors to label fix patches."""

    def __init__(self, min_score: float = 1.0, prior_weight: float = 0.8, noise_filter=None):
        self.min_score = min_score
        self.prior_weight = prior_weight
        self.noise_filter = noise_filter or QwertyNoiseFilter()

    def classify(
        self,
        features: Sequence[LineFeature],
        advisory: Optional[Advisory] = None,
    ) -> List[PatternHit]:
        features = self.noise_filter.filter_features(features)
        hits = score_features(features)
        for hit in hits:
            if advisory is not None:
                text = f"{advisory.summary} {advisory.details}".lower()
                keywords = ADVISORY_PRIORS.get(hit.pattern, ())
                matched = [kw for kw in keywords if kw in text]
                if matched:
                    hit.score = round(hit.score + self.prior_weight * len(matched), 3)
                    hit.reasons.append("advisory_prior:" + ",".join(matched[:3]))
            hit.confidence = round(min(0.99, hit.score / (hit.score + 3.0)), 3) if hit.score > 0 else 0.0
        return [h for h in hits if h.score >= self.min_score]

    @staticmethod
    def primary(hits: Iterable[PatternHit]) -> str:
        best = max(hits, key=lambda h: h.score, default=None)
        return best.pattern if best and best.score > 0 else "UNKNOWN"
