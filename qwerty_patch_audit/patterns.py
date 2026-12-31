"""Patch pattern taxonomy and weighted AST-feature rules (v1: 3 core patterns)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .ast_analyzer import LineFeature
from .models import PatternHit

INPUT_VALIDATION = "INPUT_VALIDATION"
BOUNDARY_CHECK = "BOUNDARY_CHECK"
ESCAPING_SANITIZATION = "ESCAPING_SANITIZATION"


@dataclass(frozen=True)
class PatternRule:
    name: str
    description: str
    call_tokens: Tuple[str, ...] = ()
    string_tokens: Tuple[str, ...] = ()
    comparison_tokens: Tuple[str, ...] = ()
    ast_kinds: Tuple[str, ...] = ()
    weights: Dict[str, float] = field(default_factory=dict)


def _rule(name, description, calls=(), strings=(), comparisons=(), kinds=(), weights=None):
    return PatternRule(name, description, calls, strings, comparisons, kinds, weights or {})


PATTERN_RULES: Tuple[PatternRule, ...] = (
    _rule(
        INPUT_VALIDATION,
        "Explicit validation of untrusted input via checks, allowlists or type assertions",
        calls=("isinstance", "startswith", "endswith", "re.fullmatch", "re.match", "check_"),
        strings=("invalid", "must be", "not allowed", "forbidden", "unexpected", "unsafe"),
        comparisons=(" in ", " not in ", " == ", " != ", " isinstance"),
        kinds=("If", "Assert", "Raise"),
        weights={"guard": 2.0, "raise": 1.5, "call": 1.2, "string": 0.8, "comparison": 1.0},
    ),
    _rule(
        BOUNDARY_CHECK,
        "Size, length, depth or count limit enforced on input or resource",
        calls=("len", "min", "max", "clamp", "limit"),
        strings=("max_", "_limit", "too large", "too long", "exceed", "overflow"),
        comparisons=(" > ", " >= ", " < ", " <= "),
        kinds=("If", "Raise"),
        weights={"guard": 1.5, "comparison": 1.8, "call": 1.0, "string": 0.9},
    ),
    _rule(
        ESCAPING_SANITIZATION,
        "Encoding, escaping or sanitization of data before a sensitive sink",
        calls=("escape", "quote", "sanitize", "encode", "urlencode", "replace", "translate"),
        strings=("escape", "sanitize", "quote", "html", "&lt;", "%", "\\x"),
        weights={"call": 2.2, "string": 0.8},
    ),
)


def _contains_any(text: str, tokens: Sequence[str]) -> bool:
    low = text.lower()
    return any(tok.lower() in low for tok in tokens)


def score_features(features: Sequence[LineFeature]) -> List[PatternHit]:
    """Score each taxonomy pattern from syntactic features of added lines."""
    hits: List[PatternHit] = []
    for rule in PATTERN_RULES:
        score = 0.0
        evidence: List[str] = []
        reasons: List[str] = []
        w = rule.weights
        for feat in features:
            hit_reasons: List[str] = []
            if rule.ast_kinds and feat.ast_kind in rule.ast_kinds:
                score += w.get("guard", 1.0)
                hit_reasons.append(f"ast:{feat.ast_kind}")
            if feat.is_guard and rule.name in (INPUT_VALIDATION, BOUNDARY_CHECK):
                score += w.get("guard", 0.5)
                hit_reasons.append("guard")
            if feat.is_raise and rule.name in (INPUT_VALIDATION, BOUNDARY_CHECK):
                score += w.get("raise", 0.5)
                hit_reasons.append("raise")
            if _contains_any(" ".join(feat.calls), rule.call_tokens):
                score += w.get("call", 1.0)
                hit_reasons.append("call")
            if _contains_any(" ".join(feat.strings), rule.string_tokens):
                score += w.get("string", 0.5)
                hit_reasons.append("string")
            if _contains_any(" ".join(feat.comparisons), rule.comparison_tokens):
                score += w.get("comparison", 0.5)
                hit_reasons.append("comparison")
            if hit_reasons:
                snippet = feat.text.strip().replace("\n", " / ")[:140]
                if snippet not in evidence:
                    evidence.append(snippet)
                for r in dict.fromkeys(hit_reasons):
                    if r not in reasons:
                        reasons.append(r)
        hits.append(
            PatternHit(
                pattern=rule.name,
                score=round(score, 3),
                confidence=0.0,
                evidence=evidence[:6],
                reasons=reasons,
            )
        )
    return sorted(hits, key=lambda h: h.score, reverse=True)
