"""Patch pattern taxonomy and weighted AST-feature rules (v2: 8 patterns)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from .ast_analyzer import LineFeature
from .models import PatternHit

INPUT_VALIDATION = "INPUT_VALIDATION"
BOUNDARY_CHECK = "BOUNDARY_CHECK"
ESCAPING_SANITIZATION = "ESCAPING_SANITIZATION"
PATH_CONTAINMENT = "PATH_CONTAINMENT"
ACCESS_CONTROL = "ACCESS_CONTROL"
CRYPTO_HARDENING = "CRYPTO_HARDENING"
DESERIALIZATION_GUARD = "DESERIALIZATION_GUARD"
RESOURCE_LIMIT = "RESOURCE_LIMIT"

ADVISORY_PRIORS = {
    INPUT_VALIDATION: ("improper input validation", "injection", "invalid", "malformed"),
    BOUNDARY_CHECK: ("out-of-bounds", "overflow", "integer", "bounds"),
    ESCAPING_SANITIZATION: ("xss", "cross-site scripting", "html", "escape", "encoding"),
    PATH_CONTAINMENT: ("path traversal", "directory traversal", "special device", "arbitrary file"),
    ACCESS_CONTROL: ("sandbox", "privilege", "authentication", "authorization", "open redirect", "credential"),
    CRYPTO_HARDENING: ("cryptograph", "cipher", "tls", "certificate", "random", "signature", "key"),
    DESERIALIZATION_GUARD: ("deserializ", "pickle", "yaml", "unsafe load"),
    RESOURCE_LIMIT: ("denial of service", "dos", "unbounded", "memory", "infinite loop", "redos", "amplification"),
}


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
    _rule(
        PATH_CONTAINMENT,
        "Constrain file paths to an allowed root or reject special/traversal components",
        calls=("realpath", "abspath", "commonpath", "isabs", "resolve", "safe_join", "normpath", "splitdrive"),
        strings=("..", "commonpath", "realpath", "absolute", "device", "reserved", "con:", "nul:", "aux:"),
        comparisons=(" in ", " not in ", " == ", " != "),
        kinds=("If", "Raise"),
        weights={"call": 2.0, "string": 1.2, "guard": 1.0, "comparison": 0.8},
    ),
    _rule(
        ACCESS_CONTROL,
        "Enforce sandbox, authentication, origin or trusted-attribute checks",
        calls=("getattr_static", "check_auth", "is_safe", "verify", "safe_attr", "trusted", "has_perm", "check_host"),
        strings=("sandbox", "unsafe", "forbidden", "trusted", "origin", "permission", "auth", "redirect", "netrc", "credential"),
        kinds=("If", "Assert", "Raise"),
        weights={"call": 2.0, "string": 0.9, "guard": 1.2, "raise": 1.0},
    ),
    _rule(
        CRYPTO_HARDENING,
        "Adopt constant-time comparison, secure randomness or stricter TLS/crypto primitives",
        calls=("compare_digest", "token_hex", "token_bytes", "SystemRandom", "getrandom", "pbkdf2_hmac", "create_default_context"),
        strings=("secrets", "hmac", "sha256", "cipher", "chacha20", "poly1305", "verify_mode", "check_hostname", "tls", "ssl"),
        weights={"call": 2.4, "string": 0.9},
    ),
    _rule(
        DESERIALIZATION_GUARD,
        "Restrict loaders, object hooks or nesting depth during deserialization",
        calls=("safe_load", "safe_dump", "object_hook", "loads", "json_loads", "from_json", "check_depth"),
        strings=("safe_load", "unsafe", "loader", "pickle", "depth", "constructor", "yaml"),
        kinds=("If", "Raise"),
        weights={"call": 2.0, "string": 1.0, "guard": 0.8},
    ),
    _rule(
        RESOURCE_LIMIT,
        "Cap input size, field count, decompression ratio, iterations or time",
        calls=("limit", "max_size", "min", "max", "clamp", "sleep", "timeout", "wait"),
        strings=("max_", "_limit", "limit", "timeout", "cap", "decompress", "n_frames", "chunk_size", "too many", "exceed"),
        comparisons=(" > ", " >= ", " < ", " <= "),
        kinds=("If", "Raise"),
        weights={"call": 1.6, "string": 1.1, "comparison": 1.2, "guard": 0.8},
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
