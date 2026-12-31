"""Symbolic vulnerability-trigger models based on z3-solver."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

import z3

from .config import QwertyConfig
from .models import Advisory, GuardCondition

# Shared symbolic universe used by both trigger templates and compiled guards.
BOOL_VARS: Tuple[str, ...] = (
    "untrusted", "reaches_sink", "has_traversal", "outside_root",
    "special_device", "escaped", "forbidden_attr", "sandbox_bypass",
    "unsafe_loader", "weak_prng", "weak_crypto", "authenticated",
    "trusted_origin", "guarded", "validated", "contained", "limited",
)
INT_VARS: Tuple[str, ...] = ("size", "limit", "depth", "max_depth", "count", "max_count")


class QwertyConstraintModel:
    """Abstract symbolic model of advisory trigger conditions."""

    def __init__(self, config: Optional[QwertyConfig] = None):
        self.config = config or QwertyConfig()
        self.symbols: Dict[str, Any] = {}
        for name in BOOL_VARS:
            self.symbols[name] = z3.Bool(name)
        for name in INT_VARS:
            self.symbols[name] = z3.Int(name)

    def trigger(self, family: str) -> z3.BoolRef:
        s = self.symbols
        base_bounds = z3.And(s["limit"] > 0, s["max_depth"] > 0, s["max_count"] > 0)
        triggers: Dict[str, z3.BoolRef] = {
            "PATH_TRAVERSAL": z3.And(
                s["untrusted"], s["reaches_sink"], s["has_traversal"], s["outside_root"]
            ),
            "SPECIAL_DEVICE": z3.And(s["untrusted"], s["reaches_sink"], s["special_device"]),
            "SANDBOX_ESCAPE": z3.And(
                s["untrusted"], s["reaches_sink"], s["forbidden_attr"], s["sandbox_bypass"]
            ),
            "XSS_INJECTION": z3.And(s["untrusted"], s["reaches_sink"], z3.Not(s["escaped"])),
            "DESERIALIZATION": z3.And(s["untrusted"], s["reaches_sink"], s["unsafe_loader"]),
            "WEAK_CRYPTO": z3.And(
                s["reaches_sink"], z3.Or(s["weak_prng"], s["weak_crypto"])
            ),
            "RESOURCE_EXHAUSTION": z3.And(
                s["untrusted"], s["reaches_sink"],
                z3.Or(
                    s["size"] > s["limit"],
                    s["depth"] > s["max_depth"],
                    s["count"] > s["max_count"],
                ),
            ),
            "AUTH_BYPASS": z3.And(
                s["reaches_sink"], z3.Not(s["authenticated"]), z3.Not(s["trusted_origin"])
            ),
            "GENERIC_UNTRUSTED": z3.And(
                s["untrusted"], s["reaches_sink"], z3.Not(s["guarded"])
            ),
        }
        return z3.And(base_bounds, triggers.get(family, triggers["GENERIC_UNTRUSTED"]))

    @staticmethod
    def infer_family(advisory: Advisory) -> str:
        text = f"{advisory.summary} {advisory.details}".lower()
        rules: List[Tuple[str, Tuple[str, ...]]] = [
            ("SPECIAL_DEVICE", ("special device", "reserved device", "windows device")),
            ("PATH_TRAVERSAL", ("path traversal", "directory traversal", "arbitrary file", "safe_join")),
            ("SANDBOX_ESCAPE", ("sandbox", "breakout")),
            ("DESERIALIZATION", ("deserializ", "pickle", "unsafe yaml", "yaml.load")),
            ("WEAK_CRYPTO", ("cryptograph", "cipher", "random", "chacha20", "poly1305", "tls", "certificate", "openssl", "signature", "key")),
            ("RESOURCE_EXHAUSTION", ("denial of service", "dos", "unbounded", "memory", "infinite loop", "redos", "amplification", "recursion", "too many", "bypass client_max_size")),
            ("XSS_INJECTION", ("xss", "cross-site scripting", "html attribute injection", "control characters", "script")),
            ("AUTH_BYPASS", ("authentication", "authorization", "privilege", "credential", ".netrc", "open redirect", "proxy-authorization")),
        ]
        for family, keywords in rules:
            if any(kw in text for kw in keywords):
                return family
        return "GENERIC_UNTRUSTED"

    def solve(self, formula: z3.BoolRef) -> Tuple[bool, Dict[str, Any]]:
        solver = z3.Solver()
        solver.set("timeout", self.config.max_solver_ms)
        solver.add(formula)
        result = solver.check()
        if result == z3.sat:
            return True, self._extract_model(solver.model())
        if result == z3.unsat:
            return False, {}
        return False, {"error": str(result)}

    def compile_guard(
        self, guard: GuardCondition
    ) -> Tuple[Optional[z3.BoolRef], GuardCondition]:
        """Translate a syntactic guard into a constraint over the symbolic universe.

        Unrecognized guards stay untranslatable so that coverage claims stay conservative.
        """
        s = self.symbols
        line = guard.source_line
        low = line.lower()
        pred: Optional[z3.BoolRef] = None
        note = ""

        if any(tok in low for tok in ("commonpath", "realpath", "abspath", "safe_join", "resolve(", "normpath", "isabs", "is_absolute_url")):
            pred = z3.Not(s["outside_root"])
            note = "path_containment_guard"
        elif "'..'" in low or '".."' in low:
            pred = z3.Not(s["has_traversal"])
            note = "traversal_sequence_guard"
        elif any(tok in low for tok in ("special device", "reserved", "con:", "nul:", "aux:", "device name")):
            pred = z3.Not(s["special_device"])
            note = "special_device_guard"
        elif any(tok in low for tok in ("escape(", "quote(", "sanitize", "html.escape", "urlencode")):
            pred = s["escaped"]
            note = "escaping_guard"
        elif any(tok in low for tok in ("safe_load", "safeloader", "object_hook", "check_depth")):
            pred = z3.Not(s["unsafe_loader"])
            note = "deserialization_guard"
        elif any(tok in low for tok in ("compare_digest", "secrets.", "token_hex", "token_bytes", "systemrandom", "getrandom")):
            pred = z3.And(z3.Not(s["weak_prng"]), z3.Not(s["weak_crypto"]))
            note = "crypto_guard"
        elif any(tok in low for tok in ("sandbox", "getattr_static", "is_safe", "safe_attr", "forbidden")):
            pred = z3.And(z3.Not(s["sandbox_bypass"]), z3.Not(s["forbidden_attr"]))
            note = "sandbox_guard"
        elif any(tok in low for tok in ("check_auth", "authenticated", "permission", "trusted_origin", "trusted", "getuid", "superuser", "privilege")):
            pred = z3.Or(s["authenticated"], s["trusted_origin"])
            note = "access_control_guard"
        elif any(tok in low for tok in ("len(", "max_", "limit", "too many", "too large", "exceed", "chunk_size", "n_frames", "max_fields", "client_max_size")):
            import re
            nums = [int(x) for x in re.findall(r"\b(\d{2,})\b", line)]
            cap = z3.And(s["size"] <= s["limit"], s["limit"] == nums[0]) if nums else s["size"] <= s["limit"]
            pred = z3.And(cap, s["limited"])
            note = "resource_limit_guard"
        elif any(tok in low for tok in ("isinstance", "startswith", "allowlist", "whitelist", "raise valueerror", "raise typeerror", "valid", "invalid")):
            pred = s["validated"]
            note = "validation_guard"

        compiled = GuardCondition(
            source_line=guard.source_line,
            lineno=guard.lineno,
            symbolic_predicate=z3.simplify(pred).sexpr() if pred is not None else "",
            mapped_vars=[name for name, sym in s.items() if pred is not None and sym in z3.z3util.get_vars(pred)] if pred is not None else [],
            translatable=pred is not None,
            note=note or guard.note or "unmapped",
        )
        return pred, compiled

    def compile_guards(
        self, guards: Sequence[GuardCondition]
    ) -> Tuple[z3.BoolRef, List[GuardCondition]]:
        """Conjoin all translatable guards and annotate every guard."""
        compiled_list: List[GuardCondition] = []
        preds: List[z3.BoolRef] = []
        for guard in guards:
            pred, annotated = self.compile_guard(guard)
            compiled_list.append(annotated)
            if pred is not None:
                preds.append(pred)
        return (z3.And(*preds) if preds else z3.BoolVal(True)), compiled_list

    def _extract_model(self, model: z3.ModelRef) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for name, sym in self.symbols.items():
            val = model.eval(sym, model_completion=True)
            if z3.is_bool(val):
                out[name] = z3.is_true(val)
            elif z3.is_int_value(val):
                out[name] = val.as_long()
        return out
