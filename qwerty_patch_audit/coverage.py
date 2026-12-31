"""Symbolic coverage verification of fix patches against advisory triggers."""

from __future__ import annotations

from typing import List, Optional, Sequence

import z3

from .config import QwertyConfig
from .constraints import QwertyConstraintModel
from .models import Advisory, CoverageResult, GuardCondition


class QwertyCoverageVerifier:
    """Decide whether added guards eliminate the abstract vulnerability trigger."""

    def __init__(self, model: Optional[QwertyConstraintModel] = None, config=None):
        self.model = model or QwertyConstraintModel(config or QwertyConfig())

    def verify(self, advisory: Advisory, guards: Sequence[GuardCondition]) -> CoverageResult:
        family = self.model.infer_family(advisory)
        trigger = self.model.trigger(family)
        guard_formula, annotated = self.model.compile_guards(list(guards))
        modeled = sum(1 for g in annotated if g.translatable)
        unmodeled = len(annotated) - modeled
        # Symbols describe the post-patch state: G constrains that state to guard-satisfying
        # executions, so a residual vulnerability exists iff Trigger AND Guard is satisfiable.
        residual = z3.And(trigger, guard_formula)
        sat, counterexample = self.model.solve(residual)

        notes: List[str] = []
        if modeled == 0:
            notes.append("no guard could be translated into the symbolic model")
        if unmodeled:
            notes.append(f"{unmodeled} guard(s) outside the symbolic abstraction; coverage conservative")

        if sat:
            verdict = "UNCOVERED" if modeled > 0 else "INCONCLUSIVE"
            effect = "INEFFECTIVE" if modeled > 0 else "INCONCLUSIVE"
            notes.append("residual trigger remains satisfiable under compiled guards")
        elif unmodeled > 0:
            verdict = "PARTIAL_COVERED"
            effect = "PARTIAL"
            notes.append("compiled guards block the modeled trigger, but unmodeled guards remain")
        elif modeled > 0:
            verdict = "COVERED"
            effect = "EFFECTIVE"
            notes.append("compiled guards block the modeled trigger completely")
        else:
            verdict = "INCONCLUSIVE"
            effect = "INCONCLUSIVE"

        return CoverageResult(
            trigger_family=family,
            trigger_formula=z3.simplify(trigger).sexpr(),
            guard_formula=z3.simplify(guard_formula).sexpr(),
            verdict=verdict,
            patch_effect=effect,
            counterexample=counterexample if sat else {},
            modeled_guards=modeled,
            unmodeled_guards=unmodeled,
            notes=notes,
        )

    def verify_differential(
        self, advisory: Advisory, guards: Sequence[GuardCondition]
    ) -> CoverageResult:
        """Negative control (pre-patch) + positive control (post-patch) verification.

        The pre-patch version is modeled with no newly added guards. A well-formed
        trigger family must be satisfiable before the fix; otherwise the result is
        inconclusive rather than falsely claiming coverage.
        """
        result = self.verify(advisory, guards)
        family = result.trigger_family
        trigger = self.model.trigger(family)
        pre_sat, pre_model = self.model.solve(trigger)
        result.pre_patch_satisfiable = pre_sat
        result.differential_checked = True
        if not pre_sat:
            result.verdict = "INCONCLUSIVE"
            result.patch_effect = "INCONCLUSIVE"
            result.notes.append("negative control failed: trigger unsatisfiable before patch")
            return result

        if result.verdict == "COVERED" and result.modeled_guards > 0:
            result.notes.append(
                "differential OK: pre-patch trigger satisfiable, post-patch blocked"
            )
        elif result.verdict == "UNCOVERED":
            result.notes.append(
                "differential: residual counterexample exists after patch" +
                (f" (e.g. size/state={ {k: v for k, v in result.counterexample.items() if k in ('size', 'limit', 'has_traversal', 'outside_root', 'escaped', 'unsafe_loader')} })"
                 if result.counterexample else "")
            )
        elif result.verdict == "PARTIAL_COVERED":
            result.notes.append("negative control sat; positive control partial due to unmodeled guards")
        else:
            result.notes.append("negative control sat; no analyzable guard in added lines")
        _ = pre_model
        return result
