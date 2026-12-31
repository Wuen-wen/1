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
        residual = z3.And(trigger, z3.Not(guard_formula))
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
