# Methodology and Reproducibility

## Data

`data/catalog.json` stores 35 GHSA advisories for 18 PyPI packages retrieved from the
OSV.dev API (`/v1/query`), retaining only records with a GitHub fix-commit reference.
`data/patches/<sha>.patch` contains the corresponding raw GitHub commit patches.

To refresh the snapshot:

```bash
python scripts/fetch_osv_snapshot.py --limit-per-package 2
python scripts/run_experiment.py
```

## Pipeline

1. **Patch parsing** — unified diff to `FileDiff`/`PatchHunk`/`ChangedLine` structures.
2. **Noise suppression** — drop binary, test, documentation and prose-only additions.
3. **Feature extraction** — `ast` + `libcst` extract calls, comparisons, guard headers and raises.
4. **Pattern classification** — 8 weighted rules plus weak advisory-text priors; multi-label scoring.
5. **Symbolic modeling** — nine z3 trigger templates over a shared symbolic universe; added
   guard lines are compiled into z3 constraints when they match the abstraction.
6. **Differential coverage** — negative control `Trigger` (pre-patch) must be satisfiable;
   residual vulnerability is `Trigger ∧ Guard` (post-patch). If residual is UNSAT and all
   guards were translated, the patch is `COVERED`/`EFFECTIVE`. If residual is SAT, a concrete
   counterexample is reported (`UNCOVERED`/`INEFFECTIVE`). Untranslatable guards degrade the
   result conservatively (`PARTIAL_COVERED` or `INCONCLUSIVE`).

## Abstraction Scope

This is an abstract-model verifier, not full symbolic execution of the patched library.
Guards that depend on cross-file data flow, custom helper predicates, or stateful protocol
behavior are intentionally reported as unmodeled rather than assumed effective. The
`guard_translation_ratio` and `modelable_patch_ratio` metrics quantify this limitation.

## Outputs

`results/analysis.json`, `results/analysis.csv`, `results/analysis.md`,
`results/qwerty.sqlite3` (table `qwerty`), `results/metrics.json`, `results/metrics.md`.
