# Qwerty Patch Audit

A static + symbolic analysis toolkit for classifying security-advisory fix patches and
verifying whether the added guards cover the advisory's vulnerability trigger conditions.

- Advisory source: [OSV](https://osv.dev) (GHSA / PYSEC records for PyPI packages)
- Fix source: GitHub commit `.patch` linked from OSV references
- Analysis: `ast` / `libcst` for patch-structure extraction, `z3-solver` for trigger/guard satisfiability

See `docs/EXPERIMENTS.md` for evaluation methodology and results.
