# Qwerty Patch Audit

**Security-advisory fix-patch pattern classification and symbolic coverage verification.**

Given an OSV/GHSA advisory and its GitHub fix commit, the tool:

1. Parses the unified diff and removes test/documentation/cosmetic noise.
2. Classifies the fix into one or more of 8 repair-pattern families using `ast` / `libcst` features.
3. Infers a symbolic vulnerability-trigger template and compiles the added guards into `z3` constraints.
4. Runs a pre/post-patch differential check (`Trigger` before, `Trigger ∧ Guard` after), returning a
   coverage verdict plus a concrete counterexample model when a residual trigger remains.

## Installation

```bash
pip install -r requirements.txt
```

## Quick start

```bash
python -m qwerty_patch_audit.cli status
python -m qwerty_patch_audit.cli verify GHSA-cpwx-vrp4-4pq7
python -m qwerty_patch_audit.cli analyze --out results
python -m pytest -q
```

`data/catalog.json` and `data/patches/` contain an offline snapshot of 35 real GHSA
advisories across 18 PyPI packages; all analyses run without network access. Use
`fetch` to rebuild the snapshot from OSV.dev and GitHub.

## Layout

| Path | Purpose |
|---|---|
| `qwerty_patch_audit/` | Core library (OSV client, patch fetcher, diff parser, AST analyzer, classifier, constraint model, coverage verifier, pipeline, exporters, metrics, CLI) |
| `data/` | Offline advisory catalog and cached commit patches |
| `scripts/` | Snapshot builder and experiment runner |
| `tests/` | pytest unit tests |
| `docs/EXPERIMENTS.md` | Methodology, abstraction scope and reproduction steps |
| `results/` | Generated analysis tables and `qwerty.sqlite3` result store |

## Design notes

The verifier operates on an abstract symbolic universe shared by trigger templates and
compiled guards; it is not a full symbolic executor. Guards that cannot be translated are
explicitly counted as `unmodeled_guards` and downgrade verdicts conservatively instead of
claiming coverage. See `docs/EXPERIMENTS.md`.
