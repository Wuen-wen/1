"""Unit tests for z3 trigger modeling, guard compilation and differential coverage."""

import z3

from qwerty_patch_audit.ast_analyzer import QwertyAstAnalyzer
from qwerty_patch_audit.constraints import QwertyConstraintModel
from qwerty_patch_audit.coverage import QwertyCoverageVerifier
from qwerty_patch_audit.diff_parser import parse_patch
from qwerty_patch_audit.models import Advisory, GuardCondition

FAMILIES = (
    "PATH_TRAVERSAL", "SPECIAL_DEVICE", "SANDBOX_ESCAPE", "XSS_INJECTION",
    "DESERIALIZATION", "WEAK_CRYPTO", "RESOURCE_EXHAUSTION",
    "AUTH_BYPASS", "GENERIC_UNTRUSTED",
)


def _guards_from_patch(text):
    lines = parse_patch(text)[0].added_lines
    return QwertyAstAnalyzer().guard_conditions(lines)


def test_all_trigger_families_are_satisfiable():
    model = QwertyConstraintModel()
    for family in FAMILIES:
        sat, ce = model.solve(model.trigger(family))
        assert sat, f"trigger for {family} must be satisfiable (negative control)"
        assert isinstance(ce["reaches_sink"], bool)


def test_escaping_guard_blocks_xss_trigger():
    patch = """diff --git a/src/view.py b/src/view.py
--- a/src/view.py
+++ b/src/view.py
@@ -1,2 +1,2 @@
-    return name
+    return html.escape(name)
"""
    adv = Advisory(id="GHSA-XSS-1", package="demo", summary="HTML injection / XSS in view")
    guards = _guards_from_patch(patch)
    res = QwertyCoverageVerifier().verify_differential(adv, guards)
    assert res.trigger_family == "XSS_INJECTION"
    assert res.verdict == "COVERED"
    assert res.patch_effect == "EFFECTIVE"
    assert res.differential_checked and res.pre_patch_satisfiable
    assert res.modeled_guards >= 1


def test_path_containment_guard_blocks_traversal():
    patch = """diff --git a/src/fs.py b/src/fs.py
--- a/src/fs.py
+++ b/src/fs.py
@@ -1,2 +1,5 @@
-    return os.path.join(base, name)
+    resolved = os.path.realpath(os.path.join(base, name))
+    if os.path.commonpath([base, resolved]) != base:
+        raise ValueError("outside root")
+    return resolved
"""
    adv = Advisory(id="GHSA-PATH-1", package="demo", summary="path traversal via unsafe join")
    res = QwertyCoverageVerifier().verify_differential(adv, _guards_from_patch(patch))
    assert res.trigger_family == "PATH_TRAVERSAL"
    assert res.verdict == "COVERED"
    assert res.patch_effect == "EFFECTIVE"


def test_size_limit_only_partially_covers_resource_exhaustion():
    patch = """diff --git a/src/parse.py b/src/parse.py
--- a/src/parse.py
+++ b/src/parse.py
@@ -1,2 +1,4 @@
-    return decode(data)
+    if len(data) > 1000:
+        raise ValueError("too large")
+    return decode(data)
"""
    adv = Advisory(id="GHSA-DOS-1", package="demo", summary="unbounded decompression DoS")
    res = QwertyCoverageVerifier().verify_differential(adv, _guards_from_patch(patch))
    assert res.trigger_family == "RESOURCE_EXHAUSTION"
    assert res.verdict == "UNCOVERED"  # depth/count dimensions remain unbounded
    assert res.counterexample["size"] <= 1000


def test_unmodeled_guard_degrades_to_conservative_verdict():
    model = QwertyConstraintModel()
    adv = Advisory(id="GHSA-GEN-1", package="demo", summary="unspecified issue")
    guards = [GuardCondition(source_line="if exotic_condition(x):", note="conditional_guard")]
    res = QwertyCoverageVerifier(model).verify(adv, guards)
    assert res.unmodeled_guards == 1
    assert res.modeled_guards == 0
    assert res.verdict == "INCONCLUSIVE"
    assert res.patch_effect == "INCONCLUSIVE"


def test_counterexample_satisfies_trigger():
    model = QwertyConstraintModel()
    trigger = model.trigger("AUTH_BYPASS")
    sat, ce = model.solve(z3.And(trigger, z3.Not(model.symbols["authenticated"])))
    assert sat
    assert ce["authenticated"] is False and ce["trusted_origin"] is False
