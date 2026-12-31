"""Unit tests for AST feature extraction and multi-label pattern classification."""

from qwerty_patch_audit.ast_analyzer import QwertyAstAnalyzer
from qwerty_patch_audit.classifier import QwertyPatternClassifier
from qwerty_patch_audit.diff_parser import parse_patch
from qwerty_patch_audit.models import Advisory
from qwerty_patch_audit.noise_filter import QwertyNoiseFilter

PATCH = """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1,3 +1,8 @@ def handle(path):
-    return os.path.join(base, path)
+    if not isinstance(path, str):
+        raise ValueError("invalid path")
+    resolved = os.path.realpath(os.path.join(base, path))
+    if os.path.commonpath([base, resolved]) != base:
+        raise ValueError("outside root")
+    return resolved
"""


def _added_lines():
    return parse_patch(PATCH)[0].added_lines


def test_ast_features_extract_calls_and_comparisons():
    feats = QwertyAstAnalyzer().features(_added_lines())
    assert any("isinstance" in f.calls for f in feats)
    assert any("commonpath" in c for f in feats for c in f.calls), [f.calls for f in feats]
    assert any(f.is_raise for f in feats)


def test_guard_conditions_detected():
    guards = QwertyAstAnalyzer().guard_conditions(_added_lines())
    assert len(guards) >= 4
    assert any("realpath" in g.source_line or "commonpath" in g.source_line for g in guards)


def test_classifier_labels_path_containment():
    adv = Advisory(id="GHSA-TEST-0001", package="demo", summary="path traversal vulnerability")
    feats = QwertyAstAnalyzer().features(_added_lines())
    clf = QwertyPatternClassifier()
    hits = clf.classify(feats, adv)
    assert clf.primary(hits) == "PATH_CONTAINMENT"
    assert all(0.0 <= h.confidence <= 0.99 for h in hits)


def test_noise_filter_drops_docs_and_tests():
    text = (
        "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n+doc\n"
        "diff --git a/tests/test_a.py b/tests/test_a.py\n--- a/tests/test_a.py\n+++ b/tests/test_a.py\n@@ -1 +1 @@\n+x=1\n"
        "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -1 +1 @@\n+x=1\n"
    )
    kept, stats = QwertyNoiseFilter().filter_files(parse_patch(text))
    assert len(kept) == 1 and kept[0].path == "src/a.py"
    assert stats.dropped_test_files == 1 and stats.dropped_doc_files == 1
