"""Unit tests for unified diff parsing."""

from qwerty_patch_audit.diff_parser import parse_patch

SAMPLE = """From abcdef Mon Sep 17 00:00:00 2001
Subject: [PATCH] add bounds check

diff --git a/src/core.py b/src/core.py
index 1111111..2222222 100644
--- a/src/core.py
+++ b/src/core.py
@@ -10,2 +10,4 @@ def parse(data):
     value = data.get("size")
-    return value * 2
+    if value > 1024:
+        raise ValueError("too large")
+    return value * 2
diff --git a/tests/test_core.py b/tests/test_core.py
--- a/tests/test_core.py
+++ b/tests/test_core.py
@@ -1,1 +1,2 @@
+def test_x(): pass
"""


def test_parse_files_and_hunks():
    files = parse_patch(SAMPLE)
    assert len(files) == 2
    core, test = files
    assert core.path == "src/core.py"
    assert core.is_python and not core.is_test
    assert len(core.hunks) == 1
    h = core.hunks[0]
    assert h.old_start == 10 and h.new_start == 10
    assert len(h.added) == 3
    assert h.added[0].new_lineno == 11
    assert h.added[0].text.strip() == "if value > 1024:"
    assert len(h.deleted) == 1
    assert test.is_test


def test_added_and_context_line_tracking():
    h = parse_patch(SAMPLE)[0].hunks[0]
    kinds = [ln.kind for ln in h.lines]
    assert kinds.count(" ") == 1
    assert kinds.count("-") == 1
    assert kinds.count("+") == 3


def test_binary_diff_handled():
    text = (
        "diff --git a/img.png b/img.png\n"
        "index 111..222 100644\n"
        "Binary files a/img.png and b/img.png differ\n"
    )
    files = parse_patch(text)
    assert len(files) == 1
    assert files[0].is_binary
    assert files[0].hunks == []
