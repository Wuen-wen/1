"""False-positive suppression for non-source, cosmetic and test-only patch hunks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Tuple

from .ast_analyzer import QwertyAstAnalyzer, LineFeature
from .models import FileDiff

IGNORED_SUFFIXES = (
    ".rst", ".md", ".txt", ".yml", ".yaml", ".toml", ".cfg", ".ini",
    ".lock", ".json", ".xml", ".html", ".css", ".js", ".pyi",
)
HARDENING_IMPORT = re.compile(
    r"^\s*(from|import)\s+.*\b(secrets|hmac|hashlib|ssl|sanitize|escape|safe_load|"
    r"getattr_static|posixpath|ntpath|shlex|urllib\.parse)\b", re.I
)


@dataclass
class FilterStats:
    total_files: int = 0
    kept_files: int = 0
    dropped_test_files: int = 0
    dropped_doc_files: int = 0
    dropped_cosmetic_lines: int = 0


class QwertyNoiseFilter:
    """Remove patch noise before pattern classification and guard compilation."""

    def __init__(self, analyzer=None):
        self.analyzer = analyzer or QwertyAstAnalyzer()

    @staticmethod
    def keep_file(f: FileDiff) -> Tuple[bool, str]:
        if f.is_binary:
            return False, "binary"
        if f.is_test:
            return False, "test"
        if not f.is_python:
            return False, "non_python"
        return True, "source"

    def filter_files(self, files: Iterable[FileDiff]) -> Tuple[List[FileDiff], FilterStats]:
        stats = FilterStats()
        kept: List[FileDiff] = []
        for f in files:
            stats.total_files += 1
            ok, reason = self.keep_file(f)
            if not ok:
                if reason == "test":
                    stats.dropped_test_files += 1
                else:
                    stats.dropped_doc_files += 1
                continue
            hunks = [h for h in f.hunks if h.added]
            if not hunks:
                continue
            stats.kept_files += 1
            kept.append(FileDiff(path=f.path, old_path=f.old_path, new_path=f.new_path, hunks=hunks))
        return kept, stats

    def clean_added_lines(self, files: Iterable[FileDiff]) -> Tuple[List, int]:
        """Drop prose/comment/whitespace-only additions; keep hardening imports."""
        lines = []
        dropped = 0
        for f in files:
            for h in f.hunks:
                for ln in h.added:
                    s = ln.text.strip()
                    if not s or self.analyzer._is_prose(s):
                        if HARDENING_IMPORT.match(ln.text):
                            lines.append(ln)
                        else:
                            dropped += 1
                        continue
                    lines.append(ln)
        return lines, dropped

    def filter_features(self, features: Iterable[LineFeature]) -> List[LineFeature]:
        out = []
        for feat in features:
            text = feat.text.strip()
            if not text or self.analyzer._is_prose(text):
                continue
            if text.startswith(("import ", "from ")) and not HARDENING_IMPORT.match(text):
                continue
            if feat.parse_ok or feat.calls or feat.comparisons:
                out.append(feat)
        return out
