"""Unified diff parser producing structured FileDiff / PatchHunk objects."""

from __future__ import annotations

import re
from typing import List, Optional

from .models import ChangedLine, FileDiff, PatchHunk

DIFF_HEADER = re.compile(r"^diff --git a/(?P<old>.+) b/(?P<new>.+)$")
HUNK_HEADER = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)
MINUS_PATH = re.compile(r"^--- (?:\"?)a/(.+?)(?:\")?$")
PLUS_PATH = re.compile(r"^\+\+\+ (?:\"?)b/(.+?)(?:\")?$")


class QwertyDiffParser:
    """Parse git-format patches, including mbox headers and binary markers."""

    def parse(self, text: str) -> List[FileDiff]:
        files: List[FileDiff] = []
        current: Optional[FileDiff] = None
        hunk: Optional[PatchHunk] = None
        old_ln = new_ln = 0
        in_binary = False

        for raw in text.splitlines():
            if raw.startswith("diff --git "):
                m = DIFF_HEADER.match(raw)
                if m:
                    current = FileDiff(
                        path=m.group("new"), old_path=m.group("old"), new_path=m.group("new")
                    )
                    files.append(current)
                    hunk = None
                    in_binary = False
                    continue
            if current is None:
                continue

            if raw.startswith("--- ") and not raw.startswith("--- a/"):
                continue
            m = MINUS_PATH.match(raw)
            if m:
                current.old_path = m.group(1)
                continue
            m = PLUS_PATH.match(raw)
            if m:
                current.new_path = m.group(1)
                continue
            if raw.startswith("Binary files ") or raw.startswith("GIT binary patch"):
                current.is_binary = True
                in_binary = True
                hunk = None
                continue
            if in_binary:
                continue

            m = HUNK_HEADER.match(raw)
            if m:
                old_start = int(m.group("old_start"))
                old_count = int(m.group("old_count") or 1)
                new_start = int(m.group("new_start"))
                new_count = int(m.group("new_count") or 1)
                hunk = PatchHunk(
                    file_path=current.new_path,
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                    header=raw,
                )
                current.hunks.append(hunk)
                old_ln, new_ln = old_start, new_start
                continue
            if hunk is None:
                continue
            if raw.startswith("\\ No newline"):
                continue

            prefix = raw[:1]
            if prefix == "+":
                hunk.lines.append(ChangedLine("+", None, new_ln, raw[1:]))
                new_ln += 1
            elif prefix == "-":
                hunk.lines.append(ChangedLine("-", old_ln, None, raw[1:]))
                old_ln += 1
            elif prefix == " " or raw == "":
                hunk.lines.append(ChangedLine(" ", old_ln, new_ln, raw[1:]))
                old_ln += 1
                new_ln += 1
            else:
                break
        return files


def parse_patch(text: str) -> List[FileDiff]:
    return QwertyDiffParser().parse(text)
