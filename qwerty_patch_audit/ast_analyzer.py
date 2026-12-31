"""AST / LibCST based feature and guard extraction from added patch lines."""

from __future__ import annotations

import ast
import textwrap
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence, Set

import libcst as cst

from .models import ChangedLine, GuardCondition


@dataclass
class LineFeature:
    lineno: Optional[int]
    text: str
    ast_kind: str = ""
    calls: List[str] = field(default_factory=list)
    attributes: List[str] = field(default_factory=list)
    names: List[str] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    numbers: List[int] = field(default_factory=list)
    comparisons: List[str] = field(default_factory=list)
    is_guard: bool = False
    is_raise: bool = False
    is_assert: bool = False
    parse_ok: bool = False


class QwertyAstAnalyzer:
    """Turn added diff lines into structured syntactic features."""

    @staticmethod
    def _is_prose(stripped: str) -> bool:
        if stripped.startswith(("#", '"""', "'''")) or '"""' in stripped or "'''" in stripped:
            return True
        code_marks = ("(", "=", "==", "!=", ">=", "<=", "->", "return ", "raise ", "assert ",
                      "import ", "def ", "class ", "if ", "elif ", "for ", "while ", "with ",
                      "and ", "or ", "not ", " in ", " is ", "[", "{", ";")
        if any(mark in stripped for mark in code_marks):
            return False
        # Plain documentation sentences without any code marker
        return True

    def features(self, lines: Sequence[ChangedLine]) -> List[LineFeature]:
        out: List[LineFeature] = []
        buffer: List[ChangedLine] = []
        for line in lines:
            stripped = line.text.strip()
            if not stripped or self._is_prose(stripped):
                continue
            if buffer and not self._continues(buffer[-1].text, stripped):
                out.append(self._analyze_group(buffer))
                buffer = []
            buffer.append(line)
        if buffer:
            out.append(self._analyze_group(buffer))
        return out

    @staticmethod
    def _continues(previous: str, current: str) -> bool:
        p = previous.rstrip()
        return p.endswith(("\\", "(", "[", "{", " and", " or", " +", " -", " =")) or (
            current.startswith((")", "]", "}", "and ", "or ", ".", "in ", "not in ", "% "))
            and not current.lstrip().startswith(("if ", "return ", "raise ", "assert "))
        )

    def _analyze_group(self, group: Sequence[ChangedLine]) -> LineFeature:
        raw = "\n".join(ln.text for ln in group)
        text = textwrap.dedent(raw).strip()
        first = group[0]
        feature = LineFeature(lineno=first.new_lineno, text=text)
        node = self._parse_statement(text)
        if node is None:
            # LibCST fallback for partial expressions (e.g. an indented `if` body fragment)
            self._libcst_names(text, feature)
            return feature
        feature.parse_ok = True
        self._walk(node, feature)
        return feature

    @staticmethod
    def _parse_statement(text: str) -> Optional[ast.AST]:
        dedented = textwrap.dedent(text).strip()
        candidates = [dedented]
        if dedented.endswith(":"):
            candidates.append(dedented + "\n    pass")
        else:
            candidates.append(dedented + ":")
        for candidate in candidates:
            try:
                mod = ast.parse(candidate)
                if mod.body:
                    return mod.body[0]
            except SyntaxError:
                pass
        # A branch body without its header (e.g. "return False") can be wrapped
        try:
            wrapped = textwrap.indent(dedented, "    ")
            mod = ast.parse("if True:\n" + wrapped)
            return mod.body[0].body[0] if mod.body[0].body else None
        except SyntaxError:
            return None

    @staticmethod
    def _libcst_names(text: str, feature: LineFeature) -> None:
        try:
            expr = cst.parse_expression(text.split("#")[0].strip())
        except cst.ParserSyntaxError:
            return

        class _Visitor(cst.CSTVisitor):
            def visit_Call(self, node: cst.Call) -> None:
                feature.calls.append(cst.Module([]).code_for_node(node.func).strip())

            def visit_Name(self, node: cst.Name) -> None:
                feature.names.append(node.value)

        expr.visit(_Visitor())
        feature.calls = list(dict.fromkeys(feature.calls))
        feature.names = list(dict.fromkeys(feature.names))

    def _walk(self, node: ast.AST, f: LineFeature) -> None:
        f.ast_kind = type(node).__name__
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                f.calls.append(ast.unparse(child.func))
            elif isinstance(child, ast.Attribute):
                f.attributes.append(ast.unparse(child))
            elif isinstance(child, ast.Name):
                f.names.append(child.id)
            elif isinstance(child, ast.Constant):
                if isinstance(child.value, str):
                    f.strings.append(child.value)
                elif isinstance(child.value, int):
                    f.numbers.append(child.value)
            elif isinstance(child, ast.Compare):
                f.comparisons.append(ast.unparse(child))
        if isinstance(node, (ast.If, ast.IfExp, ast.While)):
            f.is_guard = True
        if isinstance(node, ast.Assert):
            f.is_guard = True
            f.is_assert = True
        if isinstance(node, ast.Raise):
            f.is_raise = True
        # Deduplicate while preserving order
        for key in ("calls", "attributes", "names", "strings", "comparisons"):
            setattr(f, key, list(dict.fromkeys(getattr(f, key))))

    def guard_conditions(self, lines: Sequence[ChangedLine]) -> List[GuardCondition]:
        """Extract candidate guard conditions directly from added lines.

        Working line-by-line avoids losing conditions that span unchanged lines in a hunk.
        """
        guards: List[GuardCondition] = []
        seen = set()
        hardening_calls = (
            "escape(", "quote(", "sanitize", "safe_load", "realpath(", "abspath(",
            "commonpath(", "resolve(", "safe_join(", "compare_digest(", "token_",
            "systemrandom(", "check_auth(", "is_safe(", "validate", "limit(", "clamp(",
            "isabs(", "normpath(", "getattr_static(", "secrets.",
        )
        comparisons = ("==", "!=", ">=", "<=", " > ", " < ", " in ", " not in ", " is not ")
        for ln in lines:
            text = ln.text.strip()
            if not text or self._is_prose(text) or text in seen:
                continue
            low = text.lower()
            is_header = low.startswith(("if ", "elif ", "while ", "assert ", "raise "))
            has_cmp = any(op in text for op in comparisons)
            has_hardening = any(tok in low for tok in hardening_calls)
            if not (is_header or (has_cmp and ("untrusted" in low or "part" in low or "path" in low or "size" in low or "len(" in low)) or has_hardening):
                continue
            seen.add(text)
            note = "conditional_guard" if is_header else ("call_guard" if has_hardening else "comparison_guard")
            guards.append(GuardCondition(source_line=text, lineno=ln.new_lineno, note=note))
        return guards

    @staticmethod
    def _condition_from_feature(feat: LineFeature) -> Optional[GuardCondition]:
        text = feat.text.strip()
        if feat.ast_kind in ("If", "Assert", "While", "IfExp"):
            body = text
            for prefix in ("if ", "elif ", "while ", "assert "):
                if body.startswith(prefix):
                    body = body[len(prefix):]
                    break
            body = body.split(":")[0].strip() if ":" in body else body
            return GuardCondition(
                source_line=text, lineno=feat.lineno, note="conditional_guard"
            )
        if feat.is_raise:
            return GuardCondition(
                source_line=text, lineno=feat.lineno, note="raise_guard"
            )
        if feat.comparisons and any(
            token in text.lower() for token in ("if", "check", "valid", "safe", "limit", "allow")
        ):
            return GuardCondition(
                source_line=text, lineno=feat.lineno, note="comparison_guard"
            )
        hardening = (
            "escape", "quote", "sanitize", "safe_load", "realpath", "abspath",
            "commonpath", "resolve", "safe_join", "compare_digest", "token_",
            "SystemRandom", "check_auth", "is_safe", "validate", "limit", "clamp",
        )
        if any(tok.lower() in " ".join(feat.calls).lower() for tok in hardening):
            return GuardCondition(
                source_line=text, lineno=feat.lineno, note="call_guard"
            )
        return None

    @staticmethod
    def function_context(hunk_header: str) -> str:
        """Best-effort enclosing function name from the diff hunk context line."""
        tail = hunk_header.split("@@", 2)[-1].strip()
        for marker in ("def ", "class "):
            if marker in tail:
                frag = tail.split(marker, 1)[1]
                return frag.split("(", 1)[0].split(":", 1)[0].strip()
        return ""
