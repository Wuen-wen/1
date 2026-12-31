"""Domain models shared by the OSV loader, patch analyzer and verifier."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


class QwertyModel:
    """Base mixin providing JSON round-trip helpers."""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self, **kwargs) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, **kwargs)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]):
        return cls(**data)


@dataclass
class Advisory(QwertyModel):
    id: str
    package: str
    summary: str = ""
    details: str = ""
    ecosystem: str = "PyPI"
    cve_ids: List[str] = field(default_factory=list)
    fixed_versions: List[str] = field(default_factory=list)
    severity: str = ""
    published: str = ""
    repo: str = ""          # "owner/name"
    commit: str = ""        # 40-hex fix commit SHA
    source_url: str = ""
    patch_subject: str = ""

    def validate(self) -> None:
        if not self.id or not self.package:
            raise ValueError("advisory requires id and package")
        if self.commit and len(self.commit) != 40:
            raise ValueError(f"invalid commit sha: {self.commit}")


@dataclass
class ChangedLine(QwertyModel):
    kind: str               # '+', '-' or ' '
    old_lineno: Optional[int]
    new_lineno: Optional[int]
    text: str


@dataclass
class PatchHunk(QwertyModel):
    file_path: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str = ""
    lines: List[ChangedLine] = field(default_factory=list)

    @property
    def added(self) -> List[ChangedLine]:
        return [ln for ln in self.lines if ln.kind == "+"]

    @property
    def deleted(self) -> List[ChangedLine]:
        return [ln for ln in self.lines if ln.kind == "-"]


@dataclass
class FileDiff(QwertyModel):
    path: str
    old_path: str = ""
    new_path: str = ""
    hunks: List[PatchHunk] = field(default_factory=list)
    is_binary: bool = False

    @property
    def added_lines(self) -> List[ChangedLine]:
        return [ln for h in self.hunks for ln in h.added]

    @property
    def deleted_lines(self) -> List[ChangedLine]:
        return [ln for h in self.hunks for ln in h.deleted]

    @property
    def is_python(self) -> bool:
        return self.path.endswith(".py")

    @property
    def is_test(self) -> bool:
        p = self.path.lower()
        return "test" in p or p.startswith("tests/") or "/tests/" in p


@dataclass
class PatternHit(QwertyModel):
    pattern: str
    score: float
    confidence: float
    evidence: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)


@dataclass
class GuardCondition(QwertyModel):
    source_line: str
    lineno: Optional[int] = None
    symbolic_predicate: str = ""
    mapped_vars: List[str] = field(default_factory=list)
    translatable: bool = False
    note: str = ""


@dataclass
class CoverageResult(QwertyModel):
    trigger_family: str
    trigger_formula: str
    guard_formula: str
    verdict: str            # COVERED | PARTIAL_COVERED | UNCOVERED | INCONCLUSIVE
    patch_effect: str       # EFFECTIVE | PARTIAL | INEFFECTIVE | INCONCLUSIVE
    counterexample: Dict[str, Any] = field(default_factory=dict)
    modeled_guards: int = 0
    unmodeled_guards: int = 0
    pre_patch_satisfiable: bool = True
    differential_checked: bool = False
    notes: List[str] = field(default_factory=list)


@dataclass
class AnalysisRecord(QwertyModel):
    advisory: Advisory
    classifications: List[PatternHit] = field(default_factory=list)
    primary_pattern: str = "UNKNOWN"
    trigger_family: str = "GENERIC_UNTRUSTED"
    coverage: Optional[CoverageResult] = None
    commit_subject: str = ""
    touched_source_files: int = 0
    added_source_lines: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]):
        data = dict(data)
        data["advisory"] = Advisory.from_dict(data["advisory"])
        if "classifications" in data:
            data["classifications"] = [PatternHit.from_dict(x) for x in data["classifications"]]
        if data.get("coverage"):
            data["coverage"] = CoverageResult.from_dict(data["coverage"])
        return cls(**data)
