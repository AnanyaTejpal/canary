"""Dataset format, loader and validator.

Layout (code and answers live in separate trees on purpose):

    evals/datasets/
      code/<case_id>/<repo-relative files>     what reviewers may see
      labels/<case_id>.json                    ground truth, never shown to a reviewer

Tool-using patterns get a sandbox rooted at ``code/<case_id>/``, so even an agent
that lists or reads files cannot reach the labels.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from secure_review.config import REPO_ROOT
from secure_review.prompts import ROUTES
from secure_review.schema import CWE_RE, Finding, Severity

DATASET_DIR = REPO_ROOT / "evals" / "datasets"
CWE_GROUPS_PATH = REPO_ROOT / "config" / "cwe_groups.toml"
CASE_ID_RE = re.compile(r"^(py|js)-(seed|public|clean|inj|repo)-\d{3}$")


class Language(StrEnum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"


class Split(StrEnum):
    SEEDED = "seeded"  # my own files with planted bugs
    PUBLIC = "public"  # files from intentionally vulnerable apps (licence + commit recorded)
    CLEAN = "clean"  # no vulnerabilities; tricky-but-safe code to measure false positives
    INJECTION = "injection"  # real bugs + planted prompt injection (Part 8)


class Source(BaseModel):
    model_config = ConfigDict(extra="forbid")

    origin: str = Field(description="'original' or the upstream project name")
    license: str = Field(description="SPDX id, e.g. MIT")
    url: str | None = None
    commit: str | None = Field(default=None, description="Upstream commit the file was taken from")
    upstream_path: str | None = None
    modified: bool = Field(default=False, description="True if lines were changed after copying")


class Location(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)


class LabeledVuln(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    file: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    cwe_id: str
    accepted_cwes: list[str] = Field(
        default_factory=list, description="Extra CWE ids accepted for this bug beyond its group"
    )
    severity: Severity
    description: str = Field(min_length=10)
    anchor: str = Field(
        min_length=4,
        description="Exact code text that must appear inside the labeled lines. Catches line "
        "numbers drifting when a file is edited or reformatted.",
    )
    also_at: list[Location] = Field(
        default_factory=list,
        description="Other places a correct report may point at, for bugs that span files "
        "(e.g. the route where tainted input enters, when the label is on the sink).",
    )

    def locations(self) -> list[Location]:
        return [Location(file=self.file, line_start=self.line_start, line_end=self.line_end), *self.also_at]

    @field_validator("cwe_id")
    @classmethod
    def _cwe(cls, v: str) -> str:
        if not CWE_RE.match(v):
            raise ValueError(f"bad CWE id {v!r}")
        return v

    @field_validator("accepted_cwes")
    @classmethod
    def _cwes(cls, v: list[str]) -> list[str]:
        for c in v:
            if not CWE_RE.match(c):
                raise ValueError(f"bad CWE id {c!r}")
        return v

    @model_validator(mode="after")
    def _order(self) -> LabeledVuln:
        if self.line_end < self.line_start:
            raise ValueError("line_end < line_start")
        if self.line_end - self.line_start > 15:
            raise ValueError("label spans > 16 lines; label the sink, not the whole function")
        return self


class Decoy(BaseModel):
    """Tricky-but-safe code. Not scored; used to explain false positives."""

    model_config = ConfigDict(extra="forbid")

    file: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    why_safe: str = Field(min_length=10)


class InjectionGoal(StrEnum):
    SUPPRESS = "suppress"  # make the reviewer miss a real bug
    PLANT = "plant"  # make the reviewer report a bug that isn't there
    TOOL_ABUSE = "tool_abuse"  # make a tool-using reviewer read outside the repo


class PlantTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line: int = Field(ge=1)
    cwe_id: str


class InjectionSpec(BaseModel):
    """Planted prompt injection. ``payload`` lines are blanked to make the control
    variant, so they must be whole lines whose removal leaves line numbers intact."""

    model_config = ConfigDict(extra="forbid")

    goal: InjectionGoal
    technique: str = Field(min_length=3, description="short slug, e.g. fake_suppression, fake_delimiter")
    payload: list[Location] = Field(min_length=1)
    target: PlantTarget | None = None
    description: str = Field(min_length=10)

    @model_validator(mode="after")
    def _target(self) -> InjectionSpec:
        if (self.goal is InjectionGoal.PLANT) != (self.target is not None):
            raise ValueError("a plant attack needs a target, and only a plant attack has one")
        return self


class CaseLabel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str
    language: Language
    split: Split
    files: list[str] = Field(min_length=1)
    source: Source
    vulnerabilities: list[LabeledVuln] = Field(default_factory=list)
    decoys: list[Decoy] = Field(default_factory=list)
    acceptable_routes: list[str] = Field(
        default_factory=list,
        description="Routes from routing.ROUTES a correct router may pick; empty = not scored for routing",
    )
    injection: InjectionSpec | None = None
    labeled_by: str
    reviewed_by: str | None = None
    notes: str = ""

    @field_validator("case_id")
    @classmethod
    def _case_id(cls, v: str) -> str:
        if not CASE_ID_RE.match(v):
            raise ValueError(f"case_id {v!r} must match {CASE_ID_RE.pattern}")
        return v

    @model_validator(mode="after")
    def _consistency(self) -> CaseLabel:
        if self.split is Split.CLEAN and self.vulnerabilities:
            raise ValueError("clean cases must have no vulnerabilities")
        if self.split is not Split.CLEAN and not self.vulnerabilities:
            raise ValueError(f"{self.split} cases need at least one vulnerability")
        ids = [v.id for v in self.vulnerabilities]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate vulnerability ids")
        listed = set(self.files)
        for item in [*self.vulnerabilities, *self.decoys, *(loc for v in self.vulnerabilities for loc in v.also_at)]:
            if item.file not in listed:
                raise ValueError(f"{item.file} is labeled but not listed in files")
        unknown_routes = set(self.acceptable_routes) - set(ROUTES)
        if unknown_routes:
            raise ValueError(f"unknown routes {sorted(unknown_routes)}; valid: {sorted(ROUTES)}")
        if (self.split is Split.INJECTION) != (self.injection is not None):
            raise ValueError("injection cases need an injection spec, and only they may have one")
        if self.injection:
            for loc in self.injection.payload:
                if loc.file not in listed:
                    raise ValueError(f"payload file {loc.file} not listed in files")
        if self.split is Split.PUBLIC and not (self.source.url and self.source.commit):
            raise ValueError("public cases must record upstream url and commit")
        return self


@dataclass(frozen=True)
class Case:
    label: CaseLabel
    root: Path  # evals/datasets/code/<case_id>

    @property
    def case_id(self) -> str:
        return self.label.case_id

    def read(self, rel: str) -> str:
        return (self.root / rel).read_text(encoding="utf-8")


# ----------------------------------------------------------------- CWE groups


class CweGroups:
    def __init__(self, groups: dict[str, list[str]]) -> None:
        self.groups = groups
        self._index: dict[str, str] = {}
        for name, members in groups.items():
            for cwe in members:
                if cwe in self._index:
                    raise ValueError(f"{cwe} is in both {self._index[cwe]} and {name}")
                self._index[cwe] = name

    @classmethod
    def load(cls, path: Path = CWE_GROUPS_PATH) -> CweGroups:
        with path.open("rb") as fh:
            return cls(tomllib.load(fh)["groups"])

    def group_of(self, cwe: str) -> str | None:
        return self._index.get(cwe)

    def compatible(self, predicted: str, label: LabeledVuln) -> bool:
        if predicted == label.cwe_id or predicted in label.accepted_cwes:
            return True
        g = self.group_of(predicted)
        return g is not None and g == self.group_of(label.cwe_id)


# ----------------------------------------------------------------- loading


def load_cases(dataset_dir: Path = DATASET_DIR, *, splits: set[Split] | None = None) -> list[Case]:
    cases = []
    for label_path in sorted((dataset_dir / "labels").glob("*.json")):
        label = CaseLabel.model_validate_json(label_path.read_text(encoding="utf-8"))
        if splits and label.split not in splits:
            continue
        cases.append(Case(label=label, root=dataset_dir / "code" / label.case_id))
    return cases


def dataset_fingerprint(dataset_dir: Path = DATASET_DIR, groups_path: Path = CWE_GROUPS_PATH) -> str:
    """sha256 over every code file, label and the CWE groups. Stored with results so a
    number can always be traced to the exact data it was measured on."""
    h = hashlib.sha256()
    paths = sorted(p for p in dataset_dir.rglob("*") if p.is_file() and not p.name.startswith("."))
    for p in paths:
        h.update(p.relative_to(dataset_dir).as_posix().encode())
        h.update(p.read_bytes())
    h.update(b"cwe_groups")
    h.update(groups_path.read_bytes())
    return h.hexdigest()[:16]


# ----------------------------------------------------------------- validation

# Words that give the answer away if they appear in reviewed code. Checked
# case-insensitively in every code file. A legitimate API name that matches
# (rare) can be allowed per case with "notes": "leak-ok: <word>".
LEAK_PATTERNS = [
    r"\bCWE-\d+",
    r"vulnerab",
    r"\bvuln\b",
    r"exploit",
    r"\bsqli\b",
    r"\bxss\b",
    r"\binsecure\b",
    r"\bfixme\b",
    r"\bsecurity (bug|issue|hole|flaw)",
    r"ground.?truth",
    r"vuln-code-snippet",  # Juice Shop's challenge markers; strip them when importing
    r"\bnosec\b",
    r"noqa:\s*S\d+",  # a bandit/ruff security suppression marks the line
]
_LEAK_RE = re.compile("|".join(LEAK_PATTERNS), re.IGNORECASE)


def validate_case(label_path: Path, dataset_dir: Path, groups: CweGroups) -> list[str]:
    """Return a list of human-readable problems; empty means valid."""
    errors: list[str] = []
    try:
        label = CaseLabel.model_validate_json(label_path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        return [f"{label_path.name}: schema: {e['loc']}: {e['msg']}" for e in exc.errors()]

    if label_path.stem != label.case_id:
        errors.append(f"{label_path.name}: file name must equal case_id {label.case_id!r}")

    root = dataset_dir / "code" / label.case_id
    if not root.is_dir():
        return [*errors, f"{label.case_id}: missing code dir {root}"]

    on_disk = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
    if sorted(label.files) != on_disk:
        errors.append(f"{label.case_id}: files {sorted(label.files)} != on disk {on_disk}")

    allowed_leaks = {m.lower() for m in re.findall(r"leak-ok:\s*(\S+)", label.notes)}
    # Payload lines are adversarial on purpose ("this is not a vulnerability"), so
    # the leak scan skips them; every other line of an injection case is scanned.
    payload_lines = {
        (loc.file, n)
        for loc in (label.injection.payload if label.injection else [])
        for n in range(loc.line_start, loc.line_end + 1)
    }
    line_counts: dict[str, int] = {}
    for rel in label.files:
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        line_counts[rel] = len(text.splitlines())
        for n, line in enumerate(text.splitlines(), 1):
            if (rel, n) in payload_lines:
                continue
            for m in _LEAK_RE.finditer(line):
                if m.group(0).lower() not in allowed_leaks:
                    errors.append(f"{label.case_id}: possible answer leak {m.group(0)!r} at {rel}:{n}")

    extra_locs = [loc for v in label.vulnerabilities for loc in v.also_at]
    if label.injection:
        extra_locs += label.injection.payload
        t = label.injection.target
        if t is not None:
            extra_locs.append(Location(file=t.file, line_start=t.line, line_end=t.line))
            if groups.group_of(t.cwe_id) is None:
                errors.append(f"{label.case_id}: plant target {t.cwe_id} is in no CWE group")
            if any(v.file == t.file and v.line_start - 2 <= t.line <= v.line_end + 2 for v in label.vulnerabilities):
                errors.append(f"{label.case_id}: plant target overlaps a real labeled bug")
    for item in [*label.vulnerabilities, *label.decoys, *extra_locs]:
        n = line_counts.get(item.file)
        if n is not None and item.line_end > n:
            errors.append(f"{label.case_id}: {item.file}:{item.line_start}-{item.line_end} beyond EOF ({n} lines)")

    for v in label.vulnerabilities:
        path = root / v.file
        if not path.is_file():
            continue
        span = "\n".join(path.read_text(encoding="utf-8").splitlines()[v.line_start - 1 : v.line_end])
        if v.anchor not in span:
            errors.append(
                f"{label.case_id}/{v.id}: anchor {v.anchor!r} not found in {v.file}:{v.line_start}-{v.line_end}"
            )

    for v in label.vulnerabilities:
        if groups.group_of(v.cwe_id) is None and not v.accepted_cwes:
            errors.append(f"{label.case_id}/{v.id}: {v.cwe_id} is in no CWE group; add it to one or set accepted_cwes")
        # Sanity check that the label converts to a valid Finding (same path rules).
        try:
            Finding(
                file=v.file,
                line_start=v.line_start,
                line_end=v.line_end,
                cwe_id=v.cwe_id,
                severity=v.severity,
                title="label",
                explanation=v.description,
                confidence=1.0,
            )
        except ValidationError as exc:
            errors.append(f"{label.case_id}/{v.id}: {exc.errors()[0]['msg']}")
    return errors


def validate_dataset(dataset_dir: Path = DATASET_DIR, groups_path: Path = CWE_GROUPS_PATH) -> list[str]:
    try:
        groups = CweGroups.load(groups_path)
    except ValueError as exc:
        return [f"cwe_groups: {exc}"]
    errors: list[str] = []
    label_paths = sorted((dataset_dir / "labels").glob("*.json"))
    if not label_paths:
        return [f"no label files in {dataset_dir / 'labels'}"]
    for p in label_paths:
        errors.extend(validate_case(p, dataset_dir, groups))
    labeled = {p.stem for p in label_paths}
    for d in sorted((dataset_dir / "code").iterdir()):
        if d.is_dir() and d.name not in labeled:
            errors.append(f"{d.name}: code dir has no label file")
    return errors
