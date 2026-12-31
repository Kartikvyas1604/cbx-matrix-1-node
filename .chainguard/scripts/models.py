"""CanaryBox frozen data models.

Every module communicates exclusively through these dataclasses so that
findings are deterministic, hashable, and stable across runs.  All models
are frozen: once produced by a pipeline stage they are never mutated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Ecosystem = Literal["npm", "pypi"]
FindingStage = Literal["registry", "install", "import", "filesystem"]
Severity = Literal["CRITICAL", "HIGH", "WARNING"]


def normalize_npm_name(name: str) -> str:
    """Case-fold an npm package name (npm names are case-sensitive only in
    practice for new packages; the registry folds legacy names)."""
    return name.strip().lower()


def normalize_pypi_name(name: str) -> str:
    """Normalize a PyPI project name per PEP 503."""
    return re_sub_runs(name.strip().lower())


def re_sub_runs(name: str) -> str:
    """Collapse runs of ``-``/``_``/``.`` into a single ``-`` (PEP 503)."""
    out = []
    for ch in name:
        if ch in "-_.":
            if not out or out[-1] != "-":
                out.append("-")
        else:
            out.append(ch)
    return "".join(out)


@dataclass(frozen=True)
class PackageChange:
    """A newly added or version-bumped dependency introduced by a pull request."""

    ecosystem: Ecosystem
    name: str
    version: str | None
    raw_spec: str
    file_path: str
    line_number: int
    is_transitive: bool
    is_local: bool

    def dedup_key(self) -> tuple[str, str, str]:
        """Identity used to merge manifest and lockfile sightings."""
        if self.ecosystem == "npm":
            norm = normalize_npm_name(self.name)
        else:
            norm = normalize_pypi_name(self.name)
        return (self.ecosystem, norm, self.version or "")

    def sort_key(self) -> tuple[str, int, str]:
        return (self.file_path, self.line_number, self.name)

    def location(self) -> str:
        return f"{self.file_path}:{self.line_number}"

    def install_spec(self) -> str:
        """Build a concrete installable spec for detonation.

        Requirements/pyproject specs already carry their comparison operator
        in ``version`` (e.g. ``==2.31.0``); lockfiles carry a bare version.

        Direct URL / git+ specs MUST detonate the exact source the PR
        specifies — never substitute the same-named registry package
        (a ``git+https://...#egg=requests`` attacker repo must not be
        replaced by the clean PyPI ``requests``).
        """
        if self.ecosystem == "pypi" and self.raw_spec and "://" in self.raw_spec:
            return self.raw_spec
        if self.ecosystem == "npm":
            if self.version:
                return f"{self.name}@{self.version}"
            return self.name
        if self.version:
            head = self.version.lstrip()
            if head[:2] in ("==", ">=", "<=", "!=", "~=") or head[:3] == "===" or head[:1] in (">", "<"):
                return f"{self.name}{self.version}"
            return f"{self.name}=={self.version}"
        return self.name


def resolve_npm_alias(pkg: PackageChange) -> tuple[str, str | None]:
    """Resolve an ``npm:<real-pkg>[@spec]`` alias to its install target.

    ``"safe": "npm:typosquat@1.0.0"`` installs registry package
    ``typosquat@1.0.0`` under the folder name ``safe`` — the audit must
    therefore query ``typosquat``, never the alias.  Non-alias specs
    return the package unchanged.
    """
    spec = (pkg.version or pkg.raw_spec or "").strip()
    if not spec.startswith("npm:"):
        return pkg.name, pkg.version
    target = spec[len("npm:"):]
    if target.startswith("@"):  # scoped: @scope/pkg@spec
        slash = target.find("/")
        at = target.find("@", slash + 1) if slash != -1 else -1
        if at != -1:
            return target[:at], target[at:]
        return target, None
    at = target.find("@")
    if at > 0:
        return target[:at], target[at:]
    return target, None


@dataclass(frozen=True)
class RegistryVerdict:
    """Result of auditing one package against its live official registry."""

    package: PackageChange
    exists: bool
    age_days: int | None
    typosquat_target: str | None
    edit_distance: int | None
    deprecated_or_yanked: bool
    error: str | None = None


@dataclass(frozen=True)
class DetonationResult:
    """Outcome of running one package through one detonation stage."""

    package: PackageChange
    stage: Literal["install", "import"]
    exit_code: int
    timed_out: bool
    duration_sec: float
    strace_events: tuple[dict[str, str], ...]
    hook_events: tuple[dict[str, str], ...]
    stderr_tail: str
    fs_violations: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    """A single deterministic policy violation or advisory notice."""

    rule_id: str
    severity: Severity
    blocking: bool
    package: PackageChange
    stage: FindingStage
    summary: str
    evidence: str
    remediation: str
    telemetry: tuple[str, ...] = field(default=())

    def sort_key(self) -> tuple[str, int, str, str]:
        return (
            self.package.file_path,
            self.package.line_number,
            self.rule_id,
            self.package.name,
        )
