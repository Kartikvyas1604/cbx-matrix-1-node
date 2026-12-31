"""CanaryBox git diff engine, manifest/lockfile parsers, and line mapper.

Extracts only newly added or version-changed npm/PyPI dependencies
(introduced by a pull request) across seven supported manifest/lockfile
formats, including nested monorepo paths, and maps every dependency to the
exact 1-indexed ``file:line`` where it appears in the PR's new file.

Python 3.13 standard library only.  Zero external dependencies.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Callable

from models import PackageChange, normalize_npm_name, normalize_pypi_name

GIT_TIMEOUT_SEC = 60

NPM_MANIFEST_SECTIONS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)

# Comparison operators that may open a PEP 508 requirement or be part of one.
_REQ_NAME_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)" r"\s*(?P<extras>\[[^\]]*\])?\s*(?P<rest>.*)$"
)
_VERSION_OPS = ("===", "==", "~=", "!=", ">=", "<=", ">", "<")


class DiffParserError(RuntimeError):
    """Raised when explicit user input (e.g. --base) cannot be resolved."""


# ---------------------------------------------------------------------------
# Low-level git plumbing
# ---------------------------------------------------------------------------


def _run_git(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a git command in ``repo_root`` returning the completed process."""
    try:
        return subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=GIT_TIMEOUT_SEC,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        completed = subprocess.CompletedProcess(args, returncode=127)
        completed.stdout = ""
        completed.stderr = "git execution failed or timed out"
        return completed


def _git_ok(repo_root: Path, args: list[str]) -> str | None:
    """Run git and return stdout when the command succeeds, else ``None``."""
    proc = _run_git(repo_root, args)
    if proc.returncode != 0:
        return None
    return proc.stdout


def _merge_commit_base(repo_root: Path) -> str | None:
    """Parent #1 of HEAD when HEAD is a merge commit.

    GitHub-style PR checkouts materialize a merge commit whose first
    parent is the main tip and second parent is the PR tip; the PR's
    changeset is exactly ``parent1..HEAD``.  This diffs the ENTIRE
    multi-commit PR even in detached-HEAD /work checkouts where
    origin/main does not exist locally.
    """
    out = _git_ok(repo_root, ["rev-list", "--parents", "-n", "1", "HEAD"])
    if not out:
        return None
    parts = out.split()
    if len(parts) >= 3:  # <commit> <parent1> <parent2> ...
        return parts[1]
    return None


def resolve_base_ref(repo_root: Path, explicit_base: str | None = None) -> str | None:
    """Resolve the pull request's base commit.

    Order: explicit ``--base``, then CI-injected base refs
    (``GITHUB_BASE_REF`` / ``CHAINGUARD_BASE_REVISION``), then parent #2
    when HEAD is a PR merge commit, then merge-base against
    ``origin/main`` / ``origin/master`` / local ``main`` / ``master``,
    then ``HEAD~1``.  Returns ``None`` when no parent exists (initial
    commit / shallow clone), which callers treat as "old contents are
    empty".
    """
    if explicit_base:
        if _git_ok(repo_root, ["rev-parse", "--verify", "--quiet", f"{explicit_base}^{{commit}}"]) is None:
            raise DiffParserError(f"invalid --base ref: {explicit_base!r}")
        return explicit_base

    env_candidates = (
        os.environ.get("GITHUB_BASE_REF", "").strip(),
        os.environ.get("CHAINGUARD_BASE_REVISION", "").strip(),
    )
    for env_base in env_candidates:
        if env_base and _git_ok(repo_root, ["rev-parse", "--verify", "--quiet", f"{env_base}^{{commit}}"]) is not None:
            # CI env vars carry a BRANCH NAME (e.g. GITHUB_BASE_REF=main).
            # Diffing the branch tip directly would include commits main
            # gained after the PR branched — use the fork point instead.
            fork = _git_ok(repo_root, ["merge-base", "HEAD", env_base])
            head_sha = (_git_ok(repo_root, ["rev-parse", "HEAD"]) or "").strip()
            if fork and fork.strip() and fork.strip() != head_sha:
                return fork.strip()
            # Fork point equals HEAD (env ref names the current branch):
            # a base of HEAD would diff nothing — skip to the next strategy.
            continue

    # Local branches are a fallback only when origin refs are absent
    # (e.g. detached /work checkouts).  Never consult the CURRENT branch:
    # merge-base(HEAD, main) == HEAD on main, which would diff nothing.
    current_branch = (_git_ok(repo_root, ["branch", "--show-current"]) or "").strip()
    head_sha = (_git_ok(repo_root, ["rev-parse", "HEAD"]) or "").strip()
    for branch in ("origin/main", "origin/master", "main", "master"):
        if current_branch and branch in (current_branch, f"origin/{current_branch}"):
            continue
        base = _git_ok(repo_root, ["merge-base", "HEAD", branch])
        if base and base.strip() != head_sha:
            return base.strip()

    # No branch refs available (detached /work checkout): a merge-commit
    # HEAD means a GitHub-style PR checkout — the PR changeset is exactly
    # parent1..HEAD, so diffing from parent1 covers the ENTIRE PR.
    merge_base_commit = _merge_commit_base(repo_root)
    if merge_base_commit:
        return merge_base_commit

    head_parent = _git_ok(repo_root, ["rev-parse", "--verify", "--quiet", "HEAD~1"])
    if head_parent:
        # Last resort.  For multi-commit PRs in shallow single-ref
        # checkouts this covers only the newest commit — say so loudly
        # instead of silently under-covering.
        depth = _git_ok(repo_root, ["rev-list", "--count", "HEAD"])
        if depth and depth.strip() not in ("", "1"):
            print(
                "CanaryBox: no PR base ref could be resolved (no origin refs, "
                "no CI base env var); diffing HEAD~1 only — multi-commit PRs "
                "may be partially covered. Provide a full clone or set the "
                "base ref explicitly.",
                file=sys.stderr,
            )
        return head_parent.strip()
    return None


def get_changed_files(repo_root: Path, base_ref: str | None, head_ref: str = "HEAD") -> list[Path]:
    """List repository-relative paths changed between ``base_ref`` and ``head_ref``.

    With no base (initial commit), all tracked files are candidates.
    Deleted files are excluded: they have no new content to scan.
    """
    if base_ref:
        out = _git_ok(repo_root, ["diff", "--name-only", "--diff-filter=d", base_ref, head_ref])
    else:
        out = _git_ok(repo_root, ["ls-files"])
    if out is None:
        return []
    files: list[Path] = []
    seen: set[str] = set()
    for line in out.splitlines():
        rel = line.strip()
        if not rel or rel in seen:
            continue
        seen.add(rel)
        files.append(Path(rel))
    files.sort()
    return files


def is_supported_path(rel_path: Path) -> bool:
    """True when ``rel_path`` is one of the seven supported manifest/lockfile formats."""
    name = rel_path.name
    parts = rel_path.parts
    if name in ("package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "pyproject.toml", "uv.lock"):
        return True
    if name == "requirements.txt":
        return True
    if name.startswith("requirements-") and name.endswith(".txt"):
        return True
    if len(parts) >= 2 and parts[-2] == "requirements" and name.endswith(".txt"):
        return True
    return False


def _worktree_text(repo_root: Path, rel_path: Path) -> str | None:
    try:
        target = repo_root / rel_path
        if target.is_file():
            return target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    return None


def _git_blob_text(repo_root: Path, ref: str, rel_path: Path) -> str | None:
    out = _git_ok(repo_root, ["cat-file", "-p", f"{ref}:{rel_path.as_posix()}"])
    return out


def load_new_text(repo_root: Path, head_ref: str, rel_path: Path) -> str | None:
    """Read the PR's new version of a file.

    For ``HEAD`` the working tree is authoritative (Chainguard Checks checks
    out a clean merge commit whose worktree equals HEAD); any other ref is
    read straight from git.
    """
    if head_ref == "HEAD":
        text = _worktree_text(repo_root, rel_path)
        if text is not None:
            return text
    return _git_blob_text(repo_root, head_ref, rel_path)


def load_old_text(repo_root: Path, base_ref: str | None, rel_path: Path) -> str:
    """Read the base version of a file; empty string when absent or no base."""
    if base_ref is None:
        return ""
    text = _git_blob_text(repo_root, base_ref, rel_path)
    return text if text is not None else ""


def added_line_numbers(
    repo_root: Path, base_ref: str | None, head_ref: str, rel_path: Path
) -> set[int] | None:
    """1-indexed line numbers added in ``rel_path`` between base and head.

    Returns ``None`` when there is no base (everything is new) or when git
    could not produce a diff.
    """
    if base_ref is None:
        return None
    out = _git_ok(repo_root, ["diff", "-U0", "--no-color", base_ref, head_ref, "--", rel_path.as_posix()])
    if out is None:
        return None
    added: set[int] = set()
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for line in out.splitlines():
        match = hunk_re.match(line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        if count > 0:
            added.update(range(start, start + count))
    return added


# ---------------------------------------------------------------------------
# Exact line-number resolution
# ---------------------------------------------------------------------------


def find_line_number(
    file_text: str, needle: str, added_lines: set[int] | None = None, fallback: int = 1
) -> int:
    """Locate the 1-indexed line where ``needle`` appears in ``file_text``.

    Prefers occurrences on lines added by the PR so annotations never point
    at an unrelated pre-existing occurrence.
    """
    if not file_text or not needle:
        return fallback
    needle_lines = file_text.splitlines()
    matches_all: list[int] = []
    matches_added: list[int] = []
    for idx, line in enumerate(needle_lines, start=1):
        if needle in line:
            matches_all.append(idx)
            if added_lines is None or idx in added_lines:
                matches_added.append(idx)
    if matches_added:
        return matches_added[0]
    if matches_all:
        return matches_all[0]
    return fallback


# ---------------------------------------------------------------------------
# npm manifest + lockfiles
# ---------------------------------------------------------------------------


def parse_package_json_diff(old_text: str, new_text: str, rel_path: str) -> list[PackageChange]:
    """Diff package.json dependency sections (4 sections, monorepo-aware)."""
    try:
        new_manifest = json.loads(new_text) if new_text.strip() else {}
    except json.JSONDecodeError:
        return []
    try:
        old_manifest = json.loads(old_text) if old_text.strip() else {}
    except json.JSONDecodeError:
        old_manifest = {}
    if not isinstance(new_manifest, dict):
        return []
    changes: list[PackageChange] = []
    for section in NPM_MANIFEST_SECTIONS:
        new_deps = new_manifest.get(section) or {}
        old_deps = old_manifest.get(section) or {}
        if not isinstance(new_deps, dict):
            continue
        for name, spec in new_deps.items():
            if not isinstance(spec, str):
                continue
            old_spec = old_deps.get(name) if isinstance(old_deps, dict) else None
            if old_spec == spec:
                continue
            is_local = spec.startswith(("file:", "link:"))
            changes.append(
                PackageChange(
                    ecosystem="npm",
                    name=name,
                    version=spec,
                    raw_spec=spec,
                    file_path=rel_path,
                    line_number=find_line_number(new_text, f'"{name}":'),
                    is_transitive=False,
                    is_local=is_local,
                )
            )
    return changes


def _npm_lock_name_from_key(key: str) -> tuple[str, bool] | None:
    """Extract (package_name, is_nested) from a package-lock v2/v3 packages key."""
    marker = "node_modules/"
    if marker not in key:
        return None
    tail = key[key.rindex(marker) + len(marker):]
    if not tail or tail.endswith("/"):
        return None
    is_nested = key.count(marker) > 1
    return tail, is_nested


def _npm_lock_entries_v2(data: dict) -> dict[str, set[str]]:
    """Collect name -> {versions} from a package-lock v2/v3 ``packages`` map."""
    entries: dict[str, set[str]] = {}
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return entries
    for key, entry in packages.items():
        if not isinstance(entry, dict):
            continue
        parsed = _npm_lock_name_from_key(key)
        if parsed is None:
            continue
        name, _nested = parsed
        version = entry.get("version")
        if not isinstance(version, str) or not version:
            continue
        entries.setdefault(name, set()).add(version)
    return entries


def _npm_lock_entries_v1(data: dict) -> dict[str, set[str]]:
    """Collect name -> {versions} by walking a package-lock v1 dependency tree."""
    entries: dict[str, set[str]] = {}

    def walk(node: dict) -> None:
        deps = node.get("dependencies")
        if not isinstance(deps, dict):
            return
        for name, child in deps.items():
            if not isinstance(child, dict):
                continue
            version = child.get("version")
            if isinstance(version, str) and version:
                entries.setdefault(name, set()).add(version)
            walk(child)

    walk(data)
    return entries


def parse_package_lock_diff(old_text: str, new_text: str, rel_path: str) -> list[PackageChange]:
    """Diff package-lock.json v1, v2 and v3 (direct + transitive entries)."""
    try:
        new_lock = json.loads(new_text) if new_text.strip() else {}
    except json.JSONDecodeError:
        return []
    try:
        old_lock = json.loads(old_text) if old_text.strip() else {}
    except json.JSONDecodeError:
        old_lock = {}
    if not isinstance(new_lock, dict):
        return []

    new_entries = _npm_lock_entries_v2(new_lock) or _npm_lock_entries_v1(new_lock)
    old_entries = _npm_lock_entries_v2(old_lock) or _npm_lock_entries_v1(old_lock)

    changes: list[PackageChange] = []
    for name, versions in sorted(new_entries.items()):
        old_versions = old_entries.get(name, set())
        for version in sorted(versions):
            if version in old_versions:
                continue
            needle = f'"node_modules/{name}"'
            changes.append(
                PackageChange(
                    ecosystem="npm",
                    name=name,
                    version=version,
                    raw_spec=version,
                    file_path=rel_path,
                    line_number=find_line_number(new_text, needle),
                    is_transitive=True,
                    is_local=False,
                )
            )
    return changes


_PNPM_KEY_RE = re.compile(r"^(?P<name>.+?)@(?P<version>[^@]+)$")


def _pnpm_split_key(raw_key: str) -> tuple[str, str] | None:
    """Split a pnpm-lock entry key like ``lodash@4.17.21`` or ``@scope/pkg@1.0.0``."""
    key = raw_key.strip()
    if key.endswith(":"):
        key = key[:-1]
    key = key.strip().strip("'\"")
    if key.endswith(":"):  # colon may sit inside the quotes
        key = key[:-1]
    key = key.split("(", 1)[0].strip()  # drop peer-suffix decorations
    match = _PNPM_KEY_RE.match(key)
    if not match:
        return None
    name = match.group("name").strip()
    version = match.group("version").strip()
    if not name or not version or " " in name or " " in version:
        return None
    if version.startswith(("workspace:", "link:", "portal:", "file:")):
        return None
    return name, version


def parse_pnpm_lock_diff(old_text: str, new_text: str, rel_path: str) -> list[PackageChange]:
    """Diff pnpm-lock.yaml ``packages:``/``snapshots:`` (and legacy ``dependencies:``).

    Uses a stdlib line/regex parser — no YAML dependency.
    """
    new_entries, new_transitive = _pnpm_entries(new_text)
    old_entries, _old_transitive = _pnpm_entries(old_text)
    changes: list[PackageChange] = []
    for name in sorted(new_entries):
        old_versions = old_entries.get(name, set())
        for version in sorted(new_entries[name]):
            if version in old_versions:
                continue
            needle = f"{name}@{version}"
            changes.append(
                PackageChange(
                    ecosystem="npm",
                    name=name,
                    version=version,
                    raw_spec=version,
                    file_path=rel_path,
                    line_number=find_line_number(new_text, needle),
                    is_transitive=new_transitive.get(name, True),
                    is_local=False,
                )
            )
    return changes


def _pnpm_entries(text: str) -> tuple[dict[str, set[str]], dict[str, bool]]:
    """Parse pnpm-lock entries; returns (name->versions, name->is_transitive)."""
    entries: dict[str, set[str]] = {}
    transitive: dict[str, bool] = {}
    section: str | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if indent == 0:
            section = stripped[:-1] if stripped.endswith(":") else stripped
            continue
        if section in ("packages", "snapshots"):
            if indent > 2 or not stripped.endswith(":"):
                continue
            parsed = _pnpm_split_key(stripped)
            if parsed is None:
                continue
            name, version = parsed
            entries.setdefault(name, set()).add(version)
            transitive.setdefault(name, True)
        elif section == "dependencies":
            if indent != 2:
                continue
            parts = stripped.split(":", 1)
            if len(parts) != 2:
                continue
            name = parts[0].strip().strip("'\"")
            version = parts[1].strip().strip("'\"")
            if not name or not version or " " in name:
                continue
            if version.startswith(("workspace:", "link:")):
                continue
            entries.setdefault(name, set()).add(version)
            transitive.setdefault(name, False)
    return entries, transitive


def _yarn_split_descriptor(descriptor: str) -> str | None:
    """Extract the package name from a yarn lock descriptor (v1 or Berry)."""
    desc = descriptor.strip()
    if not desc:
        return None
    if desc.startswith("@"):
        idx = desc.find("@", 1)
    else:
        idx = desc.find("@")
    if idx <= 0:
        return None
    name = desc[:idx]
    rest = desc[idx + 1:]
    if rest.startswith(("workspace:", "portal:", "link:")):
        return None
    if not name or " " in name:
        return None
    return name


def _yarn_entries(text: str) -> dict[str, set[str]]:
    """Parse yarn.lock v1 and Berry entries into name -> {versions}."""
    entries: dict[str, set[str]] = {}
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#") or (line and line[0].isspace()):
            idx += 1
            continue
        if not line.rstrip().endswith(":"):
            idx += 1
            continue
        header = line.rstrip()[:-1].strip().strip("'\"")
        version: str | None = None
        scan = idx + 1
        while scan < len(lines):
            body = lines[scan]
            if body.strip() and not body[0].isspace():
                break
            body_stripped = body.strip()
            if body_stripped.startswith("version"):
                match = re.match(r'version:?\s+"?([^"\s]+)"?', body_stripped)
                if match:
                    version = match.group(1)
                break
            scan += 1
        if version:
            for descriptor in header.split(","):
                name = _yarn_split_descriptor(descriptor)
                if name:
                    entries.setdefault(name, set()).add(version)
        idx = max(scan, idx + 1)
    return entries


def parse_yarn_lock_diff(old_text: str, new_text: str, rel_path: str) -> list[PackageChange]:
    """Diff yarn.lock v1 and Berry entry headers + version lines."""
    new_entries = _yarn_entries(new_text)
    old_entries = _yarn_entries(old_text)
    changes: list[PackageChange] = []
    for name in sorted(new_entries):
        old_versions = old_entries.get(name, set())
        for version in sorted(new_entries[name]):
            if version in old_versions:
                continue
            needle = f"{name}@"
            changes.append(
                PackageChange(
                    ecosystem="npm",
                    name=name,
                    version=version,
                    raw_spec=version,
                    file_path=rel_path,
                    line_number=find_line_number(new_text, needle),
                    is_transitive=True,
                    is_local=False,
                )
            )
    return changes


# ---------------------------------------------------------------------------
# Python requirement sources
# ---------------------------------------------------------------------------


def _requirements_logical_lines(text: str) -> list[tuple[int, str]]:
    """Yield (1-indexed start line, logical line) joining backslash continuations."""
    logical: list[tuple[int, str]] = []
    buffer: list[str] = []
    start: int | None = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if buffer:
            buffer.append(raw)
        elif raw.strip():
            buffer.append(raw)
            start = lineno
        else:
            continue
        if buffer and buffer[-1].rstrip().endswith("\\"):
            buffer[-1] = buffer[-1].rstrip().rstrip("\\")
            continue
        joined = "".join(buffer)
        logical.append((start or lineno, joined))
        buffer = []
    if buffer and start is not None:
        logical.append((start, "".join(buffer)))
    return logical


def _strip_pip_comment(line: str) -> str:
    """Strip full-line and inline pip comments (``#`` preceded by whitespace)."""
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    for i, ch in enumerate(line):
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line


def _requirements_entry(line: str) -> tuple[str, str | None, bool, bool] | None:
    """Parse one requirements line into (name, version_spec, is_local, is_registry_url).

    ``version_spec`` includes comparison operators (e.g. ``==2.31.0``).
    ``is_local`` is True for ``file:``/plain paths; ``is_registry_url`` True
    for git+/http URLs (audit skipped, still detonated).
    """
    line = line.strip()
    if not line or line.startswith("-"):
        return None
    if " ;" in line or line.endswith(";") or re.search(r";\s", line):
        line = re.split(r";", line, maxsplit=1)[0].strip()
    if line.startswith(("file:", "./", "../", "/", "~/")) or line.endswith((".tar.gz", ".whl", ".zip")) and "://" not in line:
        path = line[5:] if line.startswith("file:") else line
        path = path.strip()
        base = posixpath.basename(path.rstrip("/"))
        return (base or "local-package", None, True, False)
    if "://" in line or line.startswith("git+"):
        egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", line)
        if egg:
            return (egg.group(1), None, False, True)
        return None
    match = _REQ_NAME_RE.match(line)
    if not match:
        return None
    name = match.group("name")
    rest = (match.group("rest") or "").strip()
    version: str | None = None
    if rest:
        op_match = re.match(r"^(?:" + "|".join(re.escape(op) for op in _VERSION_OPS) + r")", rest)
        if op_match:
            version = rest
        elif rest.startswith(("@",)):
            return None  # direct URL references: name @ url
    return (name, version, False, False)


def _requirements_entries(text: str) -> dict[str, tuple[str | None, int]]:
    """Parse requirements text into name -> (version_spec, first_line_number)."""
    entries: dict[str, tuple[str | None, int]] = {}
    for lineno, logical in _requirements_logical_lines(text):
        line = _strip_pip_comment(logical)
        parsed = _requirements_entry(line)
        if parsed is None:
            continue
        name, version, _is_local, _is_url = parsed
        key = normalize_pypi_name(name)
        if key not in entries:
            entries[key] = (version, lineno)
    return entries


def parse_requirements_diff(old_text: str, new_text: str, rel_path: str) -> list[PackageChange]:
    """Diff requirements*.txt including ==, >=, ~=, extras, comments and URLs."""
    old_entries = _requirements_entries(old_text)
    new_entries = _requirements_entries(new_text)
    changes: list[PackageChange] = []
    for key in sorted(new_entries):
        version, lineno = new_entries[key]
        old = old_entries.get(key)
        if old is not None and old[0] == version:
            continue
        raw_line = new_text.splitlines()[lineno - 1].strip() if 0 < lineno <= len(new_text.splitlines()) else key
        changes.append(
            PackageChange(
                ecosystem="pypi",
                name=key,
                version=version,
                raw_spec=raw_line,
                file_path=rel_path,
                line_number=lineno,
                is_transitive=False,
                is_local=_requirements_entry(_strip_pip_comment(raw_line)) is not None
                and bool(_requirements_entry(_strip_pip_comment(raw_line))[2]),
            )
        )
    return changes


def _pep508_name(requirement: str) -> tuple[str, str | None, bool, bool] | None:
    """Parse a PEP 508 requirement string into (name, version, is_local, is_url)."""
    body = requirement.split(";", 1)[0].strip()
    parsed = _requirements_entry(body)
    return parsed


def _pyproject_dependency_rows(data: dict) -> list[tuple[str, str | None, bool, bool]]:
    """Collect every dependency row declared in a pyproject.toml data dict."""
    rows: list[tuple[str, str | None, bool, bool]] = []

    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            for item in deps:
                if isinstance(item, str):
                    parsed = _pep508_name(item)
                    if parsed:
                        rows.append(parsed)
        extras = project.get("optional-dependencies")
        if isinstance(extras, dict):
            for group in extras.values():
                if isinstance(group, list):
                    for item in group:
                        if isinstance(item, str):
                            parsed = _pep508_name(item)
                            if parsed:
                                rows.append(parsed)
        groups = data.get("dependency-groups")
        if isinstance(groups, dict):
            for group in groups.values():
                if isinstance(group, list):
                    for item in group:
                        if isinstance(item, str):
                            parsed = _pep508_name(item)
                            if parsed:
                                rows.append(parsed)

    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        for name, spec in poetry.items():
            if not isinstance(name, str) or name == "python":
                continue
            if isinstance(spec, str):
                rows.append((name, spec or None, False, False))
            elif isinstance(spec, dict):
                if isinstance(spec.get("path"), str):
                    rows.append((name, None, True, False))
                elif isinstance(spec.get("git"), str):
                    rows.append((name, None, False, True))
                elif isinstance(spec.get("version"), str):
                    rows.append((name, spec["version"] or None, False, False))
    return rows


def _pyproject_entries(text: str) -> dict[str, tuple[set[str | None], bool, bool]]:
    """Parse pyproject.toml text into name -> ({versions}, is_local, is_url)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    entries: dict[str, tuple[set[str | None], bool, bool]] = {}
    for name, version, is_local, is_url in _pyproject_dependency_rows(data):
        key = normalize_pypi_name(name)
        bucket = entries.setdefault(key, (set(), is_local, is_url))
        bucket[0].add(version)
    return entries


def parse_pyproject_diff(old_text: str, new_text: str, rel_path: str) -> list[PackageChange]:
    """Diff pyproject.toml: [project.dependencies], optional-dependencies,
    dependency-groups and [tool.poetry.dependencies] via stdlib tomllib."""
    new_entries = _pyproject_entries(new_text)
    old_entries = _pyproject_entries(old_text)
    changes: list[PackageChange] = []
    for key in sorted(new_entries):
        versions, is_local, is_url = new_entries[key]
        old_versions, _, _ = old_entries.get(key, (set(), False, False))
        added_versions = versions - old_versions
        if not added_versions and key not in old_entries:
            added_versions = versions
        if not added_versions:
            continue
        version = sorted(added_versions, key=lambda v: (v is None, v or ""))[0]
        needle = f'"{key}"'
        if find_line_number(new_text, needle) == 1 and needle not in new_text:
            needle = f"'{key}'"
        changes.append(
            PackageChange(
                ecosystem="pypi",
                name=key,
                version=version,
                raw_spec=f"{key}{version}" if version else key,
                file_path=rel_path,
                line_number=find_line_number(new_text, needle),
                is_transitive=False,
                is_local=is_local,
            )
        )
    return changes


def _uv_entries(text: str) -> dict[str, tuple[set[str], bool]]:
    """Parse uv.lock [[package]] tables into name -> ({versions}, is_workspace)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    entries: dict[str, tuple[set[str], bool]] = {}
    packages = data.get("package")
    if not isinstance(packages, list):
        return entries
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if not isinstance(name, str) or not name:
            continue
        source = pkg.get("source")
        is_workspace = isinstance(source, dict) and any(
            k in source for k in ("editable", "virtual", "directory")
        )
        version = pkg.get("version")
        version = version if isinstance(version, str) else None
        bucket = entries.setdefault(normalize_pypi_name(name), (set(), is_workspace))
        if version:
            bucket[0].add(version)
    return entries


def parse_uv_lock_diff(old_text: str, new_text: str, rel_path: str) -> list[PackageChange]:
    """Diff uv.lock [[package]] tables via stdlib tomllib."""
    new_entries = _uv_entries(new_text)
    old_entries = _uv_entries(old_text)
    changes: list[PackageChange] = []
    for key in sorted(new_entries):
        versions, is_workspace = new_entries[key]
        if is_workspace:
            continue
        old_versions, _ = old_entries.get(key, (set(), False))
        for version in sorted(versions - old_versions):
            needle = f'name = "{key}"'
            changes.append(
                PackageChange(
                    ecosystem="pypi",
                    name=key,
                    version=version,
                    raw_spec=version,
                    file_path=rel_path,
                    line_number=find_line_number(new_text, needle),
                    is_transitive=True,
                    is_local=False,
                )
            )
    return changes


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

_PARSERS: dict[str, Callable[[str, str, str], list[PackageChange]]] = {
    "package.json": parse_package_json_diff,
    "package-lock.json": parse_package_lock_diff,
    "pnpm-lock.yaml": parse_pnpm_lock_diff,
    "yarn.lock": parse_yarn_lock_diff,
    "pyproject.toml": parse_pyproject_diff,
    "uv.lock": parse_uv_lock_diff,
}


def _parser_for(rel_path: Path) -> Callable[[str, str, str], list[PackageChange]] | None:
    parser = _PARSERS.get(rel_path.name)
    if parser is not None:
        return parser
    name = rel_path.name
    if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
        return parse_requirements_diff
    parts = rel_path.parts
    if len(parts) >= 2 and parts[-2] == "requirements" and name.endswith(".txt"):
        return parse_requirements_diff
    return None


def collect_package_changes(
    repo_root: Path, base_ref: str | None, head_ref: str = "HEAD"
) -> list[PackageChange]:
    """End-to-end extraction: changed files -> parsed diffs -> deduped changes.

    Manifest (direct) sightings win over lockfile (transitive) sightings for
    the same (ecosystem, normalized name, version) tuple.
    """
    changed = [
        p
        for p in get_changed_files(repo_root, base_ref, head_ref)
        if is_supported_path(p)
    ]
    changes: list[PackageChange] = []
    for rel_path in changed:
        parser = _parser_for(rel_path)
        if parser is None:
            continue
        new_text = load_new_text(repo_root, head_ref, rel_path)
        if new_text is None:
            continue
        old_text = load_old_text(repo_root, base_ref, rel_path)
        added = added_line_numbers(repo_root, base_ref, head_ref, rel_path)
        for change in parser(old_text, new_text, rel_path.as_posix()):
            if added is not None and change.line_number not in added:
                needle = (
                    f'"{change.name}"'
                    if change.ecosystem == "npm"
                    else change.name
                )
                refined = find_line_number(new_text, needle, added, fallback=change.line_number)
                if refined != change.line_number:
                    change = PackageChange(
                        ecosystem=change.ecosystem,
                        name=change.name,
                        version=change.version,
                        raw_spec=change.raw_spec,
                        file_path=change.file_path,
                        line_number=refined,
                        is_transitive=change.is_transitive,
                        is_local=change.is_local,
                    )
            changes.append(change)

    best: dict[tuple[str, str, str], PackageChange] = {}
    for change in changes:
        key = change.dedup_key()
        existing = best.get(key)
        if existing is None:
            best[key] = change
        elif existing.is_transitive and not change.is_transitive:
            best[key] = change
    ordered = sorted(best.values(), key=lambda c: c.sort_key())
    return ordered


def main() -> int:  # pragma: no cover - manual debugging helper
    """Print the extracted dependency changes for the current repository."""
    root = Path(sys.argv[1] if len(sys.argv) > 1 else os.getcwd())
    base = resolve_base_ref(root)
    for change in collect_package_changes(root, base):
        print(
            f"{change.ecosystem:4} {change.location():40} {change.name}"
            f"{'@' + change.version if change.version else ''}"
            f"{' [local]' if change.is_local else ''}{' [transitive]' if change.is_transitive else ''}"
        )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
