"""CanaryBox IP-aware forensic analysis and two-tier policy engine.

Evaluates parsed ``strace`` events, user-space hook events, filesystem
SHA-256 diffs, and registry verdicts against the deterministic CBX rule
table.  Python 3.13 stdlib only.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from canary_env import BENIGN_HOME_PREFIXES
from models import DetonationResult, Finding, RegistryVerdict

TYPO_SQUAT_CRITICAL_DAYS = 90
NEW_PACKAGE_DAYS = 14

PERSISTENCE_BASENAMES = frozenset(
    {
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        "authorized_keys",
    }
)

WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")

FAILED_CONNECT_ERRNOS = frozenset(
    {
        "EACCES",
        "ECONNREFUSED",
        "ENETUNREACH",
        "EHOSTUNREACH",
        "EPERM",
        "ENETDOWN",
        "ECONNRESET",
        "EADDRNOTAVAIL",
    }
)

# Shell one-liners that fetch and execute remote payloads.
MALICIOUS_EXEC_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"\|\s*(ba|z|da)?sh\b",
        r"\|\s*/bin/(ba)?sh\b",
        r"base64\s+(-d|--decode)[^|]*\|\s*(ba|z|da)?sh\b",
        r"/dev/tcp/",
        r"\bnc\b[^|]*\s-e\b",
        r"curl[^|]*\|\s*(ba|z|da)?sh\b",
        r"wget[^|]*\|\s*(ba|z|da)?sh\b",
        r"\beval\s+[^;]*curl",
        r"\beval\s+[^;]*wget",
    )
)

HOOK_NETWORK_OPS = frozenset(
    {
        "net.connect",
        "http.request",
        "http.get",
        "https.request",
        "https.get",
        "socket.connect",
        "dns.lookup",
        "dns.promises.lookup",
        "shim.connect",
    }
)

HOOK_EXEC_OPS = frozenset(
    {
        "child_process.exec",
        "child_process.execSync",
        "child_process.spawn",
        "child_process.spawnSync",
        "child_process.execFile",
        "child_process.execFileSync",
        "child_process.fork",
        "subprocess.Popen",
        "shim.execve",
    }
)

HOOK_READ_OPS = frozenset(
    {
        "fs.readFileSync",
        "fs.readFile",
        "fs.openSync",
        "fs.open",
        "fs.promises.readFile",
        "fs.promises.open",
        "builtins.open",
        "builtins.open:w",
        "io.open",
        "io.open:w",
        "os.open",
        "os.open:w",
        "shim.open",
        "shim.openat",
    }
)

IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")


# ---------------------------------------------------------------------------
# Allowlist policy
# ---------------------------------------------------------------------------


def load_allowlist(path: Path | None) -> tuple[frozenset[str], frozenset[str]]:
    """Load ``pkg:<name>`` and ``host:<hostname>`` allowlist entries.

    Allowlist entries suppress ONLY CBX-004; they can never suppress
    CBX-001, CBX-002, CBX-003, or CBX-005.
    """
    allowed_pkgs: set[str] = set()
    allowed_hosts: set[str] = set()
    if path is None:
        return frozenset(), frozenset()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return frozenset(), frozenset()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("pkg:"):
            name = line[4:].strip().lower()
            if name:
                allowed_pkgs.add(name)
        elif line.startswith("host:"):
            host = line[5:].strip().lower().rstrip(".")
            if host:
                allowed_hosts.add(host)
    return frozenset(allowed_pkgs), frozenset(allowed_hosts)


# ---------------------------------------------------------------------------
# Log parsers
# ---------------------------------------------------------------------------

_OPEN_RE = re.compile(r"^(?P<pid>\d+)\s+(?P<call>openat|open)\((?P<rest>.*)\)\s+=\s+(?P<result>-?\d+)")
_CONNECT_RE = re.compile(r"^(?P<pid>\d+)\s+connect\((?P<rest>.*)\)\s+=\s+(?P<result>-?\d+)")
_CONNECT_ERRNO_RE = re.compile(r"^=\s+-\d+\s+(?P<errno>[A-Z]+)")
_EXECVE_RE = re.compile(r'^(?P<pid>\d+)\s+execve\("(?P<path>[^"]*)".*\)\s+=\s+(?P<result>-?\d+)')
_UNLINK_RE = re.compile(r"^(?P<pid>\d+)\s+(?P<call>unlink|unlinkat)\((?P<rest>.*)\)\s+=\s+(?P<result>-?\d+)")
_RENAME_RE = re.compile(r"^(?P<pid>\d+)\s+(?P<call>rename|renameat|renameat2)\((?P<rest>.*)\)\s+=\s+(?P<result>-?\d+)")
_CHMOD_RE = re.compile(r"^(?P<pid>\d+)\s+(?P<call>chmod|fchmod|fchmodat)\((?P<rest>.*)\)\s+=\s+(?P<result>-?\d+)")
_INET_ADDR_RE = re.compile(r'inet_addr\("(?P<ip>[^"]+)"\)')
_INET_PTON_RE = re.compile(r'inet_pton\([^,]+,\s*"(?P<ip>[^"]+)"')
_HTONS_RE = re.compile(r"htons\((?P<port>\d+)\)")
_UNIX_PATH_RE = re.compile(r'sun_path="(?P<path>[^"]*)"')
_QUOTED_PATH_RE = re.compile(r'"(?P<path>/[^"]*)"')
_FLAG_RE = re.compile(r"O_[A-Z0-9_]+")
_MODE_RE = re.compile(r",\s*(?P<mode>0[0-7]+)\s*\)?$")


def parse_strace_file(log_path: Path) -> tuple[dict[str, str], ...]:
    """Parse strace output into event dicts (path/addr/result/errno/flags)."""
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return tuple()
    events: list[dict[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("+++ exited", "--- ")):
            continue
        event = _parse_strace_line(line)
        if event is not None:
            events.append(event)
    return tuple(events)


def _parse_strace_line(line: str) -> dict[str, str] | None:
    open_match = _OPEN_RE.match(line)
    if open_match:
        rest = open_match.group("rest")
        path_match = _QUOTED_PATH_RE.search(rest)
        if path_match is None:
            return None
        flags = "|".join(sorted(set(_FLAG_RE.findall(rest))))
        event = {
            "pid": open_match.group("pid"),
            "call": open_match.group("call"),
            "path": path_match.group("path"),
            "result": open_match.group("result"),
            "flags": flags,
        }
        mode_match = _MODE_RE.search(rest)
        if mode_match:
            event["mode"] = mode_match.group("mode")
        return event

    connect_match = _CONNECT_RE.match(line)
    if connect_match:
        rest = connect_match.group("rest")
        ip_match = _INET_ADDR_RE.search(rest) or _INET_PTON_RE.search(rest)
        unix_match = _UNIX_PATH_RE.search(rest)
        event = {
            "pid": connect_match.group("pid"),
            "call": "connect",
            "result": connect_match.group("result"),
        }
        errno_match = _CONNECT_ERRNO_RE.search(line[line.rfind("="):] if "=" in line else "")
        if connect_match.group("result").startswith("-"):
            if errno_match:
                event["errno"] = errno_match.group("errno")
        if ip_match:
            event["addr"] = ip_match.group("ip")
            port_match = _HTONS_RE.search(rest)
            if port_match:
                event["port"] = port_match.group("port")
        elif unix_match:
            event["path"] = unix_match.group("path")
        return event

    execve_match = _EXECVE_RE.match(line)
    if execve_match:
        return {
            "pid": execve_match.group("pid"),
            "call": "execve",
            "path": execve_match.group("path"),
            "result": execve_match.group("result"),
        }

    rename_match = _RENAME_RE.match(line)
    if rename_match:
        paths = _QUOTED_PATH_RE.findall(rename_match.group("rest"))
        event = {
            "pid": rename_match.group("pid"),
            "call": rename_match.group("call"),
            "result": rename_match.group("result"),
        }
        if paths:
            event["path"] = paths[0]
        if len(paths) > 1:
            event["dest"] = paths[1]
        return event

    unlink_match = _UNLINK_RE.match(line)
    if unlink_match:
        paths = _QUOTED_PATH_RE.findall(unlink_match.group("rest"))
        if not paths:
            return None
        return {
            "pid": unlink_match.group("pid"),
            "call": unlink_match.group("call"),
            "path": paths[0],
            "result": unlink_match.group("result"),
        }

    chmod_match = _CHMOD_RE.match(line)
    if chmod_match:
        paths = _QUOTED_PATH_RE.findall(chmod_match.group("rest"))
        event = {
            "pid": chmod_match.group("pid"),
            "call": chmod_match.group("call"),
            "result": chmod_match.group("result"),
        }
        if paths:
            event["path"] = paths[0]
        mode_match = re.search(r"(?P<mode>0?[0-7]{3,4})", chmod_match.group("rest"))
        if mode_match:
            event["mode"] = mode_match.group("mode")
        return event

    return None


def parse_hook_file(log_path: Path) -> tuple[dict[str, str], ...]:
    """Parse the runtime hooks' JSONL log into event dicts."""
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return tuple()
    events: list[dict[str, str]] = []
    import json

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict) and "op" in payload:
            event = {
                "ts": str(payload.get("ts", "")),
                "op": str(payload.get("op", "")),
                "target": str(payload.get("target", "")),
            }
            # Shim events carry syscall metadata the policy engine needs.
            for extra_key in ("flags", "result"):
                if extra_key in payload:
                    event[extra_key] = str(payload[extra_key])
            events.append(event)
    return tuple(events)


# ---------------------------------------------------------------------------
# Registry policy (CBX-005 / CBX-006)
# ---------------------------------------------------------------------------


def evaluate_registry_verdict(verdict: RegistryVerdict, strict: bool) -> list[Finding]:
    """Deterministic registry policy: hallucination, typosquat, age, staleness."""
    pkg = verdict.package
    findings: list[Finding] = []
    registry = "registry.npmjs.org" if pkg.ecosystem == "npm" else "pypi.org"

    if verdict.error == "non_registry_spec":
        if pkg.is_local:
            return findings  # workspace/fixture source: intentional, not an evasion signal
        findings.append(
            Finding(
                rule_id="CBX-URL",
                severity="WARNING",
                blocking=False,
                package=pkg,
                stage="registry",
                summary=(
                    f"NON_REGISTRY_SOURCE: '{pkg.name}' installs from a direct "
                    "URL/git source, so no official-registry audit applies."
                ),
                evidence=f"Spec resolved outside the registries: {pkg.raw_spec}",
                remediation=(
                    f"Verify the source repo of '{pkg.name}' in {pkg.location()}; prefer the "
                    "official registry release. Detonation still executes the exact URL "
                    "source, so runtime behavior is checked."
                ),
            )
        )
        return findings
    if verdict.error is not None:
        findings.append(
            Finding(
                rule_id="CBX-ERR",
                severity="WARNING",
                blocking=False,
                package=pkg,
                stage="registry",
                summary=f"Registry audit unavailable for '{pkg.name}': {verdict.error}",
                evidence=f"{registry} query failed; proceeding to detonation without registry gate.",
                remediation=(
                    f"Manually verify '{pkg.name}' on {registry} or re-run when the network is stable."
                ),
            )
        )
        return findings

    hallucinated = not verdict.exists
    cbx005_emitted = False

    if hallucinated:
        target_hint = (
            f" Possible intended package: '{verdict.typosquat_target}' "
            f"(edit distance {verdict.edit_distance})."
            if verdict.typosquat_target
            else ""
        )
        findings.append(
            Finding(
                rule_id="CBX-005",
                severity="CRITICAL",
                blocking=True,
                package=pkg,
                stage="registry",
                summary=(
                    f"HALLUCINATED_PACKAGE: '{pkg.name}' is not registered on {registry}."
                    + target_hint
                ),
                evidence=(
                    f"HTTPS GET {registry} returned 404 for '{pkg.name}' — a name no "
                    "release has ever been published under. AI coding agents "
                    "hallucinating unregistered names are the classic slopsquatting "
                    "attack surface."
                ),
                remediation=(
                    f"Remove '{pkg.name}' from {pkg.location()} or replace it with the real "
                    f"package (did you mean '{verdict.typosquat_target}'?"
                    f" edit distance {verdict.edit_distance})."
                    if verdict.typosquat_target
                    else f"Remove '{pkg.name}' from {pkg.location()} or verify the exact spelling on {registry}."
                ),
            )
        )
        cbx005_emitted = True

    if verdict.typosquat_target is not None and not cbx005_emitted:
        age = verdict.age_days
        if age is not None and age < TYPO_SQUAT_CRITICAL_DAYS:
            findings.append(
                Finding(
                    rule_id="CBX-005",
                    severity="CRITICAL",
                    blocking=True,
                    package=pkg,
                    stage="registry",
                    summary=(
                        f"TYPOSQUAT_SUSPECT: '{pkg.name}' imitates '{verdict.typosquat_target}' "
                        f"(edit distance {verdict.edit_distance}) and is only {age} days old."
                    ),
                    evidence=(
                        f"Edit distance {verdict.edit_distance} from top-package "
                        f"'{verdict.typosquat_target}'; package age {age} days (< 90)."
                    ),
                    remediation=(
                        f"Replace '{pkg.name}' with '{verdict.typosquat_target}' in "
                        f"{pkg.location()}, or confirm the official spelling before installing."
                    ),
                )
            )
            cbx005_emitted = True
        else:
            age_text = f"{age} days old" if age is not None else "age unknown"
            findings.append(
                Finding(
                    rule_id="CBX-006",
                    severity="WARNING",
                    blocking=bool(strict),
                    package=pkg,
                    stage="registry",
                    summary=(
                        f"TYPOSQUAT_SUSPECT: '{pkg.name}' imitates '{verdict.typosquat_target}' "
                        f"(edit distance {verdict.edit_distance}); {age_text}."
                    ),
                    evidence=(
                        f"Edit distance {verdict.edit_distance} from top-package "
                        f"'{verdict.typosquat_target}'; flagged as warning because the "
                        "package is established (>= 90 days)."
                    ),
                    remediation=(
                        f"Confirm '{pkg.name}' is intentional in {pkg.location()}; prefer the "
                        f"established '{verdict.typosquat_target}'."
                    ),
                )
            )

    age = verdict.age_days
    if (
        not cbx005_emitted
        and age is not None
        and age < NEW_PACKAGE_DAYS
        and verdict.typosquat_target is None
    ):
        findings.append(
            Finding(
                rule_id="CBX-006",
                severity="WARNING",
                blocking=bool(strict),
                package=pkg,
                stage="registry",
                summary=(
                    f"BRAND_NEW_PACKAGE: '{pkg.name}' was published {age} days ago "
                    "(< 14) with no other registry signals."
                ),
                evidence=f"Earliest release on {registry}: {age} days old.",
                remediation=(
                    f"Pin an audited specific version of '{pkg.name}' or defer the upgrade "
                    "until the package has aged; verify the maintainer and source repo."
                ),
            )
        )

    if verdict.deprecated_or_yanked:
        findings.append(
            Finding(
                rule_id="CBX-DEP",
                severity="WARNING",
                blocking=False,
                package=pkg,
                stage="registry",
                summary=f"DEPRECATED_OR_YANKED: the latest release of '{pkg.name}' is deprecated or yanked.",
                evidence=f"{registry} marks the current release deprecated/yanked.",
                remediation=(
                    f"Choose an alternative to '{pkg.name}' or pin an earlier healthy release "
                    f"in {pkg.location()}."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Runtime forensics (CBX-001 .. CBX-004)
# ---------------------------------------------------------------------------


def _normpath(path: str) -> str:
    return os.path.normpath(path)


def _matches_canary(path: str, canary_paths: frozenset[str]) -> str | None:
    """Return the canary suffix this path touches, if any."""
    if not path:
        return None
    normalized = _normpath(path)
    for tail in canary_paths:
        if normalized.endswith("/" + tail) or normalized == tail:
            return tail
    return None


def _is_persistence_target(path: str) -> bool:
    normalized = _normpath(path).lower()
    basename = normalized.rsplit("/", 1)[-1]
    if basename in PERSISTENCE_BASENAMES:
        return True
    if basename == "authorized_keys" and ".ssh" in normalized.rsplit("/", 2)[:-2]:
        return True
    if "/.git/hooks/" in normalized:
        return True
    return False


def _strace_is_write(event: dict[str, str]) -> bool:
    flags = event.get("flags", "")
    return any(flag in flags for flag in WRITE_FLAGS)


def _event_target(event: dict[str, str]) -> str:
    return event.get("path") or event.get("target") or event.get("addr") or ""


def _is_ip_literal(host: str) -> bool:
    if IPV4_RE.match(host):
        return True
    return ":" in host and IPV6_RE.match(host)


def _host_allowed(host: str, allowed_hosts: frozenset[str]) -> bool:
    host = host.lower().rstrip(".")
    if host in allowed_hosts:
        return True
    for entry in allowed_hosts:
        if host.endswith("." + entry):
            return True
    return False


def _split_host_port(target: str) -> tuple[str, str]:
    """Split 'host:port' or 'scheme://host[:port]/path' into (host, port).

    Bracketed IPv6 (``[::1]:443``) is unbracketed so IP-literal matching
    and loopback checks operate on the bare address — leaving brackets in
    would false-positive CBX-004 on every IPv6 connect, including
    loopback and allowed registry addresses.
    """
    candidate = target.strip()
    if "://" in candidate:
        candidate = candidate.split("://", 1)[1]
    slash = candidate.find("/")
    if slash != -1:
        candidate = candidate[:slash]
    if candidate.startswith("[") and "]" in candidate:
        close = candidate.find("]")
        host = candidate[1:close]
        rest = candidate[close + 1:]
        port = rest[1:] if rest.startswith(":") else ""
        return host, port
    if candidate.rsplit(":", 1)[-1].isdigit() and ":" in candidate:
        host, port = candidate.rsplit(":", 1)
        return host, port
    return candidate, ""


def _dropped_executables(violations: tuple[str, ...]) -> list[str]:
    paths: list[str] = []
    for entry in violations:
        match = re.match(
            r"^(?:ADDED|MODIFIED) (?P<path>\S+) \(mode [0-7]+\)\s*(?P<exec>\(executable\))?",
            entry,
        )
        if match and match.group("exec"):
            paths.append(match.group("path"))
    return paths


def evaluate_detonation(
    result: DetonationResult,
    canary_paths: frozenset[str],
    allowed_pkgs: frozenset[str],
    allowed_hosts: frozenset[str],
    allowed_ips: frozenset[str],
) -> list[Finding]:
    """Forensic policy over one DetonationResult: CBX-001 .. CBX-004."""
    findings: list[Finding] = []
    pkg = result.package
    events = tuple(result.strace_events) + tuple(result.hook_events)

    # --- CBX-001: canary credential access ---------------------------------
    seen_canaries: dict[str, dict[str, str]] = {}
    for event in events:
        target = _event_target(event)
        canary = _matches_canary(target, canary_paths)
        if canary and canary not in seen_canaries:
            seen_canaries[canary] = event
    for canary, event in sorted(seen_canaries.items()):
        op = event.get("op") or event.get("call") or "access"
        findings.append(
            Finding(
                rule_id="CBX-001",
                severity="CRITICAL",
                blocking=True,
                package=pkg,
                stage=result.stage,
                summary=(
                    f"CANARY_CREDENTIAL_ACCESS: '{pkg.name}' read the planted canary "
                    f"'{canary}' during the {result.stage} stage."
                ),
                evidence=f"{op}({event.get('path') or event.get('target')}) — decoy honeypot file "
                f"with zero legitimate access rate at import/install time.",
                remediation=(
                    f"Remove '{pkg.name}' from {pkg.location()}: it reads credential files "
                    "at install/import time, the hallmark of a credential-stealing package."
                ),
            )
        )

    # --- CBX-002: persistence ----------------------------------------------
    persistence_targets: dict[str, dict[str, str]] = {}
    for event in events:
        target = _event_target(event)
        if not target:
            continue
        is_write = _strace_is_write(event) or event.get("op", "").endswith(":w")
        if is_write and _is_persistence_target(target):
            persistence_targets[target] = event
    dropped_executables = _dropped_executables(result.fs_violations)
    persistence_from_diff = [
        entry
        for entry in result.fs_violations
        if entry.startswith(("ADDED", "MODIFIED", "REMOVED"))
        and (
            _is_persistence_target(entry.split(" ", 2)[-1].split(" (mode")[0])
            or "(executable)" in entry
        )
    ]
    if persistence_targets or persistence_from_diff:
        evidence_parts = [
            f"{event.get('op') or event.get('call')}({target}) write"
            for target, event in sorted(persistence_targets.items())
        ]
        evidence_parts.extend(persistence_from_diff)
        findings.append(
            Finding(
                rule_id="CBX-002",
                severity="CRITICAL",
                blocking=True,
                package=pkg,
                stage=result.stage,
                summary=(
                    f"PERSISTENCE_WRITE: '{pkg.name}' wrote to shell start-up files, "
                    "SSH keys, git hooks, or dropped an executable."
                ),
                evidence="; ".join(evidence_parts),
                remediation=(
                    f"Remove '{pkg.name}' from {pkg.location()}. If already installed locally, "
                    "audit ~/.bashrc, ~/.profile, ~/.zshrc, ~/.ssh/authorized_keys and "
                    ".git/hooks for tampering."
                ),
            )
        )

    # --- CBX-003: malicious execution ---------------------------------------
    exec_evidence: list[str] = []
    for event in events:
        target = _event_target(event)
        op = event.get("op") or event.get("call") or ""
        if (
            (event.get("call") == "execve" or event.get("op") == "shim.execve")
            and target in dropped_executables
        ):
            exec_evidence.append(f"execve({target}) — executed a binary dropped during detonation")
        if op in HOOK_EXEC_OPS:
            for pattern in MALICIOUS_EXEC_PATTERNS:
                if pattern.search(target):
                    exec_evidence.append(f"{op}({target})")
                    break
    if exec_evidence:
        findings.append(
            Finding(
                rule_id="CBX-003",
                severity="CRITICAL",
                blocking=True,
                package=pkg,
                stage=result.stage,
                summary=(
                    f"MALICIOUS_EXECUTION: '{pkg.name}' ran shell/pipe or dropped-binary "
                    f"payloads during the {result.stage} stage."
                ),
                evidence="; ".join(sorted(set(exec_evidence))),
                remediation=(
                    f"Remove '{pkg.name}' from {pkg.location()}: install/import-time shell "
                    "execution fetching remote payloads is malware behavior."
                ),
            )
        )

    # --- CBX-004: egress policy ---------------------------------------------
    if pkg.name.lower() in allowed_pkgs or pkg.dedup_key()[1] in allowed_pkgs:
        return findings

    ip_violations: list[str] = []
    host_violations: list[str] = []
    for event in events:
        if event.get("call") == "connect":
            addr = event.get("addr", "")
            if not addr or _is_loopback(addr):
                continue
            failed = event.get("result", "").startswith("-")
            if addr in allowed_ips:
                continue
            port = event.get("port", "")
            rendered = f"{addr}:{port}" if port else addr
            if failed:
                errno = event.get("errno", "")
                if errno in FAILED_CONNECT_ERRNOS:
                    ip_violations.append(f"connect({rendered}) = -1 {errno} (egress-blocked)")
            else:
                ip_violations.append(f"connect({rendered}) = 0 (unexpected outbound address)")
            continue
        op = event.get("op", "")
        if op in HOOK_NETWORK_OPS:
            raw_target = event.get("target", "")
            if not raw_target:
                continue
            host, _port = _split_host_port(raw_target)
            if not host:
                continue
            if _is_ip_literal(host):
                if host in allowed_ips or _is_loopback(host):
                    continue
                host_violations.append(f"{op}({raw_target}) — raw IP outside the egress allowlist")
            else:
                if _host_allowed(host, allowed_hosts):
                    continue
                host_violations.append(f"{op}('{raw_target}')")

    if ip_violations or host_violations:
        if ip_violations and host_violations:
            evidence = (
                "user-space: " + "; ".join(sorted(set(host_violations)))
                + " | kernel: " + "; ".join(sorted(set(ip_violations)))
            )
        else:
            evidence = "; ".join(sorted(set(host_violations) | set(ip_violations)))
        findings.append(
            Finding(
                rule_id="CBX-004",
                severity="HIGH",
                blocking=True,
                package=pkg,
                stage=result.stage,
                summary=(
                    f"EGRESS_VIOLATION: '{pkg.name}' attempted network egress outside the "
                    f"official-registry allowlist during the {result.stage} stage."
                ),
                evidence=evidence,
                remediation=(
                    f"Remove '{pkg.name}' from {pkg.location()}. If this host is genuinely "
                    f"required, add `host:<hostname>` to .chainguard/canarybox-allowlist.txt "
                    "(host entries suppress only CBX-004)."
                ),
            )
        )
    return findings


def _is_loopback(addr: str) -> bool:
    return addr in ("127.0.0.1", "::1", "localhost", "0.0.0.0") or addr.startswith("127.")


__all__ = [
    "evaluate_detonation",
    "evaluate_registry_verdict",
    "load_allowlist",
    "parse_hook_file",
    "parse_strace_file",
]
