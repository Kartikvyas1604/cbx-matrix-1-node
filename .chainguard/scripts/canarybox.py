#!/usr/bin/env python3
"""CanaryBox — Zero-Trust Supply-Chain Detonation Gate.

CLI entry point and end-to-end orchestration pipeline:

  1. Diff the PR for newly added/updated npm & PyPI dependencies
     (manifests and lockfiles, direct and transitive).
  2. Audit each package against its live official registry for
     hallucinated names (AI slopsquatting) and typosquatting.
  3. Detonate each package at install-time AND import-time inside an
     isolated per-package sandbox with a canary-planted HOME, scrubbed
     environment, user-space runtime hooks, and (when available) kernel
     syscall tracing via strace.
  4. Evaluate deterministic policy rules CBX-001..CBX-006 and emit exact
     file:line PR annotations plus a <=3.5 KiB MCP remediation tail.

Exit codes: 0 = pass (warnings allowed), 1 = blocking policy violation,
2 = internal execution error.  Python 3.13 stdlib only; zero config,
zero credentials, zero external dependencies.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
DATA_DIR = SCRIPTS_DIR.parent / "data"
HOOKS_DIR = SCRIPTS_DIR / "hooks"
DEFAULT_ALLOWLIST = Path(".chainguard") / "canarybox-allowlist.txt"
DEFAULT_MAX_PACKAGES = 25

REGISTRY_HOSTS = frozenset(
    {"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}
)

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from analyzer import evaluate_detonation, evaluate_registry_verdict, load_allowlist  # noqa: E402
from canary_env import canary_tails  # noqa: E402
from diff_parser import collect_package_changes, resolve_base_ref  # noqa: E402
from detonator import build_ld_preload_shim, detonate_npm_package, detonate_pypi_package, probe_strace, resolve_allowed_ips  # noqa: E402
from models import Finding, PackageChange, RegistryVerdict  # noqa: E402
from registry_audit import (  # noqa: E402
    InMemoryReputationCache,
    audit_package_registry,
    load_top_packages,
)
from reporter import emit_report  # noqa: E402

FAST_PATH_MESSAGE = (
    "CanaryBox: No newly added or updated npm/PyPI dependencies detected. "
    "Passing cleanly."
)


# ---------------------------------------------------------------------------
# Telemetry honesty
# ---------------------------------------------------------------------------


def detect_chainguard_egress() -> bool:
    """Report the Chainguard egress firewall layer only when detectable.

    Never claims a telemetry layer that is not actually active: the
    layer is listed when Chainguard Check runtime markers exist.
    """
    for name in os.environ:
        upper = name.upper()
        if upper.startswith(("CHAINGUARD", "CHAINCTL")):
            return True
    if shutil.which("chainctl"):
        return True
    for marker in ("/.chainctl", "/etc/chainctl", "/lib/chainctl"):
        if Path(marker).exists():
            return True
    return False


def telemetry_layers(use_strace: bool) -> list[str]:
    """The exact active telemetry layers, honestly probed."""
    layers: list[str] = []
    if use_strace:
        layers.append("strace")
    if (HOOKS_DIR / "node_hook.cjs").is_file():
        layers.append("node_hook")
    if (HOOKS_DIR / "sitecustomize.py").is_file():
        layers.append("sitecustomize")
    layers.append("fs_sha256")
    if detect_chainguard_egress():
        layers.append("chainguard_egress")
    return layers


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """Drop exact duplicates while preserving deterministic order."""
    seen: set[tuple[str, str, int, str, str]] = set()
    unique: list[Finding] = []
    for finding in sorted(findings, key=lambda f: f.sort_key()):
        key = (
            finding.rule_id,
            finding.package.file_path,
            finding.package.line_number,
            finding.stage,
            finding.summary,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _cap_packages(changes: list[PackageChange], max_packages: int) -> tuple[list[PackageChange], list[PackageChange]]:
    """Deterministically cap the detonation workload, direct deps first.

    A lockfile-only PR can add hundreds of transitive entries; without
    prioritization they would consume the entire budget and silently
    drop the direct manifest dependency (the actual attack surface).
    Direct (manifest) changes are always selected first, then
    transitive ones in canonical file:line order.
    """
    if len(changes) <= max_packages:
        return changes, []
    prioritized = sorted(
        changes,
        key=lambda c: (c.is_transitive, c.file_path, c.line_number, c.name),
    )
    return prioritized[:max_packages], prioritized[max_packages:]


def run_pipeline(
    repo_root: Path,
    base_ref: str | None,
    head_ref: str,
    strict: bool,
    allowlist_path: Path | None,
    json_out: Path | None,
    max_packages: int,
    use_strace: bool | None = None,
) -> int:
    """Full zero-trust pipeline; returns 0/1 (raises for internal errors).

    ``base_ref`` is the explicit ``--base`` value; ``None`` triggers the
    automatic base resolution chain (merge-base origin/main, then
    origin/master, then HEAD~1).  Raises ``DiffParserError`` for an
    invalid explicit base (mapped to exit code 2 by ``main``).
    """
    started = time.monotonic()
    use_strace = probe_strace() if use_strace is None else use_strace
    layers = telemetry_layers(use_strace)

    resolved_base = resolve_base_ref(repo_root, base_ref)
    changes = collect_package_changes(repo_root, resolved_base, head_ref)
    if not changes:
        print(FAST_PATH_MESSAGE)
        return 0

    selected, skipped = _cap_packages(changes, max_packages)
    for change in skipped:
        print(
            f"CanaryBox: package cap {max_packages} reached; not detonating "
            f"'{change.name}' ({change.location()}). Raise --max-packages to cover it.",
            file=sys.stderr,
        )

    # Kernel-adjacent fallback telemetry: when ptrace/strace is denied,
    # compile the LD_PRELOAD shim so shell utilities and native binaries
    # are still covered.  None (honest) when compilation is impossible.
    shim_dir: Path | None = None
    shim_path: Path | None = None
    if not use_strace:
        shim_dir = Path(tempfile.mkdtemp(prefix="canarybox-shim-"))
        shim_path = build_ld_preload_shim(HOOKS_DIR, shim_dir)
        if shim_path is not None and "ld_preload_shim" not in layers:
            layers.append("ld_preload_shim")

    try:
        return _run_detonations(
            repo_root, resolved_base, head_ref, strict, allowlist_path,
            json_out, max_packages, started, use_strace, layers,
            selected, skipped, shim_path,
        )
    finally:
        if shim_dir is not None:
            shutil.rmtree(shim_dir, ignore_errors=True)


def _run_detonations(
    repo_root: Path,
    resolved_base: str | None,
    head_ref: str,
    strict: bool,
    allowlist_path: Path | None,
    json_out: Path | None,
    max_packages: int,
    started: float,
    use_strace: bool,
    layers: list[str],
    selected: list[PackageChange],
    skipped: list[PackageChange],
    shim_path: Path | None,
) -> int:
    """Registry audit + detonation + analysis + report (shim already built)."""

    allowed_pkgs, allowlist_hosts = load_allowlist(allowlist_path)
    allowed_hosts = frozenset(set(REGISTRY_HOSTS) | set(allowlist_hosts))
    allowed_ips = resolve_allowed_ips(set(allowed_hosts))
    canary_paths = canary_tails()

    cache = InMemoryReputationCache()
    top_packages = {
        "npm": load_top_packages(DATA_DIR, "npm"),
        "pypi": load_top_packages(DATA_DIR, "pypi"),
    }

    findings: list[Finding] = []
    verdicts: list[RegistryVerdict] = []
    for change in selected:
        verdict = audit_package_registry(change, DATA_DIR, cache, top_packages)
        verdicts.append(verdict)
        findings.extend(evaluate_registry_verdict(verdict, strict))

    for change in selected:
        if change.ecosystem == "npm":
            results = detonate_npm_package(change, repo_root, HOOKS_DIR, use_strace=use_strace, shim_path=shim_path)
        else:
            results = detonate_pypi_package(change, repo_root, HOOKS_DIR, use_strace=use_strace, shim_path=shim_path)
        for result in results:
            findings.extend(
                evaluate_detonation(result, canary_paths, allowed_pkgs, allowed_hosts, allowed_ips)
            )
            if result.exit_code == 127 and result.stderr_tail.startswith("failed to launch"):
                # Never pass silently because the detonation tooling was
                # unavailable — say so, honestly and non-blockingly.
                findings.append(
                    Finding(
                        rule_id="CBX-ERR",
                        severity="WARNING",
                        blocking=False,
                        package=change,
                        stage=result.stage,
                        summary=(
                            f"DETONATION_UNAVAILABLE: '{change.name}' could not be "
                            f"detonated ({result.stderr_tail.splitlines()[0]})."
                        ),
                        evidence=result.stderr_tail.strip(),
                        remediation=(
                            "Install the missing runtime (node/npm or python3/pip) in the "
                            "check environment so detonation can execute, then re-run."
                        ),
                    )
                )

    unique = _dedupe_findings(findings)
    duration = time.monotonic() - started
    return emit_report(
        unique,
        selected,
        layers,
        json_out=json_out,
        duration_sec=duration,
        registry_verdicts=verdicts,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _ensure_python_support() -> None:
    """Fail fast with a clear message when the interpreter is too old.

    ``tomllib`` (pyproject/uv.lock parsing) requires Python 3.11+; the
    check targets Python 3.13 on Wolfi but degrades gracefully.
    """
    if sys.version_info < (3, 11):
        print(
            f"canarybox: requires Python 3.11+ (tomllib); found "
            f"{sys.version_info.major}.{sys.version_info.minor}.",
            file=sys.stderr,
        )
        raise SystemExit(2)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="canarybox",
        description=(
            "Zero-trust supply-chain detonation gate: audits and detonates "
            "newly added npm/PyPI dependencies introduced by a pull request."
        ),
    )
    parser.add_argument("--base", default=None, help="PR base ref (default: auto-resolve)")
    parser.add_argument("--head", default="HEAD", help="PR head ref (default: HEAD)")
    parser.add_argument("--strict", action="store_true", help="promote WARNING findings to blocking")
    parser.add_argument("--allowlist", default=None, help="path to canarybox-allowlist.txt (default: .chainguard/canarybox-allowlist.txt)")
    parser.add_argument("--json-out", default=None, help="write the schema-2.0 JSON report to this path")
    parser.add_argument("--max-packages", type=int, default=DEFAULT_MAX_PACKAGES, help=f"maximum packages to detonate (default: {DEFAULT_MAX_PACKAGES})")
    parser.add_argument("--version", action="version", version="CanaryBox 2.0")
    return parser


def main(argv: list[str] | None = None) -> int:
    _ensure_python_support()
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = Path.cwd()
    allowlist_path: Path | None
    if args.allowlist:
        allowlist_path = Path(args.allowlist)
    else:
        default = repo_root / DEFAULT_ALLOWLIST
        allowlist_path = default if default.is_file() else None
    if args.max_packages < 1:
        print("canarybox: --max-packages must be >= 1", file=sys.stderr)
        return 2
    try:
        return run_pipeline(
            repo_root=repo_root,
            base_ref=args.base,
            head_ref=args.head,
            strict=args.strict,
            allowlist_path=allowlist_path,
            json_out=Path(args.json_out) if args.json_out else None,
            max_packages=args.max_packages,
        )
    except KeyboardInterrupt:  # pragma: no cover - operator abort
        print("canarybox: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - deliberate internal-error boundary
        print(f"canarybox: internal error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
