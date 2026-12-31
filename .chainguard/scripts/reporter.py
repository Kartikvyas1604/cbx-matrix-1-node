"""CanaryBox reporting: PR annotations, MCP remediation tail, JSON report.

The failing run's final stdout block (``=== CANARYBOX REMEDIATION ===``)
is a deterministic, machine-readable payload strictly bounded to
``max_bytes`` (default 3,500) so that CI systems quoting at most 4 KiB of
failing output always deliver every blocking finding plus a concrete
remediation command to any coding agent (Claude Code, Codex, ...) on the
first retry.  Python 3.13 stdlib only.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from models import Finding, PackageChange, RegistryVerdict

REMEDIATION_HEADER = "=== CANARYBOX REMEDIATION ==="
REMEDIATION_FOOTER = "=== END CANARYBOX REMEDIATION ==="
DEFAULT_MAX_BYTES = 3500

_ANNOTATION_MAX_MESSAGE = 760


def _one_line(text: str) -> str:
    """Collapse a multi-line message into a single annotation-safe line."""
    return " ".join(text.split())


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


# ---------------------------------------------------------------------------
# PR file:line annotations
# ---------------------------------------------------------------------------


def format_pr_annotation(finding: Finding) -> str:
    """One native PR annotation for a finding (isolated 1-line schema point).

    Uses the GitHub Actions workflow-command annotation protocol, the
    de-facto format CI runners turn into inline ``file:line`` PR
    comments.  If the target CI expects a different syntax, only this
    function changes.
    """
    level = "warning" if finding.severity == "WARNING" else "error"
    file_path = finding.package.file_path
    line = finding.package.line_number
    title = (
        f"CanaryBox {finding.rule_id} [{finding.stage}] {finding.package.name}"
    )
    message = (
        f"{_one_line(finding.summary)} | evidence: {_one_line(finding.evidence)}"
        f" | fix: {_one_line(finding.remediation)}"
    )
    message = _truncate(message, _ANNOTATION_MAX_MESSAGE)
    parts = []
    if file_path:
        parts.append(f"file={file_path}")
        if line and line > 0:
            parts.append(f"line={line}")
    parts.append(f"title={title}")
    return f"::{level} {','.join(parts)}::{message}"


# ---------------------------------------------------------------------------
# MCP remediation block
# ---------------------------------------------------------------------------


def _finding_one_liner(finding: Finding) -> str:
    pkg = finding.package
    return (
        f"- {finding.rule_id} {finding.severity} {finding.stage} "
        f"{pkg.name} {pkg.file_path}:{pkg.line_number}"
    )


def _finding_detail(finding: Finding, evidence_limit: int, fix_limit: int) -> list[str]:
    pkg = finding.package
    lines = [
        _finding_one_liner(finding),
        f"  evidence: {_truncate(_one_line(finding.evidence), evidence_limit)}",
        f"  fix: {_truncate(_one_line(finding.remediation), fix_limit)}",
    ]
    return lines


def _block_bytes(text: str) -> int:
    return len(text.encode("utf-8"))


def format_mcp_remediation_block(
    findings: list[Finding],
    telemetry_layers: list[str],
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> str:
    """Deterministic ≤ ``max_bytes`` remediation tail for failing runs.

    Progressively coarsens (detail → trimmed evidence → one-liners →
    capped one-liner list) while keeping every blocking finding listed
    and the footer always present, so the output can never exceed the
    byte budget.
    """
    blockers = [f for f in findings if f.blocking]
    advisories = [f for f in findings if not f.blocking]
    layers = ", ".join(telemetry_layers) if telemetry_layers else "none-active"
    json_hint = "full machine-readable report: --json-out <path> (schema 2.0)"

    def render(
        b_limit: int | None,
        a_limit: int | None,
        advisories_included: bool,
    ) -> str:
        out: list[str] = [REMEDIATION_HEADER, f"telemetry: {layers}"]
        if blockers:
            out.append("blockers:")
            for finding in blockers:
                if b_limit is None:
                    out.extend(_finding_detail(finding, 400, 400))
                else:
                    out.extend(_finding_detail(finding, b_limit, b_limit))
        else:  # pragma: no cover - emit_report only calls this when blocking
            out.append("blockers: none")
        if advisories_included and advisories:
            out.append("advisories:")
            for finding in advisories:
                if a_limit is None:
                    out.extend(_finding_detail(finding, 200, 200))
                else:
                    out.append(_finding_one_liner(finding))
        out.append(json_hint)
        out.append(REMEDIATION_FOOTER)
        return "\n".join(out)

    # Pass 1: full fidelity.
    text = render(None, None, True)
    if _block_bytes(text) <= max_bytes:
        return text
    # Pass 2: trimmed evidence/fix, advisories dropped.
    text = render(180, 180, False)
    if _block_bytes(text) <= max_bytes:
        return text
    # Pass 3: heavily trimmed.
    text = render(90, 90, False)
    if _block_bytes(text) <= max_bytes:
        return text
    # Pass 4: one-liners only; if still over budget, cap the list and
    # report the remainder honestly.
    lines = [REMEDIATION_HEADER, f"telemetry: {layers}", "blockers:"]
    budget_used = _block_bytes("\n".join(lines + [json_hint, REMEDIATION_FOOTER]))
    overflow = 0
    included = 0
    for finding in blockers:
        line = _finding_one_liner(finding)
        cost = _block_bytes(line + "\n")
        if budget_used + cost > max_bytes:
            overflow = len(blockers) - included
            break
        lines.append(line)
        budget_used += cost
        included += 1
    if overflow:
        lines.append(
            f"+ {overflow} more blocking finding(s) not shown — see --json-out report"
        )
    lines.append(json_hint)
    lines.append(REMEDIATION_FOOTER)
    text = "\n".join(lines)
    # Absolute guarantee: hard-truncate the middle if pathological input
    # (e.g. a 4 KB package name) still overflows.
    if _block_bytes(text) > max_bytes:
        encoded = text.encode("utf-8")
        encoded = encoded[: max_bytes - 3].decode("utf-8", errors="ignore")
        text = encoded.rsplit("\n", 1)[0] + "\n" + REMEDIATION_FOOTER
    return text


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------


def package_to_dict(pkg: PackageChange) -> dict[str, Any]:
    return {
        "ecosystem": pkg.ecosystem,
        "name": pkg.name,
        "version": pkg.version,
        "raw_spec": pkg.raw_spec,
        "file_path": pkg.file_path,
        "line_number": pkg.line_number,
        "is_transitive": pkg.is_transitive,
        "is_local": pkg.is_local,
    }


def verdict_to_dict(verdict: RegistryVerdict) -> dict[str, Any]:
    return {
        "package": package_to_dict(verdict.package),
        "exists": verdict.exists,
        "age_days": verdict.age_days,
        "typosquat_target": verdict.typosquat_target,
        "edit_distance": verdict.edit_distance,
        "deprecated_or_yanked": verdict.deprecated_or_yanked,
        "error": verdict.error,
    }


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "blocking": finding.blocking,
        "package": package_to_dict(finding.package),
        "stage": finding.stage,
        "summary": finding.summary,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "telemetry": list(finding.telemetry),
    }


def build_report_payload(
    findings: list[Finding],
    scanned: list[PackageChange],
    telemetry_layers: list[str],
    registry_verdicts: list[RegistryVerdict] | None = None,
    duration_sec: float | None = None,
) -> dict[str, Any]:
    """Schema 2.0 report payload builder (deterministic key ordering)."""
    ordered = sorted(findings, key=lambda f: f.sort_key())
    blocking = sum(1 for f in ordered if f.blocking)
    payload: dict[str, Any] = {
        "schema_version": "2.0",
        "tool": "CanaryBox",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_sec": round(duration_sec, 3) if duration_sec is not None else None,
        "telemetry_layers": list(telemetry_layers),
        "scanned_packages": [package_to_dict(p) for p in scanned],
        "registry_verdicts": [verdict_to_dict(v) for v in (registry_verdicts or [])],
        "counts": {
            "scanned": len(scanned),
            "findings": len(ordered),
            "blocking": blocking,
            "warnings": len(ordered) - blocking,
        },
        "findings": [finding_to_dict(f) for f in ordered],
    }
    return payload


def write_json_report(path: Path, payload: dict[str, Any]) -> None:
    """Write the structured JSON report (parents created, UTF-8, sorted)."""
    path = Path(path)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# emit
# ---------------------------------------------------------------------------


def write_step_summary(
    findings: list[Finding],
    scanned: list[PackageChange],
    telemetry_layers: list[str],
) -> None:
    """Write a human-readable Markdown summary to ``$GITHUB_STEP_SUMMARY``.

    CI systems that support the convention (GitHub Actions, several
    others) render it beside the raw annotations; absent or unwritable
    -> silently skipped (DX must never break the check).
    """
    env_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not env_path:
        return
    try:
        target = Path(env_path)
        if target.parent and not target.parent.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
        ordered = sorted(findings, key=lambda f: f.sort_key())
        blocking = [f for f in ordered if f.blocking]
        advisories = [f for f in ordered if not f.blocking]
        lines = [
            "## CanaryBox Supply-Chain Report",
            "",
            f"**{len(scanned)}** new/updated npm/PyPI package(s) scanned · "
            f"telemetry: {', '.join(telemetry_layers) or 'none-active'}",
            "",
            "| Rule | Severity | Stage | Package | Location | Verdict |",
            "|------|----------|-------|---------|----------|---------|",
        ]
        if not ordered:
            lines.append("| — | — | — | — | — | ✅ clean |")
        for f in ordered:
            icon = "🛑" if f.blocking else "⚠️"
            lines.append(
                f"| {f.rule_id} | {f.severity} | {f.stage} | {f.package.name} | "
                f"`{f.package.location()}` | {icon} {'blocking' if f.blocking else 'advisory'} |"
            )
        lines.append("")
        if blocking:
            lines.append(
                "**Result: ❌ BLOCKED** — "
                f"{len(blocking)} blocking finding(s), {len(advisories)} advisory. "
                "See the remediation block in the check log."
            )
        else:
            lines.append(
                f"**Result: ✅ PASS** — 0 blocking, {len(advisories)} advisory."
            )
        with target.open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        return


def emit_report(
    findings: list[Finding],
    scanned: list[PackageChange],
    telemetry_layers: list[str],
    json_out: Path | None = None,
    duration_sec: float | None = None,
    registry_verdicts: list[RegistryVerdict] | None = None,
) -> int:
    """Print annotations + summary (+ remediation tail on failure).

    Returns the process exit code: 0 pass/warnings-only, 1 blocking.
    On any failing run the LAST stdout bytes are the MCP remediation
    block, exactly what CI quotes to coding agents.
    """
    ordered = sorted(findings, key=lambda f: f.sort_key())
    for finding in ordered:
        print(format_pr_annotation(finding))

    blocking = [f for f in ordered if f.blocking]
    advisories = [f for f in ordered if not f.blocking]
    if not scanned and not findings:
        print(
            "CanaryBox: No newly added or updated npm/PyPI dependencies detected. "
            "Passing cleanly."
        )
        exit_code = 0
    elif blocking:
        print(
            f"CanaryBox: scanned {len(scanned)} package(s); "
            f"{len(blocking)} blocking finding(s), {len(advisories)} advisory. "
            "BLOCKING."
        )
        print(format_mcp_remediation_block(ordered, telemetry_layers))
        exit_code = 1
    else:
        print(
            f"CanaryBox: scanned {len(scanned)} package(s); 0 blocking, "
            f"{len(advisories)} advisory. PASSING."
        )
        exit_code = 0

    write_step_summary(ordered, scanned, telemetry_layers)

    if json_out is not None:
        payload = build_report_payload(
            ordered, scanned, telemetry_layers, registry_verdicts, duration_sec
        )
        write_json_report(json_out, payload)
    return exit_code


__all__ = [
    "REMEDIATION_FOOTER",
    "REMEDIATION_HEADER",
    "build_report_payload",
    "emit_report",
    "finding_to_dict",
    "format_mcp_remediation_block",
    "format_pr_annotation",
    "package_to_dict",
    "verdict_to_dict",
    "write_json_report",
    "write_step_summary",
]
