"""CanaryBox isolated detonation: install-time + import-time execution.

Every added/updated package runs inside a per-package temporary sandbox
with a redirected HOME planted with canary credentials, a scrubbed
environment, user-space runtime hooks, and (on Linux/Chainguard) kernel
syscall tracing via ``strace``.  Child processes run in their own session
and are killed by process group on timeout.  Python 3.13 stdlib only.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Literal

from analyzer import parse_strace_file
from canary_env import diff_snapshots, plant_canaries, snapshot_paths, snapshot_tmp_executables
from models import DetonationResult, PackageChange, resolve_npm_alias

STRACE_FLAG_SET = "openat,open,connect,execve,unlink,rename,chmod"
INSTALL_TIMEOUT_SEC = 45
IMPORT_TIMEOUT_SEC = 10
STDERR_TAIL_CHARS = 4000
SHIM_SOURCE = "canarybox_shim.c"
SHIM_LIBRARY = "canarybox_shim.so"

NODE_STAGE_B_SCRIPT = (
    "const p=process.env.CANARYBOX_TARGET_PKG;"
    " import(p).catch(()=>require(p)).catch(()=>{});"
)
PYPI_STAGE_B_SCRIPT = (
    "import importlib, os\n"
    "names = [n for n in os.environ.get('CANARYBOX_TARGET_PKGS', '').split(',') if n]\n"
    "for _n in names:\n"
    "    try:\n"
    "        importlib.import_module(_n)\n"
    "    except BaseException:\n"
    "        pass\n"
)


def probe_strace() -> bool:
    """Return True only when strace actually works in this environment.

    Never silently pretend strace ran: callers must record the honest
    telemetry layer list based on this probe.
    """
    try:
        proc = subprocess.run(
            ["strace", "-f", "-e", f"trace={STRACE_FLAG_SET}", "true"],
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def build_ld_preload_shim(hooks_dir: Path, work_dir: Path) -> Path | None:
    """Compile the syscall shim when strace is unavailable.

    On hardened microVMs ptrace can be denied; the LD_PRELOAD shim then
    provides kernel-adjacent telemetry (open/openat/connect/execve) for
    shell utilities and native binaries the runtime hooks never see.
    Returns ``None`` honestly when not on Linux, the source is missing,
    or no compiler is available — callers must not claim the layer.
    """
    if not sys.platform.startswith("linux"):
        return None
    source = hooks_dir / SHIM_SOURCE
    if not source.is_file():
        return None
    compiler = shutil.which("gcc") or shutil.which("cc")
    if not compiler:
        return None
    out = work_dir / SHIM_LIBRARY
    try:
        proc = subprocess.run(
            [
                compiler, "-shared", "-fPIC", "-O2",
                # A security shim must never ship with an implicitly
                # declared libc function (classic int->pointer truncation
                # segfault); fail the build instead of logging garbage.
                "-Werror=implicit-function-declaration",
                "-o", str(out), str(source), "-ldl",
            ],
            capture_output=True,
            timeout=90,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not out.is_file():
        return None
    return out


def resolve_allowed_ips(allowed_hosts: set[str]) -> frozenset[str]:
    """Resolve every allowed hostname to its current IP RRset.

    Also includes the DNS resolvers from /etc/resolv.conf and loopback, so
    strace ``connect()`` evaluation never false-positives on legitimate
    registry traffic (Cloudflare/Fastly) or on DNS itself.
    """
    allowed: set[str] = {"127.0.0.1", "::1", "0.0.0.0", "localhost"}
    for host in allowed_hosts:
        host = host.strip().lower()
        if not host:
            continue
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, OSError):
            continue
        for info in infos:
            addr = info[4][0]
            if addr:
                allowed.add(addr)
    try:
        resolv = Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace")
        for line in resolv.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                allowed.add(parts[1])
    except OSError:
        pass
    return frozenset(allowed)


def python_executable() -> str:
    """Prefer ``python3`` from PATH (the check VM ships python-3.13)."""
    found = shutil.which("python3")
    return found or sys.executable


def build_sandbox_env(
    canary_home: Path,
    hooks_dir: Path,
    hook_log: Path,
    ecosystem: Literal["npm", "pypi"],
    extra_pythonpath: Path | None = None,
    target_pkg: str | None = None,
    shim_path: Path | None = None,
) -> dict[str, str]:
    """Scrubbed environment: only PATH/HOME/TMPDIR/LANG plus hook variables."""
    canary_home = Path(canary_home).resolve()
    hooks_dir = Path(hooks_dir).resolve()
    hook_log = Path(hook_log).resolve()
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(canary_home),
        "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "CANARYBOX_HOOK_LOG": str(hook_log),
    }
    if shim_path is not None:
        env["LD_PRELOAD"] = str(Path(shim_path).resolve())
    if ecosystem == "npm":
        hook = hooks_dir / "node_hook.cjs"
        if hook.is_file():
            env["NODE_OPTIONS"] = f"--require {shlex.quote(str(hook))}"
    else:
        pythonpath = [str(hooks_dir)]
        if extra_pythonpath is not None:
            pythonpath.append(str(Path(extra_pythonpath).resolve()))
        env["PYTHONPATH"] = os.pathsep.join(pythonpath)
    if target_pkg is not None:
        env["CANARYBOX_TARGET_PKG"] = target_pkg
        env["CANARYBOX_TARGET_PKGS"] = target_pkg
    return env


def run_traced_command(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    use_strace: bool,
    strace_log: Path,
    timeout_sec: int,
) -> tuple[int, bool, str]:
    """Run ``cmd`` under optional strace with process-group lifecycle control.

    Returns ``(exit_code, timed_out, stderr_tail)``.  The whole process
    group receives SIGKILL on timeout, so no child survives detonation.
    """
    argv: list[str] = list(cmd)
    if use_strace:
        argv = [
            "strace",
            "-f",
            "-s",
            "256",
            "-e",
            f"trace={STRACE_FLAG_SET}",
            "-o",
            str(strace_log),
            *argv,
        ]
    try:
        proc = subprocess.Popen(
            argv,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        return 127, False, f"failed to launch {cmd[0]}: {exc}"
    try:
        _stdout, stderr = proc.communicate(timeout=timeout_sec)
        timed_out = False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            _stdout, stderr = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            stderr = ""
        timed_out = True
    exit_code = proc.returncode if proc.returncode is not None else -1
    tail = (stderr or "")[-STDERR_TAIL_CHARS:]
    return exit_code, timed_out, tail


def _parse_jsonl(path: Path) -> tuple[dict[str, str], ...]:
    events: list[dict[str, str]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return tuple()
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


def _npm_install_spec(pkg: PackageChange, repo_root: Path) -> str:
    if pkg.is_local:
        manifest_dir = (repo_root / Path(pkg.file_path).parent).resolve()
        local = _resolve_local_path(pkg.raw_spec, manifest_dir, repo_root)
        return f"file:{local}"
    return pkg.install_spec()


def _pypi_install_spec(pkg: PackageChange, repo_root: Path) -> str:
    if pkg.is_local:
        manifest_dir = (repo_root / Path(pkg.file_path).parent).resolve()
        return str(_resolve_local_path(pkg.raw_spec, manifest_dir, repo_root))
    return pkg.install_spec()


def _resolve_local_path(spec: str, manifest_dir: Path, repo_root: Path) -> Path:
    """Resolve a relative local spec against the manifest's parent directory.

    ``manifest_dir`` must already be repo-anchored (absolute or resolved
    against the repository root by the caller).
    """
    spec = spec[5:].strip() if spec.startswith("file:") else spec
    if spec.startswith("link:"):
        spec = spec[5:]
    spec = spec.split("?", 1)[0]
    candidate = Path(spec)
    if candidate.is_absolute():
        resolved = candidate
    else:
        resolved = (manifest_dir / candidate).resolve()
        if not resolved.exists():
            resolved = (repo_root / candidate).resolve()
    return resolved


def _git_hooks_dir(repo_root: Path) -> Path:
    nested = repo_root / ".git" / "hooks"
    if nested.is_dir():
        return nested
    plain = repo_root / ".git"
    if plain.is_file():
        return repo_root  # worktree: .git file points elsewhere
    return nested


def _canonicalize_events(events: tuple[dict[str, str], ...], sandbox: Path) -> tuple[dict[str, str], ...]:
    """Make relative paths sandbox-absolute so analyzer matching is exact."""
    out: list[dict[str, str]] = []
    for event in events:
        target = event.get("target", "")
        if target and not target.startswith("/") and "://" not in target and ":" not in target[:12]:
            if not target.startswith(("fd:", "http:", "https:")):
                event = {**event, "target": str(sandbox / target)}
        out.append(event)
    return tuple(out)


def _allow_scripts_key(pkg: PackageChange, spec: str) -> str:
    """The npm >= 12 allowScripts policy key that matches this install.

    Per npm's script-allowed matcher (RFC npm/rfcs#868):
      - local file: deps match by their resolved path spec;
      - remote tarball / git deps match the URL (matchRemote compares
        node.resolved against the spec);
      - registry deps match the bare name — and for ``npm:`` aliases
        that is the RESOLVED target package, never the alias folder
        name (node.resolved carries the real registry URL).
    """
    if spec.startswith("file:"):
        return spec
    if "://" in spec or spec.startswith("git+"):
        return spec
    return resolve_npm_alias(pkg)[0]


def detonate_npm_package(
    pkg: PackageChange,
    repo_root: Path,
    hooks_dir: Path,
    use_strace: bool,
    shim_path: Path | None = None,
) -> list[DetonationResult]:
    """Detonate one npm package at install-time, then import-time."""
    sandbox = Path(tempfile.mkdtemp(prefix="canarybox-work-"))
    canary_home = Path(tempfile.mkdtemp(prefix="canarybox-home-"))
    tmp_root = Path(tempfile.gettempdir())
    git_hooks = _git_hooks_dir(repo_root)
    try:
        plant_canaries(canary_home, sandbox)
        logs_dir = sandbox / ".canarybox-logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        install_hook_log = logs_dir / "hook-install.jsonl"
        import_hook_log = logs_dir / "hook-import.jsonl"
        install_strace_log = logs_dir / "strace-install.log"
        import_strace_log = logs_dir / "strace-import.log"

        spec = _npm_install_spec(pkg, repo_root)
        # npm >= 12 gates lifecycle scripts behind an allowScripts policy
        # (RFC npm/rfcs#868) and blocks them by default.  Detonation
        # exists to RUN these scripts inside a disposable sandbox, so the
        # policy allows exactly this package under the key npm's matcher
        # uses for it (see _allow_scripts_key).  npm 10 and older ignore
        # the unknown manifest field harmlessly.
        allow_scripts_key = _allow_scripts_key(pkg, spec)
        (sandbox / "package.json").write_text(
            json.dumps(
                {
                    "name": "canarybox-sandbox",
                    "private": True,
                    "version": "0.0.0",
                    "allowScripts": {allow_scripts_key: True},
                }
            ),
            encoding="utf-8",
        )
        env = build_sandbox_env(canary_home, hooks_dir, install_hook_log, "npm", shim_path=shim_path)

        before_home = snapshot_paths([canary_home])
        before_hooks = snapshot_paths([git_hooks])
        before_tmp = snapshot_tmp_executables(tmp_root)

        stage_a_cmd = [
            "npm", "install",
            "--no-audit", "--no-fund", "--prefer-online", "--no-progress",
            "--loglevel=warn",
            spec,
        ]
        started = time.monotonic()
        exit_a, timed_a, err_a = run_traced_command(
            stage_a_cmd, sandbox, env, use_strace, install_strace_log, INSTALL_TIMEOUT_SEC
        )
        duration_a = time.monotonic() - started
        strace_events_a = _canonicalize_events(parse_strace_file(install_strace_log), sandbox) if use_strace else tuple()
        hook_events_a = _canonicalize_events(_parse_jsonl(install_hook_log), sandbox)
        after_home = snapshot_paths([canary_home])
        after_hooks = snapshot_paths([git_hooks])
        after_tmp = snapshot_tmp_executables(tmp_root)
        violations_a = (
            diff_snapshots(before_home, after_home, [canary_home])
            + diff_snapshots(before_hooks, after_hooks, [git_hooks])
            + diff_snapshots(before_tmp, after_tmp, [tmp_root])
        )
        results = [
            DetonationResult(
                package=pkg,
                stage="install",
                exit_code=exit_a,
                timed_out=timed_a,
                duration_sec=round(duration_a, 3),
                strace_events=strace_events_a,
                hook_events=hook_events_a,
                stderr_tail=err_a,
                fs_violations=violations_a,
            )
        ]

        if exit_a == 0 and not timed_a:
            result_b = _detonate_npm_import(
                pkg, sandbox, canary_home, hooks_dir, git_hooks, use_strace,
                import_hook_log, import_strace_log, tmp_root, shim_path,
            )
            if result_b is not None:
                results.append(result_b)
        return results
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)
        shutil.rmtree(canary_home, ignore_errors=True)


def _installed_package_name(sandbox: Path, fallback: str) -> str:
    manifest = sandbox / "node_modules" / fallback / "package.json"
    try:
        data = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
        name = data.get("name")
        if isinstance(name, str) and name:
            return name
    except (OSError, json.JSONDecodeError):
        pass
    return fallback


def _detonate_npm_import(
    pkg: PackageChange,
    sandbox: Path,
    canary_home: Path,
    hooks_dir: Path,
    git_hooks: Path,
    use_strace: bool,
    hook_log: Path,
    strace_log: Path,
    tmp_root: Path,
    shim_path: Path | None = None,
) -> DetonationResult | None:
    target = _installed_package_name(sandbox, pkg.name)
    env = build_sandbox_env(canary_home, hooks_dir, hook_log, "npm", target_pkg=target, shim_path=shim_path)
    before_home = snapshot_paths([canary_home])
    before_hooks = snapshot_paths([git_hooks])
    before_tmp = snapshot_tmp_executables(tmp_root)
    cmd = ["node", "-e", NODE_STAGE_B_SCRIPT]
    started = time.monotonic()
    exit_code, timed_out, stderr_tail = run_traced_command(
        cmd, sandbox, env, use_strace, strace_log, IMPORT_TIMEOUT_SEC
    )
    duration = time.monotonic() - started
    strace_events = _canonicalize_events(_parse_jsonl(strace_log), sandbox) if use_strace else tuple()
    hook_events = _canonicalize_events(_parse_jsonl(hook_log), sandbox)
    after_home = snapshot_paths([canary_home])
    after_hooks = snapshot_paths([git_hooks])
    after_tmp = snapshot_tmp_executables(tmp_root)
    violations = (
        diff_snapshots(before_home, after_home, [canary_home])
        + diff_snapshots(before_hooks, after_hooks, [git_hooks])
        + diff_snapshots(before_tmp, after_tmp, [tmp_root])
    )
    return DetonationResult(
        package=pkg,
        stage="import",
        exit_code=exit_code,
        timed_out=timed_out,
        duration_sec=round(duration, 3),
        strace_events=strace_events,
        hook_events=hook_events,
        stderr_tail=stderr_tail,
        fs_violations=violations,
    )


def discover_pypi_import_names(target_dir: Path, dist_name: str) -> list[str]:
    """Resolve importable module names from dist-info top_level.txt / RECORD."""
    names: list[str] = []
    norm = dist_name.lower().replace("-", "_").replace(".", "_")
    try:
        entries = sorted(target_dir.glob("*.dist-info"))
    except OSError:
        entries = []
    for dist_info in entries:
        if not dist_info.name.lower().startswith(norm) and len(entries) > 1:
            continue
        top_level = dist_info / "top_level.txt"
        if top_level.is_file():
            try:
                for line in top_level.read_text(encoding="utf-8", errors="replace").splitlines():
                    name = line.strip().rstrip("/")
                    if name and name not in names:
                        names.append(name)
            except OSError:
                pass
        if names:
            return names
        record = dist_info / "RECORD"
        if record.is_file():
            try:
                for line in record.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not line.strip():
                        continue
                    head = line.split(",")[0].strip()
                    if not head or head.startswith("../") or any(
                        marker in head for marker in (".dist-info", ".egg-info", ".data/", "__pycache__")
                    ):
                        continue
                    if head.endswith((".py", ".so", ".pyd")):
                        segment = head.split("/")[0]
                        if segment and segment not in names:
                            names.append(segment)
            except OSError:
                pass
        if names:
            return names
    if names:
        return names
    # Fallback: top-level directories/modules that look importable.
    try:
        for child in sorted(target_dir.iterdir()):
            if child.name.startswith((".", "__", "_")) or child.name.endswith((".dist-info", ".egg-info", ".data")):
                continue
            if child.is_dir() and (child / "__init__.py").exists():
                names.append(child.name)
            elif child.is_file() and child.suffix in (".py", ".so", ".pyd"):
                names.append(child.stem)
    except OSError:
        pass
    return names[:8]


def detonate_pypi_package(
    pkg: PackageChange,
    repo_root: Path,
    hooks_dir: Path,
    use_strace: bool,
    shim_path: Path | None = None,
) -> list[DetonationResult]:
    """Detonate one PyPI package at install-time, then import-time."""
    sandbox = Path(tempfile.mkdtemp(prefix="canarybox-work-"))
    canary_home = Path(tempfile.mkdtemp(prefix="canarybox-home-"))
    tmp_root = Path(tempfile.gettempdir())
    git_hooks = _git_hooks_dir(repo_root)
    python = python_executable()
    try:
        plant_canaries(canary_home, sandbox)
        logs_dir = sandbox / ".canarybox-logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        install_hook_log = logs_dir / "hook-install.jsonl"
        import_hook_log = logs_dir / "hook-import.jsonl"
        install_strace_log = logs_dir / "strace-install.log"
        import_strace_log = logs_dir / "strace-import.log"
        py_packages = sandbox / "py_packages"
        py_packages.mkdir(parents=True, exist_ok=True)

        spec = _pypi_install_spec(pkg, repo_root)
        env = build_sandbox_env(canary_home, hooks_dir, install_hook_log, "pypi", shim_path=shim_path)

        before_home = snapshot_paths([canary_home])
        before_hooks = snapshot_paths([git_hooks])
        before_tmp = snapshot_tmp_executables(tmp_root)

        stage_a_cmd = [
            python, "-m", "pip", "install",
            "--no-cache-dir", "--disable-pip-version-check", "--no-progress",
            "--target", str(py_packages),
            spec,
        ]
        started = time.monotonic()
        exit_a, timed_a, err_a = run_traced_command(
            stage_a_cmd, sandbox, env, use_strace, install_strace_log, INSTALL_TIMEOUT_SEC
        )
        duration_a = time.monotonic() - started
        strace_events_a = _canonicalize_events(parse_strace_file(install_strace_log), sandbox) if use_strace else tuple()
        hook_events_a = _canonicalize_events(_parse_jsonl(install_hook_log), sandbox)
        after_home = snapshot_paths([canary_home])
        after_hooks = snapshot_paths([git_hooks])
        after_tmp = snapshot_tmp_executables(tmp_root)
        violations_a = (
            diff_snapshots(before_home, after_home, [canary_home])
            + diff_snapshots(before_hooks, after_hooks, [git_hooks])
            + diff_snapshots(before_tmp, after_tmp, [tmp_root])
        )
        results = [
            DetonationResult(
                package=pkg,
                stage="install",
                exit_code=exit_a,
                timed_out=timed_a,
                duration_sec=round(duration_a, 3),
                strace_events=strace_events_a,
                hook_events=hook_events_a,
                stderr_tail=err_a,
                fs_violations=violations_a,
            )
        ]

        if exit_a == 0 and not timed_a:
            names = discover_pypi_import_names(py_packages, pkg.name)
            if names:
                env_b = build_sandbox_env(
                    canary_home, hooks_dir, import_hook_log, "pypi",
                    extra_pythonpath=py_packages, target_pkg=",".join(names[:5]),
                    shim_path=shim_path,
                )
                before_home_b = snapshot_paths([canary_home])
                before_hooks_b = snapshot_paths([git_hooks])
                before_tmp_b = snapshot_tmp_executables(tmp_root)
                started = time.monotonic()
                exit_b, timed_b, err_b = run_traced_command(
                    [python, "-c", PYPI_STAGE_B_SCRIPT], sandbox, env_b,
                    use_strace, import_strace_log, IMPORT_TIMEOUT_SEC,
                )
                duration_b = time.monotonic() - started
                strace_events_b = (
                    _canonicalize_events(parse_strace_file(import_strace_log), sandbox) if use_strace else tuple()
                )
                hook_events_b = _canonicalize_events(_parse_jsonl(import_hook_log), sandbox)
                after_home_b = snapshot_paths([canary_home])
                after_hooks_b = snapshot_paths([git_hooks])
                after_tmp_b = snapshot_tmp_executables(tmp_root)
                violations_b = (
                    diff_snapshots(before_home_b, after_home_b, [canary_home])
                    + diff_snapshots(before_hooks_b, after_hooks_b, [git_hooks])
                    + diff_snapshots(before_tmp_b, after_tmp_b, [tmp_root])
                )
                results.append(
                    DetonationResult(
                        package=pkg,
                        stage="import",
                        exit_code=exit_b,
                        timed_out=timed_b,
                        duration_sec=round(duration_b, 3),
                        strace_events=strace_events_b,
                        hook_events=hook_events_b,
                        stderr_tail=err_b,
                        fs_violations=violations_b,
                    )
                )
        return results
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)
        shutil.rmtree(canary_home, ignore_errors=True)
