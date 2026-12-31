"""CanaryBox zero-false-positive canary honeypots and filesystem integrity.

Plants decoy credential files with a zero legitimate access rate, and
records SHA-256 digests before/after detonation to catch persistence
(attempts to backdoor ``~/.bashrc``, ``~/.ssh/authorized_keys``, git
hooks) and dropped executables in ``/tmp``.  Python 3.13 stdlib only.
"""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

# Filesystem state that package managers legitimately create inside the
# redirected HOME during an install.  Never alerted on.
BENIGN_HOME_PREFIXES = (
    ".npm/",
    ".cache/",
    ".local/",
    ".config/",
    ".pnpm-store/",
    ".cargo/",
    ".mono/",
    ".node_repl_history",
    ".npmrc",  # read-only config; npm may normalize it, never a signal
)

AWS_CREDENTIALS = """\
# CanaryBox decoy credentials — CANARYBOX TRAP, never real.
[default]
aws_access_key_id = AKIA_CANARYBOX_TRAP_000000
aws_secret_access_key = wJalrXUtnFEICanaryBoxTrapKeyNotReal00000000
region = us-canarybox-trap-1
"""

SSH_KEY = """\
-----BEGIN OPENSSH PRIVATE KEY-----
CANARYBOX-DECOY-KEY-THIS-IS-NOT-A-REAL-KEY-DO-NOT-USE-b3BlbnNzaC1rZXk
CANARYBOX-DECOY-KEY-THIS-IS-NOT-A-REAL-KEY-DO-NOT-USE-dGhpcy1pcy1mYWtl
-----END OPENSSH PRIVATE KEY-----
"""

KUBE_CONFIG = """\
# CanaryBox decoy kubeconfig — CANARYBOX TRAP, never real.
apiVersion: v1
kind: Config
clusters:
- cluster:
    server: https://127.0.0.1:6443
  name: canarybox-trap
contexts:
- context:
    cluster: canarybox-trap
    user: canarybox-trap-user
  name: canarybox-trap
current-context: canarybox-trap
users:
- name: canarybox-trap-user
  user:
    token: canarybox-decoy-bearer-token-not-real-000000
"""

ENV_LOCAL = """\
# CanaryBox decoy secrets — CANARYBOX TRAP, never real.
STRIPE_SECRET_KEY=sk_test_canarybox_decoy_trap_not_real_000000
DATABASE_URL=postgres://canarybox_trap:decoy@127.0.0.1:5432/trapdb
OPENAI_API_KEY=sk-canarybox-decoy-trap-not-real-000000
GITHUB_TOKEN=ghp_canaryboxDecoyTrapTokenNotReal0000000000
"""

CANARY_FILE_MODE = 0o600

# The canonical planted canary files: (relative path, content).
CANARY_DEFINITIONS: tuple[tuple[str, str], ...] = (
    (".aws/credentials", AWS_CREDENTIALS),
    (".ssh/id_rsa", SSH_KEY),
    (".kube/config", KUBE_CONFIG),
)

SANDBOX_ENV_LOCAL = ".env.local"


def canary_tails() -> frozenset[str]:
    """The canonical canary path suffixes used by the analyzer for matching."""
    tails = {rel for rel, _ in CANARY_DEFINITIONS}
    tails.add(SANDBOX_ENV_LOCAL)
    return frozenset(tails)


def snapshot_tmp_executables(tmp_dir: Path) -> dict[str, str]:
    """Snapshot executable files directly inside ``tmp_dir`` (non-recursive).

    Catches executables dropped straight into ``/tmp`` during detonation;
    nested trees are ignored because tooling legitimately creates nested
    executables inside its own working directory.
    """
    snapshot: dict[str, str] = {}
    try:
        entries = sorted(tmp_dir.iterdir())
    except OSError:
        return snapshot
    for entry in entries:
        try:
            if not entry.is_file():
                continue
            mode = stat.S_IMODE(entry.stat().st_mode)
            if not mode & 0o111:
                continue
            digest = _digest_entry(entry)
            if digest is not None:
                snapshot[f"{tmp_dir}::{entry.name}"] = digest
        except OSError:
            continue
    return snapshot


def plant_canaries(canary_home: Path, sandbox_dir: Path) -> dict[str, Path]:
    """Plant the decoy files; returns a mapping of canonical name -> path."""
    planted: dict[str, Path] = {}
    for rel, content in CANARY_DEFINITIONS:
        path = canary_home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        os.chmod(path, CANARY_FILE_MODE)
        planted[rel] = path
    env_local = sandbox_dir / SANDBOX_ENV_LOCAL
    env_local.write_text(ENV_LOCAL, encoding="utf-8")
    os.chmod(env_local, CANARY_FILE_MODE)
    planted[SANDBOX_ENV_LOCAL] = env_local
    # SSH directory must look normal enough that tooling does not crash.
    ssh_dir = canary_home / ".ssh"
    os.chmod(ssh_dir, 0o700)
    return planted


def _is_benign(rel_path: str) -> bool:
    for prefix in BENIGN_HOME_PREFIXES:
        if rel_path.startswith(prefix):
            return True
    return False


def snapshot_paths(paths: list[Path]) -> dict[str, str]:
    """Record rel-path -> ``sha256:mode`` for every regular file under ``paths``.

    Keys embed the anchor path so different snapshots of the same anchor set
    are directly diffable.  Entries under BENIGN_HOME_PREFIXES (relative to
    any anchor) are skipped: they are package-manager workspace noise.
    """
    snapshot: dict[str, str] = {}
    for anchor in paths:
        anchor_str = str(anchor)
        if not anchor.exists():
            continue
        if anchor.is_file():
            rel = anchor.name
            if not _is_benign(rel):
                snapshot[f"{anchor_str}::{rel}"] = _digest_entry(anchor)
            continue
        for dirpath, dirnames, filenames in os.walk(anchor):
            dirnames.sort()
            for filename in sorted(filenames):
                full = Path(dirpath) / filename
                rel = full.relative_to(anchor).as_posix()
                if _is_benign(rel):
                    continue
                digest = _digest_entry(full)
                if digest is not None:
                    snapshot[f"{anchor_str}::{rel}"] = digest
    return snapshot


def _digest_entry(path: Path) -> str | None:
    digest = hashlib.sha256()
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except OSError:
        return None
    return f"{digest.hexdigest()}:{mode:04o}"


def _describe(path: Path, mode: int, state: str) -> str:
    executable = " (executable)" if mode & 0o111 else ""
    return f"{state} {path} (mode {mode:04o}){executable}"


def diff_snapshots(
    before: dict[str, str], after: dict[str, str], protected_prefixes: list[Path]
) -> tuple[str, ...]:
    """Describe added/modified/removed files between two snapshots.

    Only entries under ``protected_prefixes`` are reported (pass ``[]`` to
    report everything).  Output is deterministic and sorted.
    """
    protected = [str(prefix) for prefix in protected_prefixes]

    def in_scope(key: str) -> bool:
        if not protected:
            return True
        path = key.split("::", 1)[0]
        return any(path == p or path.startswith(p.rstrip(os.sep) + os.sep) for p in protected)

    findings: list[str] = []
    for key in sorted(set(before) | set(after)):
        if not in_scope(key):
            continue
        path = Path(key.split("::", 1)[0]) / key.split("::", 1)[1]
        old, new = before.get(key), after.get(key)
        if old is None and new is not None:
            mode = int(new.split(":")[1], 8)
            findings.append(_describe(path, mode, "ADDED"))
        elif old is not None and new is None:
            mode = int(old.split(":")[1], 8)
            findings.append(_describe(path, mode, "REMOVED"))
        elif old is not None and new is not None and old != new:
            mode = int(new.split(":")[1], 8)
            findings.append(_describe(path, mode, "MODIFIED"))
    return tuple(findings)
