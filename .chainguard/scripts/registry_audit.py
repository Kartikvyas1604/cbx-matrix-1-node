"""CanaryBox live registry forensics: AI slopsquatting and typosquatting.

Queries the official npm and PyPI registries over HTTPS with the Python
standard library, detects hallucinated (unregistered) package names, and
scores every new package against the bundled real top-5,000 popularity
datasets for typosquatting.  Python 3.13 standard library only.
"""

from __future__ import annotations

import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from models import PackageChange, RegistryVerdict, normalize_npm_name, normalize_pypi_name, resolve_npm_alias

USER_AGENT = "CanaryBox/2.0"
DEFAULT_TIMEOUT = 8.0

NPM_REGISTRY_URL = "https://registry.npmjs.org"
PYPI_REGISTRY_URL = "https://pypi.org/pypi"

NEW_PACKAGE_DAYS = 14
TYPO_SQUAT_CRITICAL_DAYS = 90

SLOW = object()  # sentinel for distance beyond the cutoff


class ReputationCache(Protocol):
    """Cache seam for post-hackathon CanaryBox Cloud reputation feeds.

    The default in-memory implementation is per-run; a hosted
    implementation can add crowd-verified behavioral reputation and signed
    SLSA attestation receipts without touching core detonation logic.
    """

    def get(self, key: str) -> RegistryVerdict | None:
        ...

    def set(self, key: str, verdict: RegistryVerdict) -> None:
        ...


class InMemoryReputationCache:
    """Per-run cache keyed by ``{ecosystem}:{normalized_name}``."""

    def __init__(self) -> None:
        self._store: dict[str, RegistryVerdict] = {}

    def get(self, key: str) -> RegistryVerdict | None:
        return self._store.get(key)

    def set(self, key: str, verdict: RegistryVerdict) -> None:
        self._store[key] = verdict


def load_top_packages(data_dir: Path, ecosystem: str) -> frozenset[str]:
    """Load the bundled real top-package dataset (one normalized name per line)."""
    suffix = "npm" if ecosystem == "npm" else "pypi"
    path = data_dir / f"top_packages_{suffix}.txt"
    names: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return frozenset()
    for line in text.splitlines():
        name = line.strip().lower()
        if not name or name.startswith("#"):
            continue
        names.add(name)
    return frozenset(names)


def normalize_for_compare(name: str, ecosystem: str) -> str:
    """Normalization used for typosquat comparison (lowercase, PEP 503 for PyPI)."""
    if ecosystem == "npm":
        return normalize_npm_name(name)
    return normalize_pypi_name(name)


def damerau_levenshtein(a: str, b: str, max_dist: int = 2) -> int:
    """Bounded Damerau-Levenshtein (optimal string alignment) distance.

    Returns ``max_dist + 1`` as soon as the distance provably exceeds the
    cutoff, keeping the scan O(len * band) for large vocabularies.
    """
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    if la == 0:
        return lb
    if lb == 0:
        return la

    prev_prev: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        best_in_row = cur[0]
        ca = a[i - 1]
        for j in range(1, lb + 1):
            cb = b[j - 1]
            cost = 0 if ca == cb else 1
            value = min(
                prev[j] + 1,        # deletion
                cur[j - 1] + 1,     # insertion
                prev[j - 1] + cost,  # substitution
            )
            if (
                prev_prev is not None
                and i > 1
                and j > 1
                and ca == b[j - 2]
                and a[i - 2] == cb
            ):
                value = min(value, prev_prev[j - 2] + 1)  # transposition
            cur[j] = value
            if value < best_in_row:
                best_in_row = value
        if best_in_row > max_dist:
            return max_dist + 1
        prev_prev = prev
        prev = cur
    return prev[lb] if prev[lb] <= max_dist else max_dist + 1


def find_typosquat_match(
    name: str, top_packages: frozenset[str], ecosystem: str = "pypi"
) -> tuple[str, int] | None:
    """Find the closest popular package for a non-exact name match.

    Flags distance == 1 always, and distance == 2 when ``len(name) >= 8``.
    Scoped npm names are compared by their unscoped suffix too.
    """
    normalized = normalize_for_compare(name, ecosystem)
    candidates: list[str] = [normalized]
    if ecosystem == "npm" and "/" in normalized:
        unscoped = normalized.rsplit("/", 1)[1]
        if unscoped:
            candidates.append(unscoped)

    best: tuple[str, int] | None = None
    for candidate in candidates:
        for target in top_packages:
            if target == candidate:
                continue  # exact popular match is not a typosquat
            if abs(len(target) - len(candidate)) > 2:
                continue
            if target not in candidates and normalize_for_compare(target, ecosystem) in candidates:
                continue
            distance = damerau_levenshtein(candidate, target, max_dist=2)
            if distance > 2 or (distance == 2 and len(candidate) < 8):
                continue
            if best is None or distance < best[1]:
                best = (target, distance)
            if distance == 1:
                return best
    return best


def _ssl_context() -> ssl.SSLContext:
    """Honor Chainguard's certificate variables; fall back to defaults."""
    cafile = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
    try:
        if cafile and Path(cafile).is_file():
            return ssl.create_default_context(cafile=cafile)
        return ssl.create_default_context()
    except ssl.SSLError:
        return ssl.create_default_context()


def _fetch_json(url: str, timeout: float) -> tuple[int, dict | None, str | None]:
    """GET a JSON document; returns (http_status, parsed_body_or_None, error_or_None)."""
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=_ssl_context()) as response:
            status = response.status
            body = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, None, None
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        return 0, None, f"{type(exc).__name__}: {exc}"
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        return status, None, f"invalid JSON: {exc}"
    if not isinstance(payload, dict):
        return status, None, "unexpected registry payload"
    return status, payload, None


def fetch_npm_metadata(name: str, timeout: float = DEFAULT_TIMEOUT) -> tuple[int, dict | None, str | None]:
    """Fetch a package packument from the official npm registry."""
    encoded = urllib.parse.quote(name, safe="")
    return _fetch_json(f"{NPM_REGISTRY_URL}/{encoded}", timeout)


def fetch_pypi_metadata(name: str, timeout: float = DEFAULT_TIMEOUT) -> tuple[int, dict | None, str | None]:
    """Fetch package metadata from the official PyPI JSON API."""
    encoded = urllib.parse.quote(name, safe="")
    return _fetch_json(f"{PYPI_REGISTRY_URL}/{encoded}/json", timeout)


def _parse_iso(value: str) -> datetime | None:
    try:
        normalized = value.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (ValueError, TypeError):
        return None


def _npm_age_days(packument: dict) -> int | None:
    times = packument.get("time")
    if not isinstance(times, dict):
        return None
    created = _parse_iso(str(times.get("created", "")))
    if created is None:
        return None
    return max(0, (datetime.now(timezone.utc) - created).days)


def _pypi_age_days(payload: dict) -> int | None:
    releases = payload.get("releases")
    if not isinstance(releases, dict):
        return None
    oldest: datetime | None = None
    for files in releases.values():
        if not isinstance(files, list):
            continue
        for file_info in files:
            if not isinstance(file_info, dict):
                continue
            stamp = _parse_iso(str(file_info.get("upload_time_iso_8601", "")))
            if stamp is not None and (oldest is None or stamp < oldest):
                oldest = stamp
    if oldest is None:
        return None
    return max(0, (datetime.now(timezone.utc) - oldest).days)


def _npm_deprecated(packument: dict) -> bool:
    versions = packument.get("versions")
    latest = (packument.get("dist-tags") or {}).get("latest")
    if isinstance(versions, dict) and isinstance(latest, str):
        entry = versions.get(latest)
        if isinstance(entry, dict) and entry.get("deprecated"):
            return True
    return False


def _pypi_yanked(payload: dict) -> bool:
    urls = payload.get("urls")
    if isinstance(urls, list):
        for file_info in urls:
            if isinstance(file_info, dict) and file_info.get("yanked"):
                return True
    return False


def _is_registry_installable(pkg: PackageChange) -> bool:
    """False for git+/http URL specs, which point outside the official registry."""
    spec = (pkg.version or pkg.raw_spec or "").strip()
    if spec.startswith(("git+", "git://", "http://", "https://", "ssh://", "workspace:", "link:")):
        return False
    return True


def audit_package_registry(
    pkg: PackageChange,
    data_dir: Path,
    cache: ReputationCache | None = None,
    top_packages: dict[str, frozenset[str]] | None = None,
) -> RegistryVerdict:
    """Audit one package against its official registry and popularity dataset."""
    cache = cache if cache is not None else InMemoryReputationCache()
    if top_packages is None:
        top_packages = {
            "npm": load_top_packages(data_dir, "npm"),
            "pypi": load_top_packages(data_dir, "pypi"),
        }
    key = f"{pkg.ecosystem}:{normalize_for_compare(pkg.name, pkg.ecosystem)}"
    cached = cache.get(key)
    if cached is not None:
        return cached

    verdict = _audit_uncached(pkg, top_packages)
    cache.set(key, verdict)
    return verdict


def _audit_uncached(
    pkg: PackageChange, top_packages: dict[str, frozenset[str]]
) -> RegistryVerdict:
    if pkg.is_local:
        return RegistryVerdict(
            package=pkg, exists=True, age_days=None, typosquat_target=None,
            edit_distance=None, deprecated_or_yanked=False,
        )
    if not _is_registry_installable(pkg):
        return RegistryVerdict(
            package=pkg, exists=False, age_days=None, typosquat_target=None,
            edit_distance=None, deprecated_or_yanked=False,
            error="non_registry_spec",
        )

    popular = top_packages.get(pkg.ecosystem, frozenset())
    # npm: aliases install the TARGET package — audit what actually
    # installs, never the alias folder name.
    audit_name, _audit_spec = resolve_npm_alias(pkg) if pkg.ecosystem == "npm" else (pkg.name, pkg.version)
    normalized = normalize_for_compare(audit_name, pkg.ecosystem)
    typosquat: tuple[str, int] | None = None
    if popular and normalized not in popular:
        typosquat = find_typosquat_match(audit_name, popular, pkg.ecosystem)

    if pkg.ecosystem == "npm":
        status, payload, error = fetch_npm_metadata(audit_name)
    else:
        status, payload, error = fetch_pypi_metadata(audit_name)

    if status == 404:
        # Hallucinated name: nothing is registered under it.  Keep the
        # typosquat evidence to explain what the agent probably meant.
        return RegistryVerdict(
            package=pkg, exists=False, age_days=None,
            typosquat_target=typosquat[0] if typosquat else None,
            edit_distance=typosquat[1] if typosquat else None,
            deprecated_or_yanked=False,
        )
    if error is not None or payload is None:
        detail = error or f"HTTP {status}"
        return RegistryVerdict(
            package=pkg, exists=False, age_days=None,
            typosquat_target=typosquat[0] if typosquat else None,
            edit_distance=typosquat[1] if typosquat else None,
            deprecated_or_yanked=False,
            error=detail,
        )

    if pkg.ecosystem == "npm":
        age_days = _npm_age_days(payload)
        deprecated = _npm_deprecated(payload)
    else:
        age_days = _pypi_age_days(payload)
        deprecated = _pypi_yanked(payload)

    return RegistryVerdict(
        package=pkg,
        exists=True,
        age_days=age_days,
        typosquat_target=typosquat[0] if typosquat else None,
        edit_distance=typosquat[1] if typosquat else None,
        deprecated_or_yanked=deprecated,
    )
