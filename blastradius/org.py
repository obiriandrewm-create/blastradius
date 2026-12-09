"""Organization scan: discover repositories, aggregate findings, find shared stores.

The single-repo scanner answers "what can this agent touch?". This layer answers
"what is shared across the org?" — the same external endpoint holding credentials
from more than one repository is a cross-repo blast radius that no per-repo scan
can see.

Design rules:
- discovery is filesystem-only: every immediate child with a ``.git`` entry;
- a repository with no compose/MCP/Kubernetes input is *skipped*, not an error;
- an error or a partial scan makes the org result incomplete (exit 2) unless
  ``allow_errors`` is set;
- store identities are external hostnames only; compose service names are
  repo-local and would produce false "shared" matches.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .parse import build_model
from .policy import Policy, apply_policy
from .rules import SEVERITY_RANK, evaluate

SEVERITIES = ("critical", "high", "medium", "low")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


def _store_identity(host) -> str | None:
    """Normalize a credential host, or None when it cannot be org-shared."""
    if not host:
        return None
    value = str(host).strip().lower().rstrip(".")
    if not value or value in LOCAL_HOSTS:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None
    if address is not None:
        if address.is_loopback or address.is_unspecified:
            return None
        return value
    if value.endswith(".local") or value.endswith(".svc.cluster.local"):
        return None
    # A bare Docker Compose service name resolves only inside one repo.
    if "." not in value:
        return None
    return value


@dataclass
class RepoScan:
    name: str
    path: str
    display_path: str = ""
    status: str = "scanned"  # scanned | partial | skipped | error
    model: dict | None = None
    findings: list = field(default_factory=list)
    all_findings: list = field(default_factory=list)
    total: int = 0
    counts: dict = field(default_factory=lambda: {s: 0 for s in SEVERITIES})
    exit_code: int = 0
    error: str = ""
    partial: list = field(default_factory=list)
    policy: dict | None = None

    def summary(self) -> dict:
        model = self.model or {}
        return {
            "name": self.name,
            "path": self.display_path or self.path,
            "status": self.status,
            "nodes": len(model.get("nodes") or []),
            "edges": len(model.get("edges") or []),
            "findings_total": self.total,
            "shown": len(self.findings),
            "counts": dict(self.counts),
            "exit_code": self.exit_code,
            "error": self.error,
            "partial": list(self.partial),
            "policy": self.policy,
        }


def discover_repos(root) -> list[tuple[str, Path]]:
    """Immediate child directories with a ``.git`` entry, plus ``root`` itself.

    Names are unique: a colliding root/child name gets a numeric suffix.
    """
    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    candidates = []
    if (root / ".git").exists():
        candidates.append(root)
    for child in sorted(root.iterdir(), key=lambda item: item.name.lower()):
        if child.is_dir() and (child / ".git").exists():
            candidates.append(child)
    if not candidates:
        raise ValueError(f"no git repositories found under {root}")

    seen, used, out = set(), set(), []
    for path in candidates:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        base = path.name
        name, index = base, 2
        while name in used:
            name = f"{base}-{index}"
            index += 1
        used.add(name)
        out.append((name, path))
    return out


def scan_repo(name: str, path: Path, fail_on: str = "high") -> RepoScan:
    """Scan one repository; never raises for a bad repository."""
    try:
        model = build_model(path)
        policy = Policy.load(path)
    except FileNotFoundError as exc:
        return RepoScan(name=name, path=str(path), status="skipped", error=str(exc))
    except (OSError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        return RepoScan(name=name, path=str(path), status="error", error=str(exc))

    try:
        result = apply_policy(model, evaluate(model), path, policy, fail_on=fail_on)
    except (OSError, ValueError, RecursionError) as exc:
        return RepoScan(name=name, path=str(path), status="error", error=str(exc))

    counts = {severity: 0 for severity in SEVERITIES}
    for finding in result.findings:
        counts[finding["severity"]] += 1

    partial = list(model.get("partial") or [])
    status = "partial" if partial else "scanned"
    if fail_on == "none":
        exit_code = 0
    else:
        threshold = SEVERITY_RANK[fail_on]
        exit_code = 1 if any(SEVERITY_RANK[finding["severity"]] >= threshold
                             for finding in result.all_findings) else 0
    if partial:
        exit_code = 2

    return RepoScan(
        name=name, path=str(path), status=status, model=model,
        findings=result.findings, all_findings=result.all_findings,
        total=result.total, counts=counts, exit_code=exit_code,
        partial=partial, policy=result.policy,
    )


def _store_severity(repos: set, write_repos: set) -> str:
    if len(repos) < 2:
        return "info"
    if len(write_repos) >= 2:
        return "critical"
    if write_repos:
        return "high"
    return "medium"


def collect_stores(scans) -> list[dict]:
    """External credential endpoints, with every repo/holder that reaches them."""
    stores: dict[str, dict] = {}
    for scan in scans:
        if scan.model is None:
            continue
        labels = {node["id"]: node.get("label") or node["id"]
                  for node in scan.model.get("nodes") or []}
        for edge in scan.model.get("edges") or []:
            if edge.get("type") != "credential":
                continue
            identity = _store_identity(edge.get("host"))
            if not identity:
                continue
            entry = stores.setdefault(identity, {
                "identity": identity, "repos": set(), "write_repos": set(),
                "holders": set(),
            })
            entry["repos"].add(scan.name)
            holder = labels.get(edge.get("from"), edge.get("from"))
            label = edge.get("label") or ""
            entry["holders"].add(f"{scan.name}:{holder}:{label}")
            if edge.get("scope") == "write":
                entry["write_repos"].add(scan.name)

    out = []
    for identity, entry in sorted(stores.items()):
        out.append({
            "identity": identity,
            "repos": sorted(entry["repos"]),
            "write_repos": sorted(entry["write_repos"]),
            "holders": sorted(entry["holders"]),
            "severity": _store_severity(entry["repos"], entry["write_repos"]),
        })
    return out


def org_findings(stores) -> list[dict]:
    """ORG-001: an external endpoint receives credentials from >1 repository."""
    findings = []
    for store in stores:
        repos = store["repos"]
        if len(repos) < 2:
            continue
        writes = store["write_repos"]
        findings.append({
            "rule": "ORG-001",
            "severity": store["severity"],
            "title": f"{store['identity']} accepts credentials from "
                     f"{len(repos)} repositories",
            "identity": store["identity"],
            "repos": list(repos),
            "write_repos": list(writes),
            "holders": list(store["holders"]),
            "recommendation": "Give each repository its own scoped credential for "
                              "this endpoint, or record a single owner and rotate the "
                              "shared credential. Cross-repo write access multiplies "
                              "the blast radius of any one compromised agent.",
            "mitre": "T1213",
        })
    findings.sort(key=lambda item: (-SEVERITY_RANK[item["severity"]], item["identity"]))
    return findings


def build_org_report(root, scans, fail_on="high", allow_errors=False) -> dict:
    stores = collect_stores(scans)
    findings = org_findings(stores)
    scanned = [scan for scan in scans if scan.status in ("scanned", "partial")]
    errors = [scan for scan in scans if scan.status == "error"]
    partial = [scan for scan in scans if scan.status == "partial"]
    skipped = [scan for scan in scans if scan.status == "skipped"]

    counts = {severity: 0 for severity in SEVERITIES}
    for scan in scanned:
        for severity in SEVERITIES:
            counts[severity] += scan.counts[severity]
    org_counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        org_counts[finding["severity"]] += 1

    incomplete = bool(errors or partial)
    if fail_on == "none":
        code = 2 if incomplete and not allow_errors else 0
    elif incomplete and not allow_errors:
        code = 2
    else:
        threshold = SEVERITY_RANK[fail_on]
        gated = any(scan.exit_code == 1 for scan in scanned) or any(
            SEVERITY_RANK[finding["severity"]] >= threshold for finding in findings)
        code = 1 if gated else 0
    if not scanned:
        code = 2

    return {
        "version": 1,
        "tool": {"name": "BlastRadius", "version": __version__},
        "root": str(root),
        "summary": {
            "repos": len(scans),
            "scanned": len([scan for scan in scanned if scan.status == "scanned"]),
            "partial_repos": len(partial),
            "skipped": len(skipped),
            "errors": len(errors),
            "findings_total": sum(scan.total for scan in scanned),
            "shown": sum(len(scan.findings) for scan in scanned),
            "counts": counts,
            "org_findings": len(findings),
            "org_counts": org_counts,
            "shared_stores": len(findings),
            "stores": len(stores),
            "gate": fail_on,
            "exit_code": code,
        },
        "repos": [scan.summary() for scan in scans],
        "stores": stores,
        "findings": findings,
        "errors": [{"repo": scan.name, "error": scan.error} for scan in errors],
        "partial": [{"repo": scan.name, "reasons": list(scan.partial)} for scan in partial],
    }


def run_org(root, fail_on="high", allow_errors=False):
    """Discover and scan every repository under ``root``; returns (report, scans)."""
    discovered = discover_repos(root)
    scans = [scan_repo(name, path, fail_on=fail_on) for name, path in discovered]
    return build_org_report(root, scans, fail_on=fail_on,
                            allow_errors=allow_errors), scans
