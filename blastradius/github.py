"""GitHub organization discovery through the authenticated ``gh`` CLI.

The crawler lists repositories, shallow-clones them into a work directory, and
hands that directory to the same organization scanner used for local checkouts.
No token is handled here: ``gh auth login`` owns the credential.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from .org import RepoScan, build_org_report, scan_repo

DEFAULT_LIMIT = 200
CLONE_TIMEOUT = 240


class GitHubError(ValueError):
    """A gh invocation or org listing failed in a way the user must see."""


def _detail(proc) -> str:
    lines = [line.strip() for line in (proc.stderr or proc.stdout).splitlines()
             if line.strip()]
    return lines[-1] if lines else f"exit {proc.returncode}"


def _call(gh, args, cwd=None, timeout=120):
    """Invoke the runner and enforce its exit code (also for injected runners)."""
    proc = gh(args, cwd=cwd, timeout=timeout)
    if getattr(proc, "returncode", 0) != 0:
        raise GitHubError(f"gh {args[0]} failed: {_detail(proc)}")
    return proc


def _gh(args, cwd=None, timeout=120):
    try:
        proc = subprocess.run(["gh", *args], capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=timeout, cwd=cwd)
    except FileNotFoundError as exc:
        raise GitHubError("gh CLI not found; install it and run `gh auth login`") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitHubError(f"gh {args[0]} timed out after {timeout}s") from exc
    if proc.returncode != 0:
        raise GitHubError(f"gh {args[0]} failed: {_detail(proc)}")
    return proc


def check_auth(gh=_gh):
    _call(gh, ["auth", "status"])


def list_org_repos(org, limit=DEFAULT_LIMIT, include_archived=False,
                   include_forks=False, gh=_gh):
    """Repositories in ``org`` after archive/fork filters."""
    check_auth(gh)
    proc = _call(gh, ["repo", "list", org, "--limit", str(limit), "--json",
                      "name,nameWithOwner,isArchived,isFork"])
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise GitHubError("gh repo list returned invalid JSON") from exc
    if not isinstance(data, list):
        raise GitHubError("gh repo list returned an unexpected JSON shape")
    repos = []
    for item in data:
        if not isinstance(item, dict):
            continue
        if item.get("isArchived") and not include_archived:
            continue
        if item.get("isFork") and not include_forks:
            continue
        name = item.get("name")
        full_name = item.get("nameWithOwner")
        if not name or not full_name:
            continue
        name = str(name)
        if name in (".", "..") or "/" in name or "\\" in name:
            raise GitHubError(f"refusing unsafe repository name: {name!r}")
        repos.append({"name": name, "full_name": str(full_name)})
    return repos


def clone_repo(full_name, dest, gh=_gh, timeout=CLONE_TIMEOUT):
    """Shallow-clone one repository; returns ``"cached"`` for an existing checkout."""
    dest = Path(dest)
    if dest.exists():
        if (dest / ".git").exists():
            return "cached"
        raise GitHubError(f"{dest} exists and is not a git checkout")
    dest.parent.mkdir(parents=True, exist_ok=True)
    _call(gh, ["repo", "clone", full_name, str(dest), "--", "--depth", "1",
               "--quiet"], timeout=timeout)
    if not (dest / ".git").exists():
        raise GitHubError(f"{full_name}: clone produced no git checkout")
    return "cloned"


def run_github_org(org, fail_on="high", allow_errors=False, limit=DEFAULT_LIMIT,
                   include_archived=False, include_forks=False, workdir=None,
                   keep=False, gh=_gh):
    """List, clone and scan a GitHub org.

    Returns ``(report, scans, cleanup_dir)``. ``cleanup_dir`` is the temporary
    work directory the caller must remove after writing reports, or ``None``
    when the caller owns the directory (``workdir`` given or ``keep`` set).
    """
    repos = list_org_repos(org, limit=limit, include_archived=include_archived,
                           include_forks=include_forks, gh=gh)
    if not repos:
        raise GitHubError(f"no repositories found for {org} after filters")

    managed = workdir is None
    root = Path(workdir) if workdir else Path(
        tempfile.mkdtemp(prefix=f"blastradius-gh-{org}-"))
    root.mkdir(parents=True, exist_ok=True)

    scans = []
    try:
        for item in repos:
            destination = root / item["name"]
            try:
                clone_repo(item["full_name"], destination, gh=gh)
            except GitHubError as exc:
                scans.append(RepoScan(name=item["name"], path=str(destination),
                                      display_path=item["full_name"],
                                      status="error", error=str(exc)))
                continue
            scan = scan_repo(item["name"], destination, fail_on=fail_on)
            scan.display_path = item["full_name"]
            scans.append(scan)
        report = build_org_report(root, scans, fail_on=fail_on,
                                  allow_errors=allow_errors)
    except Exception:
        if managed and not keep:
            shutil.rmtree(root, ignore_errors=True)
        raise

    report["root"] = f"github:{org}"
    report["source"] = {
        "kind": "github",
        "org": org,
        "limit": limit,
        "include_archived": include_archived,
        "include_forks": include_forks,
        "repositories": len(repos),
        "workdir": str(root) if (not managed or keep) else None,
        "kept": bool(not managed or keep),
    }
    cleanup = root if managed and not keep else None
    return report, scans, cleanup
