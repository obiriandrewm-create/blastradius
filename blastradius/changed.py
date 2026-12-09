"""Git changed-file filter for pull-request scans."""

import subprocess
from pathlib import Path


def _git(root, *args):
    command = ["git", "-C", str(root), *args]
    try:
        proc = subprocess.run(command, capture_output=True, text=True,
                              encoding="utf-8", errors="surrogateescape", timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"git diff failed: {exc.__class__.__name__}") from exc
    if proc.returncode != 0:
        lines = [line.strip() for line in (proc.stderr or proc.stdout).splitlines()
                 if line.strip()]
        detail = next((line for line in lines if line.lower().startswith("fatal:")),
                      lines[0] if lines else f"exit {proc.returncode}")
        raise ValueError(f"git diff failed: {detail}")
    return proc.stdout


def changed_files(root, ref):
    """Files changed against ``ref``, relative to the scan root.

    Returns ``(paths, warnings)``. Tracks modifications plus untracked,
    non-ignored files; deletions are excluded. Submodules are not recursed into
    and produce an explicit warning so a silent gap is impossible.
    """
    # A ref is a revision, never an option: `--changed-since=--output=file`
    # would otherwise make git write that file and exit 0 (R5-17).
    if not isinstance(ref, str) or not ref:
        raise ValueError("--changed-since requires a git ref")
    if ref.startswith("-"):
        raise ValueError(f"--changed-since ref must not start with '-': {ref}")
    diff = _git(root, "-c", "core.quotePath=false", "diff", "--name-only",
                "--relative", "--diff-filter=ACMR", "-z", ref)
    paths = {path for path in diff.split("\0") if path}

    untracked = _git(root, "-c", "core.quotePath=false", "ls-files", "--others",
                     "--exclude-standard", "-z")
    paths.update(path for path in untracked.split("\0") if path)

    warnings = []
    prefix = _git(root, "rev-parse", "--show-prefix").strip()
    staged = _git(root, "ls-files", "--stage", "-z")
    for entry in staged.split("\0"):
        if not entry:
            continue
        info, _, path = entry.partition("\t")
        parts = info.split()
        if len(parts) < 3 or parts[0] != "160000":
            continue
        relative = path[len(prefix):] if prefix and path.startswith(prefix) else path
        submodule = Path(root) / relative
        if not submodule.is_dir():
            warnings.append(f"submodule {relative} is not initialized; "
                            f"--changed-since cannot see it")
            continue
        try:
            inner = _git(submodule, "-c", "core.quotePath=false", "diff",
                         "--name-only", "--relative", "--diff-filter=ACMR",
                         "-z", "HEAD")
            inner_untracked = _git(submodule, "-c", "core.quotePath=false",
                                   "ls-files", "--others", "--exclude-standard", "-z")
        except ValueError as exc:
            warnings.append(f"submodule {relative}: {exc}")
            continue
        for item in (inner + "\0" + inner_untracked).split("\0"):
            if item:
                paths.add(f"{relative}/{item}")
    return paths, warnings
