"""Git changed-file filter for pull-request scans."""

import subprocess


def changed_files(root, ref):
    """Repo-relative files changed against ``ref`` (working tree included)."""
    command = ["git", "-C", str(root), "diff", "--name-only",
               "--diff-filter=ACMR", ref]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"git diff failed: {exc.__class__.__name__}") from exc
    if proc.returncode != 0:
        lines = (proc.stderr or proc.stdout).strip().splitlines()
        detail = lines[-1] if lines else f"exit {proc.returncode}"
        raise ValueError(f"git diff failed: {detail}")
    return {line.strip().replace("\\", "/")
            for line in proc.stdout.splitlines() if line.strip()}
