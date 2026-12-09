"""CLI: python -m blastradius scan <dir> | org <dir>"""

import argparse
import json
import shutil
import sqlite3
import sys
from pathlib import Path

from . import __version__
from .changed import changed_files
from .github import run_github_org
from .org import run_org
from .orgreport import to_org_html, to_org_json, to_org_markdown
from .orgstore import save_snapshot
from .parse import build_model
from .policy import Policy, apply_policy, filter_changed
from .report import (finding_fingerprint, load_baseline, to_html, to_json,
                     to_markdown, to_sarif, to_table)
from .rules import SEVERITY_RANK, evaluate


def _positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _partial_error(reasons) -> str:
    shown = "; ".join(reasons[:3])
    if len(reasons) > 3:
        shown += f"; and {len(reasons) - 3} more"
    return f"error: partial scan: {shown}"


def cmd_scan(args):
    root = Path(args.path)
    try:
        model = build_model(root)
        policy = Policy.load(root, args.config)
    except (FileNotFoundError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # A skipped or truncated input means the gate cannot be trusted: the
    # finding that would have failed the job may be in the part never read.
    partial = list(model.get("partial") or [])
    if partial and not args.allow_partial:
        print(_partial_error(partial), file=sys.stderr)
        return 2

    if args.no_group:
        policy.group = False
    if args.max_findings is not None:
        policy.max_findings = args.max_findings

    raw_findings = evaluate(model)
    changed_count = 0
    changed_meta = None
    if args.changed_since:
        try:
            changed, changed_warnings = changed_files(root, args.changed_since)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        changed_count = len(changed)
        model["warnings"].extend(changed_warnings)
        raw_findings = filter_changed(model, raw_findings, root, changed)
        changed_meta = {"ref": args.changed_since, "files": changed_count}

    result = apply_policy(model, raw_findings, root, policy,
                          fail_on=args.fail_on, changed=changed_meta)
    model["warnings"].extend(result.warnings)
    findings = result.findings
    new_findings = result.all_findings
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: baseline: {exc}", file=sys.stderr)
            return 2
        new_findings = [finding for finding in result.all_findings
                        if finding_fingerprint(finding) not in baseline]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    meta = result.meta()
    meta["partial"] = partial
    written = []
    if args.format in ("all", "sarif"):
        (out / "results.sarif").write_text(
            json.dumps(to_sarif(model, findings, root, meta), indent=2), encoding="utf-8"
        )
        written.append("results.sarif")
    if args.format in ("all", "html"):
        (out / "report.html").write_text(
            to_html(model, findings, root, meta), encoding="utf-8"
        )
        written.append("report.html")
    if args.format == "all":
        (out / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
        (out / "findings.all.json").write_text(
            json.dumps(result.all_findings, indent=2), encoding="utf-8"
        )
        (out / "graph.json").write_text(
            json.dumps({"nodes": model["nodes"], "edges": model["edges"],
                        "assets": model["assets"]}, indent=2),
            encoding="utf-8",
        )
        (out / "report.json").write_text(
            json.dumps(to_json(model, findings, root, meta), indent=2), encoding="utf-8"
        )
        (out / "report.md").write_text(
            to_markdown(model, findings, root, meta), encoding="utf-8"
        )
        written += ["findings.json", "findings.all.json", "graph.json", "report.json", "report.md"]

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding["severity"]] += 1

    if not args.quiet:
        print(f"BlastRadius {__version__} - {root}")
        print(f"  nodes {len(model['nodes'])}  edges {len(model['edges'])}  "
              f"findings {len(findings)} of {result.total}")
        print(f"  critical {counts['critical']}  high {counts['high']}  "
              f"medium {counts['medium']}  low {counts['low']}")
        if result.suppressed or result.ignored or result.truncated:
            print(f"  suppressed {result.suppressed}  ignored {result.ignored}  "
                  f"truncated {result.truncated}")
        if args.changed_since:
            print(f"  changed since {args.changed_since}: {changed_count} files")
        if meta.get("policy"):
            policy_info = meta["policy"]
            print(f"  policy: {policy_info['path']} "
                  f"sha256:{policy_info['sha256'][:8]} "
                  f"({policy_info['overrides']} overrides, "
                  f"{policy_info['suppressions']} suppressions, "
                  f"{result.ignored} ignored)")
        if args.baseline:
            print(f"  new since baseline: {len(new_findings)}")
        for warning in model["warnings"]:
            print(f"  warning: {warning}")
        print("\n".join("  " + line for line in to_table(findings).splitlines()))
        print("  wrote " + ", ".join(str(out / name) for name in written))

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK[f["severity"]] >= threshold for f in new_findings) else 0


def cmd_org(args):
    cleanup = None
    if args.github:
        if args.path:
            print("error: pass either a checkout directory or --github ORG, not both",
                  file=sys.stderr)
            return 2
        try:
            report, scans, cleanup = run_github_org(
                args.github, fail_on=args.fail_on, allow_errors=args.allow_errors,
                limit=args.limit, include_archived=args.include_archived,
                include_forks=args.include_forks, workdir=args.workdir,
                keep=args.keep_repos)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    elif args.path:
        try:
            report, scans = run_org(args.path, fail_on=args.fail_on,
                                    allow_errors=args.allow_errors)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        print("error: pass a checkout directory or --github ORG", file=sys.stderr)
        return 2

    try:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "org.json").write_text(to_org_json(report), encoding="utf-8")
        (out / "org.md").write_text(to_org_markdown(report), encoding="utf-8")
        (out / "org.html").write_text(to_org_html(report), encoding="utf-8")

        db = Path(args.db) if args.db else out / "org.db"
        try:
            snapshot_id = save_snapshot(db, report, scans)
        except (OSError, sqlite3.Error) as exc:
            print(f"error: snapshot store: {exc}", file=sys.stderr)
            return 2

        summary = report["summary"]
        counts = summary["counts"]
        source = report.get("source") or {}
        if not args.quiet:
            print(f"BlastRadius {__version__} - org {report['root']}")
            if source.get("kind") == "github":
                print(f"  github {source['org']}: {source['repositories']} repositories "
                      f"listed (limit {source['limit']})")
            print(f"  repos {summary['repos']} (scanned {summary['scanned']}, "
                  f"partial {summary['partial_repos']}, skipped {summary['skipped']}, "
                  f"errors {summary['errors']})")
            print(f"  findings {summary['shown']} of {summary['findings_total']}  "
                  f"critical {counts['critical']}  high {counts['high']}  "
                  f"medium {counts['medium']}  low {counts['low']}")
            org_counts = summary["org_counts"]
            print(f"  cross-repo findings {summary['org_findings']}  "
                  f"critical {org_counts['critical']}  high {org_counts['high']}  "
                  f"medium {org_counts['medium']}")
            print(f"  external endpoints {summary['stores']}  "
                  f"shared across repos {summary['shared_stores']}")
            for finding in report["findings"]:
                print(f"  {finding['rule']} {finding['severity']}: {finding['title']} "
                      f"[{', '.join(finding['repos'])}]")
            for item in report["errors"]:
                print(f"  error: {item['repo']}: {item['error']}")
            for item in report["partial"]:
                print(f"  partial: {item['repo']}: {'; '.join(item['reasons'])}")
            if source.get("kept"):
                print(f"  clones kept at {source['workdir']}")
            print(f"  snapshot {snapshot_id} -> {db}")
            print(f"  wrote {out / 'org.json'}, {out / 'org.md'}, {out / 'org.html'}")
        return summary["exit_code"]
    finally:
        if cleanup is not None:
            shutil.rmtree(cleanup, ignore_errors=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="blastradius", description="Map what your AI agents can touch.")
    parser.add_argument("--version", action="version", version=f"blastradius {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="scan a compose + MCP config directory")
    scan.add_argument("path")
    scan.add_argument("--out", default="out")
    scan.add_argument("--format", choices=["all", "sarif", "html"], default="all",
                      help="all: every report; sarif: results.sarif; html: report.html")
    scan.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="high")
    scan.add_argument("--baseline", default=None,
                      help="findings.json or report.json from a previous run; "
                           "only new findings fail the gate")
    scan.add_argument("--config", default=None,
                      help="policy file; defaults to .blastradius.yaml in the scan root")
    scan.add_argument("--no-group", action="store_true",
                      help="keep every BR-001 agent/datastore pair instead of grouping")
    scan.add_argument("--max-findings", type=_positive, default=None,
                      help="cap findings written to reports (default 1000; gating is unaffected)")
    scan.add_argument("--changed-since", default=None,
                      help="report only findings that touch files changed against this git ref")
    scan.add_argument("--allow-partial", action="store_true",
                      help="continue when an input is skipped or truncated (default: exit 2, "
                           "because the gate would rest on an incomplete scan)")
    scan.add_argument("--quiet", action="store_true")
    scan.set_defaults(func=cmd_scan)

    org = sub.add_parser("org", help="scan every repository under a directory and "
                                     "aggregate cross-repo blast radius")
    org.add_argument("path", nargs="?", help="directory of repository checkouts")
    org.add_argument("--github", metavar="ORG", default=None,
                     help="list and shallow-clone every repository in a GitHub org "
                          "(requires an authenticated gh CLI)")
    org.add_argument("--limit", type=_positive, default=200,
                     help="maximum repositories to list from GitHub (default 200)")
    org.add_argument("--include-archived", action="store_true",
                     help="include archived repositories in a GitHub org scan")
    org.add_argument("--include-forks", action="store_true",
                     help="include fork repositories in a GitHub org scan")
    org.add_argument("--workdir", default=None,
                     help="clone into this directory and keep it (default: a temp "
                          "directory removed after the reports are written)")
    org.add_argument("--keep-repos", action="store_true",
                     help="keep the temporary clones after the scan")
    org.add_argument("--out", default="org-out")
    org.add_argument("--db", default=None,
                     help="SQLite snapshot store (default: <out>/org.db)")
    org.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"],
                     default="high")
    org.add_argument("--allow-errors", action="store_true",
                     help="aggregate repositories that failed or were partial "
                          "instead of exiting 2")
    org.add_argument("--quiet", action="store_true")
    org.set_defaults(func=cmd_org)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
