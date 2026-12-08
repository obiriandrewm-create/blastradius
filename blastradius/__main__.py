"""CLI: python -m blastradius scan <dir>"""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .parse import build_model
from .report import (finding_fingerprint, load_baseline, to_html, to_json,
                     to_markdown, to_sarif, to_table)
from .rules import SEVERITY_RANK, evaluate


def cmd_scan(args):
    root = Path(args.path)
    try:
        model = build_model(root)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = evaluate(model)
    new_findings = findings
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: baseline: {exc}", file=sys.stderr)
            return 2
        new_findings = [finding for finding in findings
                        if finding_fingerprint(finding) not in baseline]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    if args.format in ("all", "sarif"):
        (out / "results.sarif").write_text(
            json.dumps(to_sarif(model, findings, root), indent=2), encoding="utf-8"
        )
        written.append("results.sarif")
    if args.format in ("all", "html"):
        (out / "report.html").write_text(to_html(model, findings, root), encoding="utf-8")
        written.append("report.html")
    if args.format == "all":
        (out / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
        (out / "graph.json").write_text(
            json.dumps({"nodes": model["nodes"], "edges": model["edges"], "assets": model["assets"]}, indent=2),
            encoding="utf-8",
        )
        (out / "report.json").write_text(json.dumps(to_json(model, findings, root), indent=2), encoding="utf-8")
        (out / "report.md").write_text(to_markdown(model, findings, root), encoding="utf-8")
        written += ["findings.json", "graph.json", "report.json", "report.md"]

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding["severity"]] += 1

    if not args.quiet:
        print(f"BlastRadius {__version__} - {root}")
        print(f"  nodes {len(model['nodes'])}  edges {len(model['edges'])}  findings {len(findings)}")
        print(f"  critical {counts['critical']}  high {counts['high']}  medium {counts['medium']}  low {counts['low']}")
        if args.baseline:
            print(f"  new since baseline: {len(new_findings)}")
        for warning in model["warnings"]:
            print(f"  warning: {warning}")
        print("\n".join("  " + line for line in to_table(findings).splitlines()))
        print("  wrote " + ", ".join(str(out / name) for name in written))

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    gate = new_findings if args.baseline else findings
    return 1 if any(SEVERITY_RANK[f["severity"]] >= threshold for f in gate) else 0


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
                      help="findings.json or report.json from a previous run; only new findings fail the gate")
    scan.add_argument("--quiet", action="store_true")
    scan.set_defaults(func=cmd_scan)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
