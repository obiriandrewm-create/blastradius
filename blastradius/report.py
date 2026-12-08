"""JSON and Markdown reports."""

from .rules import SEVERITY_RANK


def _counts(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    counts["total"] = len(findings)
    return counts


def to_json(model, findings, root):
    return {
        "version": 1,
        "input": str(root),
        "summary": _counts(findings),
        "findings": findings,
        "graph": {
            "nodes": model["nodes"],
            "edges": model["edges"],
            "assets": model["assets"],
        },
        "warnings": model["warnings"],
    }


def to_markdown(model, findings, root):
    counts = _counts(findings)
    lines = [
        "# BlastRadius report",
        "",
        f"Input: `{root}`",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
        f"| Critical | {counts['critical']} |",
        f"| High | {counts['high']} |",
        f"| Medium | {counts['medium']} |",
        f"| Low | {counts['low']} |",
        f"| **Total** | **{counts['total']}** |",
        "",
        f"Graph: {len(model['nodes'])} nodes, {len(model['edges'])} edges, "
        f"{len(model['assets'])} high-value assets.",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines += ["No findings.", ""]
    for finding in findings:
        lines += [
            f"### {finding['rule']} — {finding['title']}",
            "",
            f"**Severity:** {finding['severity']}  ",
            f"**MITRE ATT&CK:** {finding['mitre']}",
            "",
            "**Evidence**",
            "",
        ]
        lines += [f"- `{item}`" for item in finding["evidence"]]
        lines += ["", "**Path**", "", "`" + " → ".join(finding["path"]) + "`", ""]
        lines += [f"**Why it matters:** {finding['why']}", ""]
        lines += [f"**Fix:** {finding['fix']}", ""]
    if model["warnings"]:
        lines += ["## Warnings", ""] + [f"- {w}" for w in model["warnings"]] + [""]
    return "\n".join(lines)
