"""JSON, Markdown and SARIF reports."""

import hashlib
import os

from .rules import SEVERITY_RANK

RULE_INFO = {
    "BR-001": ("Agent can reach a data store",
               "An MCP agent has a path to a data store. High when a write-capable tool is on the path.",
               "T1213"),
    "BR-002": ("Write-scoped credential in the config",
               "A credential that can modify or delete data is present in a compose or MCP config.",
               "T1552.001"),
    "BR-003": ("Data store port published on all interfaces",
               "A data store publishes a host port on every interface, so it may be reachable outside the compose network.",
               "T1190"),
    "BR-004": ("Secret in an agent environment",
               "The agent process holds a secret value in its environment, where code and crash dumps can read it.",
               "T1552.001"),
    "BR-005": ("Write-capable tool declared",
               "A tool is declared with write or admin permissions, turning a prompt injection into a data-modifying action.",
               "T1565.001"),
    "BR-006": ("Unauthenticated remote MCP server",
               "A remote MCP server is configured without an auth credential.",
               "T1133"),
}

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _mitre_url(mitre: str) -> str:
    return "https://attack.mitre.org/techniques/" + "/".join(mitre.split(".")) + "/"


def _artifact(model, finding, root) -> str:
    evidence = " ".join(finding.get("evidence") or [])
    files = model.get("files") or {}
    name = files.get("mcp") if ("servers." in evidence or "mcp:" in evidence) else files.get("compose")
    name = name or files.get("compose") or files.get("mcp") or ""
    try:
        return os.path.relpath(name, root).replace("\\", "/")
    except ValueError:
        return name.replace("\\", "/")


def to_sarif(model, findings, root):
    rule_ids = sorted(RULE_INFO)
    rules = []
    rule_index = {}
    for index, rule_id in enumerate(rule_ids):
        rule_index[rule_id] = index
        title, description, mitre = RULE_INFO.get(rule_id, (rule_id, rule_id, ""))
        rules.append({
            "id": rule_id,
            "name": title,
            "shortDescription": {"text": title},
            "fullDescription": {"text": description},
            "help": {"text": description},
            "helpUri": _mitre_url(mitre) if mitre else "https://github.com/obiriandrewm-create/blastradius",
            "properties": {"tags": ["security", "ai-agent", f"mitre:{mitre}"], "mitre": mitre},
        })

    results = []
    for finding in findings:
        fingerprint = hashlib.sha256(
            (finding["rule"] + "|" + "|".join(finding.get("evidence") or [])).encode()
        ).hexdigest()[:16]
        results.append({
            "ruleId": finding["rule"],
            "ruleIndex": rule_index[finding["rule"]],
            "level": LEVELS.get(finding["severity"], "warning"),
            "message": {"text": f"{finding['title']} — {finding['why']} Fix: {finding['fix']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact(model, finding, root)},
                    "region": {"startLine": 1},
                }
            }],
            "partialFingerprints": {"blastradius/v1": fingerprint},
            "properties": {
                "severity": finding["severity"],
                "mitre": finding["mitre"],
                "path": finding["path"],
                "evidence": finding["evidence"],
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "BlastRadius",
                "informationUri": "https://github.com/obiriandrewm-create/blastradius",
                "semanticVersion": _version(),
                "rules": rules,
            }},
            "invocations": [{"executionSuccessful": True}],
            "results": results,
        }],
    }


def _version() -> str:
    from . import __version__
    return __version__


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
