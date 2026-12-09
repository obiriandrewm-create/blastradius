"""JSON, Markdown and SARIF reports."""

import functools
import hashlib
import json
import os
from pathlib import Path

from .rules import SEVERITY_RANK

RULE_INFO = {
    "BR-001": ("Agent can reach a data store",
               "An MCP agent has a path to a data store. High when a write-capable tool is on the path.",
               "T1213"),
    "BR-002": ("Write-scoped credential in the config",
               "A credential that can modify or delete data is present in a compose or MCP config.",
               "T1552.001"),
    "BR-003": ("Data store exposed outside its network",
               "A data store publishes a host port on every interface or is fronted by a NodePort/LoadBalancer Service.",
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
    "BR-007": ("Host networking on an agent path",
               "A service reachable by the agent uses host networking, removing the compose network boundary.",
               "T1021"),
    "BR-008": ("Privileged container on an agent path",
               "A privileged container is reachable by the agent and can escape to the host.",
               "T1611"),
}

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _mitre_url(mitre: str) -> str:
    return "https://attack.mitre.org/techniques/" + "/".join(mitre.split(".")) + "/"


def finding_fingerprint(finding) -> str:
    """Stable identity for a finding across runs.

    Uses rule + severity + stable subject + path. Title is presentation, not
    identity: a group renamed after suppressing one of its pairs keeps the same
    fingerprint. Evidence is excluded so an unrelated env key does not make an
    unchanged finding look new; a severity change does, deliberately.
    """
    data = "|".join([
        str(finding.get("rule", "")),
        str(finding.get("severity", "")),
        str(finding.get("subject", "")),
        "->".join(finding.get("path") or []),
    ])
    return hashlib.sha256(data.encode()).hexdigest()[:16]


def load_baseline(path):
    """Read a findings list or a report JSON and return its fingerprints."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("findings")
    if not isinstance(data, list):
        raise ValueError("baseline must be a findings list or a report containing 'findings'")
    return {finding_fingerprint(finding) for finding in data if isinstance(finding, dict)}


def to_table(findings) -> str:
    """Plain terminal table. No dependency."""
    if not findings:
        return "No findings."
    rows = [("SEVERITY", "RULE", "FINDING", "PATH")]
    for finding in findings:
        rows.append((finding["severity"], finding["rule"], finding["title"],
                     " -> ".join(finding["path"])))
    widths = [min(max(len(row[i]) for row in rows), limit)
              for i, limit in enumerate((9, 7, 64, 64))]
    lines = []
    for row in rows:
        lines.append("  ".join(str(value)[:widths[i]].ljust(widths[i])
                               for i, value in enumerate(row)))
    lines.insert(1, "  ".join("-" * width for width in widths))
    return "\n".join(lines)


@functools.lru_cache(maxsize=128)
def _relative_artifact(name: str, root: str) -> str:
    """Repo-relative artifact for a file, computed once per (file, root) (R5-16).

    ``os.path.relpath`` is a surprising share of a large report's cost on
    Windows (it normalizes case through the OS), and the fallback artifact has
    only these two inputs, so every finding used to pay for it again.
    """
    try:
        return os.path.relpath(name, root).replace("\\", "/")
    except ValueError:
        return name.replace("\\", "/")


def _artifact(model, finding, root, nodes=None) -> str:
    path = finding.get("path") or []
    if path:
        node = (nodes or {}).get(path[0])
        if node is None and not nodes:
            node = next((n for n in model["nodes"] if n["id"] == path[0]), None)
        meta = (node or {}).get("meta") or {}
        if meta.get("artifact"):
            return str(meta["artifact"]).replace("\\", "/")
        source = meta.get("source") or {}
        if source.get("path") or source.get("file"):
            return str(source.get("path") or source["file"]).replace("\\", "/")
    evidence = " ".join(finding.get("evidence") or [])
    files = model.get("files") or {}
    name = files.get("mcp") if ("servers." in evidence or "mcp:" in evidence) else files.get("compose")
    name = name or files.get("compose") or files.get("mcp") or files.get("k8s") or ""
    return _relative_artifact(str(name), str(root))


def artifact_for(model, finding, root, nodes=None) -> str:
    """Repo-relative artifact for a finding, for ignores and SARIF URIs."""
    return _artifact(model, finding, root, nodes)


def to_sarif(model, findings, root, meta=None):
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
        fingerprint = finding_fingerprint(finding)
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

    invocation = {"executionSuccessful": True}
    notifications = []
    if meta and meta.get("truncated"):
        notifications.append({
            "level": "warning",
            "message": {"text": f"{meta['truncated']} findings omitted by the output cap; "
                                f"see findings.all.json for the full list."},
        })
    for reason in (meta or {}).get("partial") or []:
        notifications.append({
            "level": "warning",
            "message": {"text": f"partial scan: {reason}; findings may be incomplete."},
        })
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    run = {
        "tool": {"driver": {
            "name": "BlastRadius",
            "informationUri": "https://github.com/obiriandrewm-create/blastradius",
            "semanticVersion": _version(),
            "rules": rules,
        }},
        "invocations": [invocation],
        "results": results,
    }
    if meta:
        run["properties"] = dict(meta)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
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


def to_json(model, findings, root, meta=None):
    summary = _counts(findings)
    policy = None
    changed = None
    if meta:
        policy = meta.get("policy")
        changed = meta.get("changed")
        summary.update({key: value for key, value in meta.items()
                        if key not in ("policy", "changed")})
    return {
        "version": 1,
        "input": str(root),
        "summary": summary,
        "policy": policy,
        "changed": changed,
        "findings": findings,
        "graph": {
            "nodes": model["nodes"],
            "edges": model["edges"],
            "assets": model["assets"],
        },
        "warnings": model["warnings"],
    }


def to_html(model, findings, root, meta=None) -> str:
    """Self-contained HTML report with an inline SVG graph. No JS, no network."""
    import html
    from datetime import datetime, timezone

    colors = {"agent": "#f5b301", "service": "#58a6ff",
              "datastore": "#ff6b6b", "secret": "#c084fc"}
    columns = {"agent": 0, "service": 1, "datastore": 2, "secret": 3}
    xs = {0: 110, 1: 350, 2: 590, 3: 830}
    buckets = {"agent": [], "service": [], "datastore": [], "secret": []}
    for node in model["nodes"]:
        buckets.setdefault(node["type"], []).append(node)

    positions = {}
    for node_type, nodes in buckets.items():
        for index, node in enumerate(nodes):
            positions[node["id"]] = (xs[columns.get(node_type, 1)], 80 + index * 74)

    height = max([80 + len(nodes) * 74 for nodes in buckets.values()] + [220])

    parts = []
    for edge in model["edges"]:
        if edge["from"] not in positions or edge["to"] not in positions:
            continue
        x1, y1 = positions[edge["from"]]
        x2, y2 = positions[edge["to"]]
        color = {"network": "#58a6ff", "credential": "#f5b301",
                 "tool_call": "#ff9f4d", "depends_on": "#64748b"}.get(edge["type"], "#64748b")
        parts.append(
            f'<line x1="{x1 + 92}" y1="{y1}" x2="{x2 - 92}" y2="{y2}" '
            f'stroke="{color}" stroke-width="1.6" opacity="0.75" marker-end="url(#arrow)"/>'
        )

    for node_id, (x, y) in positions.items():
        node = next(n for n in model["nodes"] if n["id"] == node_id)
        label = str(node["label"])
        label = html.escape(label[:21] + ("..." if len(label) > 21 else ""))
        fill = colors.get(node["type"], "#94a3b8")
        parts.append(
            f'<g><rect x="{x - 92}" y="{y - 18}" width="184" height="36" rx="7" '
            f'fill="#111827" stroke="{fill}" stroke-width="1.4"/>'
            f'<text x="{x}" y="{y + 4}" text-anchor="middle" fill="#e6edf7" '
            f'font-family="Inter,system-ui,sans-serif" font-size="12">{label}</text>'
            f'<text x="{x}" y="{y + 32}" text-anchor="middle" fill="#64748b" '
            f'font-family="ui-monospace,Consolas,monospace" font-size="9">'
            f'{html.escape(node["type"])}</text></g>'
        )

    cards = []
    for finding in findings:
        evidence = "".join(f"<li><code>{html.escape(item)}</code></li>"
                           for item in finding["evidence"])
        path = html.escape(" -> ".join(finding["path"]))
        cards.append(f"""
        <article class="finding {finding['severity']}">
          <div class="finding-head">
            <span class="sev {finding['severity']}">{finding['severity']}</span>
            <span class="rule">{finding['rule']}</span>
            <span class="mitre">{html.escape(finding['mitre'])}</span>
          </div>
          <h3>{html.escape(finding['title'])}</h3>
          <p class="path"><code>{path}</code></p>
          <ul class="evidence">{evidence}</ul>
          <p><strong>Why:</strong> {html.escape(finding['why'])}</p>
          <p><strong>Fix:</strong> {html.escape(finding['fix'])}</p>
        </article>""")

    counts = _counts(findings)
    try:
        display_root = os.path.relpath(str(root))
    except ValueError:
        display_root = Path(root).name
    if display_root.startswith(".."):
        display_root = Path(root).name
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    note = ""
    if meta:
        note = (f'\n  <p class="muted">Showing {meta.get("shown", 0)} of '
                f'{meta.get("findings_total", 0)} · Suppressed {meta.get("suppressed", 0)}'
                f' · Ignored {meta.get("ignored", 0)}'
                f' · Omitted by cap {meta.get("truncated", 0)}</p>')
        if meta.get("partial"):
            note += ('\n  <p class="muted">Partial scan: '
                     + html.escape("; ".join(meta["partial"]))
                     + ' · coverage is incomplete</p>')
    empty = '<p class="muted">No findings.</p>' if not cards else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BlastRadius report</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin: 0; background: #0a0e14; color: #e6edf7;
         font-family: Inter, system-ui, sans-serif; line-height: 1.5; }}
  main {{ max-width: 1100px; margin: 0 auto; padding: 32px 24px 64px; }}
  header h1 {{ margin: 0 0 4px; font-size: 26px; letter-spacing: -.02em; }}
  .muted {{ color: #94a3b8; }}
  .stats {{ display: flex; gap: 10px; margin: 18px 0 24px; flex-wrap: wrap; }}
  .stat {{ border: 1px solid #1e293b; border-radius: 8px; padding: 8px 14px;
           background: #101722; font-size: 13px; }}
  .stat b {{ font-size: 16px; margin-left: 6px; }}
  .graph {{ background: #0d141f; border: 1px solid #1e293b; border-radius: 10px;
            overflow-x: auto; margin-bottom: 28px; }}
  svg {{ display: block; min-width: 950px; }}
  .finding {{ background: #101722; border: 1px solid #1e293b; border-left: 4px solid #64748b;
              border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }}
  .finding.critical {{ border-left-color: #ff4d4d; }}
  .finding.high {{ border-left-color: #ff9f0a; }}
  .finding.medium {{ border-left-color: #ffd60a; }}
  .finding.low {{ border-left-color: #58a6ff; }}
  .finding h3 {{ margin: 6px 0; font-size: 15px; }}
  .finding-head {{ display: flex; gap: 10px; align-items: center; font-size: 11px;
                   text-transform: uppercase; letter-spacing: .06em; }}
  .sev {{ padding: 2px 8px; border-radius: 999px; border: 1px solid currentColor; }}
  .sev.critical {{ color: #ff4d4d; }} .sev.high {{ color: #ff9f0a; }}
  .sev.medium {{ color: #ffd60a; }} .sev.low {{ color: #58a6ff; }}
  .rule {{ color: #94a3b8; }} .mitre {{ color: #94a3b8; margin-left: auto; }}
  code {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #cbd5e1; }}
  .path code {{ color: #94a3b8; }}
  .evidence {{ margin: 6px 0; padding-left: 18px; }}
  .finding p {{ margin: 6px 0; font-size: 13.5px; }}
  @media print {{
    body {{ background: #fff; color: #111; }}
    .graph {{ overflow: visible; }}
    svg {{ min-width: 0; width: 100%; height: auto; }}
    .finding, .graph, .stat {{ background: #fff; border-color: #ccc; }}
    .finding h3, .finding p, code {{ color: #111; }}
  }}
</style></head>
<body><main>
<header>
  <h1>BlastRadius report</h1>
  <p class="muted">Input: <code>{html.escape(display_root)}</code> · Generated {generated}</p>{note}
</header>
<section class="stats">
  <div class="stat">Total<b>{counts['total']}</b></div>
  <div class="stat">Critical<b>{counts['critical']}</b></div>
  <div class="stat">High<b>{counts['high']}</b></div>
  <div class="stat">Medium<b>{counts['medium']}</b></div>
  <div class="stat">Nodes<b>{len(model['nodes'])}</b></div>
  <div class="stat">Edges<b>{len(model['edges'])}</b></div>
</section>
<section class="graph" aria-label="Blast radius graph">
<svg viewBox="0 0 940 {height}" height="{height}" xmlns="http://www.w3.org/2000/svg">
  <defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6"
    markerHeight="6" orient="auto-start-reverse">
    <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b"/></marker></defs>
  {''.join(parts)}
</svg>
</section>
<section>
  <h2>Findings</h2>
  {empty}{''.join(cards)}
</section>
</main></body></html>"""


def to_markdown(model, findings, root, meta=None):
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
    ]
    if meta:
        lines += [f"Showing {meta.get('shown', 0)} of {meta.get('findings_total', 0)}. "
                  f"Suppressed by policy: {meta.get('suppressed', 0)}. "
                  f"Ignored by path: {meta.get('ignored', 0)}. "
                  f"Omitted by output cap: {meta.get('truncated', 0)}.", ""]
        if meta.get("partial"):
            lines += [f"**Partial scan:** {'; '.join(meta['partial'])}. "
                      "Coverage is incomplete.", ""]
    lines += [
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
