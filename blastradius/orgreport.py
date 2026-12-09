"""Rendering for organization scans: JSON, Markdown, self-contained HTML."""

from __future__ import annotations

import html
import json

STATUS_LABEL = {
    "scanned": "scanned",
    "partial": "partial",
    "skipped": "skipped (no input)",
    "error": "error",
}


def to_org_json(report) -> str:
    return json.dumps(report, indent=2)


def to_org_markdown(report) -> str:
    summary = report["summary"]
    counts = summary["counts"]
    lines = [
        "# BlastRadius organization scan",
        "",
        f"Root: `{report['root']}`",
        "",
        f"- Repositories: {summary['repos']} "
        f"({summary['scanned']} scanned, {summary['partial_repos']} partial, "
        f"{summary['skipped']} skipped, {summary['errors']} errors)",
        f"- Findings: {summary['shown']} shown of {summary['findings_total']} "
        f"(critical {counts['critical']}, high {counts['high']}, "
        f"medium {counts['medium']}, low {counts['low']})",
        f"- External credential endpoints: {summary['stores']} "
        f"({summary['shared_stores']} shared across repositories)",
        f"- Cross-repo findings: {summary.get('org_findings', 0)} "
        f"(critical {summary.get('org_counts', {}).get('critical', 0)}, "
        f"high {summary.get('org_counts', {}).get('high', 0)}, "
        f"medium {summary.get('org_counts', {}).get('medium', 0)})",
        f"- Gate: {summary['gate']} · exit {summary['exit_code']}",
        "",
        "## Repositories",
        "",
        "| Repository | Status | Findings | Critical | High | Medium | Low | Gate |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for repo in report["repos"]:
        row_counts = repo["counts"]
        lines.append(
            f"| {repo['name']} | {STATUS_LABEL.get(repo['status'], repo['status'])} | "
            f"{repo['findings_total']} | {row_counts['critical']} | "
            f"{row_counts['high']} | {row_counts['medium']} | {row_counts['low']} | "
            f"{repo['exit_code']} |")
    lines += ["", "## External credential endpoints", ""]
    if report["stores"]:
        lines += ["| Endpoint | Repos | Write repos | Severity |",
                  "|---|---|---|---|"]
        for store in report["stores"]:
            lines.append(f"| `{store['identity']}` | {', '.join(store['repos'])} | "
                         f"{', '.join(store['write_repos']) or '—'} | {store['severity']} |")
    else:
        lines.append("No external credential endpoints were found.")
    lines += ["", "## Cross-repo findings", ""]
    if report["findings"]:
        for finding in report["findings"]:
            lines += [
                f"### {finding['rule']} · {finding['severity']} · {finding['title']}",
                "",
                f"- Repositories: {', '.join(finding['repos'])}",
                f"- Write credentials: {', '.join(finding['write_repos']) or 'none'}",
                f"- Holders: {', '.join(finding['holders'][:12])}"
                + (" …" if len(finding["holders"]) > 12 else ""),
                f"- MITRE ATT&CK: {finding['mitre']}",
                "",
                finding["recommendation"],
                "",
            ]
    else:
        lines += ["No external endpoint is shared by two or more repositories.", ""]
    if report["errors"]:
        lines += ["## Repository errors", ""]
        for error in report["errors"]:
            lines.append(f"- `{error['repo']}`: {error['error']}")
        lines.append("")
    if report["partial"]:
        lines += ["## Partial repositories", ""]
        for item in report["partial"]:
            lines.append(f"- `{item['repo']}`: {'; '.join(item['reasons'])}")
        lines.append("")
    return "\n".join(lines)


def to_org_html(report) -> str:
    summary = report["summary"]
    counts = summary["counts"]
    repo_rows = []
    for repo in report["repos"]:
        status = STATUS_LABEL.get(repo["status"], repo["status"])
        cls = "bad" if repo["status"] in ("error", "partial") else (
            "warn" if repo["status"] == "skipped" else "ok")
        repo_rows.append(
            f"<tr><td>{html.escape(repo['name'])}</td>"
            f"<td class=\"{cls}\">{html.escape(status)}</td>"
            f"<td class=\"num\">{repo['findings_total']}</td>"
            f"<td class=\"num\">{repo['counts']['critical']}</td>"
            f"<td class=\"num\">{repo['counts']['high']}</td>"
            f"<td class=\"num\">{repo['counts']['medium']}</td>"
            f"<td class=\"num\">{repo['counts']['low']}</td>"
            f"<td class=\"num\">{repo['exit_code']}</td></tr>")
    store_rows = []
    for store in report["stores"]:
        store_rows.append(
            f"<tr><td><code>{html.escape(store['identity'])}</code></td>"
            f"<td>{html.escape(', '.join(store['repos']))}</td>"
            f"<td>{html.escape(', '.join(store['write_repos']) or '—')}</td>"
            f"<td class=\"sev-{store['severity']}\">{store['severity']}</td></tr>")
    cards = []
    for finding in report["findings"]:
        cards.append(f"""
    <article class="card sev-{finding['severity']}">
      <div class="card-head"><span class="rule">{finding['rule']}</span>
        <span class="badge">{finding['severity']}</span></div>
      <h3>{html.escape(finding['title'])}</h3>
      <p class="muted">Repos: {html.escape(', '.join(finding['repos']))}<br>
      Write credentials: {html.escape(', '.join(finding['write_repos']) or 'none')}<br>
      MITRE: {finding['mitre']}</p>
      <p>{html.escape(finding['recommendation'])}</p>
    </article>""")
    issues = []
    for error in report["errors"]:
        issues.append(f"<li><code>{html.escape(error['repo'])}</code>: "
                      f"{html.escape(error['error'])}</li>")
    for item in report["partial"]:
        issues.append(f"<li><code>{html.escape(item['repo'])}</code>: "
                      f"{html.escape('; '.join(item['reasons']))}</li>")
    issue_block = ("<h2>Coverage issues</h2><ul class=\"issues\">"
                   + "".join(issues) + "</ul>") if issues else ""
    empty_cards = ('<p class="muted">No external endpoint is shared by two or more '
                   'repositories.</p>' if not cards else "")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BlastRadius — organization scan</title>
<style>
:root {{ color-scheme: dark; --bg:#0d1117; --panel:#161b22; --line:#30363d;
  --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --crit:#f85149;
  --high:#db6d28; --med:#d29922; --low:#3fb950; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; padding:32px; background:var(--bg); color:var(--text);
  font:15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }}
h1 {{ margin:0 0 4px; font-size:26px; }}
h2 {{ margin:32px 0 10px; font-size:18px; }}
h3 {{ margin:6px 0 8px; font-size:16px; }}
code {{ background:#21262d; padding:1px 5px; border-radius:4px; font-size:13px; }}
.muted {{ color:var(--muted); }}
.grid {{ display:flex; flex-wrap:wrap; gap:12px; margin:20px 0 4px; }}
.stat {{ background:var(--panel); border:1px solid var(--line); border-radius:10px;
  padding:12px 16px; min-width:150px; }}
.stat b {{ display:block; font-size:24px; }}
table {{ width:100%; border-collapse:collapse; background:var(--panel);
  border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--line); }}
th {{ color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase;
  letter-spacing:.04em; }}
tr:last-child td {{ border-bottom:none; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.ok {{ color:var(--low); }} .warn {{ color:var(--med); }} .bad {{ color:var(--crit); }}
.card {{ background:var(--panel); border:1px solid var(--line); border-left:4px solid var(--line);
  border-radius:10px; padding:14px 16px; margin:12px 0; }}
.card.sev-critical {{ border-left-color:var(--crit); }}
.card.sev-high {{ border-left-color:var(--high); }}
.card.sev-medium {{ border-left-color:var(--med); }}
.card-head {{ display:flex; gap:10px; align-items:center; }}
.rule {{ color:var(--accent); font-weight:700; font-size:12px; }}
.badge {{ background:#21262d; border-radius:999px; padding:2px 9px; font-size:12px;
  text-transform:uppercase; }}
.sev-critical {{ color:var(--crit); }} .sev-high {{ color:var(--high); }}
.sev-medium {{ color:var(--med); }} .sev-info {{ color:var(--muted); }}
.issues li {{ margin:6px 0; }}
footer {{ margin-top:28px; color:var(--muted); font-size:12px; }}
</style></head>
<body>
<h1>BlastRadius — organization scan</h1>
<p class="muted">{html.escape(report['root'])} · gate {summary['gate']} · exit {summary['exit_code']}</p>
<div class="grid">
  <div class="stat"><span class="muted">Repositories</span><b>{summary['repos']}</b></div>
  <div class="stat"><span class="muted">Findings</span><b>{summary['findings_total']}</b></div>
  <div class="stat"><span class="muted">Critical / high</span><b>{counts['critical']} / {counts['high']}</b></div>
  <div class="stat"><span class="muted">Shared endpoints</span><b>{summary['shared_stores']}</b></div>
  <div class="stat"><span class="muted">Cross-repo findings</span><b>{summary.get('org_findings', 0)}</b></div>
</div>
<h2>Repositories</h2>
<table><thead><tr><th>Repository</th><th>Status</th><th>Findings</th>
<th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Gate</th></tr></thead>
<tbody>{''.join(repo_rows)}</tbody></table>
<h2>External credential endpoints</h2>
<table><thead><tr><th>Endpoint</th><th>Repos</th><th>Write repos</th><th>Severity</th></tr></thead>
<tbody>{''.join(store_rows) or '<tr><td colspan="4" class="muted">None found.</td></tr>'}</tbody></table>
<h2>Cross-repo findings</h2>
{''.join(cards)}
{empty_cards}
{issue_block}
<footer>BlastRadius {html.escape(report['tool']['version'])} · static analysis of
compose, MCP and Kubernetes configuration. Files only; no runtime traffic.</footer>
</body></html>
"""
