# BlastRadius

Map what your AI agents can actually touch — before an attacker does.

```
python -m blastradius scan fixtures/vulnerable
```

BlastRadius reads a `docker-compose.yml`, an MCP config, or Kubernetes
manifests, builds the graph of agents, tools, services and credentials, and
reports every path from a low-trust agent to a high-value asset. Every finding
has evidence, a MITRE ATT&CK ID, and a concrete fix.

## Why

An agent holds credentials, calls tools, and reaches internal services. A single
prompt injection in a low-trust agent can pivot to production data. Existing
scanners check code and containers; they do not answer: **what can this agent
reach, and what is the shortest path to the crown jewels?**

## Quickstart

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows
# source .venv/bin/activate   # Linux/macOS
pip install -e ".[dev]"

python -m blastradius scan fixtures/vulnerable
python -m blastradius scan fixtures/safe          # exit 0

# fail only on findings that are new since the last run
python -m blastradius scan . --baseline out/findings.json --fail-on high

# single-file HTML report
python -m blastradius scan . --format html --out out
```

Sample output:

```
BlastRadius 0.8.0 - fixtures/vulnerable
  nodes 7  edges 11  findings 9
  critical 3  high 4  medium 2  low 0
  SEVERITY  RULE    FINDING                                              PATH
  --------  ------  ---------------------------------------------------  -----------------------------------------
  critical  BR-002  Write credential DB_URL held by support-bot          agent:support-bot -> secret:DB_URL
  critical  BR-005  Tool cache_set has write permission                  agent:support-bot -> datastore:cache
  critical  BR-005  Tool update_ticket has write permission              agent:support-bot -> datastore:postgres
  high      BR-001  support-bot can reach 2 data stores                  agent:support-bot -> datastore:cache
  high      BR-002  Write credential DB_URL held by support-agent        service:support-agent -> secret:DB_URL
  high      BR-003  cache publishes a port on all interfaces             datastore:cache
  high      BR-003  postgres publishes a port on all interfaces          datastore:postgres
  medium    BR-004  support-bot holds DB_URL in its environment          agent:support-bot -> secret:DB_URL
  medium    BR-004  support-bot holds OPENAI_API_KEY in its environment  agent:support-bot -> secret:OPENAI_API_KEY
```

Outputs land in `out/`:

| File | Contents |
|---|---|
| `results.sarif` | SARIF 2.1.0 for GitHub code scanning / any SARIF viewer |
| `report.html` | self-contained HTML report with the graph and every finding |
| `findings.json` | every finding with evidence, path, MITRE ID, fix |
| `graph.json` | nodes and edges |
| `report.md` | human-readable report |
| `report.json` | report metadata + summary |

## Policy and scale controls

Drop a `.blastradius.yaml` in the scan root, or pass `--config`:

```yaml
severity:
  BR-003: medium          # re-grade a rule before gating
ignore:
  - "legacy/**"           # drop findings from these manifests
suppress:
  - rule: BR-004
    artifact: "mcp.json"
    path: "agent:dev-bot"
    reason: "dev-only token, no data access"
    owner: "@alice"
    expires: 2027-01-31
max_findings: 500
group: true
group_detail: 10
```

- `severity`: overrides a rule's grade; the exit code uses the new grade.
- `ignore`: drops findings whose repo-relative artifact matches the glob.
- `suppress`: `rule` is required; `artifact`, `path` and `fingerprint` narrow
  the match. `reason` and `owner` are required. Expired entries are ignored with
  a warning, so a temporary exception cannot become permanent silently.
- `group` (default `true`): collapses repeated BR-001 agent/datastore pairs into
  one finding per agent, with `count`, `targets` and `more_targets`.
- `max_findings` (default `1000`): caps what reports contain. Gating still sees
  the full list, so a critical finding cannot be hidden by the cap.

`--no-group` and `--max-findings N` override the file. Suppressed findings are
absent from every output and from the baseline.

Baseline note: grouping changes BR-001 fingerprints. Regenerate
`out/findings.json` once after upgrading from 0.7.x.

## Rules

| Rule | Detects | Severity |
|---|---|---|
| BR-001 | An agent can reach a data store (high when a write tool targets it) | high / medium |
| BR-002 | A write-scoped credential exists in the config | critical (agent) / high (service) |
| BR-003 | A data store is exposed outside its network (all-interface port or NodePort/LoadBalancer Service) | high |
| BR-004 | An agent holds a secret in its own environment | medium |
| BR-005 | A tool is declared with write/admin permission | critical |
| BR-006 | A remote MCP server has no auth credential configured | high |
| BR-007 | A service on the agent's path uses host networking | high |
| BR-008 | A privileged container sits on the agent's path | high |

## Use as a GitHub Action

```yaml
permissions:
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: obiriandrewm-create/blastradius@v0.8.0
    with:
      path: .
      fail-on: high
  - if: always()
    uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: out/results.sarif
```

Inputs: `path` (default `.`), `out` (default `out`), `fail-on` (default `high`),
`baseline` (default empty), `python-version` (default `3.12`). Output: `sarif-file`.

## In CI

```yaml
permissions:
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-python@v5
    with: { python-version: "3.12" }
  - run: pip install -e .
  - run: python -m blastradius scan . --format sarif --out out --fail-on high
  - if: always()
    uses: github/codeql-action/upload-sarif@v4
    with: { sarif_file: out/results.sarif }
```

Findings appear in the repository's **Security → Code scanning** tab. Exit codes:
`0` below threshold, `1` at or above, `2` bad input.

## Scope

**In:** Docker Compose v3 services, MCP client config (`mcpServers`), Kubernetes
manifests (Deployments, StatefulSets, DaemonSets, Pods, Services, Secrets), env-var
secrets, published ports, declared tool permissions, `depends_on`.

Mark a Kubernetes workload as an agent with the annotation
`blastradius.io/agent: "true"`.

**Out:** cloud API scanning (AWS/GCP/Azure), runtime probing, CVE scanning,
LLM-generated findings. Static analysis only; deterministic output; no network calls.

## Development

```bash
python -m pytest -q     # 141 tests
```

See [ROADMAP.md](ROADMAP.md) for the next milestones.

## License

MIT
