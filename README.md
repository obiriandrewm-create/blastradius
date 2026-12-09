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
BlastRadius 0.11.0 - fixtures/vulnerable
  nodes 7  edges 11  findings 9 of 9
  critical 3  high 4  medium 2  low 0
  SEVERITY  RULE    FINDING                                              PATH
  --------  ------  ---------------------------------------------------  ------------------------------------------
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
| `findings.json` | findings written by the report (subject to the output cap) |
| `findings.all.json` | every finding before the cap; use this as a baseline |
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
- `ignore`: segment-aware globs. `*` and `?` never cross `/`; `**/` matches any
  depth. A finding is dropped when any file on its path matches, and the drop is
  counted as `ignored`.
- `suppress`: `rule` is required; `artifact`, `path` and `fingerprint` narrow
  the match. Empty narrowing values are rejected. A fingerprint copied from
  `report.json` or SARIF works even when a severity override is active. `reason`
  and `owner` are required; expired entries are ignored with a warning;
  `expires` is an inclusive local date. A suppression that matches nothing warns.
- `group` (default `true`): collapses repeated BR-001 agent/datastore pairs into
  one finding per agent, with `count`, `targets` (each with `name` and
  `severity`) and `more_targets`.
- `max_findings` (default `1000`): trims only findings below `--fail-on`.
  Findings at or above the gate are always written, so a report cannot hide the
  critical that failed the job. `summary.findings_total` is the pre-cap count.
- Duplicate keys are rejected. Two policy files (`.yaml` and `.yml`) warn and
  `.yaml` wins.

`--no-group` and `--max-findings N` override the file. Every run records the
policy it used: console line, `report.json` → `policy` (path, sha256, override
and suppression counts), and SARIF `run.properties`. Suppressed and ignored
findings are absent from every output and from the baseline.

Baseline note: identity is rule + severity + subject + path. Grouping alone no
longer looks like a new finding; a severity override does change the
fingerprint. For a capped run, baseline against `out/findings.all.json`.

## Performance and PR mode

- Reachability is computed once per agent and shortest paths come from that BFS
  tree. Measured: 12,000 agent/datastore pairs on 1,341 nodes in ~2.7s; 100,000
  pairs on 1,501 nodes in ~10s with a 4.6 MB grouped output (`--no-group` writes
  every finding, so expect tens of MB).
- `--changed-since origin/main` reports only findings that touch a file changed
  against that git ref. It includes modified and untracked files, recurses into
  initialized submodules, normalizes case on Windows, and excludes deletions. It
  is a report filter, not a diff of findings. In CI, `actions/checkout` defaults
  to a depth-1 PR merge ref where `origin/main` does not exist: fetch the base
  (`fetch-depth: 0`) and pass `github.event.pull_request.base.sha`.
- Input caps: 2 MB per file, 500 YAML documents per manifest, 2,000 manifests
  per scan. Anything skipped or truncated makes the scan **partial**: the gate
  would otherwise pass on input that was never read, so it exits `2` with
  `error: partial scan: <reason>` — the same fail-closed rule as an oversized
  compose file. `--allow-partial` scans what it can instead: the run reports
  normally, and the skipped inputs are recorded in `summary.partial`, in the
  SARIF `toolExecutionNotifications`, and in the HTML/Markdown headers. Deeply
  nested YAML/JSON exits 2 with one line.

## Organization scan

Two sources, same report:

```bash
# repositories already checked out under one directory
blastradius org ../repos --out org-out

# straight from a GitHub org (requires `gh auth login`)
blastradius org --github acme --out org-out
```

GitHub mode uses `gh repo list` (default limit 200, `--limit` raises it), skips
archived repositories and forks unless `--include-archived` / `--include-forks`
is passed, shallow-clones each into a temporary work directory, and removes it
after the reports are written. `--workdir DIR` clones into a directory you own
and keeps it; existing checkouts there are reused, not fetched.
`--keep-repos` keeps the temporary clones. A clone failure is a repository
error: exit `2` unless `--allow-errors`. `--limit` applies before the
archive/fork filters.

Local discovery is filesystem-only: the root itself plus every immediate child
with a `.git` entry. A repository with no compose/MCP/Kubernetes input is
**skipped**, not an error; each repository's own `.blastradius.yaml` still
applies. Outputs: `org.json`, `org.md`, `org.html` (self-contained) and
`org.db` (SQLite snapshot history). Exit codes: `0` below the gate, `1` at/above
it, `2` when any repository failed or was partial — override with
`--allow-errors` to aggregate what did scan.

| Rule | Severity | Meaning |
|---|---|---|
| ORG-001 | critical / high / medium | the same external hostname receives credentials from two or more repositories. Critical: write credentials in 2+; high: write in one; medium: read only. |

Endpoint identities come from credential URLs and DSNs in environment values.
Bare compose service names and `localhost`, `.local`, `.svc.cluster.local` and
loopback addresses are ignored, so repo-local names never look shared.
Kubernetes `Secret` values are not in the manifest, so those endpoints only
appear when the DSN is also an env value.

Each run appends one snapshot: `snapshots`, `repos`, `stores`, `org_findings`
and per-repo `findings` tables. History is plain SQL:

```bash
sqlite3 org-out/org.db \
  "select identity, repos_json, write_repos_json from stores order by identity"
```

There is no implicit clone in local mode and no token handling in GitHub mode:
`gh` owns the credential.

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
`baseline` (default empty), `config` (default empty; otherwise `.blastradius.yaml`
in the scanned tree), `changed-since` (default empty), `python-version` (default
`3.12`). Output: `sarif-file`.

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
`0` below threshold, `1` at or above, `2` bad input or a partial scan.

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
python -m pytest -q     # 275 tests
```

See [ROADMAP.md](ROADMAP.md) for the next milestones.

## License

MIT
