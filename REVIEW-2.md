# Review #2: BlastRadius 0.1.1 — fix verification + attack on the detection logic

**Verdict: request changes.** No blocker remains: every one of the 12 findings from
REVIEW.md now has a passing reproducer, and the two fixes that carry the security
contract (registry-aware datastore classification, per-holder credential scope) hold
under adversarial probing. But the detection layer still reports **clean** on several
write paths it exists to find (tool targets by `container_name`, URL-less/JDBC admin
credentials, JSON credential blocks, MSSQL and friends), and it now **false-positives**
on properly authenticated remote MCP servers — which makes the default CI gate fail on
a correct config. Six majors, two minors, no blocker.

- Reviewer: zeus, branch `review/zeus-2` (base `main` @ `3eeaf48`, 0.1.1)
- Method: read `parse.py`, `rules.py`, `graph.py`, `report.py`, `__main__.py`; ran the
  shipped suite and both fixtures; re-ran every REVIEW.md reproducer; then 4 probe
  scripts over ~70 hand-built configs and a new adversarial file (`tests/test_review2.py`).
- Interpreter: `.venv/Scripts/python.exe` (Python 3.12, PyYAML, pytest 9.x), Windows 11.
- Author's tests were not modified. `tests/test_review.py` is now plain (31 passed).

## Baseline

| Command | Result |
|---|---|
| `.venv/Scripts/python.exe -m pytest -q` | `59 passed, 12 xfailed` (44 shipped + 15 new plain, 12 strict xfail) |
| `.venv/Scripts/python.exe -m pytest tests/test_review2.py -q --runxfail` | `12 failed, 15 passed` — every xfail is a real failure |
| `.venv/Scripts/python.exe -m pytest tests/test_review.py -q` | `31 passed` — all REVIEW.md reproducers are fixed |
| `.venv/Scripts/python.exe -m blastradius scan fixtures/vulnerable` | exit 1 (10 findings: 4 critical, 4 high, 2 medium) |
| `.venv/Scripts/python.exe -m blastradius scan fixtures/safe` | exit 0 (2 medium) |

## Fix verification (BUG-1..BUG-10, N-1, N-2)

Every row was re-run, not read. "Verified" means the fix works and the probe found no new
false positive on that surface; "partial" means the reproducer passes but the same defect
survives in an adjacent shape (filed as a new finding).

| ID | Status | Evidence |
|---|---|---|
| BUG-1 | **verified** | `-k "registry_prefixed or lookalike"` → 5 passed. 23-image probe: `postgres:16-alpine`, `postgres@sha256:…`, `POSTGRES:16`, `bitnami/postgresql`, `registry:5000/postgres` are datastores; `postgres_exporter`, `dpage/pgadmin4`, `redisinsight`, `redis-commander`, `mongo-express`, `postgrest` are not. No false positive on published tool UIs. |
| BUG-2 | **verified** | `-k credential_scope_is_per_holder` → 1 passed. Control: service holds the write URL, agent the read URL → exactly one BR-002 (service holder); agent's BR-001 stays `medium`. Secret-node meta keeps `max()` for valuation only. |
| BUG-3 | **verified for spoofing, new FP** | `-k "auth_heuristic or remote_mcp_with_authorization"` → 5 passed; `MONKEY`, `TURKEY`, `NO_AUTH_NEEDED`, empty `AUTHORIZATION` still flagged. But real auth in `args`/`headers`/prefixed env names is now a false positive (BUG-13). |
| BUG-4 | **verified** | `-k "ipv6_loopback or longform"` → 2 passed. 10-form matrix: `127.0.0.1:…/tcp` skip, `0.0.0.0:…/udp` flag, `[::]` flag, `[::1]` skip, `published: "5432"` string flag, `{target: 5433}` skip. |
| BUG-5 | **partial — refuted as complete** | `-k bad_compose` → 4 passed, and malformed `mcp.json` exits 2. But `ports: 5432` and `environment: 42` raise `TypeError` and exit **1** with a traceback; `depends_on: db` is silently turned into `['d','b']` and ignored. New finding BUG-15. |
| BUG-6 | **partial** | `-k container_name_alias` → 1 passed: a URL to `container_name: db` now reaches the datastore. Tool `targets` still resolve only against service keys (BUG-11). |
| BUG-7 | **verified for its repro** | `-k br001_escalation_needs` → 1 passed: an unrelated `ADMIN_TOKEN` stays `medium`. But `PGUSER=admin`+`PGPASSWORD` and `jdbc:…?user=admin&password=…` still stay `medium` (BUG-12). |
| BUG-8 | **verified for its repro** | `-k br001_evidence_names` → 1 passed: no evidence points at a non-existent env block. Two relevance defects remain (BUG-16). |
| BUG-9 | **verified** | `-k zero_service_warning` → 1 passed: `warning:` lines on stdout. |
| BUG-10 | **verified (detection only)** | `-k jdbc_or_dsn` → 2 passed: JDBC and space-separated DSNs create secret nodes. Scope and host are not parsed out of them (BUG-12). |
| N-1 | **verified** | `agent_paths` has no definition or caller in `blastradius/` or `tests/`. |
| N-2 | **verified** | README test count matches the suite. |

## New findings

Severity: **major** = wrong verdict on a realistic config (a security gate that reports
clean, or fails a correct config), **minor** = wrong detail, **nit** = hygiene. Every row
has a reproducer in `tests/test_review2.py`; `--runxfail` turns each xfail into a real
failure with expected vs actual.

| ID | Sev | Area | Location | Expected | Actual |
|---|---|---|---|---|---|
| BUG-11 | major | tool target resolution | `parse.py:259-262`, `rules.py:15-24,49` | a write tool targeting `container_name: db` produces a tool_call edge and BR-001 `high` | no edge at all; BR-001 absent; only BR-005 fires |
| BUG-12 | major | URL-less / JDBC credential scope | `parse.py:98-103,120-130,233-246` | `PGHOST`+`PGUSER=admin`+`PGPASSWORD`, or `jdbc:…?user=admin&password=…`, escalate BR-001 and scope the credential `write` | credential `read`, no host, BR-001 `medium` |
| BUG-13 | major | BR-006 auth detection | `rules.py:8,152-171`, `parse.py:88-94` | auth in `args` (`--header Authorization: …`), in `headers`, in the URL query, or in a prefixed env name (`MCP_API_KEY`, `GITHUB_PERSONAL_ACCESS_TOKEN`) suppresses BR-006 | BR-006 `high`, exit 1 on an authenticated config |
| BUG-14 | major | JSON credential blocks | `parse.py:20,106-117` | `PG_CONFIG='{"user":"admin","password":"…"}'` is a secret → BR-004/BR-002 fire | no secret node, no finding |
| BUG-15 | major | BUG-5 incomplete: field shapes | `parse.py:61-73`, `parse.py:31-42` | bad field shapes exit 2 with one line, like bad container shapes | `ports: 5432` / `environment: 42` → `TypeError` traceback, exit 1; `depends_on: "db"` silently ignored |
| BUG-17 | major | datastore repo set incomplete | `parse.py:12-16` | `mcr.microsoft.com/mssql/server:2022`, timescaledb, influxdb, cockroachdb, memcached, etcd, couchdb are datastores | classified `service`; a published MSSQL port scans clean |
| BUG-16 | minor | BR-001 evidence relevance | `rules.py:55-62`, `parse.py:194-198` | evidence names the edge/tool that produced the severity, and real config keys on the path | cites the **read** tool when `wipe` escalated it; cites unrelated `DB_URL`/`OPENAI_API_KEY` on the cache finding; falls back to `agent: agent:bot` (a node id, not a config key) |
| BUG-18 | minor | `SECRET_NAME` | `parse.py:17` | `PWD=hunter2` is secret-shaped | not a secret; no BR-004 |

### BUG-11 — tool targets only resolve against service keys

`if target in service_ids` (`parse.py:260`) is the only resolution for `tools[].targets`.
A compose service keyed `database` with `container_name: db` is addressable as `db` by
every client, but a tool declaring `targets: ["db"]` produces no edge:

```
services: {database: {image: postgres:16, container_name: db}}
tool:     {name: wipe, permissions: write, targets: [db]}
actual:   edges []  — BR-001 absent, only BR-005 critical
expected: agent:bot → datastore:database tool_call; BR-001 high
```

This is BUG-6's class, one layer up: BUG-6 fixed hostnames in env values, not targets in
tools. Write detection has the same hole (`rules.py:49` compares the raw target string to
the datastore **label**). Minimal fix:

```python
# parse.py, in the tool loop
target_id = host_map.get(target) or service_ids.get(target)
if target_id:
    add_edge(agent_ids[name], target_id, "tool_call", f"tool {tool.get('name', '?')}")

# rules.py _write_targets: return node ids, not raw strings
targets.update(model["hosts"][t] for t in raw_targets if t in model["hosts"])
# ...and in BR-001:  write = ds["id"] in write_targets or ...
```

### BUG-12 — a write credential without a URL has no host and no scope

Scope is derived from a write hint in the env **name** (`WRITE|ADMIN|ROOT|OWNER|SUPERUSER`)
or a write **username** inside the value (`parse.py:120-130`). Host is derived from
`urlsplit(value).hostname` (`parse.py:98-103`). Both are empty for the two most common
non-URL forms:

```
PGHOST=db PGUSER=admin PGPASSWORD=s3cret   → secret scope=read, host=None, BR-001 medium
jdbc:postgresql://db:5432/app?user=admin&password=s3cret
                                           → secret scope=read, host=None, BR-001 medium
```

An agent holding the admin password is reported read-only; BR-001 stays `medium` and its
why-text says the tool is read-only. The `jdbc:` prefix alone defeats `urlsplit` (host
`None`), so BUG-10's detection fix does not carry through to scope/host. Fix in
`parse.py`:

```python
def _host_of(value):
    if value.startswith("jdbc:"):
        value = value[5:]                      # jdbc:postgresql://db/... -> postgresql://db/...
    ...

DSN_USER = re.compile(r"(?i)(?:user|username)=([^&;\s]+)")
def _secret_scope(name, values):
    ...
    for value in values:
        m = DSN_USER.search(value)             # user=admin inside a DSN
        if m and WRITE_USER.search(m.group(1)):
            return "write"
```

and in `link_env`, when a secret's value has no host, read sibling `*_HOST`/`PGHOST`, and
when scope is still `read`, read sibling `*_USER`/`PGUSER` through `WRITE_USER`. Keep the
name hint as-is; this only adds evidence that already sits in the same env block.

### BUG-13 — BR-006 false-positives on real auth

`has_auth` checks `env` only, against an exact six-name set (`rules.py:8`). Probed
configs that **do** authenticate still get `high` and exit 1:

```
env MCP_API_KEY=abc                          -> BR-006   (exact set misses prefixes)
env GITHUB_PERSONAL_ACCESS_TOKEN=ghp_x       -> BR-006
args ["--header","Authorization: Bearer abc"] -> BR-006
url  https://h/mcp?api_key=abc               -> BR-006
headers {"Authorization":"Bearer abc"}       -> BR-006   (load_mcp drops the field)
```

VS Code's MCP configuration exposes HTTP headers for server entries
([MCP configuration reference](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration):
"You can edit environment variables and HTTP headers in the MCP configuration form").
Fix: `load_mcp` keeps `headers` (`normalize_env(cfg.get("headers"))`); BR-006 counts auth
when any env/header name **ends with** a real auth token (`AUTHORIZATION`, `AUTH_TOKEN`,
`BEARER_TOKEN`, `ACCESS_TOKEN`, `API_KEY`, `_TOKEN`) with a non-empty value — this keeps
BUG-3 spoof names (`MONKEY`, `NO_AUTH_NEEDED`) out — or an `args` pair whose flag or value
contains `authorization:`/`api-key`/`bearer`, or a URL query parameter with an auth-ish
name. A token in the URL query is still auth, but it also leaks into logs; if you want to
keep that visible, emit a separate `low` note instead of suppressing BR-006 entirely.

### BUG-14 — JSON credential blocks are invisible

`CREDS_IN_VALUE` requires `password=` (`parse.py:20`). A JSON-valued env var is the only
way some MCP servers take a connection profile:

```
PG_CONFIG='{"host":"db","user":"admin","password":"s3cret"}'
actual:   no secret node, findings [BR-003 only]
expected: secret:PG_CONFIG; BR-004 medium
```

Fix: one regex — `(?i)(password|passwd|pwd)\s*["']?\s*[:=]` — so `"password":` matches.
Do not decode arbitrary base64/percent-encoded values to hunt further: the false-positive
cost outweighs it; document that as a scope limit instead.

### BUG-15 — BUG-5's fix stops at container shapes

`load_compose` validates top level, `services`, and each service mapping, then coerces
fields without validating them (`parse.py:61-73`). Two realistic typos crash:

```
services:{db:{image: postgres:16, ports: 5432}}        -> TypeError, exit 1, traceback
services:{db:{image: postgres:16, environment: 42}}    -> TypeError, exit 1, traceback
services:{a:{image: python, depends_on: db}}            -> list("db") = ['d','b']; no edge, exit 0
```

That is BUG-5's exact symptom (CI cannot distinguish broken config from findings), just
reached through a different field. Fix: validate each normalized field's type
(`ports`/`volumes`/`networks`/`depends_on` list-or-str-as-appropriate, `environment`
dict-or-list-of-str, MCP `args` list, `tools` list) and raise
`ValueError(f"{path.name}: service '{name}'.ports must be a list")`; the CLI already maps
`ValueError` to exit 2.

### BUG-17 — the datastore set is right, its contents are incomplete

Exact-set matching is the correct approach (BUG-1), but the set stops at 15 repos
(`parse.py:12-16`). Probed images that are datastores and scan as `service`:
`mcr.microsoft.com/mssql/server`, `timescale/timescaledb`, `influxdb`,
`cockroachdb/cockroach`, `library/memcached`, `quay.io/coreos/etcd`, `couchdb`,
`amazon/dynamodb-local`. A published MSSQL port (`1433:1433`) produces **no finding**.
Fix: add those repository names to `DATASTORE_REPOS` (still exact match; `mssql` is the
repo under `mcr.microsoft.com/mssql/server`). Keep the set static — a heuristic suffix
match would re-open the `postgres_exporter` false positive.

### BUG-16 — evidence names the wrong edge

Three defects, all in how evidence is assembled (`rules.py:55-62`):

1. When `wipe` (second tool) causes `high`, the tool_call edge list holds only the first
   tool's label, so evidence says `tool_call: tool read_customers`. The dedupe key
   `(from, to, type)` (`parse.py:195`) drops the second label.
2. For a cache finding the evidence includes the agent's `DB_URL` and `OPENAI_API_KEY` —
   real keys, but unrelated to the path to the cache.
3. When reachability is a plain URL env var (`SERVICE_URL=http://db:8080`), the fallback
   is `agent: agent:bot`, a node id rendered as a config citation.

Fix: build evidence from the edges along `shortest_path(agent, ds)` (each edge's `label`
is already the config key), plus the datastore image. That removes the guesswork and the
double-prefixed fallback in one change; keep the current fallback only as a last resort.

### BUG-18 — bare `PWD` is not secret-shaped

`SECRET_NAME` (`parse.py:17`) matches `PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|
ACCESS_KEY|_KEY$`, not bare `PWD` — the exact case the review brief lists. `PWD=hunter2`
in an agent env yields no BR-004. Fix: add `^PWD$` (and `API_?KEY` so `APIKEY` matches).

## MITRE ATT&CK corrections

Every ID below was checked against the live technique page on 2026-12-08 (the pages carry
ATT&CK v20 permalinks), not against memory.

| Rule | Current | Verdict | Proposed | Source (quoted) |
|---|---|---|---|---|
| BR-001 | T1021 Remote Services | **wrong** — T1021 is Lateral Movement and requires logging into a remote service with valid accounts (SSH/RDP/VNC); BR-001 fires on mere reachability, often with no credential | `T1213` for read, `T1565.001` for the write escalation | T1021: "Adversaries may use Valid Accounts to log into a service that accepts remote connections, such as telnet, SSH, and VNC" — https://attack.mitre.org/techniques/T1021/ · T1213: "Storage services such as IaaS databases, enterprise databases" — https://attack.mitre.org/techniques/T1213/ · T1565.001: "Stored data could include … databases" — https://attack.mitre.org/techniques/T1565/001/ |
| BR-002 | T1078 Valid Accounts | **imprecise** — the finding is a credential at rest in a config file, not abuse of an account | `T1552.001` Credentials In Files | "configuration files containing passwords for a system or service" — https://attack.mitre.org/techniques/T1552/001/ |
| BR-003 | T1190 | **acceptable with a caveat** — T1190 requires an Internet-facing system; the rule only proves "all host interfaces". Keep the ID, but the finding text should say "potentially internet-facing" so the premise is explicit | T1190 (unchanged) | "can also include databases (like SQL) … any other system with Internet-accessible open sockets" — https://attack.mitre.org/techniques/T1190/ |
| BR-004 | T1552.001 | **verified** — the secret sits in `mcp.json`, a config file | unchanged | https://attack.mitre.org/techniques/T1552/001/ |
| BR-005 | T1565 Data Manipulation | **imprecise** — the write tool modifies stored data; use the sub-technique | `T1565.001` Stored Data Manipulation | "Stored data could include a variety of file formats, such as Office files, databases, stored emails" — https://attack.mitre.org/techniques/T1565/001/ |
| BR-006 | T1190 | **wrong fit** — the finding is an unauthenticated remote service, not exploitation of a public-facing app; T1133 names exactly the exposed-service-without-auth case | `T1133` External Remote Services | "Access may also be gained through an exposed service that doesn't require authentication. In containerized environments, this may include an exposed Docker API, Kubernetes API server, kubelet, or web application" — https://attack.mitre.org/techniques/T1133/ |

## Evidence truthfulness audit

Probe 11 printed every evidence string from both fixtures. Findings:

- Both fixtures: every string resolves to a real key (`services.<name>.environment.<KEY>`,
  `servers.<name>.env.<KEY>`, `servers.<name>.tools[i].permissions`,
  `services.<name>.image`, `services.<name>.ports`). No fabricated or stale citation.
- Relevance, not truth, is the defect — BUG-16 items 1-3 above. A reviewer reading the
  cache finding would think `DB_URL` grants access to Redis; it does not.

## Noise assessment (BR-002 and BR-006)

Measured on the fixtures and probes:

- `fixtures/vulnerable`: 10 findings, of which 2 are BR-002 `critical` for the **same**
  `DB_URL` credential — one held by the compose service `support-agent`, one by the agent
  `support-bot`. Per-holder reporting is correct after BUG-2 (do not merge holders back —
  that reintroduces BUG-2), but the service holder is graded `critical` on a rationale
  ("any code path that reaches it inherits that power") that only holds for agent-facing
  credentials. A service-only write holder is a real but lower-priority issue.
- `fixtures/safe`: 2 medium, exit 0 at the default `--fail-on high`. Good.
- BR-006 is currently the loudest false-positive source: three realistic authenticated
  shapes (see BUG-13) each produce `high` and exit 1. Fixing BUG-13 removes the noise.
- BR-004 fires per secret env var including `AUTHORIZATION` bearer tokens — acceptable at
  `medium`, no change recommended.

**Policy recommendation for a CI gate:** keep one finding per (holder, secret) — BUG-2
requires it — but grade `critical` only when the holder is an agent or an agent can reach
the secret node (`reachable(model, agent_id)` contains it); grade non-agent holders
`high`. That keeps the default `--fail-on high` meaningful (a service with a root DB
password still fails) while stopping a compose-only stack from producing two criticals
for one credential. Document `--fail-on critical` as the "agents only" mode until the
severity split lands.

## What is clean (evidence, not impression)

- Registry/digest/tag/case normalization is exact and ends both the BUG-1 false negative
  and false positive; the 23-image probe found no classification error inside the set.
- Per-holder scope is computed from the value on the edge; a read-only agent is never
  accused (BUG-2 control).
- Port normalization covers short/long form, IPv4/IPv6, tcp/udp, string `published`, and
  target-only mappings — 10/10 correct.
- Graph BFS still terminates on cycles; `seen_edges` dedupe was probed for scope/host
  loss and does not hide a write path: read and write URLs to the same host keep separate
  credential edges with their own scope and host, and BR-001 escalates to `high`.
- Bad container shapes and malformed `mcp.json` exit 2 without a traceback (BUG-5's
  shipped reproducers); only field shapes remain (BUG-15).
- Warnings reach stdout (BUG-9).
- No `eval`/`exec`/`subprocess`, no network calls, no secrets in the repo.

## What I could not test

- Docker/Compose engine semantics — port and alias expectations follow the Compose spec,
  not an observed `docker compose config`.
- MCP client behaviour — `headers` is exercised as a config shape only (no live client).
- Compose features outside the parser (`env_file`, top-level `secrets:`, `extends`,
  `include`, `profiles`, `deploy`): still silently ignored; unchanged scope limit.
- CI matrix, Linux path behaviour, generative fuzzing (hand-built configs only).

## Test matrix

| Command | Result |
|---|---|
| `pytest -q` | 59 passed, 12 xfailed |
| `pytest tests/test_review2.py -q -rx` | 15 passed, 12 xfailed (one per open finding) |
| `pytest tests/test_review2.py -q --runxfail` | 12 failed, 15 passed |
| `pytest tests/test_review.py -q` | 31 passed |

Open findings are strict xfail so a fix turns the test into an XPASS error until the
marker is removed; each reason names its BUG id.

## Branch hygiene

Everything here lives on `review/zeus-2`; `main` is untouched (`git log main` still ends
at `3eeaf48`) and nothing was pushed. Files added: `REVIEW-2.md`,
`tests/test_review2.py`. No source file, existing test, fixture, or workflow was modified.
Probe scripts were written under `out/` (gitignored) and are not part of the commit.
