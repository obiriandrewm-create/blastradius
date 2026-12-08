# Review: BlastRadius 0.1.0 — independent adversarial review

**Verdict: request changes.** One blocker (BUG-1) means 0.1.0 silently reports a clean
pass on a compose stack whose database is published to the internet. The graph engine
itself is sound — no hangs, no cycles, deterministic output — but the parse layer that
feeds it loses or invents datastores and credentials.

- Reviewer: zeus, branch `review/zeus` (base `main` @ `8f177eb`)
- Method: read `parse.py`, `graph.py`, `rules.py`, `report.py`, `__main__.py`; ran the
  shipped suite and both fixtures; then 3 probe scripts over 30+ hand-built configs and
  a new adversarial test file. Author's tests were not modified.
- Interpreter: `.venv/Scripts/python.exe` (Python 3.12.16, PyYAML, pytest 8.x), Windows 11.

## Baseline (as shipped, before my tests)

| Command | Exit | Result |
|---|---|---|
| `.venv/Scripts/python.exe -m pytest -q` | 0 | `13 passed in 0.41s` |
| `.venv/Scripts/python.exe -m blastradius scan fixtures/vulnerable` | 1 | 7 nodes, 10 edges, 9 findings (3 critical, 4 high, 2 medium) |
| `.venv/Scripts/python.exe -m blastradius scan fixtures/safe` | 0 | 5 nodes, 7 edges, 2 findings (both medium) |

Both fixtures behave as the README claims, and the README's sample output matches
character for character. The failures are all in configurations the fixtures do not
contain.

## Findings

Severity: **blocker** = must not ship as a security gate, **major** = wrong verdict on a
realistic config, **minor** = wrong detail, **nit** = hygiene.
Every row has a reproducer in `tests/test_review.py`; `--runxfail` turns each xfail into
a real failure with the expected/actual values.

| ID | Sev | Area | Location | Expected | Actual |
|---|---|---|---|---|---|
| BUG-1 | blocker | image → datastore classification | `parse.py:111-112` | `bitnami/postgresql:16`, `docker.io/library/postgres:16`, `registry:5000/postgres:16` are datastores | classified `service`; BR-003 and agent-reachability rules never fire. Look-alikes `mongo-express:1`, `redis-commander` are classified datastores and raise a spurious high BR-003 |
| BUG-2 | major | credential scope is global, not per holder | `parse.py:161-165`, `parse.py:171` | a read-only holder stays read | one write holder makes `secret:DB_URL` globally `write`; BR-002 fires **critical** against an agent that only has the read-only URL, citing `services.reader-svc.environment.DB_URL` as evidence |
| BUG-3 | major | BR-006 auth detection by env-name substring | `rules.py:172` | auth requires a real, non-empty credential | `MONKEY=banana`, `TURKEY=x`, `NO_AUTH_NEEDED=1`, `AUTHORIZATION=""` all suppress the finding |
| BUG-4 | major | BR-003 parses ports as raw strings | `parse.py:52`, `rules.py:110-111` | only non-loopback host publishes are flagged | `127.0.0.1` in long form (`host_ip:`) and `[::1]:5432:5432` are flagged; `{target: 5433}` with no `published` port (no host exposure at all) is flagged |
| BUG-5 | major | bad compose input crashes instead of exit 2 | `__main__.py:18`, `parse.py:42-47`, `parse.py:63-66` | README: "`2` bad input" | malformed YAML → `ScannerError` traceback, exit **1**; `services: [..]`, top-level list, service value as string → `AttributeError` traceback |
| BUG-6 | major | hostname resolves only against the compose service key | `parse.py:178` | a URL to `container_name: db` reaches the datastore | no network edge; BR-001 silent. Same for `${DB_HOST}` interpolation |
| BUG-7 | major | BR-001 write escalation is not datastore-scoped | `rules.py:40` | read-only tool on `db` stays `medium` | any reachable write-scoped secret (e.g. an unrelated `ADMIN_TOKEN`) escalates BR-001 to **high** and claims "including write access to this data store" |
| BUG-8 | minor | BR-001 evidence cites a key that may not exist | `rules.py:76` | evidence points at a real config key | always emits `mcp: servers.<name>.env`, even when the agent declares no `env` (BR-002 got this fix in `f121f53`; BR-001 did not) |
| BUG-9 | minor | warnings never reach the operator | `__main__.py:37-43` | a zero-service scan says so | `nodes 0 edges 0 findings 0`, exit 0, no warning on stdout; the warning exists only inside `report.md` |
| BUG-10 | minor | credentials in JDBC / DSN values are invisible | `parse.py:86-94` | `?user=..&password=..` and `password=..` DSNs are secrets | no secret node, so BR-002/BR-004 cannot fire |
| N-1 | nit | dead code | `graph.py:49-58` | — | `agent_paths()` has no caller in `blastradius/` or `tests/` |
| N-2 | nit | stale doc | `README.md:84` | — | "`# 8 tests`"; the suite has 13 (44 with this review's file) |

### BUG-1 — datastore classification is a prefix match (blocker)

`_node_type` splits the image on the first `:` and prefix-matches:

```python
image = service["image"].split(":")[0].lower()          # parse.py:111
return "datastore" if image.startswith(DATASTORE_IMAGES) else "service"
```

`bitnami/postgresql:16` → `bitnami/postgresql` (no match). `registry:5000/postgres:16`
→ `registry` (no match). `mongo-express` → matches `mongo` (false positive).

Reproduce at CLI level — a Postgres published on `0.0.0.0`, reported as clean:

```bash
D=out/repro-b1 && mkdir -p "$D"
printf 'services:\n  db:\n    image: bitnami/postgresql:16\n    ports: ["5432:5432"]\n' \
  > "$D/docker-compose.yml"
.venv/Scripts/python.exe -m blastradius scan "$D" --out "$D/out"
# actual:   nodes 1  edges 0  findings 0   exit 0
# expected: [high] BR-003 db publishes a port on all interfaces
```

or `python -m pytest tests/test_review.py -q --runxfail -k registry_prefixed`.

Minimal fix: normalize the image reference once, then match the **repo name**, not a
prefix.

```python
repo = image.rsplit("/", 1)[-1].split("@")[0].split(":")[0].lower()   # strip registry, digest, tag
return "datastore" if repo in DATASTORE_REPOS else "service"          # exact member test
```

with `DATASTORE_REPOS = {"postgres","postgresql","mysql","mariadb","mongo","mongodb",
"redis",...}`. That fixes the false negative and the false positive in one place. Keep
an `unknown image` warning as a safety net.

### BUG-2 — one write holder taints every holder

`secret_values` collects every value of a secret **name** across all services
(`parse.py:161-165`) and `_secret_scope` returns `write` if *any* of them looks writable
(`parse.py:171`). The node therefore has one global scope, and BR-002 reports a critical
finding for whichever agent can reach it:

```
secret node meta: {'scope': 'write'}
BR-002 [critical] Write credential DB_URL reachable by probe
evidence: ['config: services.reader-svc.environment.DB_URL',
           'config: services.writer-svc.environment.DB_URL',
           'config: servers.probe.env.DB_URL']
```

The agent holds `postgres://reader:…@db/…` only. Fix: scope belongs on the credential
**edge** (computed from the value being linked, `_secret_scope(env_name, [value])`),
with the node keeping `max()` only for asset valuation; BR-002 must read the reachable
holder's edge. Test: `-k credential_scope_is_per_holder`.

### BUG-3 — BR-006 is suppressed by an env name

`has_auth = any("AUTH" in name or "TOKEN" in name or "HEADER" in name or name.endswith("KEY") ...)`
never looks at the value. `env: {MONKEY: banana}` is "authenticated". Fix: match an
explicit name set plus a non-empty value:

```python
AUTH_NAMES = {"AUTHORIZATION", "AUTH_TOKEN", "BEARER_TOKEN", "API_KEY", "X_API_KEY"}
has_auth = any(name.upper() in AUTH_NAMES and value.strip() for name, value in cfg["env"].items())
```

Test: `-k auth_heuristic_cannot_be_spoofed`.

### BUG-4 — BR-003 string-matches the port

`ports` are stringified at parse time (`str(p)` for a dict gives
`"{'target': 5432, 'host_ip': '127.0.0.1'}"`), and the rule only skips strings that
start with `127.0.0.1:` / `localhost:`.

```
"0.0.0.0:5432:5432"                     BR-003=1   correct
"127.0.0.1:5432:5432"                   BR-003=0   correct
"[::1]:5432:5432"                       BR-003=1   wrong (loopback)
{host_ip: "127.0.0.1", published: 5432} BR-003=1   wrong (loopback)
{target: 5433}                          BR-003=1   wrong (no host port at all)
```

Fix: normalize in `load_compose` to `{"host_ip", "published"}` (long form: read the
fields; short form: split, `host_ip` defaults to `""` meaning all interfaces), then flag
when `published is not None and host_ip in ("", "0.0.0.0", "::")` and skip
`127.0.0.0/8`, `::1`. Tests: `-k loopback` / `-k longform`.

### BUG-5 — bad input crashes with a traceback and exit 1

```
$ D=out/repro-b5 && mkdir -p "$D"
$ printf 'services:\n\tagent: x\n' > "$D/docker-compose.yml"
$ .venv/Scripts/python.exe -m blastradius scan "$D" --out "$D/out"
Traceback (most recent call last):
  ...
yaml.scanner.ScannerError: while scanning for the next token
found character '\t' that cannot start any token
exit=1
```

Also uncaught: `services: [..]` (`'list' object has no attribute 'items'`, `parse.py:45`),
a top-level YAML list (`'list' object has no attribute 'get'`, `parse.py:42`), and a
service value that is a string (`'str' object has no attribute 'get'`, `parse.py:47`).
The README promises exit 2 for bad input — CI cannot distinguish "config broken" from
"findings over threshold".

Fix: validate shapes in `load_compose`/`load_mcp` and raise `ValueError` with the file
name (`if not isinstance(data, dict)` / `if not isinstance(services, dict)` / `if not
isinstance(svc, dict): raise ValueError(...)`), and wrap `yaml.safe_load` to re-raise
`yaml.YAMLError` as `ValueError`. `__main__.py:18` already catches `ValueError`.
Test: `-k bad_compose`.

### BUG-6 — hostnames that are not the service key are invisible

```
services: {database: {image: postgres:16, container_name: db}}
mcp env:  {DB_URL: postgres://app:…@db:5432/app}
actual:   [(agent:probe, secret:DB_URL, credential)]          # BR-001 absent
expected: agent → datastore:database, BR-001 medium
```

`${DB_HOST}` interpolation behaves the same way (no edge, no finding). `container_name`
is never read (`parse.py:50-58`). Fix: store `container_name` and network aliases, then
build a hostname → node-id index instead of `host in service_ids`.

### BUG-7 — BR-001 escalates on an unrelated secret

```python
return any(_secret_scope(model, sid) == "write" and sid in reached for sid in reached)  # rules.py:40
```

`sid in reached` is redundant (it iterates `reached`) and the condition ignores **which**
datastore the secret belongs to. An agent with a read-only `db` tool plus an unrelated
`ADMIN_TOKEN` gets:

```
BR-001 [high] probe can reach db
  why: "... including write access to this data store."
```

Fix: only count a write secret whose value hostname resolves to this datastore (the
`secret:` node needs the host it authenticates to, which BUG-2's per-edge work supplies
naturally).

### BUG-8 / BUG-9 / BUG-10 / nits

- **BUG-8**: `rules.py:76` hardcodes `mcp: servers.<name>.env`. When the agent declares
  no env, the evidence points at a key that does not exist. Reuse BR-002's edge-label
  approach (`rules.py:93-94`) or emit the tool edge that actually created the path.
- **BUG-9**: `model["warnings"]` is only written into `report.md`. A scan of a compose
  with no `services:` key prints `nodes 0 edges 0 findings 0` and exits 0. Print
  `warning: …` on stdout (and consider exit 2 when zero services **and** zero agents).
- **BUG-10**: extend `_is_secret` with a value regex for `(password|passwd|pwd)=` and
  `userinfo@` in non-URL DSNs. One regex, no new dependency.
- **N-1**: delete `agent_paths` — nothing calls it.
- **N-2**: fix or drop the "8 tests" line.

## Test matrix

`tests/test_review.py`: 31 cases, 9 pass (verified-clean behavior), 22 strict-xfail
(open findings). Run:

```bash
.venv/Scripts/python.exe -m pytest tests/test_review.py -q -rx        # 9 passed, 22 xfailed
.venv/Scripts/python.exe -m pytest tests/test_review.py -q --runxfail # 22 failed, 9 passed
.venv/Scripts/python.exe -m pytest -q                                 # 22 passed, 22 xfailed
```

| Case from the brief | Result | ID |
|---|---|---|
| a. `bitnami/postgresql:16` is a datastore | **fails** | BUG-1 |
| a'. `mongo-express` / `redis-commander` are not datastores | **fails** | BUG-1 |
| b. `DATABASE_URL` with `user:pass@` becomes a secret node | passes | — |
| c. same secret name, one reader and one writer | **fails** (reader inherits `write`) | BUG-2 |
| d. `depends_on` cycle A→B→A terminates | passes (self-dependency also suppressed) | — |
| e. `0.0.0.0`, `127.0.0.1`, bare `5432` | passes (all three correct) | — |
| e'. `[::1]`, long-form `host_ip`, `target`-only | **fails** | BUG-4 |
| f. `version:` + no `services` | passes (warning, exit 0) | — |
| f'. malformed / non-dict compose | **fails** (exit 1 + traceback) | BUG-5 |
| g. MCP `url` + `env.AUTHORIZATION` stays silent | passes | — |
| g'. `MONKEY`, empty `AUTHORIZATION`, `NO_AUTH_NEEDED` | **fails** (also silent) | BUG-3 |
| extra: `container_name` alias | **fails** | BUG-6 |
| extra: BR-001 escalation | **fails** | BUG-7 |
| extra: CLI exit codes 0/1/2 | passes | — |

## The author's tests are honest but thin

Mutation check on the shipped suite (`tests/test_core.py`, `tests/test_edge_cases.py`),
each mutation applied, run, and reverted (`git status` clean after):

| Mutation | Shipped suite | Meaning |
|---|---|---|
| `BR-003` loopback skip replaced with `if False:` | **13 passed** (survived) | no test covers the loopback branch |
| `_secret_scope` write-hint (`WRITE_HINT`) disabled | **13 passed** (survived) | name-based write detection is untested; only the `writer:` URL branch is pinned |
| control: `BR-001` severity always `medium` | 1 failed | the suite does have teeth, so the two survivors above are real gaps |

## What is clean (evidence, not impression)

- `graph.py` BFS: `prev`/`seen` visited sets make cycles and self-loops terminate; a
  two-node `depends_on` cycle plus a self-dependency returns immediately.
- Loopback short-form ports (`127.0.0.1:`, `localhost:`, `/tcp` suffix) are correctly
  skipped; `0.0.0.0:` and bare/short publishes are correctly flagged.
- `_is_secret` on URL userinfo and on secret-shaped names; `DATABASE_URL` without
  userinfo is correctly *not* a secret.
- Both shipped fixtures produce the documented findings and exit codes.
- EXIT contract 0/1/2 is implemented correctly for the paths that do not raise
  (`--fail-on none|low|medium|high|critical` verified on `fixtures/safe`).
- Output files are written atomically enough for CI, `out/` is gitignored, and no
  network calls or LLM calls exist anywhere in the package.
- No secrets, tokens, or PII in the repository; no `eval`, `exec`, `subprocess`, or
  `shell=True` anywhere in `blastradius/`.

## What I could not test

- **Docker/Compose engine semantics** — no Docker daemon was used; port and alias
  expectations follow the Compose spec, not an observed `docker compose config` result.
- **Compose features outside the parser**: `env_file`, top-level `secrets:`, `extends`,
  `include`, `profiles`, `deploy` — all silently ignored by design, but a stack relying
  on them will scan as if those credentials and services did not exist. Not filed as a
  finding because the README declares env-var secrets as the scope; it is a scope limit
  a user must know.
- **Linux/macOS behaviour**: `find_file` matches lowercase filenames only; on a
  case-insensitive Windows FS `Docker-Compose.YML` resolves, on Linux it will not. Not
  exercised.
- **CI matrix** (`.github/workflows/ci.yml`, 4 OS/Python combos): not executed — nothing
  was pushed to the remote, per the task.
- **Fuzzing**: 30+ hand-built configs, not a generative fuzzer. The YAML shapes in
  BUG-5 came from targeted probing.

## Branch hygiene

Everything here lives on `review/zeus`; `main` is untouched and nothing was pushed.
Files added: `REVIEW.md`, `tests/test_review.py`. No existing test, source file, or
workflow was modified (verified with `git status` before committing).
