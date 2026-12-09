# Review #5 addendum — BlastRadius 0.9.0 (input caps and engine cost at scale)

**Verdict: request changes** — unchanged from [REVIEW-5.md](REVIEW-5.md), and two of its
claims need correcting before the 0.9.0 notes are trusted.

This file is the second, independent pass over tag `v0.9.0` (`530258d`). It was produced in a
clean worktree of the tag (`530258d`), not in the shared working tree, because that tree was
being modified by a concurrent fix stream while this review ran (`review/zeus-5` had already
been fast-forwarded to `287cccd`). Every number below is a command output against the tag.

What this pass adds to REVIEW-5.md:

1. **Correction:** its claim 12 ("YAML alias bombs … no amplification, safe") does not hold for
   a field the parser stringifies. PyYAML aliases share objects, so `safe_load` is cheap and a
   bomb parked in an ignored `x-` key costs nothing — but `parse.normalize_env` calls `str(v)`
   on env values, and `repr` of a shared-aliased list is exponential. A **493-byte** compose file
   with the alias in `environment:` costs 11.7 s and materialises a 52.2 M-character string
   (R5-13).
2. **Correction:** its claim 8 ("caps do not weaken gating") holds only for the *policy*
   output cap. The *parser* caps flip the gate: 501 documents or 2,001 manifests turn
   `exit 1` into `exit 0` with only a stdout warning (R5-14).
3. Four findings the first pass did not cover: the parser caps' gate flip (R5-14), the
   quadratic cap selection in `apply_policy` (R5-15), the per-finding `os.path.relpath`
   cost (R5-16), and an option-injection nit in `changed_files` (R5-17), plus a doc nit
   (R5-18).

---

## 0. Status against 0.9.1 (`main` @ `0d7347d`)

The fix stream `62f08ab` ("Fix review #5 findings (R5-1..R5-12); 0.9.1") landed while this pass
ran. Re-ran the five findings below against `0d7347d`:

| Finding | Still open in 0.9.1 | Evidence |
|---|---|---|
| R5-13 | **yes** | 428-byte level-5 compose: 1.27 s, 5,222,220-char value; `normalize_env` still calls `str(v)` (`parse.py:52-55`) |
| R5-14 | **yes** | 501 documents → exit 0; the skip branches at `parse.py:299-315` are unchanged |
| R5-15 | **yes** | `policy.py:406` is still `item not in protected` |
| R5-16 | **yes** | `report.py:106` is still a per-finding `os.path.relpath` |
| R5-17 | **yes** | `--changed-since=--output=…` → exit 0, file written |

0.9.1 closes R5-1…R5-12. These five are the remaining pre-tag work.

---

## 1. Claims re-run independently

| # | Claim | Command | Result | Verdict |
|---|---|---|---|---|
| 1 | suite → 207 passed | `.venv/Scripts/python.exe -m pytest -q` on `530258d` | `207 passed in 16.95s`, exit 0 | **holds** |
| 2 | BFS-tree == 0.8.1 semantics | differential: `evaluate()` of the `0a40d76` worktree vs `530258d` over 6 crafted models (cycles, self-loops, parallel labelled edges, unreachable nodes, service/datastore name collision, host-network/privileged paths) **plus 150 seeded random graphs plus the three shipped fixtures** | 157/157 model outputs **byte-identical** (rule, severity, path, evidence, MITRE) | **holds** |
| 3 | `path_from_tree` == `shortest_path` for every reachable pair | `tests/test_review5_addendum.py::test_tree_paths_match_the_oracle_on_random_graphs` | equal paths for every reachable pair, `None` for unreachable, labels as a multiset of same-pair parallel edges | **holds** |
| 4 | 2 MB boundary | exact-size compose/MCP written as bytes: 2,000,000 vs 2,000,001 | scanned (exit 1) / `exit 2` + one-line error | **holds** |
| 5 | 500 / 2,000 caps "hold their boundaries" | 500 vs 501 docs; 2,000 vs 2,001 manifests | boundary arithmetic is right — but the *gate* flips (R5-14) | **partly wrong** |
| 6 | alias bombs safe | 493-byte compose, alias depth 6 | `build_model` **11.69 s**, env value **52,222,220 chars** | **wrong** (R5-13) |
| 7 | `--changed-since` fails open | subdir root, untracked file, non-ASCII manifest, compose-only BR-001 | reproduced all four: `exit 0`, no findings, no warning; unfiltered scan `exit 1` with `BR-001 high` / `BR-005 critical` / `BR-008 high` | **holds** (R5-1…R5-4) |
| 8 | deep nesting → traceback + exit 1 | 600 nested `[` in compose | exit **1**, `RecursionError` traceback | **holds** (R5-7) |
| 9 | documented `--changed-since origin/main` | repo without that ref | `error: git diff failed: 'git <command> …'`, exit 2 (fails closed, but unusable on a default depth-1 PR checkout) | **holds with a doc gap** (R5-18) |
| 10 | 100k-pair cost | 200 agents × 500 datastores, 1,501 nodes, CLI `--format all` | **12.6 s**, 100,500 raw findings → 700 shown, ~5 MB written, exit 1 — faster than the README's 27 s | **holds** |

---

## 2. Findings

`file:line` against tag `v0.9.0` (`530258d`). Severity vocabulary as in REVIEW-4/5.

### R5-13 — major — a 493-byte YAML file costs 12 s and 52 MB: the byte cap does not bound expansion

`blastradius/parse.py:35-38` caps the *file*, `parse.py:51` (`{... str(v) ...}`) and
`parse.py:108` (`str(svc.get("image"))`) convert values with `str()`.

PyYAML aliases share objects, so `safe_load` alone is cheap and a bomb parked in an ignored
`x-` extension key costs nothing — which is what REVIEW-5 claim 12 measured. The amplification
happens on the way out: `str()` of a list calls `repr`, which walks the shared DAG as a tree
without a memo. Put the same anchor in a field the parser stringifies:

| Sink | File | Measured |
|---|---|---|
| compose `environment: {BOMB: *l6}` | 493 B | `build_model` **11.69 s**, value **52,222,220 chars** |
| compose `environment: {BOMB: *l5}` | 493 B | 0.85 s, 5,222,220 chars |
| compose `image: *l5` | 388 B | 0.48 s, 5,222,220 chars |
| compose `ports: [*l5]` (via `str(entry)` in `port_bindings`) | 414 B | 0.02 s, 5,222,222 chars |
| k8s `env: [{name: x5, value: *l5}]` | 686 B | 1.20 s, 5,222,220 chars |

Each extra `x-l7: &l7 [*l6, …×10]` line adds ~40 bytes and multiplies time and memory by ten
(level 7 ≈ 470 s / 520 MB; level 9 is 1 GB before the 2 MB cap ever looks at the file).
`network_mode` is the one sink that is already type-validated (`parse.py:104-105` raises), which
is exactly the fix below.

Repro (493 bytes on disk):

```python
head = "x-bomb: &l0 [x, x, x, x, x, x, x, x, x, x]\n"
for level in range(1, 7):
    head += f"x-l{level}: &l{level} [*l{level-1}, " + ", ".join([f"*l{level-1}"] * 9) + "]\n"
open("docker-compose.yml","w").write(head +
    "services:\n  pg:\n    image: postgres:16\n    environment:\n      BOMB: *l6\n")
```

Expected: a file under `MAX_FILE_BYTES` finishes in bounded time/memory, or is rejected.
Actual: unbounded CPU/allocation, proportional to alias depth, independent of file size.

Fix: reject non-scalar values where a scalar is required (`image`, env values, port entries,
`hostPort`, `network_mode`): `if not isinstance(v, (str, int, float, bool)): raise ValueError`.
That is the same field-shape policy BUG-15/R3-2 already apply, and it removes the `str()` of a
container entirely. Cheaper stopgap: cap the string (`str(v)[:1024]`) — but type validation is
the honest fix.

### R5-14 — major — 501 documents or 2,001 manifests turn `exit 1` into `exit 0`, and only stdout says so

`blastradius/parse.py:291-294` (manifest cap) and `parse.py:306-308` (document cap) skip the
remainder with `warnings.append(...)`; `parse.py:35-38` rejects an oversized *compose* file with
`ValueError` → exit 2.

Repro, one fixture per row (agent reachable to a `privileged` postgres Deployment, gate `high`):

| Input | `--fail-on high` exit |
|---|---|
| manifest with 500 documents, gating one last | **1** (`BR-001 medium`, `BR-008 high`) |
| same content in 501 documents | **0**, warning only |
| 2,000 manifests, gating one sorts last | **1** |
| same content in 2,001 manifests | **0**, warning only |
| oversized manifest (`> 2 MB`) with the gating finding | **0** |
| oversized compose (`> 2 MB`) | **2** |

Expected: one rule for "input too large to analyse" — fail closed like the compose path, or a
distinct partial-scan exit code — because the exit code is the gate.
Actual: the same condition is fatal for compose and a silent pass for manifests; the only trace
is a `warning:` line on stdout (suppressed by `--quiet`), nothing in `report.json`, SARIF or
`meta`.

Fix: treat any skipped/truncated input as a partial scan — exit 2 with
`error: partial scan: <reason>` unless `--allow-partial` is passed; record `meta["partial"]` and
a SARIF notification when allowed.

### R5-15 — major (perf) — the output cap is quadratic when many findings are at/above the gate

`blastradius/policy.py:400`: `tail = [item for item in kept if item not in protected][:slots]`.
`item not in protected` is a linear scan of a list of dicts, so the cap costs
`len(kept) × len(protected)` comparisons. `protected` is every finding at/above `--fail-on`,
which is exactly the set a write-capable repo produces.

Measured on this host (tag `v0.9.0`):

| protected findings | cap selection |
|---|---|
| 10,000 | 9.5 s |
| 20,000 | 28–39 s |
| 40,000 | 160 s |

End-to-end A/B, 40 agents × 500 datastores (541 nodes, 20,040 BR-001 all `high` because every
agent holds a write tool), CLI `--fail-on high`:

```
default       exit=1    4.6 s   findings 80 of 80
--no-group    exit=1   50.3 s   findings 20040 of 20040
```

The 100,000-pair model from the README with write-capable agents would spend ~17 minutes in
that one list comprehension (extrapolated from the 40k data point; the default grouped path is
unaffected — 12.6 s). `--no-group` is a documented flag and the fix is one line.

Fix: `protected_ids = {id(item) for item in protected}` and test `id(item) not in protected_ids`
— the next line already uses ids.

### R5-16 — minor (perf) — every finding re-runs `os.path.relpath`, half of `apply_policy` at 100k

`blastradius/report.py:103`: when the head node has no `source` (every compose service and every
agent), `_artifact` falls back to `os.path.relpath(absolute_file, root)` for **each** finding.
`policy._finding_artifacts` calls it once per finding, so 100,500 findings → 201,000 relpath
calls → 2.4 M `normcase` calls.

`cProfile` on `apply_policy` over the 100k-pair model: 33.1 s total, of which **25.0 s** is
`relpath` (`ntpath.normcase` → `LCMapStringEx`); wall time without the profiler is 6.0 s, i.e.
roughly half of the non-evaluate time. `--changed-since` runs the same per-finding pass again
before policy.

Fix: cache the fallback artifact once per file (`{name: relpath}` on the model, or
`functools.lru_cache` around a module-level helper).

### R5-17 — nit — `--changed-since=--output=<file>` makes git write that file

`blastradius/changed.py:8-9` appends `ref` as a bare positional argument. The space-separated
form is rejected by argparse (`expected one argument`), but the `=` form reaches git:

```
python -m blastradius scan . --changed-since=--output=C:\temp\pwn.txt   # exit 0, file created
```

Self-inflicted only (the user controls argv; the Action passes the value as a quoted separate
argument), so it is a nit — but a ref should never be parsed as an option.

Fix: reject refs starting with `-`, or pass `--end-of-options` before the ref.

### R5-18 — nit — the documented `--changed-since origin/main` cannot work on a default PR checkout

`README.md:123` shows `--changed-since origin/main`. `actions/checkout` defaults to
`fetch-depth: 1` on the PR merge ref, so neither `origin/main` nor
`github.event.pull_request.base.sha` is present: `git diff` fails, CLI exit 2 (verified with a
repo that has no such ref). Fail-closed is right, but the documented invocation fails.

Fix: document `fetch-depth: 0` and pass `github.event.pull_request.base.sha`. Also worth
fixing while there: `README.md:121-122` says "4.4 MB output" for 100k pairs; the default run
writes ~5 MB, but `--no-group` writes **59.4 MB** of `findings.all.json` — say which mode the
number belongs to.

---

## 3. Tests delivered

`tests/test_review5_addendum.py` — plain checks for behaviour that must hold (tree/oracle
equivalence on random graphs, parallel-edge labels, exact 2 MB boundary, a compose-only
`BR-003` surviving the filter) and one non-strict `xfail` per open finding that can be written as
an assertion (R5-13, R5-14 twice — document and manifest cap, R5-15, R5-17). R5-16 is a
measurement, not an assertion, so it has no test.
`strict=False` is deliberate: a concurrent fix stream is touching this tree, and an XPASS must
not break that build.

## 4. Not checked / skipped

- macOS/APFS case folding, GitHub-hosted runners, and the real Depth-1 checkout (simulated by a
  repo without the ref).
- Peak RSS: no reliable sampler on this host; only wall times and `tracemalloc` peaks quoted.
- Whether the in-flight fix in the shared tree resolves R5-1…R5-11 — out of scope here.
