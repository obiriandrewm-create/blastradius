# Review #5 — BlastRadius 0.9.0 (BFS-tree engine, `--changed-since`, input caps)

**Verdict: request changes.** The engine rewrite is clean — I could not make it deviate from
0.8.1 by a single byte, and it beats its own performance claim by ~3x. The problems are all in
the new `--changed-since` filter, which fails *open* (silently drops gating findings) in six
plausible situations: a scan root inside a repo (R5-1), a compose-only change that creates the
reachability finding (R5-2), an untracked new file (R5-3), non-ASCII paths (R5-4), a case-only
rename (R5-5), and anything inside a submodule (R5-6). Each one ends in `exit 0` with a
`high`/`critical` finding that exists in the same scan without the flag. The caps hold their
boundaries but a 2 KB deeply-nested file still crashes the process with a `RecursionError`
traceback and exit 1 instead of the promised exit 2 (R5-7).

Branch `review/zeus-5` (from `main` @ `v0.9.0` / `530258d`). `main` untouched, nothing pushed.
Deliverables: this file plus `tests/test_review5.py` (14 clean checks, 9 strict xfails).

---

## 1. Shipped claims — verified against a command

| # | Claim | Command | Result | Verdict |
|---|---|---|---|---|
| 1 | suite → 207 passed | `.venv/Scripts/python.exe -m pytest -q` on unchanged `main` | `207 passed in 7.79s`, exit **0** | **holds** |
| 2 | tag v0.9.0 is the reviewed commit | `git rev-parse v0.9.0^{}`, `git ls-remote --tags origin` | local and remote peeled tags both `530258d…` = `HEAD` | **holds** |
| 3 | a fresh clone of v0.9.0 passes and scans | `git clone --branch v0.9.0` into scratch, `pytest -q`, `scan fixtures/vulnerable` | `207 passed in 10.27s`; scan exit **1** | **holds** |
| 4 | README: "100,000 pairs on 1,501 nodes in ~27s with a 4.4 MB output" | 200 agents × 500 datastores (1,501 nodes, 700 edges), CLI end-to-end | **9.2 s**, 1,501 nodes, 100,200 raw findings (100,000 BR-001 + 200 BR-005), **400** shown after grouping, **4.2 MB** written, console 41 KB, exit **1** | **holds** (faster than claimed) |
| 5 | grouping collapses the cross-product | same model | 100,000 BR-001 pairs → 200 groups + 200 BR-005 = 400 findings; `findings.all.json` stays 0.4 MB | **holds** |
| 6 | BFS-tree paths == old shortest paths | differential: v0.8.1 worktree (`0a40d76`) vs v0.9.0 `evaluate()` on a fixture with cycles, parallel edges, multi-hop chains and unreachable nodes | model + 10 findings **byte-identical** (rule, severity, path, evidence) | **holds** |
| 7 | input caps | exact-byte compose/MCP at 2,000,000 vs 2,000,001; 500 vs 501 documents; 2,000 vs 2,001 manifests | 2,000,000 scanned (exit 1 / 0), 2,000,001 → exit **2**; 501 docs → warning, first 500 parsed; 2,001 manifests → warning (`in 9.4s`) | **holds** |
| 8 | caps do not weaken gating | full suite (R4-7 cap tests are plain tests now) + fixture scans | `fixtures/safe` 0, `fixtures/vulnerable` 1, `fixtures/k8s` 1; no cap warning on any fixture | **holds** |
| 9 | exit codes 0/1/2 | safe / findings / oversized compose / broken YAML / no git | 0 / 1 / 2 / 2 / 2 | **holds** |
| 10 | R3/R4 fixes still hold | 207-test suite unchanged; live spot checks | green; policy provenance, fingerprints, cap protection, glob dialect, duplicate-key rejection all covered by plain tests | **holds** |
| 11 | README sample output | `scan fixtures/vulnerable` vs README block | 9 rows identical; one line drifted: README says `findings 9`, console says `findings 9 of 9` (R5-12) | **holds** (doc nit) |
| 12 | YAML alias bombs | 4–8 nested 10× alias levels, `safe_load` and full `build_model` | no amplification (PyYAML aliases share objects): peak `tracemalloc` < 0.1 MB, 0.03 s | **safe** |

Performance detail (no profiler attached, warm cache):

- 100k-pair model in-process: `build_model` 0.96 s, `evaluate` 1.64 s, `apply_policy` 5.86 s.
  `tracemalloc` peaks: `evaluate` 93 MB, `apply_policy` +30 MB (timings under `tracemalloc` are
  10–15× slower and are not quoted).
- Dense graph (200 agents × 300 datastores, 60,000 `tool_call` edges): `evaluate` 4.86 s,
  `apply_policy` 4.08 s, CLI end-to-end 12.5–20.7 s.
- Peak RSS sampling via `GetProcessMemoryInfo` returned implausible values (4 MB), so I do not
  report RSS; only wall times and Python allocation peaks above.

---

## 2. Findings

Severities: **blastradius** uses blocker / major / minor / nit. **major** = a wrong security
verdict on plausible input; **minor** = wrong only in a narrow case or a contract violation
without a security consequence; **nit** = cosmetics.

### R5-1 — major — `--changed-since` drops every finding when the scan root is a subdirectory of the repo

`blastradius/changed.py:8-9` runs `git -C <root> diff --name-only` and returns
**repo-root-relative** paths (`deploy/docker-compose.yml`). `policy.filter_changed`
(`blastradius/policy.py:261-267`) compares them with **scan-root-relative** artifacts
(`artifact_for` → `docker-compose.yml`). No string matches, so every finding is filtered out
and the gate passes.

Repro:

```bash
mkdir -p repo/deploy && cd repo && git init -q
printf 'services:\n  pg:\n    image: postgres:16\n    ports: ["5432:5432"]\n' > deploy/docker-compose.yml
git add -A && git -c user.name=t -c user.email=t@t commit -qm base
echo '# edit' >> deploy/docker-compose.yml
python -m blastradius scan deploy --changed-since HEAD   # expected 1, actual 0
python -m blastradius scan deploy                        # exit 1, BR-003 high
```

Expected: exit 1 (the changed compose still publishes the data store). Actual: exit **0**,
0 findings, no warning. Confirmed with the CLI; also the `test_changed_since_from_a_repo_subdirectory_keeps_findings`
xfail.

Fix: add `--relative` to the diff command (verified: from `deploy/` it prints
`docker-compose.yml`), i.e. `git -C root diff --name-only --relative --diff-filter=ACMR ref`.

### R5-2 — major — a compose-only change hides the BR-001/BR-005 findings it creates

Compose service nodes carry `"source": None` (`blastradius/parse.py:487-493`; only Kubernetes
nodes get a `source`, R3-8 at `parse.py:374-380`). `report._artifact` (`report.py:89-105`) then
picks **one** artifact by sniffing the evidence, and a BR-001/BR-005 finding always contains
`servers.…` from the MCP tool label, so it resolves to `mcp.json`.
`policy._finding_artifacts` (`policy.py:249-258`) adds path-node sources, but compose nodes have
none. A change to `docker-compose.yml` therefore matches nothing.

Repro (base commit: write tool targets `pg`, no `pg` service; PR adds `pg` to compose):

```bash
# base: docker-compose.yml has only web; mcp.json has a write tool targeting "pg"
# change: add
#   pg:
#     image: postgres:16
python -m blastradius scan . --changed-since HEAD   # expected 1, actual 0
python -m blastradius scan .                        # exit 1: BR-005 critical + BR-001 high
```

Expected: exit 1 with the new BR-001 high (write-reachable postgres). Actual: exit **0**,
0 findings after the filter; the same scan without the flag reports BR-005 critical and BR-001
high (exit 1). This is the normal shape of a PR that introduces a data store, so the headline feature
misses exactly the change it is meant to catch.

Fix (keeps evidence strings unchanged): give compose and MCP nodes a file identity, e.g.
`meta["artifact"] = "docker-compose.yml"` / `"mcp.json"` in `build_model`, and consult it in
`report._artifact` and `policy._finding_artifacts`. Do not reuse `meta.source`: `_evidence_for`
(`rules.py:34-39`) would change every compose evidence string and break the R1–R4 goldens. The
same fix closes the `ignore:`/`suppress:` artifact-matching gap for compose nodes (R4-11 parity).

### R5-3 — major — an untracked, newly added file is invisible to the diff

`git diff <ref>` only reports tracked files. A new `docker-compose.yml` that has not been
`git add`ed yet is scanned by `build_model` but absent from the changed set, so its findings are
all filtered out.

Repro: repo with a committed `mcp.json` (write tool → `pg`), then add an untracked
`docker-compose.yml` containing `pg` with `ports: ["5432:5432"]`.

```bash
python -m blastradius scan . --changed-since HEAD   # expected 1, actual 0
python -m blastradius scan .                        # exit 1, BR-003 high
```

Expected: exit 1 (BR-003 on the new file). Actual: exit **0**, `findings.all.json` `[]`.
Same output with the CLI as with `filter_changed`; `test_changed_since_scans_an_untracked_compose_file` xfail.

Fix: union `git ls-files --others --exclude-standard -z` (run with `-C root` so it is
root-relative) into the changed set. Ignored files stay excluded — document that.

### R5-4 — major — non-ASCII paths never match: git quotes them and the parser shreds them

`git diff --name-only` applies `core.quotePath=true` by default: `configs/café.yaml` is printed
as `"configs/caf\303\251.yaml"`. `changed.py:18` then replaces every backslash with `/`, so the
set contains `"configs/caf/303/251.yaml"` — it can never equal the artifact `configs/café.yaml`.
Any finding declared in a non-ASCII directory is silently dropped.

Repro: commit `configs/café.yaml` (privileged `pg` Deployment) and an MCP agent with a tool
targeting `pg`; edit the manifest; `scan . --changed-since HEAD` → expected 1, actual **0**.
The mangled set is visible directly: `changed_files(root, "HEAD") == {'"configs/caf/303/251.yaml"'}`.
`test_changed_since_matches_a_unicode_manifest_path` xfail.

Fix: `git -c core.quotePath=false … --name-only -z` and split on NUL. `-z` also removes the
`line.strip()` truncation of names with leading/trailing spaces and the newline-in-name hazard.

### R5-5 — minor — index case vs on-disk case hides findings on case-insensitive filesystems

On Windows/macOS a case-only rename (`pg.yaml` → `PG.yaml`) leaves the index at the old case
(`git status` says ` M pg.yaml`, no rename). The artifact uses the on-disk case (`PG.yaml`);
the changed set uses the index case (`pg.yaml`); the exact string compare drops the finding.

Repro on this Windows host: fixture with a privileged `pg` manifest + MCP agent → without the
filter exit 1 with 3 findings (BR-005/BR-001/BR-008); with `--changed-since HEAD` exit **0**, 0
findings. `test_changed_since_matches_a_case_only_rename` xfail (skipped on case-sensitive
filesystems).

Fix: normalise both sides with `os.path.normcase` before comparing (a no-op on Linux).

### R5-6 — minor — edits inside a submodule are invisible

`git diff` reports the gitlink path (`svc`), not files inside the submodule; a dirty submodule
worktree produces no entry at all (`--recurse-submodules` does not change that — verified).

Repro: repo `main` with `svc` submodule containing a privileged `pg` Deployment; edit
`svc/pg.yaml`; `scan main --changed-since HEAD` → expected 1, actual **0** (unfiltered exit 1,
3 findings). `test_changed_since_sees_edits_inside_a_submodule` xfail.

Fix: decide explicitly — recurse into each submodule's own `git diff` and prefix the paths, or
warn ``submodule `svc` not covered by --changed-since`` when `.gitmodules`/a gitlink exists in
the scan tree. Silent is the only wrong option.

### R5-7 — major — 2 KB of nested brackets crashes with `RecursionError` (exit 1, traceback)

PyYAML's composer and CPython's JSON parser recurse per nesting level; neither `load_compose`
(`parse.py:63-67`), `load_mcp` (`parse.py:121-122`) nor `load_k8s` (`parse.py:300-305`) catches
`RecursionError`. `cmd_scan` only catches `(FileNotFoundError, ValueError, json.JSONDecodeError)`,
so the exception reaches the top: traceback on stderr and process exit **1** — the code the CLI
reserves for "findings exist". BUG-5/R3-2 promised one line and exit 2.

Repro:

```bash
python - <<'EOF' > docker-compose.yml   # 2,047 bytes at depth 600
print("services:\n  pg:\n    image: postgres:16\n    x: " + "["*600 + "]"*600)
EOF
python -m blastradius scan . --quiet; echo $?   # expected 2, actual 1 + RecursionError traceback
```

Measured: depth 400 parses (exit 1, BR-003 found); depth ≥500 crashes in 3–4 s. The JSON
variant (`mcp.json` with 100,000 nested arrays, ~200 KB) does the same.
`test_deeply_nested_compose_exits_2` / `test_deeply_nested_mcp_json_exits_2` xfail.

Fix: `except RecursionError` in `load_compose`/`load_mcp`/`load_k8s` (and as a last resort in
`cmd_scan`) → `ValueError(f"{path.name}: nesting too deep")` → the existing exit-2 path. Do not
raise the recursion limit; the input is attacker-controlled.

### R5-8 — minor — a non-UTF-8 manifest aborts the whole scan; a YAML syntax error does not

`load_k8s` catches `(yaml.YAMLError, OSError)` per file and continues with a warning
(`parse.py:303-305`), but a UnicodeDecodeError is a `ValueError` and escapes, so one stray binary
`.yaml` in the tree kills every finding with exit 2. Compose behaves the same way (defensible)
but its message omits the file name: `error: 'utf-8' codec can't decode byte 0xe9 in position
37…`. `test_non_utf8_manifest_is_skipped_with_a_warning` xfail.

Fix: catch `UnicodeDecodeError` in `_read_text` and include `path.name`; in `load_k8s` treat it
like the other unreadable-manifest cases (warn + skip) so one bad file cannot mask a whole repo.
Either direction is fine — the current split is not.

### R5-9 — minor (perf) — the edge index is rebuilt for every agent, not "once per scan"

`reachable_tree` calls `edge_index(model)` on entry (`graph.py:21-34`); `evaluate` calls
`reachable_tree` once per agent (`rules.py:76`), so the adjacency is rebuilt N times — the
docstring at `graph.py:14` says otherwise. Measured on the 60,000-edge graph: 200 BFS trees take
**7.10 s** with per-agent rebuild vs **5.08 s** with the index hoisted (identical trees,
micro-benchmark in the probe). On the dense run that is ~10% of the 20.7 s CLI wall time and it
scales with agent count.

Fix: build the index once in `evaluate` and pass it (optional parameter) into `reachable_tree`,
e.g. `reachable_tree(model, src, adj=None)`.

### R5-10 — nit — a failed diff prints git usage, not the reason

`changed.py:14-17` reports the last stderr line. Outside a repository that is a usage line:
`error: git diff failed: 'git <command> [<revision>...] -- [<file>...]'`. The ref/repo error is
lost. Fix: run `git -C root rev-parse --show-toplevel` first, or keep the first stderr line that
starts with `fatal:`.

### R5-11 — nit — a filtered report is indistinguishable from a clean one

`--changed-since` appears only on the console (`__main__.py:106-107`); `meta`/`report.json`/SARIF
carry `policy` provenance (R4-4) but nothing about the filter. A committed report cannot show
that findings were suppressed by the filter. Fix: add `meta["changed"] = {"ref": ref,
"files": n}` and mirror it in `run.properties`.

### R5-12 — nit — README sample output is stale by one field

`README.md:43` says `nodes 7  edges 11  findings 9`; the console prints
`findings 9 of 9` (the `of total` suffix predates 0.9.0 but the sample was never refreshed;
the 0.9.0 diff only bumped the version line).

---

## 3. Attack matrix (what I tried, what happened)

| Attack | Result |
|---|---|
| BFS tree vs 0.8.1 on cycles, self-loops, parallel edges, multi-hop, unreachable | **identical** model and findings (differential worktree run) |
| randomized 40 graphs × every (src, dst) pair vs `shortest_path` oracle | paths equal for every reachable pair, `None` otherwise |
| parallel edges with different labels | both labels cited (same as 0.8.1); an unrelated edge never leaks into the evidence |
| write-credential path lost in the `write_creds` precompute | no — per-holder scope matches 0.8.1 (golden test) |
| force a label from an edge not on the chosen shortest path | only same-pair parallel edges are cited, by design and unchanged |
| dense graph (60k edges) | 12.5–20.7 s, 400 findings, exit 1; `edge_index` rebuild is the visible waste (R5-9) |
| 2,000,000 / 2,000,001-byte compose and MCP | scanned / exit 2 (R5 boundary correct) |
| 500 / 501 documents | no warning / warning + first 500 (correct) |
| 2,000 / 2,001 manifests | no warning / warning + first 2,000 (correct) |
| YAML alias bomb inside 2 MB | no amplification — aliases share objects |
| deep nesting (YAML and JSON) | **RecursionError, exit 1, traceback** (R5-7) |
| non-UTF-8 compose / manifest | exit 2 / exit 2, manifest aborts whole scan (R5-8) |
| `HEAD`, `HEAD~1`, `HEAD~1..HEAD`, `HEAD~1...HEAD` | all work; exit 1 after a real change |
| repo without git | exit 2 (fails closed) |
| deleted file | excluded from the diff; findings for it are gone; exit 0, no crash |
| scan root inside the repo | **exit 0, all findings dropped** (R5-1) |
| untracked new file | **exit 0, its findings dropped** (R5-3) |
| non-ASCII path | **mangled, exit 0** (R5-4) |
| case-only rename (Windows) | **exit 0** (R5-5) |
| submodule edit | **exit 0** (R5-6) |
| compose-only change that creates BR-001 | **exit 0; unfiltered exit 1 with BR-005 critical** (R5-2) |

## 4. Tests delivered

`tests/test_review5.py` — 14 plain tests (must stay green: tree/oracle equivalence, golden
0.8.1 output, evidence semantics, per-holder write scope, grouping collapse, cap boundaries,
alias-bomb safety, changed-since deletion/missing-repo/ref-range behaviour) and 9
`strict=True` xfails, one per open finding (R5-1…R5-8; R5-7 twice, YAML and JSON). Full suite
after adding the file: **221 passed, 9 xfailed**, exit 0. No XPASS.

## 5. Not checked / deliberately skipped

- macOS APFS case-insensitivity: inferred from Windows, not run.
- Submodule matrix beyond a dirty worktree and a local commit (both leave the diff empty/`svc`).
- A compose file that grows between `stat` and `read`: not deterministically reproducible; the
  window is local and already inside the 2 MB decision — I did not treat it as a finding.
- Real GitHub runner behaviour of `action.yml changed-since` (nothing pushed).
- Peak RSS: `GetProcessMemoryInfo` sampling returned 4 MB for a Python process, so I discarded
  it rather than report a wrong number; wall times and `tracemalloc` peaks are above.

## 6. What to fix before the tag

R5-1, R5-2, R5-3, R5-4 (the filter silently hides gating findings) and R5-7 (crash instead of
exit 2). R5-5/R5-6 need an explicit decision (normalise / document+warning), R5-8 one consistent
read-error policy, R5-9 the hoist. The engine itself needs no changes: it reproduces 0.8.1
byte-for-byte and beats its performance claim.
