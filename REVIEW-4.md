# Review #4 — BlastRadius 0.8.0 (policy layer: suppressions, grouping, caps, gating)

**Verdict: request changes.** The policy layer does what it says on the happy path and I
could not break the gate: caps never change the exit code, suppressed findings are absent
from every artifact, `--no-group` reproduces 0.7.0 byte-for-byte, and every prior-review
fix still holds (183 passed after my file, 16 strict xfail for the new findings). What is
not safe to ship yet is the *precision and visibility* of the new controls: an empty
narrowing field silently turns a suppression into a rule-wide one (R4-1), a fingerprint
copied from the report does not match when a severity override is active (R4-2), `*` in an
ignore glob crosses `/` so one-level patterns over-ignore whole trees (R4-3), and a policy
file dropped into the scanned tree — which in the GitHub Action is the only way to supply
one — weakens the verdict with nothing in the output recording that it existed (R4-4).
Those four are the ones I would fix before the next tag; the rest are reporting and
semantics gaps.

Branch `review/zeus-4` (from `main` @ `v0.8.0` / `e24cd98`). `main` untouched, nothing
pushed. Deliverables: this file plus `tests/test_review4.py` (42 clean checks, 16 strict
xfails).

---

## 1. Shipped claims — verified against a command

| # | Claim | Command | Result | Verdict |
|---|---|---|---|---|
| 1 | `pytest -q` → 141 passed | `.venv/Scripts/python.exe -m pytest -q` on unchanged `main` | `141 passed in 8.25s`, exit **0** | **holds** |
| 2 | A fresh clone of v0.8.0 passes 141 tests and scans both fixtures | `git clone --branch v0.8.0` into scratch, then `pytest -q` and `python -m blastradius scan …` from the clone | package resolves to the clone (`clone-080/blastradius/__init__.py`, `0.8.0`); `141 passed in 9.43s`; `fixtures/vulnerable` → `nodes 7 edges 11 findings 9`, exit **1**; `fixtures/safe` → `nodes 5 edges 7 findings 2`, exit **0** | **holds** |
| 3 | README sample output block | real run of `scan fixtures/vulnerable` | 14/14 lines identical (same `0.8.0`, `nodes 7 edges 11 findings 9`, `critical 3 high 4 medium 2 low 0`, same nine rows in the same order, including `high BR-001 support-bot can reach 2 data stores`), except the Windows header separator (`fixtures\vulnerable` vs `fixtures/vulnerable`) and the PATH rule being one dash short (R4-15) | **holds** |
| 4 | Remote tag v0.8.0 is the reviewed commit | `git ls-remote --tags origin` | `refs/tags/v0.8.0 → d46a029…`, peeled `v0.8.0^{} → e24cd98…` (= local `HEAD`) | **holds** |
| 5 | `--no-group` gives the 0.7.0 output back | 0.7.0 worktree (`cf60c42`) vs 0.8.0 `--no-group` on both fixtures | findings.json **identical** (10 findings vulnerable, 6 k8s) | **holds** |
| 6 | Baseline after the grouping change (README note) | 0.7.0 baseline → 0.8.0 default vs `--no-group` | default: `new since baseline: 1`, exit 1; `--no-group`: `0`, exit 0 — exactly the documented one-time regeneration | **holds** |
| 7 | Suppressed findings absent from every output and the baseline | rule-only BR-004 suppression | suppressed 2 (hand count 2); absent from findings.json, results.sarif, report.html, report.md; a baseline built that run holds only the BR-001 group; removing the suppression → `new since baseline: 2`, exit 1 | **holds** |
| 8 | Counts agree across artifacts | 3 criticals, `max_findings: 1` | findings.json 1, SARIF results 1, report.json `{total 3, shown 1, suppressed 0, truncated 2}`, SARIF `runs[0].properties` identical, HTML `Truncated by cap: 2`, MD `Truncated by output cap: 2`, console `findings 1 of 3 … truncated 2`; exit **1** (gating unaffected) | **holds** (see R4-7 for the `total` meaning) |
| 9 | Scale claim (grouping collapses BR-001 pairs) | 60 agents × 10 datastores | 1200 findings (600 pairs) → 660 grouped in **1.6 ms**; grouped findings.json 660; `--no-group` 1000 (default cap trims 200) | **holds** |
| 10 | Config validation | 20 invalid configs (below) | every one → `PolicyError` and CLI exit **2**; `--max-findings 0` → argparse exit **2** | **holds** |
| 11 | Prior fixes (R3) still green | full suite + live spot checks | suite green; containerPort-only Deployment → no BR-003; ClusterIP + `externalIPs` → BR-003; `prod/pg` + `dev/pg` both modeled | **holds** |
| 12 | Exit codes 0/1/2 | safe / findings / missing dir / bad config | 0 / 1 / 2 / 2 | **holds** |

Config matrix exercised, all rejected with exit 2: unknown key (`severty`), `group: "false"`,
`group: 1`, `max_findings: true|0|-1|1.5`, `group_detail: 0`, top-level list, bad level,
unknown rule, non-scalar level, `suppress` not a list, missing `rule`, blank `owner`,
unknown suppress key, non-string `artifact`, non-list `path`, `ignore: [1]`,
`ignore: "legacy/**"`.

---

## 2. Findings

`file:line` against `main` @ `v0.8.0` (`e24cd98`). Severity vocabulary as in REVIEW-3:
**blocker** (ships a wrong security verdict on normal input), **major** (false
negative/positive or silent security-relevant behaviour on ordinary input), **minor**
(wrong metadata/degraded artifact), **nit**.

### R4-1 — major — An empty narrowing field silently widens the suppression to the whole rule

`blastradius/policy.py:120-128` (validation accepts `""` / `[]`) and `policy.py:168-175`
(the filter is skipped whenever the field is falsy).

```yaml
suppress:
  - rule: BR-004
    artifact: ""     # or fingerprint: "" / path: "" / path: []
    reason: ""
    owner: "@zeus"
```

| Case | Expected | Actual |
|---|---|---|
| `artifact: ""` | `PolicyError` at load — a narrowing field is present but empty | loads; `suppressed: 1`, all BR-004 gone |
| `fingerprint: ""` | same | loads; rule-wide suppression |
| `path: ""` | same | loads; rule-wide suppression |
| `path: []` | same | loads; rule-wide suppression |

`artifact: ""` is what a generator or a half-edited config emits; the result is a
rule-wide suppression (including `BR-005 critical`) with no warning beyond the aggregate
`suppressed` counter. A rule-only entry should be the *only* way to say "suppress this
rule", and it is spelled by omitting the field.

**Fix** — reject present-but-empty values:

```python
if "artifact" in item and (not isinstance(item["artifact"], str) or not item["artifact"].strip()):
    raise PolicyError(f"config {label}: artifact must be a non-empty glob")
if "fingerprint" in item and (not isinstance(item["fingerprint"], str) or not item["fingerprint"].strip()):
    raise PolicyError(f"config {label}: fingerprint must be a non-empty string")
if "path" in item:
    values = [item["path"]] if isinstance(item["path"], str) else item["path"]
    if not isinstance(item["path"], (str, list)) or not values \
            or not all(isinstance(p, str) and p for p in values):
        raise PolicyError(f"config {label}: path must be a node id or a non-empty list of node ids")
```

Tests: `test_empty_artifact_string_is_rejected`, `test_empty_path_list_is_rejected`,
`test_empty_fingerprint_is_rejected`.

### R4-2 — major — The fingerprint a report shows cannot be used in a suppression; dead suppressions are silent

`blastradius/policy.py:168` (fingerprint compared against the *raw* rule finding) with
`policy.py:252-255` (the severity override is applied **after** the suppression check);
`blastradius/report.py:44-57` and SARIF `partialFingerprints` expose the post-override hash.

Repro: project with an exposed `pg`; policy `severity: {BR-003: medium}`; scan; take
`runs[0].results[…].partialFingerprints["blastradius/v1"]` for BR-003; add a suppression
with that exact fingerprint and keep the override.

| Suppression fingerprint taken from | `suppressed` | Finding left |
|---|---|---|
| the report/SARIF (post-override) | **0** | yes |
| `rules.evaluate()` before the override | 1 | no |

The documented precision mechanism is unusable in the documented combination
(`severity` + `suppress`), and nothing warns. Separately, *any* suppression that matches
nothing (stale fingerprint, wrong artifact, typo) is silent: `warnings: []`.

Fail-closed — the finding is still reported — so this is not a bypass, but a suppression
that looks active and is not is exactly the control-validation failure this layer exists
to prevent.

**Fix** — normalize first, and match either form, then warn per unmatch:

```python
raw = finding
overridden = dict(finding)
if finding["rule"] in policy.severity:
    overridden["severity"] = policy.severity[finding["rule"]]
matched = next((item for item in active
                if _is_suppressed(raw, artifact, [item])
                or _is_suppressed(overridden, artifact, [item])), None)
if matched:
    matched_ids.add(id(matched)); suppressed += 1; continue
# after the loop
for item in active:
    if id(item) not in matched_ids:
        warnings.append(f"suppression for {item['rule']} matched no finding ({item['owner']})")
```

Tests: `test_suppression_accepts_the_fingerprint_the_report_shows`,
`test_unmatched_suppression_warns`.

### R4-3 — major — `*` crosses `/`, and `**/x` does not match a root-level `x`

`blastradius/policy.py:152-161` (`fnmatch.fnmatchcase`, which translates `*` to `.*`).

| artifact | pattern | actual | expected |
|---|---|---|---|
| `deploy/prod/app.yaml` | `deploy/*` | **ignored** | not ignored (one segment) |
| `a/b/c.yaml` | `a/*.yaml` | True | False |
| `x/y/mcp.json` | `*.json` | True | arguably False |
| `fixtures/x.yaml` | `**/fixtures/*.yaml` | **False** | True (root counts as "any depth") |

Both directions are silent: an over-broad pattern hides findings from reports *and* from
the gate; a `**/`-prefixed pattern that the author expects to match does nothing. The
repo's own examples (`legacy/**`, `.github/**`) imply segment-aware globbing, so users
will write `deploy/*` next.

**Fix** — a 12-line segment translator, validated against every existing `test_policy.py`
case and the new ones:

```python
import re
def _glob_regex(pattern):
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):   out.append("(?:[^/]+/)*"); i += 3
        elif pattern.startswith("**", i):  out.append(".*");          i += 2
        elif pattern[i] == "*":            out.append("[^/]*");       i += 1
        elif pattern[i] == "?":            out.append("[^/]");        i += 1
        else:                              out.append(re.escape(pattern[i])); i += 1
    return re.compile("^" + "".join(out) + "$")

def _artifact_match(artifact, pattern):
    pattern = pattern.replace("\\", "/")
    if pattern.startswith("./"):
        pattern = pattern[2:]
    return bool(_glob_regex(pattern.lstrip("/")).match(artifact))
```

(`a/**` still matches everything under `a/`; `.github/**` still does not match
`mygithub/…`; `./legacy/**` still works.)

Test: `test_star_glob_does_not_cross_directories`.

### R4-4 — major — The policy file is attacker-controlled in a PR and leaves no trace in any output

`blastradius/policy.py:20,59-77` (discovery inside the scanned root), `__main__.py:27`
(loaded once, never reported); `action.yml` has no `config` input.

Repro: a project whose only finding is one critical `BR-005` (write tool) exits **1**.
Add `.blastradius.yaml` with

```yaml
severity:
  BR-005: low
suppress:
  - rule: BR-003
    reason: "accepted risk"
    owner: "@someone"
```

→ exit **0**. Nothing in stdout, `report.json`, or `results.sarif` records that a policy
file was applied, which file, that a rule was re-graded, or that the suppression matched
nothing (verified: `report.json` has no `policy` key; SARIF `run.properties` is only
`{total, shown, suppressed, truncated}`). With
`uses: obiriandrewm-create/blastradius@v0.8.0` the only policy path is the one inside the
checked-out PR tree.

This is the feature working as designed; the defect is that a security verdict changed
and the artifact a reviewer reads cannot tell. On a public repo with the Action, a
contributor can quiet the scanner in their own PR.

**Fix** — make the policy part of the output, and the trust boundary part of the docs:

- `PolicyResult.meta()` → `{"overrides": len(policy.severity), "suppressions": len(active),
  "ignored": n}`; add `policy: {"path": …, "sha256": …}` to `to_json`/SARIF
  `run.properties` and one console line: `policy: .blastradius.yaml (1 override, 1 suppression, 0 ignored)`.
- `action.yml`: add a `config` input, and document that `--config` must point at a file
  from the trusted ref (or at least that a policy file in the PR tree is code review
  material).

Test: `test_policy_source_and_effect_are_recorded`.

### R4-5 — minor — Impossible dates raise a bare `ValueError` from PyYAML

`blastradius/policy.py:71-74` catches `yaml.YAMLError`/`OSError` only; the timestamp
constructor runs before validation (`policy.py:129-133`).

| `expires` | expected | actual |
|---|---|---|
| `2026-02-30` | `PolicyError: config .blastradius.yaml suppress[1]: expires must be YYYY-MM-DD` | `ValueError: day is out of range for month`, CLI exit 2 with `error: day is out of range for month` (no file name) |
| `2026-13-01` | same | `ValueError: month must be in 1..12` |
| `not-a-date` | PolicyError | PolicyError (correct) |

The CLI exit code is right; the message and the exception type are not, and embedders
catching `PolicyError` (a `ValueError` subclass) will not catch this.

**Fix** — `except (yaml.YAMLError, OSError, ValueError) as exc: raise PolicyError(f"config
{config_path.name}: {exc}")` — safe for the constructor case observed here; the
alternative is to type-check `expires` as a string before `safe_load`.

Test: `test_impossible_yaml_date_raises_policy_error`.

### R4-6 — minor — `ignore` drops findings with no count anywhere

`blastradius/policy.py:247-248`; `PolicyResult.meta()` (`policy.py:40-46`); README
"Suppressed findings are absent from every output".

Repro: `ignore: ["mcp.json"]` → 2 BR-004 disappear, `suppressed: 0`, `total` drops; no
`ignored` counter in console, report.json, SARIF, HTML or Markdown. The only way to notice
is to diff two runs.

**Fix** — count ignored findings and expose `ignored` next to `suppressed`/`truncated` in
`meta()`, the console line, the HTML/MD notes and SARIF `run.properties`.

Test: `test_ignored_findings_are_counted_in_meta`.

### R4-7 — minor — The cap can hide findings at/above the gate threshold, and `total` means two things

`blastradius/policy.py:259-267`; `__main__.py:51,78-90`; `report.py:183-185,267,329`.

Repro: 3 critical BR-005, `max_findings: 1`.

| Surface | Shows |
|---|---|
| exit code | **1** (gating sees all 3) — correct |
| findings.json / SARIF results / HTML cards / MD | 1 critical |
| report.json `summary` | `{critical: 1, total: 3, shown: 1, truncated: 2}` |
| HTML stat "Total" | 1 |
| Markdown summary table | Total 1 |
| console | `findings 1 of 3` … `critical 1` … `truncated 2` |

So `total` is pre-cap in report.json and post-cap in HTML/Markdown, and a consumer summing
the severity counts gets 1 where `total` says 3. The two omitted criticals are absent from
the security tab (SARIF `run.properties.truncated` is not rendered by GitHub).

Gating is defensible — the job fails, so the cap cannot make CI pass. The reporting is
not: the human artifact understates criticals with no in-report marker. At default
settings this needs >1000 findings; `--no-group` on the 1,200-finding reproduction
truncated 200.

**Fix** — always keep findings at/above `--fail-on` and cap only the tail below it (cap
per severity bucket if needed); emit a synthetic "N findings omitted by cap" SARIF
notification/result; and make `total` unambiguous (`findings_total` for the full count,
`total` = shown, or drop one).

Test: `test_cap_does_not_drop_critical_findings_from_reports`.

### R4-8 — minor — A capped `findings.json` never converges as a baseline

`__main__.py:41-48` compares the baseline against `result.all_findings` (uncapped) while
`policy.py:260-267` caps the file the README tells users to feed back.

Repro: 2 criticals, `max_findings: 1` → run 1 exit 1, `out/findings.json` holds 1
fingerprint; run 2 `--baseline out/findings.json` → `new since baseline: 1`, exit 1. It
stays 1 forever.

**Fix** — write the full list to a separate artifact (`findings.all.json`) or add
`--baseline-out`; or persist the omitted fingerprints in report.json and teach
`load_baseline` to read them; document the cap→baseline coupling.

Test: `test_capped_findings_json_converges_as_a_baseline`.

### R4-9 — minor — A group keeps only the worst member's severity; mixed write/read targets are indistinguishable

`blastradius/policy.py:208-221`; `rules.py:84-107`.

Repro: agent with a write tool to `cache` and read access to `pg` → raw pairs
`high (cache, T1565.001)` + `medium (pg, T1213)`; the group is
`bot can reach 2 data stores`, severity high, targets `["cache", "pg"]`, evidence
`2 data stores reachable; showing 2: cache, pg`. Nothing says `pg` is read-only.

**Fix** — `targets: [{"name": "cache", "severity": "high"}, {"name": "pg", "severity": "medium"}]`
(or keep names and add `write_targets`) and mention the split in the evidence line.

Test: `test_group_targets_carry_their_severity`.

### R4-10 — minor — Suppressing one pair renames and re-fingerprints the survivor

`blastradius/policy.py:257-258` (grouping runs after suppression), `:204-206` (a singleton
is returned untouched), `report.py:44-57` (title is part of the fingerprint).

| Run | Finding | fingerprint |
|---|---|---|
| no suppression | `bot can reach 2 data stores` | `df7c0369…` |
| `suppress path: [agent:bot, datastore:pg]` | `bot can reach cache` | `7c280af5…` |

A baseline taken before the suppression reports the survivor as new although nothing in
the repo changed. The report also reads as if the agent could only reach `cache`; the
suppressed target is only visible in the aggregate count.

**Fix** — drop `title` from `finding_fingerprint` (the group's path *is* the worst member's
path, which the survivor keeps, so identity becomes stable across suppression), and note
the one-time fingerprint change next to the existing baseline note; or group before
suppression and keep `count` at its pre-suppression value.

Test: `test_suppressing_one_pair_keeps_the_surviving_pair_identity`.

### R4-11 — minor — `ignore`/`suppress` artifact matching only sees the head node's file

`blastradius/report.py:88-107` (`_artifact` uses `path[0]`); `policy.py:246`.

Repro: agent in `bot.yaml`, datastore + NodePort Service in `legacy/pg.yaml`,
`ignore: ["legacy/**"]` → BR-003 (head = datastore) is dropped, BR-001
`bot can reach legacy-pg` (head = bot.yaml) stays.

Judgement call: if "artifact = the file that declares the finding's head" is the intended
contract, document it with this example; otherwise match any node on the path (the model
is already in hand). Test `test_ignoring_a_manifest_drops_findings_that_use_its_nodes` is a
strict xfail that should be deleted if the current contract is the decision.

### R4-12 — nit — Two policy files: `.yaml` silently wins over `.yml`

`policy.py:20,66-68`. With both present, `group: false` in `.yaml` and `group: true` in
`.yml`, the scan uses `.yaml` and never mentions the other file. Warn once, or require
`--config`.

### R4-13 — nit — Duplicate keys in the policy file are last-wins with no error

`policy.py:72` (`yaml.safe_load`). `max_findings: 1` followed by `max_findings: 5` parses
as 5. A `SafeLoader` subclass that raises on duplicates is ~10 lines; or document.

### R4-14 — nit — Expiry semantics are undocumented and timezone-dependent; one dead field

- `policy.py:233-242`: `expires` is an inclusive **local** date (`date.today()`), so a
  suppression is active through that day in the runner's timezone and UTC+14/−12 runners
  disagree for up to a day. Verified: `expires: today` suppresses, `expires: yesterday`
  warns `expired on …`. Document (inclusive, local) or switch to UTC.
- `policy.py:57`: `Policy.path` is set by `load()` and never read. Delete it, or use it
  for the R4-4 reporting.

### R4-15 — nit — The README sample table's PATH rule is one dash short

`README.md:46`. The real run prints a 42-dash rule under `PATH` (longest path
`agent:support-bot -> secret:OPENAI_API_KEY`); the README block has 41. Everything else in
the block matches a real run. Cosmetic only.

### FYI — a severity override changes the baseline fingerprint

Verified: byte-identical tree, add `severity: {BR-003: medium}` → `new since baseline: 1`.
`report.py:44-57` deliberately includes severity ("an escalation … does"), but the README
baseline note only covers grouping. One sentence there saves a support question.

---

## 3. Attack matrix (what I tried, what happened)

| Attack | Result |
|---|---|
| rule-only suppression | suppresses every pair, `suppressed` = pair count (2/2) |
| `path` prefix `agent:bot` vs `agent:bot2` | held — element-wise path match, bot2 untouched |
| exact pair suppression `path: [agent:bot, datastore:pg]` | held — 1 suppressed, survivor is the cache pair |
| empty `artifact` / `fingerprint` / `path` / `path: []` | **overreach** (R4-1) |
| fingerprint from report + severity override | **no-op** (R4-2) |
| unmatched/stale suppression | **silent** (R4-2) |
| expiry: today / yesterday / tomorrow | held (inclusive local date) |
| `expires: 2026-02-30`, `2026-13-01` | **bare ValueError**, exit 2 (R4-5) |
| `expires: not-a-date` | held (PolicyError) |
| ignore/`suppress` glob `deploy/*` vs `deploy/prod/app.yaml` | **ignored (overreach)** (R4-3) |
| `**/fixtures/*.yaml` vs `fixtures/x.yaml` | **no match (underreach)** (R4-3) |
| ignore before suppression | held, but ignored findings are uncounted (R4-6) |
| severity override before/after suppression | **ordering surprise** (R4-2) |
| override flips exit code (high→medium→critical) | held (documented) |
| grouping: 2 pairs, worst member, count/targets/more_targets | held |
| grouping: 12 pairs, `group_detail: 3` | held (count 12, 3 targets, 9 more) |
| grouping: singleton passthrough | held (finds raw pair) |
| grouping: namespaced agent `prod/bot` | held (`prod/bot can reach 2 data stores`) |
| grouping: mixed write/read | held for severity/MITRE, **loses per-target severity** (R4-9) |
| suppress one pair of a group | **survivor renamed/re-fingerprinted** (R4-10) |
| `--no-group` vs 0.7.0 findings.json | **identical**, both fixtures |
| 0.7.0 baseline → 0.8.0 grouped | 1 new, documented; `--no-group` → 0 |
| cap 1 with 3 criticals | exit 1; **2 criticals absent from reports** (R4-7) |
| cap meta in SARIF/report.json/HTML/MD/console | agree on `total/shown/suppressed/truncated` |
| capped findings.json as baseline | **never converges** (R4-8) |
| `max_findings` 0/-1/true/1.5, `--max-findings 0` | rejected, exit 2 |
| `group: "false"`, `group: 1` | rejected, exit 2 |
| unknown keys/rules/levels, wrong-shape fields | rejected, exit 2 |
| `--config` outside root / a directory / `.yml` name | held (loads / exit 2 / discovered) |
| CLI `--max-findings`/`--no-group` vs file | held (CLI wins) |
| two policy files | `.yaml` silently wins (R4-12) |
| duplicate keys | last-wins silently (R4-13) |
| policy file dropped in a PR | **verdict changes with no trace** (R4-4) |
| HTML with policy meta | no `<script>`, `<iframe>`, `javascript:`, `onerror=`, `onload=` |
| SARIF shape | 8 rules, `ruleIndex` consistent, `partialFingerprints` present, `run.properties` meta |
| exit codes 0/1/2 | held |
| R3 k8s fixes | containerPort-only → no BR-003; externalIPs → BR-003; two namespaces kept |

---

## 4. Tests delivered

`tests/test_review4.py` — 58 cases: **42 clean checks** that pass now (suppression scope,
expiry boundary, expired warnings in all reports, absence from every output and from the
baseline, grouping shape/count/detail/namespacing, `--no-group` parity, severity→exit
code, 20-case config matrix, CLI precedence, SARIF consistency, HTML safety, exit codes,
R3 spot checks) and **16 strict xfails**, one per open finding/sub-case (R4-1×3, R4-2×2,
R4-3, R4-4, R4-5, R4-6, R4-7, R4-8, R4-9, R4-10, R4-11, R4-12, R4-13).

Verified with `--runxfail`: every xfail fails on its documented assertion (`DID NOT
RAISE PolicyError`, `assert 0 == 1 suppressed`, `total 0 == 1`, `.blastradius.yaml not in
stdout`, `ValueError: day is out of range`, `KeyError: 'ignored'`, `1 critical == 3`,
`1 == 0` exit, `all(dict… )` false, `7c280af5 != df7c0369`, BR-001 survives, `assert False`
warning, `DID NOT RAISE`), not on an unrelated error. `strict=True` makes the suite fail
if a fix lands without promoting the test.

Full suite with this file: `183 passed, 16 xfailed in 13.49s`.

---

## 5. Not checked / deliberately skipped

- Symlinked policy file on Windows (needs Developer Mode; not exercised here).
- The 1,300-node / 18 s benchmark; the grouping claim is reproduced at 60 agents × 10
  datastores (1,200 findings, 600 of them BR-001 pairs → 660 grouped, 1.6 ms for the
  grouping step).
- PyYAML alias bombs / resource exhaustion in the config file (shared anchors only; not
  fuzzed).
- Whether BR-001 should group across agents (per-agent is the documented unit).
- GitHub Actions runner behaviour for the Action (read, not executed: it has no `config`
  input — part of R4-4).

---

**Risk if shipped as-is:** default 0.8.0 behaviour (no policy file) is sound — README
output matches, `--no-group` restores 0.7.0 exactly, caps cannot pass the gate, and no
prior fix regressed. The risk is concentrated in the policy layer: silent over-suppression
through empty fields (R4-1) or one-level globs (R4-3), suppressions that silently never
match (R4-2), and a policy file that changes the verdict with no trace in console or SARIF
(R4-4). On a repo that runs the Action against PRs, R4-4 is a quiet gate knob for anyone
who can edit the branch. Fix R4-1..R4-4 before the next tag; the rest are reporting
quality, except R4-8, which breaks the documented baseline workflow once a cap bites.
