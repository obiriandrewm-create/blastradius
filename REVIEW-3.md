# Review #3 — BlastRadius 0.6.0 (Kubernetes input, HTML report, baseline/SARIF)

**Verdict: request changes.** Both new surfaces work on the happy path and the shipped
claims check out, but the Kubernetes path is not safe to ship as a detection surface:
one blocker-level false positive rule (R3-1) fires on almost every real manifest, six
major parser gaps (R3-2..R3-7) silently miss or crash on normal input, and the HTML
report holds up under every escaping attack I could mount. Baseline/SARIF regressions:
none found.

Branch `review/zeus-3` (from `main` @ `v0.6.0`, tag `v0.6.0`). `main` untouched, nothing
pushed. Deliverables: this file plus `tests/test_review3.py` (9 clean checks, 14 strict
xfails; full suite 111 passed / 14 xfailed).

Method: read `REVIEW.md`, `REVIEW-2.md`, `FIXES.md`, `ROADMAP.md`, then attacked each
surface with throwaway scripts under the scratch dir (never `python -c`), re-ran the
repo's own suite, drove the HTML report in a real Chromium over `file://`, and checked
every ATT&CK ID against attack.mitre.org.

---

## 1. Shipped claims — verified against a command

| # | Claim | Command | Result | Verdict |
|---|---|---|---|---|
| 1 | `pytest -q` → 102 passed | `.venv/Scripts/python.exe -m pytest -q` | `102 passed in 1.91s` on `main`; `111 passed, 14 xfailed` after adding `tests/test_review3.py` | **holds** |
| 2 | `scan fixtures/vulnerable` → 10 findings, exit 1; `fixtures/safe` → exit 0 | `python -m blastradius scan fixtures/vulnerable` | `nodes 7 edges 11 findings 10`, `critical 3 high 5 medium 2`, exit **1**; safe: 0 findings, exit **0** | **holds** |
| 3 | `scan fixtures/k8s/vulnerable` → BR-003 exposed Service + BR-007 hostNetwork | same, k8s fixture | 6 findings, exit 1: `BR-003 postgres is exposed by a Kubernetes Service`, `BR-007 mcp-agent uses host networking`, plus BR-001/BR-002×2/BR-004 | **holds** |
| 4 | `--format html` → `report.html` renders from `file://`, no console errors | `scan … --format html`, then Chromium over `file:///…/report.html` | renders (`readyState complete`, 4 SVG nodes, 6 cards), **0** `<script>`, **0** `<link>`, **0** `<img>`, **0** subresource loads → nothing can raise a console error | **holds** |
| 5 | `--baseline` gates only new findings | `scan … --fail-on none` then `scan … --baseline out/findings.json --fail-on high` | `new since baseline: 0`, exit 0; new `hostNetwork`/new write tool → exit 1 (R3 test + `tests/test_baseline.py`) | **holds** |
| 6 | SARIF catalog includes BR-007/BR-008 | parse `results.sarif` | 8 rules, `BR-007 → T1041`, `BR-008 → T1611`, `ruleIndex` consistent, `semanticVersion 0.6.0` | **holds** |
| 7 | README sample output (block at line 42) | compare with a real run | says `BlastRadius 0.1.0`, `edges 10`, `findings 9`; actual `0.6.0`, `edges 11`, `findings 10` | **stale** (R3-13) |
| 8 | README Action snippet `uses: …@v0.3.0` | compare with `git tag` | `v0.3.0` predates Kubernetes, BR-007/BR-008 and the HTML report — the snippet pins a tag without the features this release ships | **stale** (R3-13) |
| 9 | README scope: "Deployments, StatefulSets, DaemonSets, Pods, Services, Secrets" | parser probes | all six parse; `Job`/`CronJob` also parse but are undocumented (harmless) | **holds** |
| 10 | README "no network calls" | Chromium resource timeline | 0 resource entries | **holds** |
| 11 | `action.yml` inputs/outputs match README | read `action.yml` | `path/out/fail-on/baseline/python-version`, output `sarif-file` — matches; description still says "Docker Compose + MCP configs" | **holds** (description stale, R3-13) |

### Prior-review fixes still green at 0.6.0

The 102 tests that encode BUG-1..BUG-18 pass unchanged. Four live spot checks
(re-run, not inferred from the suite):

| Prior fix | Check | Result |
|---|---|---|
| BUG-1 datastore classification | `registry:5000/postgres`, `bitnami/postgresql`, `mongo-express` | datastore=True, True, False |
| BUG-6 `container_name` alias | agent `DB_URL` host `pg-alias` | `agent:bot → datastore:pg` network edge present |
| BUG-13 BR-006 spoofing | `MONKEY` vs `MCP_API_KEY` | flagged / suppressed |
| BUG-15 wrong-shape field | `ports: "5432:5432"` | `error: … ports must be a list`, exit 2 |

---

## 2. Findings

`file:line` is against `main` @ `v0.6.0`. Severity vocabulary: **blocker** (ships a
wrong security verdict on normal input), **major** (false negative/positive or crash on
normal input), **minor** (wrong metadata, degraded artifact), **nit**.

### R3-1 — blocker — Kubernetes ports are never normalized; BR-003 invents a published port and misses the real ones

`blastradius/parse.py:283-284` (`ports` = raw `containerPort` strings) + `blastradius/rules.py:139-151` (compose fallback).

A `containerPort` is pod-internal. `load_k8s` puts it in the same `ports` field the
compose parser uses for *host* publishes, so BR-003's compose fallback treats it as a
host publish. `hostPort`, `hostIP` and Service `externalIPs` are never read at all.

| Case | Manifest | Expected | Actual |
|---|---|---|---|
| a | postgres Deployment with `containerPort: 5432`, **no Service** | no BR-003 | `BR-003 high "pg publishes a port on all interfaces"`, evidence `compose: services.pg.ports=5432` |
| a′ | same + `ClusterIP` Service | no BR-003 | same high finding |
| b | `containerPort: 5432, hostPort: 5432, hostIP: 127.0.0.1` | no BR-003 (loopback only) | same high finding — loopback and 0.0.0.0 are indistinguishable |
| c | `containerPort: 5432, hostPort: 5432` (all interfaces) | BR-003 citing `hostPort` | BR-003 fires, evidence cites `ports=5432`, no mention of `hostPort` |
| d | `ClusterIP` Service with `externalIPs: ["203.0.113.9"]`, datastore has no `containerPort` | BR-003 | **no finding** |

Because `--fail-on high` is the default, every k8s scan of a datastore Deployment fails
CI whether or not anything is published. The repo's own `SAFE` fixture
(`tests/test_k8s.py:66`) omits `ports`, which is why the suite never sees this.

**Fix** — publish only host ports, and treat `externalIPs` as exposure:

```python
# parse.py, replacing the containerPort list (~283)
ports = []
for c in containers:
    for p in c.get("ports") or []:
        if isinstance(p, dict) and p.get("hostPort"):
            ports.append({"host_ip": str(p.get("hostIP") or ""),
                          "published": p.get("hostPort"),
                          "raw": f"hostPort={p.get('hostPort')} "
                                 f"hostIP={p.get('hostIP') or '0.0.0.0'}"})
# parse.py, in the Service loop (~323)
exposed = service_type in ("NodePort", "LoadBalancer") or bool(spec.get("externalIPs"))
if exposed and selector and all(labels.get(k) == v for k, v in selector.items()):
    ...
```

`is_exposed()` then does the host-IP work it already does for compose (127./::1
suppressed), and BR-003 stops needing a compose-shaped fallback for k8s nodes.

### R3-2 — major — Malformed manifest shapes crash with a traceback and exit 1 (not 2)

`blastradius/parse.py:250-262` — `metadata`, `labels`, `selector` and Secret `data` are
used with `.get()`/`.keys()` without validation; `blastradius/__main__.py:19` catches only
`FileNotFoundError/ValueError/JSONDecodeError`.

| Manifest | Actual |
|---|---|
| `metadata: "oops"` | `AttributeError: 'str' object has no attribute 'get'`, traceback, **exit 1** |
| `metadata.labels: "app=x"` + LoadBalancer Service | same AttributeError |
| Service `selector: "app=x"` | `AttributeError: 'str' object has no attribute 'items'` |
| Secret `data: [aGVsbG8=]` | `AttributeError: 'list' object has no attribute 'keys'` |

Exit 1 is the CLI's "findings at or above threshold" code, so CI reports a *gating
failure* for a file it could not read, and README promises exit 2 with no traceback.
`load_compose` already does this correctly (BUG-5/BUG-15 precedent) — the k8s path
skipped that work.

**Fix** — one helper, used for every mapping the parser touches:

```python
def _mapping(value, path, where):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{path.name}: {where} must be a mapping")
    return value
# meta = _mapping(doc.get("metadata"), path, "metadata")
# labels = _mapping(meta.get("labels"), path, f"{name}.metadata.labels")
# spec/template/selector/Secret.data/stringData likewise
```

### R3-3 — major — Service DNS names never resolve to their workloads (BR-001/007/008 blind spot)

`blastradius/parse.py:312-326` collects Services only to mark exposure; `host_map`
(`parse.py:397-401`) contains workload names only.

An agent configured the normal way — `postgres://…@pg-svc:5432/app`, where `pg-svc` is a
Service fronting a Deployment named `pg-db` — produces **no edge at all**, so no BR-001,
no BR-007/BR-008 on the path. The shipped fixture only works because its Deployment and
Service are both named `postgres`.

Repro (`tests/test_review3.py::test_r3_service_dns_name_reaches_its_workload`): Deployment
`pg-db` (`app: pg`) + NodePort Service `pg-svc` selecting it + agent env
`DB_URL=postgres://reader:x@pg-svc:5432/app` → findings `{BR-003, BR-004}`; expected
`BR-001` too.

**Fix** — record the alias while the selector match is already in hand:

```python
# load_k8s: aliases = {} … inside the selector match:
aliases.setdefault(name, _workload_name)          # k8s Service name → workload name
# build_model, after host_map is built:
for alias, workload in k8s.get("aliases", {}).items():
    if workload in host_map:
        host_map.setdefault(alias, host_map[workload])
```

Three lines, and every k8s repo laid out the normal way becomes reachable.

### R3-4 — major — Namespaced objects collide on the bare name (lost exposure, merged nodes, duplicate fingerprints)

`blastradius/parse.py:255` (`name = meta.get("name")`) with dicts keyed by that name at
`:262`, `:302`, `:309`.

Two Deployments named `pg` in `prod` and `dev` collapse to one node (`datastore:pg`), one
of them silently disappears, and exposure computed on the discarded entry object is lost:
a LoadBalancer Service in `prod` selecting `prod`'s labels produced **no BR-003 at all**
(`exposed False`, 1 datastore node). The surviving node also makes both findings
fingerprint-identical, so a baseline suppresses the other namespace's finding.

**Fix** — qualify identity where a namespace exists, and warn on a duplicate:

```python
namespace = str(meta.get("namespace") or "")
key = f"{namespace}/{name}" if namespace else name        # services/agents/secret maps
node_id = f"{ntype}:{key}"                                # node ids, host_map, fingerprints
```

Note this changes fingerprints for namespaced manifests (one baseline re-run). A
warning-only variant is smaller but leaves the tool unable to tell the two apart.

### R3-5 — major — Privileged `initContainers` are invisible to BR-008

`blastradius/parse.py:267` (`spec.get("containers")` only) → `:282` privileged scan.

A privileged init container escapes to the host exactly like a privileged app container
(T1611 lists privileged containers as the mechanism). Repro: agent Deployment with
`initContainers: [{securityContext: {privileged: true}}]` → **0 findings**; expected BR-008.

**Fix**

```python
containers = [c for c in (spec.get("containers") or []) if isinstance(c, dict)]
init = [c for c in (spec.get("initContainers") or []) if isinstance(c, dict)]
privileged = any((c.get("securityContext") or {}).get("privileged")
                 for c in containers + init)
```

(Keep `image` from `containers[0]`; init images are not the workload's identity.)

### R3-6 — major — Kubernetes manifests are silently ignored when a compose file exists

`blastradius/parse.py:336-347` — `k8s` is loaded only `if not compose_path`, and nothing
warns.

A repo with `docker-compose.yml` for local dev and `k8s/` for deploy is the common case;
the k8s half is never scanned and the run looks clean. Repro: compose + one Deployment
manifest → nodes `{service:api}` only, warnings `['no MCP servers found']`.

**Fix** — always load, merge with compose winning, and say so:

```python
k8s = load_k8s(root)
if compose_path:
    compose_services = load_compose(compose_path)
    for name in set(compose_services) & set(k8s["services"]):
        warnings.append(f"{name}: defined in compose and Kubernetes; using compose")
    k8s["services"].update(compose_services)
services = k8s["services"]
```

### R3-7 — major — Only top-level manifests are discovered; the standard `k8s/` layout exits 2

`blastradius/parse.py:240` — `root.glob("*.y*ml")` (and `:340` for `files.k8s`).

`k8s/base/pg.yaml`, `deploy/*.yaml`, `manifests/` — the layout every real repo uses — is
not found, and the run fails with `error: no docker-compose, MCP config or Kubernetes
manifests found in …`, exit 2. The message says the tool found nothing, so the user
concludes Kubernetes is unsupported rather than unread.

**Fix**

```python
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "out"}
files = sorted(p for p in root.rglob("*.y*ml")
               if p.name not in COMPOSE_NAMES
               and not SKIP_DIRS & set(p.relative_to(root).parts))
```

`files.k8s` then needs to be per-finding, not one path (see R3-8).

### R3-8 — minor — Kubernetes findings cite compose syntax and the wrong file

`blastradius/rules.py:88` (`compose: services.X.image=…`), `:225` (`compose: services.X.network_mode=host`),
`:245` (`compose: services.X.privileged=true`), and `blastradius/report.py:88-96`
(`_artifact` falls back to `files["k8s"]` = the *first* yaml file).

Every k8s finding's evidence names a compose field that does not exist, and in a
multi-file scan the SARIF `artifactLocation.uri` is `a-first.yaml` for a finding that
came from `b-second.yaml` — GitHub code scanning then annotates the wrong file. Repro:
`tests/test_review3.py::test_r3_sarif_artifact_names_the_finding_file` (expected
`b-second.yaml`, actual `a-first.yaml`).

**Fix** — carry the source with the node and use it:

```python
# load_k8s entry: "source": {"file": path.name, "kind": kind}
# rules.py evidence: f"{node['meta']['source']['file']}: {kind} … network_mode=host"
# report.py _artifact: prefer the head node's meta["source"]["file"]
```

### R3-9 — minor — The print stylesheet leaves the graph clipped

`blastradius/report.py:287-291` — `@media print` recolors body/findings but never
touches `svg { min-width: 950px }` (`:269`) or `.graph { overflow-x: auto }` (`:268`).

Measured in Chromium with `Emulation.setEmulatedMedia: print`: `svg min-width` is still
`950px`, `.graph` box is `693px` wide with `950px` of content, `overflow-x: auto` — a
scroll container is not paginated, so the right-hand column (secrets/datastores) is cut
off in every printed/PDF copy.

**Fix**

```css
@media print {
  .graph { overflow: visible; }
  svg { min-width: 0; width: 100%; height: auto; }
}
```

### R3-10 — minor — The "self-contained" report embeds the absolute input path

`blastradius/report.py:296` — `<code>{html.escape(str(root))}</code>`.

`out/report.html` contains `Input: C:\Users\<user>\projects\…\fixtures\k8s\vulnerable`.
The report is designed to be attached to a PR or a ticket; that discloses the local
username and directory layout of whoever ran it. Every other output is relative
(SARIF URIs) or path-free.

**Fix** — `html.escape(os.path.relpath(str(root)))` (or `Path(root).name` when the
relative path escapes the cwd).

### R3-11 — minor — BR-007's ATT&CK ID does not match the rule's claim; BR-008's does

`blastradius/rules.py:229` (`T1041`), `blastradius/report.py:29-31` (RULE_INFO).

| Rule | Mapped | ATT&CK definition (attack.mitre.org, enterprise) | Verdict |
|---|---|---|---|
| BR-007 host networking | **T1041** | "Exfiltration Over C2 Channel — steal data by exfiltrating it over an existing command and control channel" | **wrong**: BR-007 asserts loss of the network boundary, nothing about exfiltration or C2 |
| BR-008 privileged container | **T1611** | "Escape to Host — …utilizing a privileged container to run commands or load a malicious kernel module on the underlying host" | **correct**, near-verbatim |

Suggested re-map for BR-007: **T1021 Remote Services** (the host netns reaches node-local
services and the node's networks) or **T1552.005 Cloud Instance Metadata API** (the
concrete credential-theft path host networking enables). Either is defensible; T1041 is
not. Secondarily, `RULE_INFO["BR-003"]` (`report.py:17-19`) still describes only the
compose case ("publishes a host port on every interface") while the k8s branch reports a
Service — SARIF users see a description that does not match the result.

### R3-12 — nit — Parser robustness nits

- `blastradius/parse.py:250-257` — unsupported kinds (CRD `Rollout`, `kind: List`) are
  dropped with no warning; a k8s-only scan then reports `warning: no docker-compose
  services found`, which is misleading. Warn once per ignored kind.
- `blastradius/parse.py:288` — `hostNetwork: "false"` (quoted string) is truthy and
  models host networking; `spec.get("hostNetwork") is True` is the honest read.
- `blastradius/report.py:218` — node labels are truncated to 24 chars with no ellipsis,
  so two long names render identically.

### R3-13 — nit — Documentation drift

- README sample-output block (line 42) predates 0.6.0 (says `0.1.0`, 9 findings, 10 edges).
- README Action snippet pins `@v0.3.0`; that tag has no k8s input, no BR-007/008, no HTML.
- `action.yml:2` description still says "Docker Compose + MCP configs".
- ROADMAP ticks `v0.3 Kubernetes`, `v0.4 BR-007/008`, `v0.5 HTML` before any of them
  shipped (all three landed in 0.6.0) — bookkeeping only, no code impact.

---

## 3. Attack matrix (what I tried, what happened)

| Attack | Result |
|---|---|
| multi-document files, leading/duplicate `---` | held |
| malformed YAML in one file, valid in another | held (warning, other file still parsed) |
| empty/comment-only manifest | held (warnings, exit 0) |
| `CronJob` (`jobTemplate`), `Job`, `Pod`, `StatefulSet`, `DaemonSet` | held (agent detection, hostNetwork, privileged all work per kind) |
| `envFrom.secretRef` / `valueFrom.secretKeyRef` / plain `value` | held (BR-002 correctly `high`/`critical`) |
| Secret scope from key or object name (`write|admin|root`) | held |
| Service selector matching nothing / empty `{}` | held (no exposure) |
| Service selector matching two workloads | held (both marked exposed) |
| `NodePort`/`LoadBalancer` vs `ClusterIP` | held |
| `externalIPs` | **missed** (R3-1d) |
| `hostPort` / `hostIP` | **missed / mis-reported** (R3-1b,c) |
| `containerPort` alone | **false positive** (R3-1a) |
| `hostNetwork: true` on the datastore, on the agent, on a CronJob | held (BR-007) |
| `privileged: true` on containers / DaemonSet | held (BR-008) |
| `privileged: true` on `initContainers` | **missed** (R3-5) |
| Deployment and Service sharing a name | held |
| Same object name in two namespaces | **collision** (R3-4) |
| Non-mapping `metadata`/`labels`/`selector`/`Secret.data` | **crash, exit 1** (R3-2) |
| compose + manifests side by side | **manifests ignored** (R3-6) |
| manifests under `k8s/base/` | **exit 2 "nothing found"** (R3-7) |
| HTML: `<script>`, `<img onerror>`, `</text>`, quotes in title/evidence/path/labels/env names | held — every sink escaped, no attribute injection, balanced tree |
| HTML: zero findings | held |
| HTML: 60 nodes, duplicate labels, edges to missing nodes | held (60 rects, no crash, dangling edges skipped) |
| HTML: `file://`, no JS, 390px, print | renders; 0 scripts/links/images; no page h-scroll at 390px (graph scrolls in its own box); **print clips the graph** (R3-9) |
| Baseline: rename a service | no new findings (BR-001 path change, not a fingerprint change) |
| Baseline: unrelated env key | fingerprint stable |
| Baseline: severity escalation (read tool → write tool) | new fingerprint, gate fails — as documented |
| SARIF: rule metadata vs emitted rules | held (8 rules, `ruleIndex` consistent, T1041/T1611 present) |
| Exit codes 0/1/2 (safe, findings, bad compose, missing dir, bad/malformed baseline) | held |

---

## 4. Tests delivered

`tests/test_review3.py` — 23 cases:

**Clean checks (9, pass now):** exit codes 0/1/2; SARIF catalog covers every emitted rule
and `ruleIndex` resolves; baseline gates only new findings (k8s); fingerprint stable on an
unrelated env key and new on escalation; k8s fixture fires BR-003-Service and BR-007;
`CronJob/Job/Pod/StatefulSet/DaemonSet` all parse; HTML carries no active content
(tag/attribute-level check, not a string grep); HTML survives zero findings and dangling
edges; 60-node graph scales.

**Strict xfails (14, one per open finding/sub-case):** containerPort FP, loopback hostPort
FP, hostPort evidence, externalIPs FN, four invalid-shape exit-2 cases, Service DNS
reachability, namespaced collision, privileged initContainer, manifests-beside-compose,
nested manifest dir, SARIF artifact attribution. Verified with `--runxfail`: each fails on
the documented assertion, not on an unrelated error, and `strict=True` will fail the suite
if one starts passing silently.

---

## 5. Not checked / deliberately skipped

- Terraform and multi-file compose merge (ROADMAP: not shipped).
- Ingress / NetworkPolicy / RBAC manifests (outside README's stated scope).
- Whether an *internet-exposed agent* (NodePort Service selecting an agent workload)
  should be a finding — BR-003 is datastore-scoped by design; worth a decision, not a bug.
- YAML alias-expansion resource limits (PyYAML shares alias targets, so no memory
  amplification found; not exhaustively fuzzed).
- The GitHub Action was read, not executed in Actions (no runner here); its quoting is
  correct and inputs pass through env.

**Risk if shipped as-is:** the default `--fail-on high` plus R3-1 makes Kubernetes scans of
any datastore Deployment fail CI for a port that is not published, while R3-3/R3-4/R3-5/R3-7
hide real paths — a user learns to ignore the tool's k8s output, which is worse than not
scanning. R3-1, R3-2 and R3-7 are the three I would fix before the next tag.
