# Roadmap

Small, shippable milestones. Each line is sized to be one issue and one commit.

## v0.1 — foundation (done)

- [x] Parse docker-compose + MCP config into a graph model
- [x] Blast-radius BFS + shortest path
- [x] Six rules (BR-001..BR-006)
- [x] JSON, Markdown, graph outputs
- [x] Exit codes for CI (`--fail-on`)
- [x] Fixtures: vulnerable and safe
- [x] Tests

## v0.2 — consumable in CI

- [x] SARIF output (`--format sarif`) for GitHub code scanning
- [x] GitHub Action: composite action wrapping `scan --fail-on high`
- [x] `--baseline` to fail only on new findings
- [x] Pretty terminal table (optional `rich`, standard library fallback)

## v0.3 — more inputs

- [x] Kubernetes manifests (Deployment, Service, Secret refs)
- [ ] Terraform: env vars and security groups (read-only plan output)
- [ ] Multiple compose files / override merge

## v0.4 — more rules

- [x] BR-007: agent has egress to the public internet
- [x] BR-008: privileged container on the path
- [ ] BR-009: secret mounted as a volume
- [ ] BR-010: tool allowlist bypass (confused deputy)

## v0.5 — presentation

- [x] Static HTML report with the graph rendered (no build step)
- [ ] Rule packs: `--rules ./my-rules.yml`
- [ ] JSON schema published for `findings.json`

## v0.8–0.10 — scale and organization controls

- [x] `.blastradius.yaml`: severity overrides, path ignores, owned/expiring suppressions
- [x] Group repeated BR-001 pairs into one finding per agent (`--no-group` for full detail)
- [x] Output cap (`max_findings`, `--max-findings`) with gating unaffected
- [x] Suppressed/truncated counts in JSON, Markdown, HTML and SARIF
- [x] 0.8.1: glob dialect, suppression precision, policy provenance, cap protects gating findings
- [x] 0.9.0: BFS-tree reachability, indexed evidence, `--changed-since`, input caps
- [x] 0.9.1: changed-since hardening (subdir, untracked, unicode, submodules), deep-nesting exit 2, edge-index hoist
- [x] 0.9.2: alias-bomb scalar validation (R5-13), partial scan exits 2 (`--allow-partial`, R5-14), linear cap selection (R5-15), cached fallback artifact (R5-16), ref can no longer be a git option (R5-17)
- [x] 0.10.0: `blastradius org <dir>` — repository discovery, ORG-001 shared-endpoint rule, SQLite snapshot store, org JSON/Markdown/HTML
- [x] 0.11.0: `blastradius org --github ORG` — gh-authenticated discovery, shallow clone, archive/fork filters, temp cleanup, clone errors fail closed
- [ ] Content-hash parse cache (deferred: parsing is under 2s on 1,500 services)

## Later

- MCP runtime introspection (list tools from a running server)
- Diff mode: what changed between two scans
- Plugin API for custom parsers
