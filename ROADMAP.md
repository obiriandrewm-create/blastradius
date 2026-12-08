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

- [ ] SARIF output (`--format sarif`) for GitHub code scanning
- [ ] GitHub Action: composite action wrapping `scan --fail-on high`
- [ ] `--baseline` to fail only on new findings
- [ ] Pretty terminal table (optional `rich`, standard library fallback)

## v0.3 — more inputs

- [ ] Kubernetes manifests (Deployment, Service, Secret refs)
- [ ] Terraform: env vars and security groups (read-only plan output)
- [ ] Multiple compose files / override merge

## v0.4 — more rules

- [ ] BR-007: agent has egress to the public internet
- [ ] BR-008: privileged container on the path
- [ ] BR-009: secret mounted as a volume
- [ ] BR-010: tool allowlist bypass (confused deputy)

## v0.5 — presentation

- [ ] Static HTML report with the graph rendered (no build step)
- [ ] Rule packs: `--rules ./my-rules.yml`
- [ ] JSON schema published for `findings.json`

## Later

- MCP runtime introspection (list tools from a running server)
- Diff mode: what changed between two scans
- Plugin API for custom parsers
