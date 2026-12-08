# Fixes after the zeus review

Every finding in [REVIEW.md](REVIEW.md) is addressed. The review's adversarial
suite (`tests/test_review.py`) now runs as plain tests; no xfail markers remain.

| ID | Sev | Fix | Test |
|---|---|---|---|
| BUG-1 | blocker | Datastore classification now strips registry/digest/tag and matches the repository name against an exact set (`parse.py`). `bitnami/postgresql`, `docker.io/library/postgres`, `registry:5000/postgres` are datastores; `mongo-express`, `redis-commander` are not. | `test_registry_prefixed_image_is_a_datastore`, `test_lookalike_image_is_not_a_datastore` |
| BUG-2 | major | Credential scope moved to the **edge** (per holder). The node keeps `max()` for asset valuation only. BR-002 reports each write holder separately. | `test_credential_scope_is_per_holder` |
| BUG-3 | major | BR-006 requires an explicit auth variable name **and** a non-empty value. `MONKEY`, `TURKEY`, `NO_AUTH_NEEDED`, empty `AUTHORIZATION` no longer suppress it. | `test_auth_heuristic_cannot_be_spoofed_by_env_name` |
| BUG-4 | major | Ports normalized to `{host_ip, published}` for short and long syntax. `[::1]`, `host_ip: 127.0.0.1`, and `target`-only mappings are not flagged; `0.0.0.0` and all-interface publishes are. | `test_ipv6_loopback_port_is_not_flagged`, `test_longform_port_mapping_is_parsed` |
| BUG-5 | major | YAML errors and non-mapping shapes are re-raised as `ValueError` with the file name; the CLI returns 2 with a one-line error, no traceback. | `test_bad_compose_exits_2_without_traceback` |
| BUG-6 | major | `container_name` becomes a hostname alias; URL hosts resolve through a hostname → node map. | `test_container_name_alias_is_reachable` |
| BUG-7 | major | BR-001 escalates only when a write tool targets that data store or a write credential on the agent edge points at its host. An unrelated `ADMIN_TOKEN` no longer escalates. | `test_br001_escalation_needs_a_datastore_scoped_credential` |
| BUG-8 | minor | BR-001 evidence cites real env keys, or the tool-call edge that created the path — never a fabricated `env` block. | `test_br001_evidence_names_a_real_key` |
| BUG-9 | minor | CLI prints `warning:` lines from the model, so a zero-service scan says so on stdout. | `test_cli_surfaces_zero_service_warning` |
| BUG-10 | minor | `_is_secret` detects `password=` in JDBC/DSN values in addition to URL userinfo. | `test_credential_in_jdbc_or_dsn_value_is_detected` |
| N-1 | nit | Dead `agent_paths()` removed. | — |
| N-2 | nit | README test count corrected. | — |

## Verification

```bash
python -m pytest -q          # 44 passed
python -m blastradius scan fixtures/vulnerable   # exit 1
python -m blastradius scan fixtures/safe         # exit 0
```

Manual re-checks from the review's reproducers:

- registry-prefixed Postgres now yields `BR-003 high` and `BR-001 high` (exit 1)
- malformed compose → `error: docker-compose.yml: invalid YAML (ScannerError)`, exit 2
- empty compose → two `warning:` lines on stdout, exit 0
