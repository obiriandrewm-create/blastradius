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

## Review #2 fixes (0.1.2)

All findings in [REVIEW-2.md](REVIEW-2.md) are addressed; `tests/test_review2.py` now
runs as plain tests.

| ID | Sev | Fix | Test |
|---|---|---|---|
| BUG-11 | major | Tool targets resolve through the hostname alias map (`container_name`), not just service keys; `_write_targets` returns node ids. | `test_tool_target_container_name_resolves` |
| BUG-12 | major | `jdbc:` prefix stripped; DSN `host=`/`user=` parsed; sibling `*_HOST`/`*_USER` in the same env block supply host and write scope. `PGHOST`+`PGUSER=admin`+`PGPASSWORD` now escalates BR-001. | `test_split_pg_env_write_credential_escalates`, `test_jdbc_admin_dsn_is_write_scoped` |
| BUG-13 | major | BR-006 recognizes auth in `headers`, `args` (`Authorization:`, `api-key`), URL query params, and prefixed env names (`MCP_API_KEY`, `*_TOKEN`, `*_KEY`) with non-empty values. Spoof names (`MONKEY`, `NO_AUTH_NEEDED`) stay flagged. | `test_br006_auth_header_in_args_is_recognized`, `test_br006_auth_headers_field_is_recognized`, `test_br006_prefixed_auth_env_is_recognized` |
| BUG-14 | major | `CREDS_IN_VALUE` matches JSON `"password":` blocks; `_host_of` reads JSON `host`. | `test_json_credential_block_is_detected` |
| BUG-15 | major | Field-shape validation: `ports`, `volumes`, `networks`, `environment`, `depends_on` raise `ValueError` (exit 2) on wrong types instead of `TypeError`. | `test_wrong_shape_field_exits_2` |
| BUG-16 | minor | Evidence is built from the edges along the shortest path, includes the tool name that escalated the finding, and drops the node-id fallback. | `test_br001_evidence_names_the_escalating_tool` |
| BUG-17 | major | Datastore set expanded (mssql, timescaledb, influxdb, cockroachdb, memcached, etcd, couchdb, dynamodb-local) and matches any image path segment, so `mcr.microsoft.com/mssql/server` classifies. | `test_mssql_image_is_a_datastore` |
| BUG-18 | minor | `SECRET_NAME` matches bare `PWD` and `APIKEY`. | `test_uppercase_pwd_env_is_a_secret` |

### MITRE corrections applied

| Rule | Was | Now |
|---|---|---|
| BR-001 (read) | T1021 Remote Services | T1213 Data from Information Repositories |
| BR-001 (write) | T1021 | T1565.001 Stored Data Manipulation |
| BR-002 | T1078 Valid Accounts | T1552.001 Credentials In Files |
| BR-005 | T1565 Data Manipulation | T1565.001 Stored Data Manipulation |
| BR-006 | T1190 Exploit Public-Facing Application | T1133 External Remote Services |
| BR-003 | T1190 | unchanged; finding text now says "potentially internet-facing" |

### Noise policy

BR-002 grades an agent holder `critical` and a service-only holder `high`, per the
review's recommendation. The default `--fail-on high` still fails on both.

```bash
python -m pytest -q          # 71 passed
```
