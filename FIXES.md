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

## Review #3 fixes (0.7.0)

All findings in [REVIEW-3.md](REVIEW-3.md) are addressed; `tests/test_review3.py` now
runs as plain tests.

| ID | Sev | Fix | Test |
|---|---|---|---|
| R3-1 | blocker | Kubernetes `containerPort` no longer counts as a published port; only `hostPort` (with `hostIP`) is published, and `externalIPs` marks a Service exposed. | `test_r3_container_port_is_not_a_published_port`, `test_r3_loopback_host_port_is_not_all_interfaces`, `test_r3_all_interface_host_port_is_reported_with_its_evidence`, `test_r3_external_ips_service_is_exposed` |
| R3-2 | major | Every mapping/list the parser touches is validated; malformed manifests raise `ValueError`, CLI exits 2 without a traceback. | `test_r3_invalid_manifest_shapes_exit_2` |
| R3-3 | major | Service names are recorded as aliases to their selected workload, so `pg-svc` in an agent URL resolves to the Deployment. | `test_r3_service_dns_name_reaches_its_workload` |
| R3-4 | major | Non-default namespaces qualify workload/Service/Secret keys (default stays bare); duplicate names no longer collapse. | `test_r3_same_name_in_two_namespaces_keeps_both` |
| R3-5 | major | `initContainers` count for the privileged check and for env/secret refs. | `test_r3_privileged_init_container_is_reported` |
| R3-6 | major | Kubernetes manifests are always loaded; compose wins on name collisions with a warning. | `test_r3_manifests_are_not_ignored_beside_a_compose_file` |
| R3-7 | major | Manifest discovery recurses with a skip list (`.git`, `node_modules`, `.venv`, `out`, …). | `test_r3_nested_manifest_directory_is_scanned` |
| R3-8 | minor | Nodes carry their source file/kind; evidence and SARIF artifact URIs use it instead of compose syntax. | `test_r3_sarif_artifact_names_the_finding_file` |
| R3-9 | minor | Print stylesheet unclips the graph (`overflow: visible`, fluid SVG). | print-media check |
| R3-10 | minor | HTML header prints a cwd-relative input path, never the absolute user path. | relative-path check |
| R3-11 | minor | BR-007 re-mapped to T1021 Remote Services; BR-003 rule description covers the Service case. | `test_r3_sarif_catalog_covers_every_emitted_rule` |
| R3-12 | nit | Unsupported kinds warn once; `hostNetwork` must be boolean `true`; long labels get an ellipsis. | review probes |
| R3-13 | nit | README sample output, action tag/description, and test counts refreshed. | — |

## Review #4 fixes (0.8.1)

All findings in [REVIEW-4.md](REVIEW-4.md) are addressed; `tests/test_review4.py`
now runs as plain tests.

| ID | Sev | Fix | Test |
|---|---|---|---|
| R4-1 | major | Empty `artifact` / `fingerprint` / `path` values are rejected instead of silently widening a suppression to the whole rule. | `test_empty_artifact_string_is_rejected`, `test_empty_path_list_is_rejected`, `test_empty_fingerprint_is_rejected` |
| R4-2 | major | A suppression fingerprint from report.json/SARIF matches even with a severity override; unmatched suppressions warn. | `test_suppression_accepts_the_fingerprint_the_report_shows`, `test_unmatched_suppression_warns` |
| R4-3 | major | Segment-aware glob dialect: `*`/`?` never cross `/`, `**/` matches any depth, `deploy/*` no longer hides nested files. | `test_star_glob_does_not_cross_directories` |
| R4-4 | major | Policy provenance in console, `report.json` (`policy` with sha256) and SARIF `run.properties`; Action gains a `config` input. | `test_policy_source_and_effect_are_recorded` |
| R4-5 | minor | Impossible dates raise `PolicyError` with the field message (timestamp resolver disabled). | `test_impossible_yaml_date_raises_policy_error` |
| R4-6 | minor | Ignored findings are counted as `ignored` in meta, console, HTML, Markdown, report.json and SARIF. | `test_ignored_findings_are_counted_in_meta` |
| R4-7 | minor | The cap trims only below `--fail-on`; `findings_total` is the pre-cap count, `total` the shown count; SARIF gets an omitted-findings notification. | `test_cap_does_not_drop_critical_findings_from_reports`, `test_cap_truncates_only_below_the_gate` |
| R4-8 | minor | `findings.all.json` carries the uncapped list and converges as a baseline. | `test_findings_all_json_converges_when_capped` |
| R4-9 | minor | Group targets are `{name, severity}` objects; evidence states the write/read split. | `test_group_targets_carry_their_severity` |
| R4-10 | minor | Fingerprint uses a stable `subject` (tool name) and ignores the title, so suppressing a pair does not re-identify the survivor. | `test_suppressing_one_pair_keeps_the_surviving_pair_identity` |
| R4-11 | minor | Ignore and suppression artifact matching consider every file on the finding's path. | `test_ignoring_a_manifest_drops_findings_that_use_its_nodes` |
| R4-12 | nit | Two policy files warn; `.yaml` wins. | `test_two_policy_files_warn` |
| R4-13 | nit | Duplicate YAML keys raise instead of last-wins. | `test_duplicate_policy_keys_are_rejected` |
| R4-14 | nit | `expires` is documented as inclusive local date; `Policy.path` now feeds provenance. | review probes |
| R4-15 | nit | README sample table rule corrected to the exact 42-dash line. | README comparison |

## Review #5 fixes (0.9.1)

All findings in [REVIEW-5.md](REVIEW-5.md) are addressed; `tests/test_review5.py`
now runs as plain tests.

| ID | Sev | Fix | Test |
|---|---|---|---|
| R5-1 | major | `git diff --relative` makes changed paths scan-root relative, so a scan of `deploy/` no longer drops every finding. | `test_changed_since_from_a_repo_subdirectory_keeps_findings` |
| R5-2 | major | Compose and MCP nodes carry `meta.artifact`; artifact lookup consults it before evidence sniffing, so compose changes match BR-001/BR-005. | `test_changed_since_sees_a_compose_only_change_that_creates_br001` |
| R5-3 | major | Untracked, non-ignored files are unioned into the changed set. | `test_changed_since_scans_an_untracked_compose_file` |
| R5-4 | major | `core.quotePath=false` + NUL-delimited output preserves non-ASCII paths. | `test_changed_since_matches_a_unicode_manifest_path` |
| R5-5 | minor | Case-normalized comparison (no-op on Linux) fixes case-only renames on Windows. | `test_changed_since_matches_a_case_only_rename` |
| R5-6 | minor | Initialized submodules are diffed recursively with prefixed paths; uninitialized ones warn. | `test_changed_since_sees_edits_inside_a_submodule` |
| R5-7 | major | `RecursionError` is caught in compose/MCP/Kubernetes parsing and at the CLI boundary → exit 2, one line. | `test_deeply_nested_compose_exits_2`, `test_deeply_nested_mcp_json_exits_2` |
| R5-8 | minor | Non-UTF-8 manifests warn and skip; compose reports the file name. | `test_non_utf8_manifest_is_skipped_with_a_warning` |
| R5-9 | minor | `edge_index` is built once in `evaluate` and passed into every `reachable_tree`. | dense-graph probe |
| R5-10 | nit | Git errors report the first `fatal:` line, not usage. | manual probe |
| R5-11 | nit | `changed {ref, files}` is recorded in `report.json` and SARIF properties. | `test_changed_meta_is_recorded` |
| R5-12 | nit | README sample shows `findings 9 of 9`. | README comparison |

