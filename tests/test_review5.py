"""Review #5 adversarial tests for the 0.9.0 engine, changed-since and caps.

Plain tests encode behaviour that is correct today and must stay correct.
``strict=True`` xfails encode one open finding each (R5-n in REVIEW-5.md): they
fail on the documented assertion right now and will fail the suite loudly if a
fix lands without the test being promoted.
"""
import json
import os
import random
import subprocess
import tracemalloc

import pytest

from blastradius import parse as parse_module
from blastradius.__main__ import main
from blastradius.graph import path_from_tree, reachable_tree, shortest_path
from blastradius.parse import build_model
from blastradius.policy import apply_policy
from blastradius.rules import evaluate

COMPOSE_EXPOSED = """services:
  pg:
    image: postgres:16
    ports: ["5432:5432"]
"""

MCP_WRITE_PG = {"mcpServers": {"bot": {"command": "x", "tools": [
    {"name": "w", "permissions": "write", "targets": ["pg"]}]}}}

MANIFEST_PRIVILEGED_PG = (
    "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: pg}\n"
    "spec: {template: {spec: {containers: [{name: pg, image: postgres:16, "
    "securityContext: {privileged: true}}]}}}\n"
)


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                          text=True, timeout=120)


def _commit(root, message="base"):
    _git(root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", message)


def make_repo(root, files):
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _commit(root)
    return root


def scan(root, *extra):
    return main(["scan", str(root), "--out", str(root / "out"), "--quiet", *extra])


# --- attack 1/2: BFS-tree equivalence and evidence semantics -----------------

def test_tree_paths_match_the_legacy_shortest_path_oracle():
    rng = random.Random(5)
    for _ in range(40):
        names = [f"n{i}" for i in range(rng.randint(1, 9))]
        model = {"edges": [
            {"from": rng.choice(names), "to": rng.choice(names),
             "type": "network", "label": f"l{index}"}
            for index in range(rng.randint(0, 3 * len(names)))
        ]}
        for src in names:
            tree = reachable_tree(model, src)
            for dst in names:
                expected = shortest_path(model, src, dst)
                if dst in tree:
                    assert path_from_tree(tree, dst)[0] == expected
                else:
                    assert expected is None


def test_reachable_tree_survives_cycles_self_loops_and_unreachable_nodes():
    model = {"edges": [
        {"from": "a", "to": "b", "type": "network"},
        {"from": "b", "to": "a", "type": "network"},
        {"from": "b", "to": "b", "type": "network"},
        {"from": "b", "to": "c", "type": "network"},
    ]}
    tree = reachable_tree(model, "a")
    assert set(tree) == {"a", "b", "c"}
    assert path_from_tree(tree, "c")[0] == ["a", "b", "c"]
    assert path_from_tree(tree, "a") == (["a"], [])
    assert reachable_tree(model, "c") == {"c": (None, None)}


def test_evidence_cites_every_parallel_edge_between_path_nodes_only(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  pg:\n    image: postgres:16\n  other:\n    image: alpine\n")
    (tmp_path / "mcp.json").write_text(json.dumps({"mcpServers": {"bot": {"command": "x", "tools": [
        {"name": "read_rows", "permissions": "read", "targets": ["pg"]},
        {"name": "write_rows", "permissions": "write", "targets": ["pg"]},
        {"name": "other_tool", "permissions": "read", "targets": ["other"]}]}}}))
    findings = evaluate(build_model(tmp_path))
    pair = next(f for f in findings if f["rule"] == "BR-001" and f["title"].endswith("pg"))
    assert pair["severity"] == "high"
    assert pair["path"] == ["agent:bot", "datastore:pg"]
    # both labels on the agent->pg pair are legitimate evidence ...
    assert "config: servers.bot.tools[0] (read_rows)" in pair["evidence"]
    assert "config: servers.bot.tools[1] (write_rows)" in pair["evidence"]
    # ... an edge to a different node never leaks into this path
    assert not any("other_tool" in item for item in pair["evidence"])


GOLDEN_FIXTURE_COMPOSE = """
services:
  agent-gw:
    image: nginx
    network_mode: host
    depends_on: [a, b]
  a:
    image: python:3.12
    depends_on: [b]
    environment:
      PG_URL: postgres://writer:pw@pg:5432/app
  b:
    image: python:3.12
    depends_on: [a]
  pg:
    image: postgres:16
    privileged: true
    environment:
      PAY: "redis://x"
  cache:
    image: redis:7
  unreachable:
    image: alpine
    privileged: true
"""

GOLDEN_FIXTURE_MCP = {"mcpServers": {
    "bot": {"command": "x", "url": "https://remote.example", "tools": [
        {"name": "read_rows", "permissions": "read", "targets": ["pg"]},
        {"name": "write_rows", "permissions": "write", "targets": ["pg", "b"]},
        {"name": "admin_api", "permissions": "admin", "targets": ["cache"]}],
        "env": {"API_TOKEN": "t"}},
    "other": {"command": "y", "tools": [
        {"name": "w2", "permissions": "write", "targets": ["a"]}]},
}}

# Captured from the v0.8.1 engine (commit 0a40d76) on the same model; the
# 0.9.0 tree/precompute rewrite must stay byte-identical in rule, severity,
# path and evidence.
GOLDEN_FINDINGS = [
    ('BR-001', 'high', ['agent:bot', 'datastore:cache'], ['config: servers.bot.tools[2] (admin_api)', 'compose: services.cache.image=redis:7']),
    ('BR-001', 'high', ['agent:bot', 'datastore:pg'], ['config: servers.bot.tools[0] (read_rows)', 'config: servers.bot.tools[1] (write_rows)', 'compose: services.pg.image=postgres:16']),
    ('BR-001', 'medium', ['agent:other', 'service:a', 'datastore:pg'], ['config: servers.other.tools[0] (w2)', 'config: services.a.environment.PG_URL', 'compose: services.pg.image=postgres:16']),
    ('BR-002', 'high', ['service:a', 'secret:PG_URL'], ['config: services.a.environment.PG_URL']),
    ('BR-004', 'medium', ['agent:bot', 'secret:API_TOKEN'], ['mcp: servers.bot.env.API_TOKEN']),
    ('BR-005', 'critical', ['agent:bot', 'datastore:cache'], ['mcp: servers.bot.tools[2].permissions=admin']),
    ('BR-005', 'critical', ['agent:bot', 'datastore:pg'], ['mcp: servers.bot.tools[1].permissions=write']),
    ('BR-005', 'critical', ['agent:other', 'service:a'], ['mcp: servers.other.tools[0].permissions=write']),
    ('BR-008', 'high', ['agent:bot', 'datastore:pg'], ['compose: services.pg.privileged=true']),
    ('BR-008', 'high', ['agent:other', 'service:a', 'datastore:pg'], ['compose: services.pg.privileged=true']),
]


def test_engine_output_matches_the_v081_golden(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(GOLDEN_FIXTURE_COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps(GOLDEN_FIXTURE_MCP))
    findings = evaluate(build_model(tmp_path))
    actual = {(f["rule"], f["severity"], tuple(f["path"]), tuple(f["evidence"]))
              for f in findings}
    expected = {(rule, severity, tuple(path), tuple(evidence))
                for rule, severity, path, evidence in GOLDEN_FINDINGS}
    assert actual == expected


def test_write_scope_is_credited_to_the_agent_holding_the_credential(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  pg:\n    image: postgres:16\n")
    (tmp_path / "mcp.json").write_text(json.dumps({"mcpServers": {
        "writer": {"command": "x",
                   "env": {"PG_URL": "postgres://writer:pw@pg:5432/app"},
                   "tools": [{"name": "r", "permissions": "read", "targets": ["pg"]}]},
        "reader": {"command": "y",
                   "tools": [{"name": "r", "permissions": "read", "targets": ["pg"]}]},
    }}))
    findings = evaluate(build_model(tmp_path))
    severities = {f["path"][0]: f["severity"] for f in findings if f["rule"] == "BR-001"}
    assert severities["agent:writer"] == "high"
    assert severities["agent:reader"] == "medium"


def test_grouping_still_collapses_a_large_cross_product():
    agents, datastores = 20, 60
    nodes = [{"id": "service:hub", "type": "service", "label": "hub", "meta": {}}]
    nodes += [{"id": f"agent:a{i}", "type": "agent", "label": f"a{i}", "meta": {}}
              for i in range(agents)]
    nodes += [{"id": f"datastore:d{j}", "type": "datastore", "label": f"d{j}",
               "meta": {"image": "postgres:16"}} for j in range(datastores)]
    edges = [{"from": f"agent:a{i}", "to": "service:hub", "type": "tool_call",
              "label": f"servers.a{i}.tools[0] (w)"} for i in range(agents)]
    edges += [{"from": "service:hub", "to": f"datastore:d{j}", "type": "depends_on",
               "label": "depends_on"} for j in range(datastores)]
    model = {"nodes": nodes, "edges": edges, "agents": {}, "hosts": {},
             "files": {"compose": "docker-compose.yml", "mcp": "mcp.json"},
             "warnings": [], "assets": [], "root": "."}
    raw = evaluate(model)
    assert sum(1 for f in raw if f["rule"] == "BR-001") == agents * datastores
    result = apply_policy(model, raw, ".")
    assert len(result.findings) == agents
    assert all(f["count"] == datastores for f in result.findings)


# --- attack 4: input caps -----------------------------------------------------

def test_file_cap_accepts_exactly_the_limit_and_rejects_one_byte_more(tmp_path):
    body = COMPOSE_EXPOSED.encode()
    assert scan_root_with_bytes(tmp_path, body + b"#" * (parse_module.MAX_FILE_BYTES - len(body))) == 1
    assert scan_root_with_bytes(tmp_path, body + b"#" * (parse_module.MAX_FILE_BYTES + 1 - len(body))) == 2


def scan_root_with_bytes(root, raw):
    (root / "docker-compose.yml").write_bytes(raw)
    return main(["scan", str(root), "--out", str(root / "out"), "--quiet"])


def test_mcp_file_cap_boundary(tmp_path):
    head, tail = b'{"mcpServers": {}, "pad": "', b'"}'
    for size, expected in ((parse_module.MAX_FILE_BYTES, 0),
                           (parse_module.MAX_FILE_BYTES + 1, 2)):
        root = tmp_path / str(size)
        root.mkdir()
        filler = size - len(head) - len(tail)
        (root / "mcp.json").write_bytes(head + b"x" * filler + tail)
        assert main(["scan", str(root), "--out", str(root / "out"), "--quiet"]) == expected


def test_document_cap_boundary(tmp_path, monkeypatch):
    monkeypatch.setattr(parse_module, "MAX_DOCS", 2)
    doc = "kind: ConfigMap\nmetadata: {name: a}\n"
    (tmp_path / "m.yaml").write_text("---\n".join([doc] * 2))
    model = build_model(tmp_path)
    assert not any("documents scanned" in warning for warning in model["warnings"])
    (tmp_path / "m.yaml").write_text("---\n".join([doc] * 3))
    model = build_model(tmp_path)
    assert any("only the first 2 documents scanned" in warning for warning in model["warnings"])


def test_manifest_cap_boundary(tmp_path, monkeypatch):
    monkeypatch.setattr(parse_module, "MAX_MANIFESTS", 2)
    doc = "kind: ConfigMap\nmetadata: {name: cm}\n"
    for index in range(2):
        (tmp_path / f"m{index}.yaml").write_text(doc)
    model = build_model(tmp_path)
    assert not any("manifests scanned" in warning for warning in model["warnings"])
    (tmp_path / "m2.yaml").write_text(doc)
    model = build_model(tmp_path)
    assert any("only the first 2 manifests scanned (3 found)" in warning
               for warning in model["warnings"])


def test_yaml_alias_bomb_is_not_amplified(tmp_path):
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    for level in range(1, 8):
        lines.append(f"a{level}: &a{level} [" + ", ".join([f"*a{level - 1}"] * 10) + "]")
    (tmp_path / "bomb.yaml").write_text("\n".join(lines) + "\n")
    (tmp_path / "docker-compose.yml").write_text(COMPOSE_EXPOSED)
    tracemalloc.start()
    model = build_model(tmp_path)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert any(node["label"] == "pg" for node in model["nodes"])
    assert peak < 100 * 1_000_000


# --- attack 3: changed-since -------------------------------------------------

def test_changed_since_ignores_a_deleted_file_and_its_gone_findings(tmp_path):
    root = make_repo(tmp_path / "repo", {"docker-compose.yml": COMPOSE_EXPOSED,
                                         "mcp.json": json.dumps(
                                             {"mcpServers": {"remote": {"url": "http://a.example"}}})})
    (root / "mcp.json").unlink()
    assert scan(root, "--changed-since", "HEAD") == 0
    assert json.loads((root / "out" / "findings.all.json").read_text()) == []


def test_changed_since_fails_closed_without_a_repository(tmp_path):
    root = tmp_path / "plain"
    root.mkdir()
    (root / "docker-compose.yml").write_text(COMPOSE_EXPOSED)
    assert scan(root, "--changed-since", "HEAD") == 2


def test_changed_since_accepts_revision_ranges(tmp_path):
    root = make_repo(tmp_path / "repo", {"docker-compose.yml": COMPOSE_EXPOSED})
    (root / "docker-compose.yml").write_text(COMPOSE_EXPOSED + "# edit\n")
    _git(root, "add", "-A")
    _commit(root, "edit")
    assert scan(root, "--changed-since", "HEAD~1..HEAD") == 1


@pytest.mark.xfail(strict=True, reason="R5-1: scan root inside a repo compares "
                                      "repo-relative diff paths with scan-root-relative artifacts")
def test_changed_since_from_a_repo_subdirectory_keeps_findings(tmp_path):
    root = make_repo(tmp_path / "repo", {"deploy/docker-compose.yml": COMPOSE_EXPOSED})
    (root / "deploy" / "docker-compose.yml").write_text(COMPOSE_EXPOSED + "# edit\n")
    assert scan(root / "deploy", "--changed-since", "HEAD") == 1


@pytest.mark.xfail(strict=True, reason="R5-2: BR-001/BR-005 are attributed to mcp.json, "
                                      "so compose-only changes filter them out")
def test_changed_since_a_compose_only_change_keeps_br001(tmp_path):
    root = make_repo(tmp_path / "repo", {
        "docker-compose.yml": "services:\n  web:\n    image: nginx\n",
        "mcp.json": json.dumps(MCP_WRITE_PG)})
    (root / "docker-compose.yml").write_text(
        "services:\n  web:\n    image: nginx\n  pg:\n    image: postgres:16\n")
    assert scan(root, "--changed-since", "HEAD") == 1
    findings = json.loads((root / "out" / "findings.all.json").read_text())
    assert any(f["rule"] == "BR-001" and f["severity"] == "high" for f in findings)


@pytest.mark.xfail(strict=True, reason="R5-3: an untracked file is never in the diff, "
                                      "so its findings are all filtered out")
def test_changed_since_scans_an_untracked_compose_file(tmp_path):
    root = make_repo(tmp_path / "repo", {"mcp.json": json.dumps(MCP_WRITE_PG)})
    (root / "docker-compose.yml").write_text(COMPOSE_EXPOSED)
    assert scan(root, "--changed-since", "HEAD") == 1


@pytest.mark.xfail(strict=True, reason="R5-4: git quotes non-ASCII paths (core.quotePath), "
                                      "so unicode artifacts never match")
def test_changed_since_matches_a_unicode_manifest_path(tmp_path):
    root = make_repo(tmp_path / "repo", {
        "mcp.json": json.dumps(MCP_WRITE_PG),
        "configs/caf\u00e9.yaml": MANIFEST_PRIVILEGED_PG})
    (root / "configs" / "caf\u00e9.yaml").write_text(MANIFEST_PRIVILEGED_PG + "# edited\n",
                                                    encoding="utf-8")
    assert scan(root, "--changed-since", "HEAD") == 1


@pytest.mark.skipif(os.path.normcase("A") == "A",
                    reason="needs a case-insensitive filesystem")
@pytest.mark.xfail(strict=True, reason="R5-5: index case and on-disk case differ, "
                                      "so the artifact never matches")
def test_changed_since_matches_a_case_only_rename(tmp_path):
    root = make_repo(tmp_path / "repo", {
        "mcp.json": json.dumps(MCP_WRITE_PG),
        "pg.yaml": MANIFEST_PRIVILEGED_PG})
    os.rename(root / "pg.yaml", root / "PG.yaml")
    (root / "PG.yaml").write_text(MANIFEST_PRIVILEGED_PG + "# edited\n")
    assert scan(root, "--changed-since", "HEAD") == 1


@pytest.mark.xfail(strict=True, reason="R5-6: git diff reports the gitlink, not files "
                                      "inside a submodule")
def test_changed_since_sees_edits_inside_a_submodule(tmp_path):
    sub = make_repo(tmp_path / "sub", {"pg.yaml": MANIFEST_PRIVILEGED_PG})
    main_repo = tmp_path / "main"
    main_repo.mkdir()
    (main_repo / "mcp.json").write_text(json.dumps(MCP_WRITE_PG))
    _git(main_repo, "init", "-q")
    _git(main_repo, "add", "-A")
    _commit(main_repo)
    _git(main_repo, "-c", "protocol.file.allow=always", "submodule", "add", str(sub), "svc")
    _commit(main_repo, "add submodule")
    (sub / "pg.yaml").write_text(MANIFEST_PRIVILEGED_PG + "# edited\n")
    assert scan(main_repo, "--changed-since", "HEAD") == 1


# --- attack 4 (continued): hostile parse shapes ------------------------------

@pytest.mark.xfail(strict=True, reason="R5-7: deep YAML nesting raises an uncaught "
                                      "RecursionError (exit 1 with a traceback), not exit 2")
def test_deeply_nested_compose_exits_2(tmp_path):
    (tmp_path / "docker-compose.yml").write_bytes(
        b"services:\n  pg:\n    image: postgres:16\n    x: "
        + b"[" * 600 + b"]" * 600 + b"\n")
    assert main(["scan", str(tmp_path), "--out", str(tmp_path / "out"), "--quiet"]) == 2


@pytest.mark.xfail(strict=True, reason="R5-7: deeply nested JSON raises an uncaught "
                                      "RecursionError, not exit 2")
def test_deeply_nested_mcp_json_exits_2(tmp_path):
    (tmp_path / "mcp.json").write_bytes(
        b'{"mcpServers": {"bot": ' + b"[" * 100_000 + b"]" * 100_000 + b"}}")
    assert main(["scan", str(tmp_path), "--out", str(tmp_path / "out"), "--quiet"]) == 2


@pytest.mark.xfail(strict=True, reason="R5-8: a non-UTF-8 manifest aborts the whole "
                                      "scan instead of being skipped with a warning")
def test_non_utf8_manifest_is_skipped_with_a_warning(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE_EXPOSED)
    (tmp_path / "pg.yaml").write_bytes(b"kind: Deployment\nmetadata: {name: caf\xe9}\n")
    model = build_model(tmp_path)
    assert any("pg.yaml" in warning for warning in model["warnings"])
    assert any(node["label"] == "pg" for node in model["nodes"])
