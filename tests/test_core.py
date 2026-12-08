import json

import pytest

from blastradius.__main__ import main
from blastradius.graph import reachable, shortest_path
from blastradius.parse import build_model
from blastradius.report import to_json, to_markdown
from blastradius.rules import evaluate

COMPOSE = """services:
  support:
    image: python:3.12
    environment:
      DB_URL: postgres://writer:pw@postgres:5432/app
      API_TOKEN: tok_live_123
    depends_on:
      - postgres
  postgres:
    image: postgres:16
    ports:
      - "5432:5432"
    environment:
      POSTGRES_PASSWORD: supersecret
"""

MCP = json.dumps({
    "mcpServers": {
        "support-bot": {
            "command": "python",
            "args": ["bot.py"],
            "env": {"DB_URL": "postgres://writer:pw@postgres:5432/app",
                    "API_TOKEN": "tok_live_123"},
            "tools": [{"name": "db_writer", "permissions": "write", "targets": ["postgres"]}],
        }
    }
})

SAFE_COMPOSE = """services:
  reports:
    image: python:3.12
    environment:
      DB_URL: postgres://reader:pw@postgres:5432/app
  postgres:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: x
"""

SAFE_MCP = json.dumps({
    "mcpServers": {
        "reports-bot": {
            "command": "python",
            "args": ["reports.py"],
            "env": {"DB_URL": "postgres://reader:pw@postgres:5432/app"},
            "tools": [{"name": "db_reader", "permissions": "read", "targets": ["postgres"]}],
        }
    }
})


@pytest.fixture()
def project(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(MCP)
    return tmp_path


@pytest.fixture()
def safe_project(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(SAFE_COMPOSE)
    (tmp_path / "mcp.json").write_text(SAFE_MCP)
    return tmp_path


def test_model_parses_compose_and_mcp(project):
    model = build_model(project)
    assert set(model["services"]) == {"support", "postgres"}
    assert model["services"]["postgres"]["ports"] == ["5432:5432"]
    assert model["agents"]["support-bot"]["tools"][0]["name"] == "db_writer"

    ids = {n["id"] for n in model["nodes"]}
    assert "agent:support-bot" in ids
    assert "datastore:postgres" in ids
    assert "secret:API_TOKEN" in ids
    assert "secret:DB_URL" in ids


def test_model_builds_edges(project):
    model = build_model(project)
    edges = {(e["from"], e["to"], e["type"]) for e in model["edges"]}
    assert ("agent:support-bot", "datastore:postgres", "network") in edges
    assert ("agent:support-bot", "datastore:postgres", "tool_call") in edges
    assert ("agent:support-bot", "secret:API_TOKEN", "credential") in edges


def test_graph_reaches_datastore_and_secret(project):
    model = build_model(project)
    path = shortest_path(model, "agent:support-bot", "datastore:postgres")
    assert path[0] == "agent:support-bot"
    assert path[-1] == "datastore:postgres"
    reached = reachable(model, "agent:support-bot")
    assert "datastore:postgres" in reached
    assert "secret:API_TOKEN" in reached


def test_rules_find_the_expected_findings(project):
    model = build_model(project)
    findings = evaluate(model)
    rules = {f["rule"] for f in findings}
    assert {"BR-001", "BR-002", "BR-003", "BR-004", "BR-005"} <= rules
    by_rule = {f["rule"]: f for f in findings}
    assert by_rule["BR-001"]["severity"] == "high"
    br2 = [f for f in findings if f["rule"] == "BR-002"]
    assert any(f["severity"] == "critical" for f in br2)
    assert "postgres" in " ".join(by_rule["BR-001"]["path"])


def test_safe_project_has_no_high_findings(safe_project):
    model = build_model(safe_project)
    findings = evaluate(model)
    assert [f for f in findings if f["severity"] in ("high", "critical")] == []


def test_reports_render(project):
    model = build_model(project)
    findings = evaluate(model)
    data = to_json(model, findings, project)
    assert data["summary"]["total"] == len(findings)
    assert data["graph"]["nodes"]
    md = to_markdown(model, findings, project)
    assert "# BlastRadius report" in md
    assert "BR-001" in md


def test_cli_writes_outputs_and_fails_on_high(project, tmp_path):
    out = tmp_path / "out"
    code = main(["scan", str(project), "--out", str(out), "--fail-on", "high"])
    assert code == 1
    assert (out / "findings.json").exists()
    assert (out / "report.md").exists()
    assert (out / "graph.json").exists()


def test_cli_safe_project_passes(safe_project, tmp_path):
    code = main(["scan", str(safe_project), "--out", str(tmp_path / "out"), "--fail-on", "high"])
    assert code == 0
