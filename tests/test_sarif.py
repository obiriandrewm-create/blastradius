import json
from pathlib import Path

import pytest

from blastradius.__main__ import main
from blastradius.parse import build_model
from blastradius.report import to_sarif
from blastradius.rules import evaluate

COMPOSE = """services:
  support:
    image: python:3.12
    environment:
      DB_URL: postgres://writer:pw@postgres:5432/app
  postgres:
    image: postgres:16
    ports: ["5432:5432"]
    environment:
      POSTGRES_PASSWORD: x
"""

MCP = json.dumps({
    "mcpServers": {
        "support-bot": {
            "command": "python",
            "args": ["bot.py"],
            "env": {"DB_URL": "postgres://writer:pw@postgres:5432/app"},
            "tools": [{"name": "db_writer", "permissions": "write", "targets": ["postgres"]}],
        }
    }
})


@pytest.fixture()
def project(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(MCP)
    return tmp_path


def test_sarif_document_shape(project):
    model = build_model(project)
    findings = evaluate(model)
    doc = to_sarif(model, findings, project)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "BlastRadius"
    assert len(run["results"]) == len(findings)
    assert len(run["tool"]["driver"]["rules"]) >= 6


def test_sarif_result_mapping(project):
    model = build_model(project)
    findings = evaluate(model)
    results = to_sarif(model, findings, project)["runs"][0]["results"]
    critical = next(r for r in results
                    if r["ruleId"] == "BR-002" and r["properties"]["severity"] == "critical")
    assert critical["level"] == "error"
    assert critical["properties"]["severity"] == "critical"
    assert critical["properties"]["mitre"]
    assert critical["properties"]["path"]
    uri = critical["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri in ("docker-compose.yml", "mcp.json")
    assert "Fix:" in critical["message"]["text"]

    medium = next(r for r in results if r["properties"]["severity"] == "medium")
    assert medium["level"] == "warning"


def test_sarif_rules_have_metadata(project):
    model = build_model(project)
    rules = to_sarif(model, evaluate(model), project)["runs"][0]["tool"]["driver"]["rules"]
    ids = {r["id"] for r in rules}
    assert {"BR-001", "BR-002", "BR-003"} <= ids
    for rule in rules:
        assert rule["shortDescription"]["text"]
        assert rule["properties"]["mitre"]


def test_cli_sarif_only(project, tmp_path):
    out = tmp_path / "out"
    code = main(["scan", str(project), "--out", str(out), "--format", "sarif",
                 "--fail-on", "none"])
    assert code == 0
    assert (out / "results.sarif").exists()
    assert not (out / "findings.json").exists()
    doc = json.loads((out / "results.sarif").read_text(encoding="utf-8"))
    assert doc["runs"][0]["results"]


def test_cli_all_format_writes_sarif_too(project, tmp_path):
    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out), "--fail-on", "none"]) == 0
    assert (out / "results.sarif").exists()
    assert (out / "findings.json").exists()
