import json

from blastradius.__main__ import main
from blastradius.parse import build_model
from blastradius.report import to_table
from blastradius.rules import evaluate

COMPOSE = """services:
  support:
    image: python:3.12
    environment:
      DB_URL: postgres://writer:pw@postgres:5432/app
  postgres:
    image: postgres:16
    ports: ["5432:5432"]
"""


def test_table_has_headers_and_rows(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps({"mcpServers": {}}))
    findings = evaluate(build_model(tmp_path))
    table = to_table(findings)
    assert "SEVERITY" in table and "RULE" in table and "FINDING" in table
    assert "BR-002" in table
    assert "->" in table
    assert "\n" in table


def test_table_empty_state():
    assert "No findings" in to_table([])


def test_cli_prints_table(tmp_path, capsys):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps({"mcpServers": {}}))
    main(["scan", str(tmp_path), "--out", str(tmp_path / "out"), "--fail-on", "none"])
    out = capsys.readouterr().out
    assert "SEVERITY" in out
    assert "RULE" in out
