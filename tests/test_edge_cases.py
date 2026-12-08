import json

import pytest

from blastradius.__main__ import main
from blastradius.parse import build_model
from blastradius.rules import evaluate

COMPOSE_LIST_ENV = """services:
  agent:
    image: python:3.12
    environment:
      - DB_URL=postgres://writer:pw@postgres:5432/app
    depends_on:
      postgres:
        condition: service_healthy
  postgres:
    image: postgres:16
    environment:
      - POSTGRES_PASSWORD=x
"""

MCP_REMOTE = {
    "mcpServers": {
        "remote-tools": {"url": "https://tools.example.com/mcp", "env": {}}
    }
}

MCP_REMOTE_AUTH = {
    "mcpServers": {
        "remote-tools": {
            "url": "https://tools.example.com/mcp",
            "env": {"AUTH_TOKEN": "tok"},
        }
    }
}


def write(tmp_path, compose=None, mcp=None):
    if compose:
        (tmp_path / "docker-compose.yml").write_text(compose)
    if mcp is not None:
        (tmp_path / "mcp.json").write_text(json.dumps(mcp))
    return tmp_path


def test_list_form_environment_and_dict_depends_on(tmp_path):
    model = build_model(write(tmp_path, COMPOSE_LIST_ENV))
    assert model["services"]["agent"]["env"]["DB_URL"].startswith("postgres://writer")
    assert model["services"]["agent"]["depends_on"] == ["postgres"]
    edges = {(e["from"], e["to"], e["type"]) for e in model["edges"]}
    assert ("service:agent", "datastore:postgres", "depends_on") in edges


def test_compose_only_produces_warning_not_crash(tmp_path):
    model = build_model(write(tmp_path, COMPOSE_LIST_ENV))
    assert model["agents"] == {}
    assert any("no MCP" in w for w in model["warnings"])
    rules = {f["rule"] for f in evaluate(model)}
    assert "BR-001" not in rules and "BR-006" not in rules


def test_remote_mcp_without_auth_is_flagged(tmp_path):
    model = build_model(write(tmp_path, COMPOSE_LIST_ENV, MCP_REMOTE))
    rules = {f["rule"] for f in evaluate(model)}
    assert "BR-006" in rules


def test_remote_mcp_with_auth_is_not_flagged(tmp_path):
    model = build_model(write(tmp_path, COMPOSE_LIST_ENV, MCP_REMOTE_AUTH))
    rules = {f["rule"] for f in evaluate(model)}
    assert "BR-006" not in rules


def test_malformed_mcp_json_exits_2(tmp_path):
    write(tmp_path, COMPOSE_LIST_ENV)
    (tmp_path / "mcp.json").write_text("{not json")
    assert main(["scan", str(tmp_path), "--out", str(tmp_path / "out"), "--quiet"]) == 2
