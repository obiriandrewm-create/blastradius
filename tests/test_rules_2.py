import json

from blastradius.parse import build_model
from blastradius.rules import evaluate

COMPOSE = """services:
  toolbox:
    image: alpine:3.19
    network_mode: host
    privileged: true
  postgres:
    image: postgres:16
"""

MCP = {
    "mcpServers": {
        "bot": {
            "command": "python",
            "env": {"TOOL_URL": "http://toolbox:8080", "DB_URL": "postgres://reader:pw@postgres:5432/app"},
            "tools": [{"name": "run", "permissions": "read", "targets": ["postgres"]}],
        }
    }
}

SAFE_COMPOSE = """services:
  toolbox:
    image: alpine:3.19
  postgres:
    image: postgres:16
"""


def write(tmp_path, compose):
    (tmp_path / "docker-compose.yml").write_text(compose)
    (tmp_path / "mcp.json").write_text(json.dumps(MCP))
    return tmp_path


def test_host_network_is_flagged(tmp_path):
    findings = evaluate(build_model(write(tmp_path, COMPOSE)))
    rules = {f["rule"] for f in findings}
    assert "BR-007" in rules
    finding = next(f for f in findings if f["rule"] == "BR-007")
    assert finding["severity"] == "high"
    assert finding["mitre"] == "T1041"
    assert "toolbox" in finding["title"]
    assert "toolbox" in " ".join(finding["path"])


def test_privileged_container_is_flagged(tmp_path):
    findings = evaluate(build_model(write(tmp_path, COMPOSE)))
    rules = {f["rule"] for f in findings}
    assert "BR-008" in rules
    finding = next(f for f in findings if f["rule"] == "BR-008")
    assert finding["severity"] == "high"
    assert finding["mitre"] == "T1611"
    assert "toolbox" in finding["title"]


def test_safe_config_has_no_egress_or_privileged_findings(tmp_path):
    findings = evaluate(build_model(write(tmp_path, SAFE_COMPOSE)))
    rules = {f["rule"] for f in findings}
    assert "BR-007" not in rules
    assert "BR-008" not in rules


def test_network_mode_is_parsed(tmp_path):
    model = build_model(write(tmp_path, COMPOSE))
    assert model["services"]["toolbox"]["network_mode"] == "host"
    assert model["services"]["toolbox"]["privileged"] is True
    node = next(n for n in model["nodes"] if n["id"] == "service:toolbox")
    assert node["meta"]["network_mode"] == "host"
