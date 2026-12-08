import json

import pytest

from blastradius.__main__ import main
from blastradius.report import finding_fingerprint, load_baseline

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

MCP = {
    "mcpServers": {
        "support-bot": {
            "command": "python",
            "args": ["bot.py"],
            "env": {"DB_URL": "postgres://writer:pw@postgres:5432/app"},
            "tools": [{"name": "db_writer", "permissions": "write", "targets": ["postgres"]}],
        }
    }
}


@pytest.fixture()
def project(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps(MCP))
    return tmp_path


def test_fingerprint_is_stable_for_same_finding(project):
    from blastradius.parse import build_model
    from blastradius.rules import evaluate

    findings = evaluate(build_model(project))
    assert finding_fingerprint(findings[0]) == finding_fingerprint(findings[0])


def test_baseline_suppresses_existing_findings(project, tmp_path):
    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out), "--fail-on", "none"]) == 0
    assert main(["scan", str(project), "--out", str(tmp_path / "out2"),
                 "--baseline", str(out / "findings.json"), "--fail-on", "high"]) == 0


def test_new_finding_fails_with_baseline(project, tmp_path):
    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out), "--fail-on", "none"]) == 0

    mcp = json.loads(json.dumps(MCP))
    mcp["mcpServers"]["support-bot"]["tools"].append(
        {"name": "wipe", "permissions": "write", "targets": ["postgres"]}
    )
    (project / "mcp.json").write_text(json.dumps(mcp))

    code = main(["scan", str(project), "--out", str(tmp_path / "out2"),
                 "--baseline", str(out / "findings.json"), "--fail-on", "high"])
    assert code == 1


def test_baseline_accepts_report_json(project, tmp_path):
    out = tmp_path / "out"
    assert main(["scan", str(project), "--out", str(out), "--fail-on", "none"]) == 0
    code = main(["scan", str(project), "--out", str(tmp_path / "out2"),
                 "--baseline", str(out / "report.json"), "--fail-on", "high"])
    assert code == 0


def test_missing_baseline_exits_2(project, tmp_path):
    code = main(["scan", str(project), "--out", str(tmp_path / "out"),
                 "--baseline", str(tmp_path / "nope.json"), "--fail-on", "high"])
    assert code == 2


def test_malformed_baseline_exits_2(project, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    code = main(["scan", str(project), "--out", str(tmp_path / "out"),
                 "--baseline", str(bad), "--fail-on", "high"])
    assert code == 2


def test_load_baseline_reads_list_and_report(tmp_path):
    findings = [{"rule": "BR-001", "evidence": ["x"]}]
    list_file = tmp_path / "list.json"
    list_file.write_text(json.dumps(findings))
    report_file = tmp_path / "report.json"
    report_file.write_text(json.dumps({"findings": findings}))
    assert load_baseline(list_file) == {finding_fingerprint(findings[0])}
    assert load_baseline(report_file) == {finding_fingerprint(findings[0])}
