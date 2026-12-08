import json

from blastradius.__main__ import main
from blastradius.parse import build_model
from blastradius.report import to_html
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

MCP = {"mcpServers": {"bot": {"command": "python",
                              "env": {"DB_URL": "postgres://writer:pw@postgres:5432/app"}}}}


def project(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps(MCP))
    return tmp_path


def test_html_contains_graph_and_findings(tmp_path):
    root = project(tmp_path)
    doc = to_html(build_model(root), evaluate(build_model(root)), root)
    assert doc.startswith("<!doctype html>")
    assert "<svg" in doc and "</svg>" in doc
    assert "BR-002" in doc
    assert "→" not in doc.split("<style>")[0]  # graph uses ASCII labels only
    assert "support" in doc and "postgres" in doc


def test_html_escapes_untrusted_strings():
    finding = {
        "rule": "BR-999", "title": "<script>alert(1)</script>", "severity": "low",
        "evidence": ["<img src=x onerror=alert(2)>"], "path": ["a", "b"],
        "why": "<b>why</b>", "fix": "<i>fix</i>", "mitre": "T1",
    }
    doc = to_html({"nodes": [], "edges": [], "files": {}}, [finding], ".")
    assert "<script>alert(1)</script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert "<img src=x" not in doc


def test_cli_html_only(tmp_path):
    out = tmp_path / "out"
    code = main(["scan", str(project(tmp_path)), "--out", str(out), "--format", "html",
                 "--fail-on", "none"])
    assert code == 0
    assert (out / "report.html").exists()
    assert not (out / "results.sarif").exists()
    assert not (out / "findings.json").exists()


def test_cli_all_writes_html(tmp_path):
    out = tmp_path / "out"
    assert main(["scan", str(project(tmp_path)), "--out", str(out), "--fail-on", "none"]) == 0
    assert (out / "report.html").exists()
    assert (out / "results.sarif").exists()
