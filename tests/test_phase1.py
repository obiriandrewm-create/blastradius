import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from blastradius.__main__ import main
from blastradius.parse import MAX_FILE_BYTES, build_model

COMPOSE = """services:
  pg:
    image: postgres:16
    ports: ["5432:5432"]
"""

MCP = {"mcpServers": {"remote": {"url": "http://agent.example:8080"}}}


def test_oversized_compose_exits_2(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n" + ("# padding\n" * (MAX_FILE_BYTES // 10 + 10)))
    assert main(["scan", str(tmp_path), "--quiet"]) == 2


def test_oversized_manifest_is_skipped_with_warning(tmp_path):
    (tmp_path / "pg.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: pg}\n"
        "spec: {template: {spec: {containers: [{name: pg, image: postgres:16}]}}}\n")
    (tmp_path / "huge.yaml").write_text(
        "kind: Deployment\nmetadata: {name: huge}\n" + ("# padding\n" * (MAX_FILE_BYTES // 10 + 10)))
    model = build_model(tmp_path)
    assert any("huge.yaml: skipped" in warning for warning in model["warnings"])
    assert any(node["label"] == "pg" for node in model["nodes"])


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True,
                   text=True, timeout=60)


@pytest.fixture()
def repo(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps(MCP))
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "add", ".")
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
    return tmp_path


def test_changed_since_filters_findings_by_artifact(repo):
    (repo / "docker-compose.yml").write_text(COMPOSE + "# modified\n")
    out = repo / "out"
    assert main(["scan", str(repo), "--out", str(out), "--fail-on", "none",
                 "--changed-since", "HEAD"]) == 0
    findings = json.loads((out / "findings.json").read_text())
    rules = {finding["rule"] for finding in findings}
    assert "BR-003" in rules       # compose changed
    assert "BR-006" not in rules   # mcp.json untouched


def test_changed_meta_is_recorded(repo):
    (repo / "docker-compose.yml").write_text(COMPOSE + "# modified\n")
    out = repo / "out"
    assert main(["scan", str(repo), "--out", str(out), "--fail-on", "none",
                 "--changed-since", "HEAD", "--quiet"]) == 0
    report = json.loads((out / "report.json").read_text())
    sarif = json.loads((out / "results.sarif").read_text())
    assert report["changed"] == {"ref": "HEAD", "files": 1}
    assert sarif["runs"][0]["properties"]["changed"] == report["changed"]


def test_changed_since_bad_ref_exits_2(repo):
    assert main(["scan", str(repo), "--quiet", "--changed-since", "no-such-ref"]) == 2
