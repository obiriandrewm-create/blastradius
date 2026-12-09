import json

import pytest

from blastradius.__main__ import main
from blastradius.parse import build_model
from blastradius.policy import Policy, PolicyError, apply_policy, group_findings
from blastradius.report import artifact_for
from blastradius.rules import evaluate

COMPOSE = """services:
  bot:
    image: python:3.12
    environment:
      DB_URL: postgres://reader:***@pg:5432/app
  pg:
    image: postgres:16
  cache:
    image: redis:7
"""

MCP = {
    "mcpServers": {
        "bot": {
            "command": "python",
            "args": ["bot.py"],
            "env": {
                "DB_URL": "postgres://reader:***@pg:5432/app",
                "CACHE_URL": "redis://cache:6379/0",
            },
        }
    }
}

K8S = """apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, labels: {app: pg}}
spec:
  template:
    spec:
      containers: [{name: pg, image: postgres:16}]
---
apiVersion: v1
kind: Service
metadata: {name: pg}
spec:
  type: NodePort
  selector: {app: pg}
  ports: [{port: 5432}]
"""


def write_project(root, compose=COMPOSE, mcp=MCP):
    if compose is not None:
        (root / "docker-compose.yml").write_text(compose)
    if mcp is not None:
        (root / "mcp.json").write_text(json.dumps(mcp))


@pytest.fixture()
def project(tmp_path):
    write_project(tmp_path)
    return tmp_path


def br(findings):
    return [finding for finding in findings if finding["rule"] == "BR-001"]


def test_multi_target_br001_collapses_to_one_group(project):
    raw = evaluate(build_model(project))
    assert len(br(raw)) == 2

    grouped = group_findings(raw)
    pairs = br(grouped)
    assert len(pairs) == 1
    group = pairs[0]
    assert group["count"] == 2
    assert {target["name"] for target in group["targets"]} == {"pg", "cache"}
    assert group["more_targets"] == 0
    assert "2 data stores" in group["title"]
    assert group["severity"] == "medium"


def test_group_detail_truncates_targets(project):
    raw = evaluate(build_model(project))
    group = br(group_findings(raw, detail=1))[0]
    assert len(group["targets"]) == 1
    assert group["targets"][0]["name"] in {"pg", "cache"}
    assert group["more_targets"] == 1


def test_single_target_keeps_original_finding(tmp_path):
    write_project(tmp_path, compose=COMPOSE.replace("  cache:\n    image: redis:7\n", ""),
                  mcp={"mcpServers": {"bot": {
                      "command": "python", "args": ["bot.py"],
                      "env": {"DB_URL": "postgres://reader:***@pg:5432/app"}}}})
    raw = evaluate(build_model(tmp_path))
    pair = br(group_findings(raw))[0]
    assert "count" not in pair
    assert pair["title"].endswith("can reach pg")


def test_apply_policy_groups_by_default(project):
    result = apply_policy(build_model(project), evaluate(build_model(project)), project)
    assert result.total == len(result.all_findings)
    assert len(br(result.findings)) == 1
    assert result.suppressed == 0
    assert result.truncated == 0


def test_no_group_keeps_pairs(project):
    result = apply_policy(build_model(project), evaluate(build_model(project)), project,
                          Policy(group=False))
    assert len(br(result.findings)) == 2


def test_severity_override_applies(project):
    (project / ".blastradius.yaml").write_text("severity:\n  BR-001: low\n")
    policy = Policy.load(project)
    result = apply_policy(build_model(project), evaluate(build_model(project)), project, policy)
    assert {finding["severity"] for finding in br(result.findings)} == {"low"}


def test_suppression_requires_owner_and_reason(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    reason: test\n")
    with pytest.raises(PolicyError, match="owner is required"):
        Policy.load(project)


def test_suppression_removes_findings(project):
    raw = evaluate(build_model(project))
    expected = len([finding for finding in raw if finding["rule"] == "BR-004"])
    assert expected >= 1
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    reason: test only\n    owner: \"@dev\"\n")
    policy = Policy.load(project)
    result = apply_policy(build_model(project), raw, project, policy)
    assert result.suppressed == expected
    assert not [finding for finding in result.all_findings if finding["rule"] == "BR-004"]


def test_expired_suppression_warns_and_keeps_finding(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    reason: temporary\n    owner: \"@dev\"\n"
        "    expires: 2000-01-01\n")
    policy = Policy.load(project)
    result = apply_policy(build_model(project), evaluate(build_model(project)), project, policy)
    assert any("expired on 2000-01-01" in warning for warning in result.warnings)
    assert [finding for finding in result.all_findings if finding["rule"] == "BR-004"]


def test_ignore_glob_matches_relative_manifest_path(tmp_path):
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "app.yaml").write_text(K8S)
    raw = evaluate(build_model(tmp_path))
    exposed = [finding for finding in raw if finding["rule"] == "BR-003"]
    assert exposed
    assert artifact_for(build_model(tmp_path), exposed[0], tmp_path) == "legacy/app.yaml"
    (tmp_path / ".blastradius.yaml").write_text('ignore:\n  - "legacy/**"\n')
    policy = Policy.load(tmp_path)
    result = apply_policy(build_model(tmp_path), raw, tmp_path, policy)
    assert not [finding for finding in result.all_findings if finding["rule"] == "BR-003"]


def test_cap_truncates_only_below_the_gate(project):
    (project / ".blastradius.yaml").write_text("max_findings: 1\n")
    out = project / "out"
    code = main(["scan", str(project), "--out", str(out), "--quiet", "--fail-on", "high"])
    assert code == 0
    written = json.loads((out / "findings.json").read_text())
    report = json.loads((out / "report.json").read_text())
    sarif = json.loads((out / "results.sarif").read_text())
    assert len(written) == 1
    assert report["summary"]["shown"] == 1
    assert report["summary"]["total"] == 1
    assert report["summary"]["truncated"] == report["summary"]["findings_total"] - 1
    assert report["summary"]["truncated"] >= 1
    notices = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert "omitted by the output cap" in notices[0]["message"]["text"]


def test_cap_never_drops_findings_at_the_gate(project):
    (project / ".blastradius.yaml").write_text("max_findings: 1\n")
    out = project / "out2"
    assert main(["scan", str(project), "--out", str(out), "--quiet",
                 "--fail-on", "medium"]) == 1
    report = json.loads((out / "report.json").read_text())
    assert report["summary"]["shown"] == report["summary"]["findings_total"]
    assert report["summary"]["truncated"] == 0


def test_findings_all_json_converges_when_capped(project, capsys):
    (project / ".blastradius.yaml").write_text("max_findings: 1\n")
    out = project / "out"
    assert main(["scan", str(project), "--out", str(out), "--quiet",
                 "--fail-on", "high"]) == 0
    assert len(json.loads((out / "findings.json").read_text())) == 1
    assert len(json.loads((out / "findings.all.json").read_text())) == 2
    # The full artifact converges; the capped one still shows the hidden tail as new.
    assert main(["scan", str(project), "--out", str(project / "out2"),
                 "--fail-on", "high", "--baseline", str(out / "findings.all.json")]) == 0
    assert "new since baseline: 0" in capsys.readouterr().out
    assert main(["scan", str(project), "--out", str(project / "out3"),
                 "--fail-on", "high", "--baseline", str(out / "findings.json")]) == 0
    assert "new since baseline: 1" in capsys.readouterr().out


def test_cli_default_groups_and_no_group_flag(project):
    out = project / "out"
    assert main(["scan", str(project), "--out", str(out), "--quiet",
                 "--fail-on", "none"]) == 0
    grouped = json.loads((out / "findings.json").read_text())
    assert len(br(grouped)) == 1

    assert main(["scan", str(project), "--out", str(project / "out2"), "--quiet",
                 "--fail-on", "none", "--no-group"]) == 0
    ungrouped = json.loads((project / "out2" / "findings.json").read_text())
    assert len(br(ungrouped)) == 2


def test_unknown_config_key_exits_2(project, capsys):
    (project / ".blastradius.yaml").write_text("severty:\n  BR-001: low\n")
    assert main(["scan", str(project), "--quiet"]) == 2
    assert "unknown key" in capsys.readouterr().err


def test_unknown_rule_and_bad_level_rejected(project):
    (project / ".blastradius.yaml").write_text("severity:\n  BR-999: low\n")
    with pytest.raises(PolicyError, match="unknown rule"):
        Policy.load(project)
    (project / ".blastradius.yaml").write_text("severity:\n  BR-001: urgent\n")
    with pytest.raises(PolicyError, match="severity must be one of"):
        Policy.load(project)


def test_ignore_pattern_keeps_leading_dot():
    from blastradius.policy import _artifact_match
    assert _artifact_match(".github/app.yaml", ".github/**")
    assert _artifact_match("legacy/app.yaml", "./legacy/**")
    assert not _artifact_match("mygithub/app.yaml", ".github/**")


def test_config_path_flag_beats_discovery(project):
    custom = project / "custom-policy.yaml"
    custom.write_text("group: false\n")
    out = project / "out"
    assert main(["scan", str(project), "--out", str(out), "--quiet", "--fail-on", "none",
                 "--config", str(custom)]) == 0
    assert len(br(json.loads((out / "findings.json").read_text()))) == 2
