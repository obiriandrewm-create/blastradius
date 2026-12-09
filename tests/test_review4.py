"""Review #4 adversarial tests for the 0.8.0 policy layer.

Plain tests encode behaviour that is correct today (and must stay correct).
`strict=True` xfails encode one open finding each (R4-n in REVIEW-4.md): they
fail on the documented assertion right now and will fail the suite loudly if a
fix lands without the test being promoted.
"""
import json

import pytest

from blastradius.__main__ import main
from blastradius.parse import build_model
from blastradius.policy import Policy, PolicyError, apply_policy, group_findings
from blastradius.report import finding_fingerprint
from blastradius.rules import evaluate

COMPOSE = """services:
  bot:
    image: python:3.12
    environment:
      DB_URL: postgres://reader:***@pg:5432/app
      CACHE_URL: redis://cache:6379/0
  pg:
    image: postgres:16
  cache:
    image: redis:7
"""

MCP = {"mcpServers": {"bot": {
    "command": "python",
    "args": ["bot.py"],
    "env": {"DB_URL": "postgres://reader:***@pg:5432/app",
            "CACHE_URL": "redis://cache:6379/0"}}}}

EXPOSED = COMPOSE.replace("  pg:\n    image: postgres:16\n",
                          "  pg:\n    image: postgres:16\n    ports: [\"5432:5432\"]\n")

K8S_NAMESPACED = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: bot
  namespace: prod
  annotations: {blastradius.io/agent: "true"}
  labels: {app: bot}
spec:
  template:
    spec:
      containers:
        - name: bot
          image: python:3.12
          env:
            - {name: DB_URL, value: "postgres://reader:***@pg:5432/app"}
            - {name: CACHE_URL, value: "redis://cache:6379/0"}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, labels: {app: pg}}
spec: {template: {spec: {containers: [{name: pg, image: postgres:16}]}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: cache, labels: {app: cache}}
spec: {template: {spec: {containers: [{name: cache, image: redis:7}]}}}
"""

NESTED_LEGACY = """apiVersion: v1
kind: Service
metadata: {name: legacy-pg}
spec: {type: NodePort, selector: {app: legacy-pg}, ports: [{port: 5432}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: legacy-pg, labels: {app: legacy-pg}}
spec: {template: {spec: {containers: [{name: pg, image: postgres:16}]}}}
"""

AGENT_TO_LEGACY = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: bot
  annotations: {blastradius.io/agent: "true"}
  labels: {app: bot}
spec:
  template:
    spec:
      containers:
        - name: bot
          image: python:3.12
          env: [{name: DB_URL, value: "postgres://reader:***@legacy-pg:5432/app"}]
"""


def write_project(root, compose=COMPOSE, mcp=MCP):
    if compose is not None:
        (root / "docker-compose.yml").write_text(compose)
    if mcp is not None:
        (root / "mcp.json").write_text(json.dumps(mcp))
    return root


def scan(root, *args):
    """Run the CLI in-process; return (exit code, stdout, stderr)."""
    import contextlib
    import io
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(["scan", str(root), "--out", str(root / "out"), *args])
        except SystemExit as exc:  # argparse
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def br(findings):
    return [finding for finding in findings if finding["rule"] == "BR-001"]


def write_critical_project(root, count=3):
    compose = "services:\n  bot:\n    image: python:3.12\n"
    tools = []
    for i in range(count):
        compose += f"  t{i}:\n    image: python:3.12\n"
        tools.append({"name": f"w{i}", "permissions": "write", "targets": [f"t{i}"]})
    (root / "docker-compose.yml").write_text(compose)
    (root / "mcp.json").write_text(json.dumps({"mcpServers": {"bot": {
        "command": "python", "args": ["b.py"], "tools": tools}}}))
    return root


@pytest.fixture()
def project(tmp_path):
    return write_project(tmp_path)


# --------------------------------------------------------------------------- #
# Suppression scope: what a rule matches, and what it must not
# --------------------------------------------------------------------------- #

def test_path_suppression_matches_only_the_named_pair(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-001\n    path: [\"agent:bot\", \"datastore:pg\"]\n"
        "    reason: dev pg\n    owner: \"@z\"\n")
    model = build_model(project)
    result = apply_policy(model, evaluate(model), project, Policy.load(project))
    assert result.suppressed == 1
    left = br(result.all_findings)
    assert [finding["path"] for finding in left] == [["agent:bot", "datastore:cache"]]


def test_path_suppression_is_element_wise_not_prefix_string(project):
    root = write_project(project, mcp={"mcpServers": {
        "bot": {"command": "python", "args": ["b.py"],
                "env": {"DB_URL": "postgres://reader:***@pg:5432/app"}},
        "bot2": {"command": "python", "args": ["b2.py"],
                 "env": {"DB_URL": "postgres://reader:***@pg:5432/app"}}}})
    (root / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    path: \"agent:bot\"\n    reason: temp\n    owner: \"@z\"\n")
    model = build_model(root)
    result = apply_policy(model, evaluate(model), root, Policy.load(root))
    assert result.suppressed == 1
    assert [finding["path"] for finding in result.all_findings
            if finding["rule"] == "BR-004"] == [["agent:bot2", "secret:DB_URL"]]


def test_rule_only_suppression_counts_every_pair_and_groups_afterwards(project):
    raw = evaluate(build_model(project))
    pairs = br(raw)
    assert len(pairs) == 2
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-001\n    reason: all pairs\n    owner: \"@z\"\n")
    result = apply_policy(build_model(project), raw, project, Policy.load(project))
    assert result.suppressed == 2
    assert not br(result.all_findings)


def test_expiry_boundary_is_inclusive_local_date(project):
    from datetime import date, timedelta
    today = date.today()
    raw = evaluate(build_model(project))
    expected_today = len([finding for finding in raw if finding["rule"] == "BR-004"])
    assert expected_today >= 1
    for expiry, expected in ((today.isoformat(), expected_today),
                             ((today - timedelta(days=1)).isoformat(), 0)):
        (project / ".blastradius.yaml").write_text(
            f"suppress:\n  - rule: BR-004\n    reason: t\n    owner: \"@z\"\n"
            f"    expires: {expiry}\n")
        result = apply_policy(build_model(project), raw, project, Policy.load(project))
        assert result.suppressed == expected


def test_expired_suppression_warns_in_every_report(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    reason: t\n    owner: \"@z\"\n"
        "    expires: 2000-01-01\n")
    code, stdout, _ = scan(project, "--fail-on", "none")
    assert code == 0
    assert "expired on 2000-01-01" in stdout
    report = json.loads((project / "out" / "report.json").read_text())
    assert any("expired on 2000-01-01" in warning for warning in report["warnings"])
    assert "expired on 2000-01-01" in (project / "out" / "report.md").read_text()


def test_suppressed_findings_are_absent_from_every_output(project):
    mcp = {"mcpServers": {"bot": {
        "command": "python", "args": ["b.py"],
        "env": {"DB_URL": "postgres://reader:***@pg:5432/app",
                "CACHE_URL": "redis://cache:6379/0",
                "OPENAI_API_KEY": "sk-test"}}}}
    root = write_project(project, mcp=mcp)
    (root / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    path: \"agent:bot\"\n    reason: sanctioned\n    owner: \"@z\"\n")
    code, stdout, _ = scan(root, "--fail-on", "none")
    assert code == 0
    out = root / "out"
    findings = json.loads((out / "findings.json").read_text())
    report = json.loads((out / "report.json").read_text())
    sarif = json.loads((out / "results.sarif").read_text())
    assert "BR-004" not in {finding["rule"] for finding in findings}
    assert "BR-004" not in {result["ruleId"] for result in sarif["runs"][0]["results"]}
    assert "BR-004" not in (out / "report.html").read_text()
    assert "BR-004" not in (out / "report.md").read_text()
    assert report["summary"]["suppressed"] == 2
    assert "suppressed 2" in stdout


def test_suppressed_findings_are_absent_from_a_new_baseline_and_reappear_as_new(project):
    mcp = {"mcpServers": {"bot": {
        "command": "python", "args": ["b.py"],
        "env": {"DB_URL": "postgres://reader:***@pg:5432/app",
                "CACHE_URL": "redis://cache:6379/0",
                "OPENAI_API_KEY": "sk-test"}}}}
    root = write_project(project, mcp=mcp)
    (root / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    reason: sanctioned\n    owner: \"@z\"\n")
    assert scan(root, "--fail-on", "none")[0] == 0
    baseline = root / "out" / "findings.json"
    baseline.write_text(baseline.read_text())
    code, stdout, _ = scan(root, "--fail-on", "medium", "--baseline", str(baseline))
    assert code == 0 and "new since baseline: 0" in stdout
    (root / ".blastradius.yaml").unlink()
    code, stdout, _ = scan(root, "--fail-on", "medium", "--baseline", str(baseline))
    assert code == 1 and "new since baseline: 2" in stdout


# --------------------------------------------------------------------------- #
# Grouping
# --------------------------------------------------------------------------- #

def test_grouping_collapses_pairs_keeping_worst_member(project):
    model = build_model(project)
    raw = evaluate(model)
    groups = [finding for finding in group_findings(raw) if finding["rule"] == "BR-001"]
    assert len(groups) == 1
    group = groups[0]
    assert group["count"] == 2
    assert group["more_targets"] == 0
    assert set(group["targets"]) == {"pg", "cache"}
    assert group["severity"] == max(
        (finding for finding in raw if finding["rule"] == "BR-001"),
        key=lambda finding: {"low": 1, "medium": 2, "high": 3, "critical": 4}[finding["severity"]],
    )["severity"]
    assert group["title"] == f"bot can reach 2 data stores"
    assert "2 data stores reachable" in group["evidence"][0]


def test_no_group_output_matches_the_ungrouped_rules_output(project):
    model = build_model(project)
    raw = evaluate(model)
    result = apply_policy(model, raw, project, Policy(group=False))
    key = lambda finding: (finding["rule"], finding["title"], tuple(finding["path"]))
    assert sorted(result.all_findings, key=key) == sorted(raw, key=key)


# --------------------------------------------------------------------------- #
# R4-1 empty narrowing fields must not widen a suppression
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-1: artifact:'' is accepted and suppresses the whole rule")
def test_empty_artifact_string_is_rejected(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    artifact: \"\"\n    reason: r\n    owner: \"@z\"\n")
    with pytest.raises(PolicyError):
        Policy.load(project)


@pytest.mark.xfail(strict=True, reason="R4-1: path: [] is accepted and suppresses the whole rule")
def test_empty_path_list_is_rejected(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    path: []\n    reason: r\n    owner: \"@z\"\n")
    with pytest.raises(PolicyError):
        Policy.load(project)


@pytest.mark.xfail(strict=True, reason="R4-1: fingerprint:'' is accepted and suppresses the whole rule")
def test_empty_fingerprint_is_rejected(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    fingerprint: \"\"\n    reason: r\n    owner: \"@z\"\n")
    with pytest.raises(PolicyError):
        Policy.load(project)


# --------------------------------------------------------------------------- #
# R4-2 fingerprints in reports must be usable in suppressions
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True,
                   reason="R4-2: suppression matches pre-override findings, reports expose post-override")
def test_suppression_accepts_the_fingerprint_the_report_shows(project):
    root = write_project(project, compose=EXPOSED, mcp=MCP)
    (root / ".blastradius.yaml").write_text("severity:\n  BR-003: medium\n")
    assert scan(root, "--fail-on", "none")[0] == 0
    sarif = json.loads((root / "out" / "results.sarif").read_text())
    fingerprint = next(result["partialFingerprints"]["blastradius/v1"]
                       for result in sarif["runs"][0]["results"] if result["ruleId"] == "BR-003")
    (root / ".blastradius.yaml").write_text(
        "severity:\n  BR-003: medium\nsuppress:\n  - rule: BR-003\n"
        f"    fingerprint: {fingerprint}\n    reason: accepted\n    owner: \"@z\"\n")
    model = build_model(root)
    result = apply_policy(model, evaluate(model), root, Policy.load(root))
    assert result.suppressed == 1


@pytest.mark.xfail(strict=True, reason="R4-2: a suppression that matches nothing is silent")
def test_unmatched_suppression_warns(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    fingerprint: \"0000000000000000\"\n"
        "    reason: stale\n    owner: \"@z\"\n")
    model = build_model(project)
    result = apply_policy(model, evaluate(model), project, Policy.load(project))
    assert result.suppressed == 0
    assert any("matched no finding" in warning for warning in result.warnings)


# --------------------------------------------------------------------------- #
# R4-3 glob dialect: `*` must not cross a directory separator
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-3: fnmatch lets '*' cross '/' so deploy/* ignores nested files")
def test_star_glob_does_not_cross_directories(tmp_path):
    (tmp_path / "deploy" / "prod").mkdir(parents=True)
    (tmp_path / "deploy" / "prod" / "app.yaml").write_text(NESTED_LEGACY)
    (tmp_path / ".blastradius.yaml").write_text('ignore:\n  - "deploy/*"\n')
    model = build_model(tmp_path)
    result = apply_policy(model, evaluate(model), tmp_path, Policy.load(tmp_path))
    assert result.total == 1  # only the nested manifest has findings; it must stay


# --------------------------------------------------------------------------- #
# R4-4 the policy source and its effect must be visible in the output
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-4: nothing records that a policy file changed the verdict")
def test_policy_source_and_effect_are_recorded(project):
    (project / ".blastradius.yaml").write_text(
        "severity:\n  BR-003: low\n"
        "suppress:\n  - rule: BR-004\n    reason: r\n    owner: \"@z\"\n")
    code, stdout, _ = scan(project, "--fail-on", "none")
    assert code == 0
    assert ".blastradius.yaml" in stdout
    report = json.loads((project / "out" / "report.json").read_text())
    assert report.get("policy", {}).get("path", "").endswith(".blastradius.yaml")
    assert report["policy"]["suppressions"] == 1
    assert report["policy"]["overrides"] == 1


# --------------------------------------------------------------------------- #
# R4-5 impossible dates must raise PolicyError, not leak a bare ValueError
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-5: yaml timestamp construction raises a bare ValueError")
def test_impossible_yaml_date_raises_policy_error(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    reason: r\n    owner: \"@z\"\n"
        "    expires: 2026-02-30\n")
    with pytest.raises(PolicyError):
        Policy.load(project)


# --------------------------------------------------------------------------- #
# R4-6 ignored findings must be counted somewhere
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-6: ignore drops findings with no 'ignored' count in meta")
def test_ignored_findings_are_counted_in_meta(project):
    (project / ".blastradius.yaml").write_text('ignore:\n  - "mcp.json"\n')
    model = build_model(project)
    result = apply_policy(model, evaluate(model), project, Policy.load(project))
    assert result.meta()["ignored"] == 2


# --------------------------------------------------------------------------- #
# R4-7 the cap must not drop findings at or above the gate threshold
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-7: cap 1 drops 2 critical findings from every report")
def test_cap_does_not_drop_critical_findings_from_reports(tmp_path):
    write_critical_project(tmp_path)
    (tmp_path / ".blastradius.yaml").write_text("max_findings: 1\n")
    code, _, _ = scan(tmp_path, "--fail-on", "high", "--quiet")
    assert code == 1
    sarif = json.loads((tmp_path / "out" / "results.sarif").read_text())
    criticals = [result for result in sarif["runs"][0]["results"]
                 if result["properties"]["severity"] == "critical"]
    assert len(criticals) == 3


# --------------------------------------------------------------------------- #
# R4-8 a capped findings.json must still work as a baseline
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-8: baseline compares uncapped list with a capped file")
def test_capped_findings_json_converges_as_a_baseline(tmp_path):
    write_critical_project(tmp_path)
    (tmp_path / ".blastradius.yaml").write_text("max_findings: 1\n")
    assert scan(tmp_path, "--fail-on", "high", "--quiet")[0] == 1
    baseline = tmp_path / "out" / "findings.json"
    code, _, _ = scan(tmp_path, "--fail-on", "high", "--quiet", "--baseline", str(baseline))
    assert code == 0


# --------------------------------------------------------------------------- #
# R4-9 a group loses which target carried the write scope
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-9: group targets are bare names, per-target severity is lost")
def test_group_targets_carry_their_severity(project):
    model = build_model(project)
    group = br(group_findings(evaluate(model)))[0]
    assert all(isinstance(target, dict) and "severity" in target
               for target in group["targets"])


# --------------------------------------------------------------------------- #
# R4-10 suppressing one pair renames and re-fingerprints the survivor
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-10: policy change changes the surviving finding's fingerprint")
def test_suppressing_one_pair_keeps_the_surviving_pair_identity(project):
    model = build_model(project)
    raw = evaluate(model)
    before = br(apply_policy(model, raw, project).all_findings)[0]
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-001\n    path: [\"agent:bot\", \"datastore:pg\"]\n"
        "    reason: dev pg\n    owner: \"@z\"\n")
    result = apply_policy(model, raw, project, Policy.load(project))
    survivor = br(result.all_findings)[0]
    assert finding_fingerprint(survivor) == finding_fingerprint(before) or \
        before.get("count") == 1


# --------------------------------------------------------------------------- #
# R4-11 ignoring the datastore's manifest does not drop the path finding
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-11: artifact is the head node's file; path members are not matched")
def test_ignoring_a_manifest_drops_findings_that_use_its_nodes(tmp_path):
    (tmp_path / "bot.yaml").write_text(AGENT_TO_LEGACY)
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "pg.yaml").write_text(NESTED_LEGACY)
    (tmp_path / ".blastradius.yaml").write_text('ignore:\n  - "legacy/**"\n')
    model = build_model(tmp_path)
    result = apply_policy(model, evaluate(model), tmp_path, Policy.load(tmp_path))
    assert not [finding for finding in result.all_findings if finding["rule"] == "BR-001"]


# --------------------------------------------------------------------------- #
# R4-12 two policy files are resolved silently
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-12: .yaml silently wins over .yml with no warning")
def test_two_policy_files_warn(project):
    (project / ".blastradius.yaml").write_text("group: false\n")
    (project / ".blastradius.yml").write_text("group: true\n")
    model = build_model(project)
    result = apply_policy(model, evaluate(model), project, Policy.load(project))
    assert any("both" in warning.lower() and "blastradius" in warning.lower()
               for warning in result.warnings)


# --------------------------------------------------------------------------- #
# R4-13 duplicate keys in the policy file are accepted silently
# --------------------------------------------------------------------------- #

@pytest.mark.xfail(strict=True, reason="R4-13: PyYAML last-wins on duplicate keys, no error")
def test_duplicate_policy_keys_are_rejected(project):
    (project / ".blastradius.yaml").write_text("max_findings: 1\nmax_findings: 5\n")
    with pytest.raises(PolicyError):
        Policy.load(project)


def test_group_detail_truncates_targets_but_keeps_count(tmp_path):
    compose = "services:\n  bot:\n    image: python:3.12\n"
    env = {}
    for i in range(6):
        compose += f"  ds{i}: {{image: postgres:16}}\n"
        env[f"DS{i}_URL"] = f"postgres://reader:***@ds{i}:5432/app"
    (tmp_path / "docker-compose.yml").write_text(compose)
    (tmp_path / "mcp.json").write_text(json.dumps({"mcpServers": {"bot": {
        "command": "python", "args": ["b.py"], "env": env}}}))
    model = build_model(tmp_path)
    group = br(group_findings(evaluate(model), 2))[0]
    assert group["count"] == 6
    assert len(group["targets"]) == 2
    assert group["more_targets"] == 4


def test_namespaced_agent_group_title_keeps_the_namespace(tmp_path):
    (tmp_path / "app.yaml").write_text(K8S_NAMESPACED)
    model = build_model(tmp_path)
    group = br(group_findings(evaluate(model)))[0]
    assert group["title"] == "prod/bot can reach 2 data stores"
    assert group["path"][0] == "agent:prod/bot"


def test_severity_override_moves_the_exit_code(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  pg:\n    image: postgres:16\n    ports: [\"5432:5432\"]\n")
    assert scan(tmp_path, "--fail-on", "high")[0] == 1
    (tmp_path / ".blastradius.yaml").write_text("severity:\n  BR-003: medium\n")
    assert scan(tmp_path, "--fail-on", "high")[0] == 0
    (tmp_path / ".blastradius.yaml").write_text("severity:\n  BR-003: critical\n")
    assert scan(tmp_path, "--fail-on", "critical")[0] == 1


@pytest.mark.parametrize("body, message", [
    ("severty:\n  BR-001: low\n", "unknown key"),
    ("group: \"false\"\n", "group must be true or false"),
    ("group: 1\n", "group must be true or false"),
    ("max_findings: true\n", "max_findings must be a positive integer"),
    ("max_findings: 0\n", "max_findings must be a positive integer"),
    ("max_findings: -1\n", "max_findings must be a positive integer"),
    ("max_findings: 1.5\n", "max_findings must be a positive integer"),
    ("group_detail: 0\n", "group_detail must be a positive integer"),
    ("- a\n- b\n", "top level must be a mapping"),
    ("severity:\n  BR-001: urgent\n", "severity must be one of"),
    ("severity:\n  BR-999: low\n", "unknown rule"),
    ("severity:\n  BR-001: [low]\n", "severity must be one of"),
    ("suppress: {rule: BR-001}\n", "suppress must be a list"),
    ("suppress:\n  - reason: r\n    owner: o\n", "rule is required"),
    ("suppress:\n  - rule: BR-004\n    reason: r\n    owner: \"  \"\n", "owner is required"),
    ("suppress:\n  - rule: BR-004\n    reason: r\n    owner: o\n    note: n\n", "unknown key"),
    ("suppress:\n  - rule: BR-004\n    reason: r\n    owner: o\n    artifact: [x]\n", "artifact must be"),
    ("suppress:\n  - rule: BR-004\n    reason: r\n    owner: o\n    path: {a: b}\n", "path must be"),
    ("ignore: [1]\n", "ignore must be a list"),
    ("ignore: \"legacy/**\"\n", "ignore must be a list"),
])
def test_policy_validation_rejects_bad_config(project, body, message):
    (project / ".blastradius.yaml").write_text(body)
    with pytest.raises(PolicyError, match=message):
        Policy.load(project)
    assert scan(project)[0] == 2


def test_yml_config_name_is_discovered_and_group_false_keeps_pairs(project):
    (project / ".blastradius.yml").write_text("group: false\n")
    code, _, _ = scan(project, "--fail-on", "none")
    assert code == 0
    assert len(br(json.loads((project / "out" / "findings.json").read_text()))) == 2


def test_cli_max_findings_overrides_the_file_cap(project):
    (project / ".blastradius.yaml").write_text("max_findings: 1\n")
    assert scan(project, "--fail-on", "none")[0] == 0
    assert len(json.loads((project / "out" / "findings.json").read_text())) == 1
    assert scan(project, "--fail-on", "none", "--max-findings", "1000")[0] == 0
    assert len(json.loads((project / "out" / "findings.json").read_text())) > 1


def test_cli_max_findings_zero_is_rejected(project):
    assert scan(project, "--max-findings", "0")[0] == 2


def test_config_outside_root_loads_and_a_directory_is_rejected(project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("policy") / "policy.yaml"
    outside.write_text("group: false\n")
    assert Policy.load(project, str(outside)).group is False
    with pytest.raises(PolicyError, match="config not found"):
        Policy.load(project, str(project))


def test_cap_meta_agrees_across_sarif_report_html_and_markdown(tmp_path):
    write_critical_project(tmp_path)
    (tmp_path / ".blastradius.yaml").write_text("max_findings: 1\n")
    code, stdout, _ = scan(tmp_path, "--fail-on", "high")
    assert code == 1
    out = tmp_path / "out"
    report = json.loads((out / "report.json").read_text())
    sarif = json.loads((out / "results.sarif").read_text())
    meta = {"total": 3, "shown": 1, "suppressed": 0, "truncated": 2}
    for key, value in meta.items():
        assert report["summary"][key] == value
        assert sarif["runs"][0]["properties"][key] == value
    html = (out / "report.html").read_text()
    assert "Truncated by cap: 2" in html and "Suppressed by policy: 0" in html
    assert "Truncated by output cap: 2" in (out / "report.md").read_text()
    assert "findings 1 of 3" in stdout and "truncated 2" in stdout
    assert len(json.loads((out / "findings.json").read_text())) == 1
    assert len(sarif["runs"][0]["results"]) == 1


def test_sarif_rule_index_and_rule_catalog_are_consistent(project):
    (project / ".blastradius.yaml").write_text("severity:\n  BR-001: low\n")
    assert scan(project, "--fail-on", "none")[0] == 0
    sarif = json.loads((project / "out" / "results.sarif").read_text())
    run = sarif["runs"][0]
    index = {rule["id"]: position for position, rule in enumerate(run["tool"]["driver"]["rules"])}
    assert all(result["ruleIndex"] == index[result["ruleId"]] for result in run["results"])
    assert len(index) == 8
    assert all(result["partialFingerprints"]["blastradius/v1"] for result in run["results"])


def test_html_report_has_no_active_content_with_policy(project):
    (project / ".blastradius.yaml").write_text(
        "suppress:\n  - rule: BR-004\n    reason: r\n    owner: \"@z\"\n    expires: 2000-01-01\n")
    assert scan(project, "--fail-on", "none")[0] == 0
    html = (project / "out" / "report.html").read_text().lower()
    for marker in ("<script", "javascript:", "<iframe", " onerror=", "onload="):
        assert marker not in html


def test_exit_codes_zero_one_two(project, tmp_path):
    assert scan(project, "--fail-on", "none")[0] == 0
    assert scan(project, "--fail-on", "medium")[0] == 1
    assert scan(tmp_path / "missing")[0] == 2
    (project / ".blastradius.yaml").write_text("severty: {}\n")
    assert scan(project)[0] == 2


def test_prior_review_fixes_still_hold(tmp_path):
    # R3-1: containerPort alone is not a published port.
    (tmp_path / "pg.yaml").write_text("""apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, labels: {app: pg}}
spec: {template: {spec: {containers: [{name: pg, image: postgres:16, ports: [{containerPort: 5432}]}]}}}
""")
    assert not [finding for finding in evaluate(build_model(tmp_path))
                if finding["rule"] == "BR-003"]
    # R3-1d: externalIPs marks a Service exposed.
    (tmp_path / "svc.yaml").write_text("""apiVersion: v1
kind: Service
metadata: {name: pg}
spec: {type: ClusterIP, externalIPs: ["203.0.113.9"], selector: {app: pg}, ports: [{port: 5432}]}
""")
    assert [finding for finding in evaluate(build_model(tmp_path))
            if finding["rule"] == "BR-003"]
    # R3-4: same name in two namespaces keeps both nodes.
    (tmp_path / "pg.yaml").unlink()
    (tmp_path / "svc.yaml").unlink()
    (tmp_path / "ns.yaml").write_text("""apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, namespace: prod, labels: {app: pg}}
spec: {template: {spec: {containers: [{name: pg, image: postgres:16}]}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, namespace: dev, labels: {app: pg}}
spec: {template: {spec: {containers: [{name: pg, image: postgres:16}]}}}
""")
    ids = {node["id"] for node in build_model(tmp_path)["nodes"]}
    assert {"datastore:prod/pg", "datastore:dev/pg"} <= ids


def test_ungrouped_baseline_reports_grouped_findings_as_new(project):
    """The README documents one baseline regeneration after upgrading from 0.7.x."""
    model = build_model(project)
    ungrouped = apply_policy(model, evaluate(model), project, Policy(group=False))
    baseline = [finding_fingerprint(finding) for finding in ungrouped.all_findings]
    grouped = apply_policy(model, evaluate(model), project, Policy(group=True))
    new = [finding for finding in grouped.all_findings
           if finding_fingerprint(finding) not in baseline]
    assert [finding["rule"] for finding in new] == ["BR-001"]
    assert new[0].get("count") == 2
