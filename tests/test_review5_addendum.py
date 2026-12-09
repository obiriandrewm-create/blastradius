"""Review #5 addendum adversarial tests (R5-13..R5-17 in REVIEW-5-ADDENDUM.md).

The addendum's findings are fixed, so every check here is a plain assertion:
no xfail markers remain in this file. Behaviour that was already correct
(tree/oracle equivalence, exact 2 MB boundary, the compose-only BR-003) is
kept as-is; each open finding now asserts the fixed contract.
"""
import json
import random
import time

import pytest

from blastradius.__main__ import main
from blastradius.graph import path_from_tree, reachable_tree, shortest_path
from blastradius.parse import MAX_FILE_BYTES, build_model
from blastradius.policy import Policy, apply_policy, filter_changed
from blastradius.rules import evaluate

COMPOSE = "services:\n  web:\n    image: nginx:1.27\n"
GATING = ('services:\n  pg:\n    image: postgres:16\n    ports: ["5432:5432"]\n')
AGENT_PG = {"mcpServers": {"agent": {"command": "npx",
                                     "env": {"DB": "postgres://pg:5432/app"}}}}
PRIVILEGED = ("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: pg\nspec:\n"
              "  template:\n    spec:\n      containers:\n      - name: pg\n"
              "        image: postgres:16\n        securityContext:\n"
              "          privileged: true\n")
FILLER = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c{i}\n"


def scan(path, extra=()):
    out = path / "out"
    code = main(["scan", str(path), "--quiet", "--out", str(out), "--fail-on", "high", *extra])
    try:
        findings = json.loads((out / "findings.json").read_text())
    except FileNotFoundError:
        findings = []
    return code, findings


def report_json(path):
    return json.loads((path / "out" / "report.json").read_text())


def sarif(path):
    return json.loads((path / "out" / "results.sarif").read_text())


# --- engine equivalence (plain) -------------------------------------------------

def _random_model(rng):
    ids = [f"n{i}" for i in range(rng.randint(2, 8))]
    edges = []
    for _ in range(rng.randint(1, 12)):
        label = rng.choice(["", "a", "b", "c"])
        edges.append({"from": rng.choice(ids), "to": rng.choice(ids),
                      "type": rng.choice(["network", "tool_call"]), "label": label})
    return {"edges": edges, "nodes": [], "agents": {}, "hosts": {}}


def test_tree_paths_match_the_oracle_on_random_graphs():
    rng = random.Random(7)
    for _ in range(200):
        model = _random_model(rng)
        pair_labels = {}
        for edge in model["edges"]:
            if edge["label"]:
                pair_labels.setdefault((edge["from"], edge["to"]), []).append(edge["label"])
        for src in {edge["from"] for edge in model["edges"]}:
            tree = reachable_tree(model, src)
            for dst in tree:
                path, tree_labels = path_from_tree(tree, dst)
                assert path == shortest_path(model, src, dst)
                # rules.py cites every same-pair label along the path, not the
                # tree edge's own label (path_from_tree's second return is unused)
                oracle = [label for pair in zip(path, path[1:])
                          for label in pair_labels.get(pair, [])]
                assert set(tree_labels) <= set(oracle)


def test_parallel_edge_labels_are_all_cited(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  pg:\n    image: postgres:16\n")
    (tmp_path / "mcp.json").write_text(json.dumps(AGENT_PG))
    model = build_model(tmp_path)
    # same pair, two labelled edges: both must reach the BR-001 evidence
    model["edges"] += [
        {"from": "agent:agent", "to": "datastore:pg", "type": "network", "label": "env.DB"},
        {"from": "agent:agent", "to": "datastore:pg", "type": "tool_call", "label": "tool.put"},
    ]
    evidence = " ".join(" ".join(f["evidence"]) for f in evaluate(model)
                        if f["rule"] == "BR-001")
    assert "env.DB" in evidence and "tool.put" in evidence


# --- R5-13: an alias bomb in a stringified field is rejected, never expanded -----

def _alias_head(levels):
    head = "x-bomb: &l0 [x, x, x, x, x, x, x, x, x, x]\n"
    for level in range(1, levels + 1):
        head += f"x-l{level}: &l{level} [*l{level - 1}, " + ", ".join(
            [f"*l{level - 1}"] * 9) + "]\n"
    return head


def _bomb(levels, sink):
    head = _alias_head(levels)
    if sink == "environment":
        return head + ("services:\n  pg:\n    image: postgres:16\n"
                       f"    environment:\n      BOMB: *l{levels}\n")
    if sink == "image":
        return head + f"services:\n  pg:\n    image: *l{levels}\n"
    if sink == "ports":
        return head + ("services:\n  pg:\n    image: postgres:16\n"
                       f"    ports: [*l{levels}]\n")
    if sink == "ports_mapping":
        return head + ("services:\n  pg:\n    image: postgres:16\n"
                       f"    ports:\n    - target: 5432\n      published: 5432\n"
                       f"      mode: *l{levels}\n")
    if sink == "k8s_env":
        return head + (
            "kind: Deployment\nmetadata:\n  name: pg\nspec:\n  template:\n    spec:\n"
            "      containers:\n      - name: pg\n        image: postgres:16\n"
            f"        env:\n        - name: BOMB\n          value: *l{levels}\n")
    if sink == "k8s_hostport":
        return head + (
            "kind: Deployment\nmetadata:\n  name: pg\nspec:\n  template:\n    spec:\n"
            "      containers:\n      - name: pg\n        image: postgres:16\n"
            f"        ports:\n        - containerPort: 5432\n          hostPort: *l{levels}\n")
    raise AssertionError(sink)


@pytest.mark.parametrize("sink,filename", [
    ("environment", "docker-compose.yml"),
    ("image", "docker-compose.yml"),
    ("ports", "docker-compose.yml"),
    ("ports_mapping", "docker-compose.yml"),
    ("k8s_env", "pg.yaml"),
    ("k8s_hostport", "pg.yaml"),
])
def test_a_493_byte_alias_bomb_is_rejected_not_expanded(tmp_path, sink, filename):
    """Level 6 cost 11.7 s and a 52.2 M-char value before this fix (R5-13)."""
    text = _bomb(6, sink)
    if filename == "docker-compose.yml":
        (tmp_path / filename).write_text(text)
    else:
        (tmp_path / "docker-compose.yml").write_text(COMPOSE)
        (tmp_path / filename).write_text(text)
    assert (tmp_path / filename).stat().st_size < 2048

    start = time.perf_counter()
    with pytest.raises(ValueError, match="must be a scalar"):
        build_model(tmp_path)
    assert time.perf_counter() - start < 5.0

    assert main(["scan", str(tmp_path), "--quiet",
                 "--out", str(tmp_path / "out")]) == 2


def test_a_scalar_field_still_accepts_a_scalar(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  pg:\n    image: postgres:16\n"
        "    environment:\n      PORT: 5432\n      DEBUG: true\n      EMPTY:\n")
    env = build_model(tmp_path)["services"]["pg"]["env"]
    assert env == {"PORT": "5432", "DEBUG": "True", "EMPTY": ""}


# --- R5-14: a skipped or truncated input is a partial scan, not a pass ----------

def _docs(*docs):
    return "---\n".join(docs)


def test_501_documents_are_a_partial_scan(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps(AGENT_PG))
    (tmp_path / "m.yaml").write_text(
        _docs(*([FILLER.format(i=i) for i in range(500)] + [PRIVILEGED])))
    # the gating document is the 501st: unread, so the gate cannot pass
    assert scan(tmp_path)[0] == 2
    assert main(["scan", str(tmp_path), "--quiet", "--out", str(tmp_path / "out2"),
                 "--fail-on", "high"]) == 2
    assert not (tmp_path / "out2").exists()


def test_2001_manifests_are_a_partial_scan(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps(AGENT_PG))
    (tmp_path / "k8s").mkdir()
    for i in range(2000):
        (tmp_path / "k8s" / f"c{i:04d}.yaml").write_text(FILLER.format(i=i))
    (tmp_path / "k8s" / "zzz.yaml").write_text(PRIVILEGED)
    assert scan(tmp_path)[0] == 2


def test_oversized_manifest_is_a_partial_scan(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    body = PRIVILEGED.encode()
    (tmp_path / "pg.yaml").write_bytes(
        body + b"#" + b"x" * (MAX_FILE_BYTES + 1 - len(body) - 2) + b"\n")
    assert (tmp_path / "pg.yaml").stat().st_size == MAX_FILE_BYTES + 1
    assert scan(tmp_path)[0] == 2


def test_unparsable_manifest_is_a_partial_scan(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(GATING)
    (tmp_path / "pg.yaml").write_bytes(b"kind: Deployment\nmetadata: {name: caf\xe9}\n")
    assert scan(tmp_path)[0] == 2
    assert scan(tmp_path, extra=("--allow-partial",))[0] == 1
    assert report_json(tmp_path)["summary"]["partial"]


def test_the_partial_scan_is_named_on_stderr(tmp_path, capsys):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "m.yaml").write_text(_docs(*([FILLER.format(i=i) for i in range(501)])))
    assert main(["scan", str(tmp_path), "--quiet",
                 "--out", str(tmp_path / "out")]) == 2
    assert "error: partial scan:" in capsys.readouterr().err


def test_allow_partial_records_meta_and_a_sarif_notification(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps(AGENT_PG))
    # gating document first, 500 fillers after it: the gate still fails
    (tmp_path / "m.yaml").write_text(
        _docs(*([PRIVILEGED] + [FILLER.format(i=i) for i in range(500)])))
    assert scan(tmp_path, extra=("--allow-partial",))[0] == 1
    assert report_json(tmp_path)["summary"]["partial"]
    notifications = sarif(tmp_path)["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert any("partial scan" in item["message"]["text"] for item in notifications)
    assert "Partial scan" in (tmp_path / "out" / "report.html").read_text()
    assert "**Partial scan:**" in (tmp_path / "out" / "report.md").read_text()


def test_the_caps_keep_their_exact_boundaries(tmp_path, monkeypatch):
    from blastradius import parse as parse_module
    monkeypatch.setattr(parse_module, "MAX_DOCS", 2)
    monkeypatch.setattr(parse_module, "MAX_MANIFESTS", 2)
    (tmp_path / "docker-compose.yml").write_text(COMPOSE)
    (tmp_path / "mcp.json").write_text(json.dumps(AGENT_PG))
    (tmp_path / "kb").mkdir()
    (tmp_path / "kb" / "a.yaml").write_text(_docs(PRIVILEGED, FILLER.format(i=0)))
    assert scan(tmp_path)[0] == 1                      # exactly 2 documents
    (tmp_path / "kb" / "a.yaml").write_text(
        _docs(PRIVILEGED, FILLER.format(i=0), FILLER.format(i=1)))
    assert scan(tmp_path)[0] == 2                      # one document too many

    (tmp_path / "kb" / "a.yaml").write_text(PRIVILEGED)
    (tmp_path / "kb" / "b.yaml").write_text(FILLER.format(i=2))
    assert scan(tmp_path)[0] == 1                      # exactly 2 manifests
    (tmp_path / "kb" / "c.yaml").write_text(FILLER.format(i=3))
    assert scan(tmp_path)[0] == 2                      # one manifest too many


# --- R5-15: cap selection is linear in the kept list ---------------------------

def _high_findings(count):
    return [{"rule": "BR-001", "severity": "high", "title": f"t{i}", "subject": "",
             "path": ["agent:a", f"datastore:d{i}"], "evidence": [], "why": "",
             "fix": "", "mitre": "T1213"} for i in range(count)]


def test_cap_selection_is_not_quadratic(tmp_path):
    """5,000 protected findings cost ~2.4 s while the cap was a list scan."""
    model = {"nodes": [], "files": {"compose": None, "mcp": None, "k8s": None}}
    findings = _high_findings(5_000)
    start = time.perf_counter()
    result = apply_policy(model, findings, tmp_path,
                          Policy(max_findings=1_000, group=False), fail_on="high")
    assert time.perf_counter() - start < 0.75
    assert len(result.findings) == 5_000 and result.truncated == 0


# --- R5-16: the fallback artifact is computed once per file ---------------------

def test_the_fallback_artifact_is_computed_once_per_file(tmp_path, monkeypatch):
    from blastradius import report as report_module
    (tmp_path / "docker-compose.yml").write_text(GATING)
    model = {"nodes": [{"id": "agent:a", "type": "agent", "label": "a", "meta": {}}],
             "files": {"compose": str(tmp_path / "docker-compose.yml"),
                       "mcp": None, "k8s": None}}
    finding = {"path": ["agent:a"], "evidence": []}
    report_module._relative_artifact.cache_clear()
    calls = []
    real = report_module.os.path.relpath

    def counting(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(report_module.os.path, "relpath", counting)
    assert {report_module.artifact_for(model, finding, tmp_path) for _ in range(50)} == {
        "docker-compose.yml"}
    assert len(calls) == 1


# --- R5-17: a ref is never a git option ----------------------------------------

def test_ref_cannot_become_a_git_option(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(GATING)
    import subprocess
    run = lambda *a, **k: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a],
                                         cwd=str(tmp_path), capture_output=True, text=True, **k)
    run("init", "-q")
    run("add", "-A")
    run("commit", "-qm", "base")
    target = tmp_path / "written.txt"
    code = main(["scan", str(tmp_path), "--quiet", "--out", str(tmp_path / "out"),
                 f"--changed-since=--output={target}"])
    assert not target.exists() and code == 2


# --- input caps (plain boundaries) ---------------------------------------------

def _exact(path, body, size):
    fill = size - len(body)
    path.write_bytes((body + "#" + "x" * (fill - 2) + "\n").encode())


def test_exact_byte_boundary_is_scanned_and_one_more_is_rejected(tmp_path):
    _exact(tmp_path / "docker-compose.yml", GATING, MAX_FILE_BYTES)
    assert (tmp_path / "docker-compose.yml").stat().st_size == MAX_FILE_BYTES
    assert scan(tmp_path)[0] == 1
    _exact(tmp_path / "docker-compose.yml", GATING, MAX_FILE_BYTES + 1)
    assert scan(tmp_path)[0] == 2


def test_compose_only_change_keeps_a_port_finding(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(GATING)
    model = build_model(tmp_path)
    kept = filter_changed(model, evaluate(model), tmp_path, {"docker-compose.yml"})
    assert [finding["rule"] for finding in kept] == ["BR-003"]
