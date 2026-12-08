"""Review #3 adversarial tests for BlastRadius 0.6.0 (Kubernetes + HTML).

Clean checks are plain tests. Every open finding is a *strict* xfail: it turns
green only when the documented fix lands, and an accidental pass fails the suite
(`strict=True`) instead of hiding a changed behaviour.

Findings are numbered as in REVIEW-3.md.
"""

import json
import re
from html.parser import HTMLParser

import pytest

from blastradius.__main__ import main
from blastradius.parse import build_model
from blastradius.report import RULE_INFO, finding_fingerprint, to_html, to_sarif
from blastradius.rules import evaluate

AGENT = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: bot
  annotations:
    blastradius.io/agent: "true"
spec:
  template:
    spec:
      containers:
        - name: bot
          image: python:3.12
          env:
            - name: DB_URL
              value: postgres://reader:x@{host}:5432/app
"""

DS = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {ns}
  labels: {{app: {app}}}
spec:
  template:
    spec:
      containers:
        - name: pg
          image: postgres:16
"""


def write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def findings_of(root):
    return evaluate(build_model(root))


def rules_of(findings):
    return {f["rule"] for f in findings}


def scan(root, out, *extra):
    return main(["scan", str(root), "--out", str(out), "--quiet", *extra])


# ---------------------------------------------------------------- clean checks


def test_r3_exit_codes_are_preserved(tmp_path):
    """README: 0 below threshold, 1 at or above, 2 bad input."""
    assert scan("fixtures/safe", tmp_path / "o1") == 0
    assert scan("fixtures/vulnerable", tmp_path / "o2") == 1
    bad = write(tmp_path / "bad", {"docker-compose.yml": "services: [1, 2\n"})
    assert scan(bad, tmp_path / "o3") == 2
    assert scan(tmp_path / "missing", tmp_path / "o4") == 2
    assert main(["scan", "fixtures/vulnerable", "--out", str(tmp_path / "o5"),
                 "--baseline", str(tmp_path / "nope.json")]) == 2


def test_r3_sarif_catalog_covers_every_emitted_rule(tmp_path):
    root = tmp_path / "k8s"
    write(root, {"app.yaml": DS.format(name="pg", ns="default", app="pg") + "---\n"
                 + AGENT.format(host="pg") + """---
apiVersion: v1
kind: Service
metadata:
  name: pg
spec:
  type: LoadBalancer
  selector: {app: pg}
"""})
    model = build_model(root)
    findings = evaluate(model)
    sarif = to_sarif(model, findings, root)
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    by_id = {rule["id"]: rule for rule in rules}
    assert {"BR-007", "BR-008"} <= set(by_id)
    assert by_id["BR-007"]["properties"]["mitre"] == "T1041"
    assert by_id["BR-008"]["properties"]["mitre"] == "T1611"
    assert by_id["BR-008"]["helpUri"].endswith("/T1611/")
    for result in sarif["runs"][0]["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["ruleId"] in RULE_INFO
        assert result["partialFingerprints"]["blastradius/v1"]


def test_r3_baseline_gates_only_new_findings(tmp_path):
    root = write(tmp_path / "proj", {
        "app.yaml": DS.format(name="pg", ns="default", app="pg")
        + "---\n" + AGENT.format(host="pg"),
    })
    assert scan(root, tmp_path / "first") == 0          # nothing above high
    baseline = tmp_path / "first" / "findings.json"
    assert scan(root, tmp_path / "second", "--baseline", str(baseline)) == 0

    # host networking on the agent is a new high finding and must fail the gate
    agent_file = root / "app.yaml"
    agent_file.write_text(agent_file.read_text(encoding="utf-8").replace(
        "spec:\n  template:\n    spec:\n      containers:\n        - name: bot",
        "spec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: bot"),
        encoding="utf-8")
    assert scan(root, tmp_path / "third", "--baseline", str(baseline)) == 1


def test_r3_fingerprint_is_stable_and_reacts_to_escalation(tmp_path):
    compose = """services:
  postgres:
    image: postgres:16
    ports: ["5432:5432"]
"""
    read = {"mcpServers": {"bot": {"command": "python",
                                   "env": {"DB_URL": "postgres://reader:x@postgres:5432/app"}}}}
    write_cfg = json.loads(json.dumps(read))
    write_cfg["mcpServers"]["bot"]["tools"] = [
        {"name": "write_row", "permissions": "write", "targets": ["postgres"]}]

    def br001(files):
        root = write(tmp_path / str(len(list(tmp_path.iterdir()))), files)
        found = [f for f in findings_of(root) if f["rule"] == "BR-001"]
        assert len(found) == 1
        return found[0]

    base = br001({"docker-compose.yml": compose, "mcp.json": json.dumps(read)})
    noisy = br001({"docker-compose.yml": compose + "    environment:\n      LOG_LEVEL: info\n",
                   "mcp.json": json.dumps(read)})
    escalated = br001({"docker-compose.yml": compose, "mcp.json": json.dumps(write_cfg)})
    assert base["severity"] == "medium"
    assert finding_fingerprint(base) == finding_fingerprint(noisy)
    assert escalated["severity"] == "high"
    assert finding_fingerprint(base) != finding_fingerprint(escalated)


def test_r3_k8s_fixture_flags_exposed_service_and_host_network():
    model = build_model("fixtures/k8s/vulnerable")
    findings = evaluate(model)
    br003 = [f for f in findings if f["rule"] == "BR-003"]
    br007 = [f for f in findings if f["rule"] == "BR-007"]
    assert any("Kubernetes Service" in f["title"] for f in br003)
    assert any("host networking" in f["title"] for f in br007)


def test_r3_multi_document_kinds_are_parsed(tmp_path):
    kinds = {
        "CronJob": """apiVersion: batch/v1
kind: CronJob
metadata:
  name: cron
  annotations: {blastradius.io/agent: "true"}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          hostNetwork: true
          containers: [{name: c, image: python:3.12}]
""",
        "Job": """apiVersion: batch/v1
kind: Job
metadata: {name: job}
spec:
  template:
    spec:
      containers: [{name: c, image: python:3.12}]
""",
        "Pod": """apiVersion: v1
kind: Pod
metadata: {name: pod}
spec:
  containers: [{name: c, image: postgres:16}]
""",
        "StatefulSet": """apiVersion: apps/v1
kind: StatefulSet
metadata: {name: sts}
spec:
  template:
    spec:
      containers: [{name: c, image: redis:7}]
""",
        "DaemonSet": """apiVersion: apps/v1
kind: DaemonSet
metadata: {name: ds}
spec:
  template:
    spec:
      containers: [{name: c, image: nginx:1}]
""",
    }
    text = "---\n".join(kinds.values())
    root = write(tmp_path / "all", {"all.yaml": text})
    model = build_model(root)
    labels = {n["label"] for n in model["nodes"] if n["type"] != "secret"}
    assert {"cron", "job", "pod", "sts", "ds"} <= labels
    assert any(f["rule"] == "BR-007" for f in findings_of(root))  # CronJob hostNetwork


class _Balancer(HTMLParser):
    VOID = {"meta", "br", "hr", "img", "input", "link", "area", "base", "col", "embed",
            "source", "track", "wbr", "path", "line", "rect", "circle", "use", "polygon"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.attrs = [], [], []

    def handle_starttag(self, tag, attrs):
        self.attrs.extend((tag, name) for name, _ in attrs)
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.attrs.extend((tag, name) for name, _ in attrs)

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unbalanced </{tag}>")
            return
        self.stack.pop()


HOSTILE = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: 'pg<script>alert(1)</script>'
  labels: {app: '"><img src=x onerror=alert(2)>'}
  annotations: {blastradius.io/agent: "true"}
spec:
  template:
    spec:
      containers:
        - name: c
          image: postgres:16
          env:
            - name: 'EVIL</text><script>alert(3)</script>'
              value: 'postgres://root:<svg/onload=alert(4)>@pg<script>:5432/db'
"""


def test_r3_html_carries_no_active_content(tmp_path):
    root = write(tmp_path / "hostile", {"app.yaml": HOSTILE})
    model = build_model(root)
    hostile_finding = {
        "rule": "BR-999", "title": '"><script>alert(5)</script>', "severity": "low",
        "evidence": ["</li><script>alert(6)</script>", "x' onmouseover='alert(7)"],
        "path": ["a", "<b>"], "why": "</p><script>alert(8)</script>",
        "fix": "<script>alert(9)</script>", "mitre": "T1<script>",
    }
    doc = to_html(model, evaluate(model) + [hostile_finding], root)
    lowered = doc.lower()
    for needle in ("<script", "<img", "<iframe", "<embed", "<object"):
        assert needle not in lowered, needle
    assert "&lt;script&gt;" in doc          # hostile text survives, escaped
    balancer = _Balancer()
    balancer.feed(doc)
    assert balancer.errors == [] and balancer.stack == []
    assert not [a for a in balancer.attrs if a[0] in ("link", "script", "iframe", "object")]
    assert not [a for a in balancer.attrs if a[1].lower().startswith("on")]
    assert not re.search(r"""\b(?:src|href)\s*=\s*["'](?:https?:)?//""", doc)


def test_r3_html_survives_zero_findings_and_dangling_edges(tmp_path):
    doc = to_html({"nodes": [], "edges": [], "files": {}}, [], tmp_path)
    assert doc.startswith("<!doctype html>")
    assert "No findings." in doc and "<svg" in doc
    model = {"nodes": [{"id": "service:a", "type": "service", "label": "a", "meta": {}}],
             "edges": [{"from": "service:a", "to": "service:ghost", "type": "network",
                        "label": "x"},
                       {"from": "service:ghost", "to": "service:a", "type": "network",
                        "label": "y"}],
             "files": {}}
    doc = to_html(model, [], tmp_path)
    assert doc.count("<rect ") == 1


def test_r3_html_scales_to_a_large_graph(tmp_path):
    nodes = [{"id": f"service:n{i}", "type": "service", "label": "same", "meta": {}}
             for i in range(60)]
    edges = [{"from": f"service:n{i}", "to": f"service:n{i + 1}", "type": "network",
              "label": "e"} for i in range(59)]
    doc = to_html({"nodes": nodes, "edges": edges, "files": {}}, [], tmp_path)
    assert doc.count("<rect ") == 60
    assert doc.count("</text>") == 120
    match = re.search(r'viewBox="0 0 940 (\d+)"', doc)
    assert match, "svg viewBox missing"
    assert int(match.group(1)) > 4000


# ------------------------------------------------------- open findings (xfail)


@pytest.mark.xfail(strict=True, reason="R3-1: containerPort is not a published host port")
def test_r3_container_port_is_not_a_published_port(tmp_path):
    root = write(tmp_path / "cp", {"app.yaml": """apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, labels: {app: pg}}
spec:
  template:
    spec:
      containers:
        - name: pg
          image: postgres:16
          ports: [{containerPort: 5432}]
""" + "---\n" + AGENT.format(host="pg")})
    assert "BR-003" not in rules_of(findings_of(root))


@pytest.mark.xfail(strict=True, reason="R3-1: a loopback hostPort is reported as all-interfaces")
def test_r3_loopback_host_port_is_not_all_interfaces(tmp_path):
    root = write(tmp_path / "lb", {"app.yaml": """apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, labels: {app: pg}}
spec:
  template:
    spec:
      containers:
        - name: pg
          image: postgres:16
          ports: [{containerPort: 5432, hostPort: 5432, hostIP: 127.0.0.1}]
""" + "---\n" + AGENT.format(host="pg")})
    assert "BR-003" not in rules_of(findings_of(root))


@pytest.mark.xfail(strict=True, reason="R3-1: hostPort evidence is never emitted for k8s")
def test_r3_all_interface_host_port_is_reported_with_its_evidence(tmp_path):
    root = write(tmp_path / "hp", {"app.yaml": """apiVersion: apps/v1
kind: Deployment
metadata: {name: pg, labels: {app: pg}}
spec:
  template:
    spec:
      containers:
        - name: pg
          image: postgres:16
          ports: [{containerPort: 5432, hostPort: 5432}]
""" + "---\n" + AGENT.format(host="pg")})
    br003 = [f for f in findings_of(root) if f["rule"] == "BR-003"]
    assert br003, "hostPort 5432 on all interfaces must raise BR-003"
    assert "hostPort" in " ".join(br003[0]["evidence"])


@pytest.mark.xfail(strict=True, reason="R3-1: Service externalIPs are not modelled")
def test_r3_external_ips_service_is_exposed(tmp_path):
    root = write(tmp_path / "eip", {"app.yaml": DS.format(name="pg", ns="default", app="pg")
                                    + """---
apiVersion: v1
kind: Service
metadata: {name: pg}
spec:
  type: ClusterIP
  externalIPs: ["203.0.113.9"]
  selector: {app: pg}
  ports: [{port: 5432}]
""" + "---\n" + AGENT.format(host="pg")})
    assert "BR-003" in rules_of(findings_of(root))


@pytest.mark.xfail(strict=True, reason="R3-2: invalid manifest shapes crash instead of exit 2")
@pytest.mark.parametrize("manifest", [
    'apiVersion: v1\nkind: Service\nmetadata: "oops"\n',
    """apiVersion: apps/v1
kind: Deployment
metadata:
  name: d
  labels: "app=x"
spec:
  template:
    spec:
      containers:
        - name: c
          image: postgres:16
---
apiVersion: v1
kind: Service
metadata:
  name: s
spec:
  type: LoadBalancer
  selector:
    app: x
""",
    """apiVersion: apps/v1
kind: Deployment
metadata:
  name: d
  labels: {app: x}
spec:
  template:
    spec:
      containers:
        - name: c
          image: postgres:16
---
apiVersion: v1
kind: Service
metadata:
  name: s
spec:
  type: LoadBalancer
  selector: "app=x"
""",
    """apiVersion: v1
kind: Secret
metadata:
  name: s
data:
  - aGVsbG8=
""",
], ids=["metadata_scalar", "labels_scalar", "selector_scalar", "secret_data_list"])
def test_r3_invalid_manifest_shapes_exit_2(tmp_path, capsys, manifest):
    root = write(tmp_path / "bad", {"app.yaml": manifest})
    assert scan(root, tmp_path / "out") == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err + captured.out
    assert captured.err.startswith("error:")


@pytest.mark.xfail(strict=True, reason="R3-3: Service DNS names never resolve to workloads")
def test_r3_service_dns_name_reaches_its_workload(tmp_path):
    root = write(tmp_path / "svc", {"app.yaml": DS.format(name="pg-db", ns="default", app="pg")
                                    + """---
apiVersion: v1
kind: Service
metadata: {name: pg-svc}
spec:
  type: NodePort
  selector: {app: pg}
  ports: [{port: 5432, targetPort: 5432}]
""" + "---\n" + AGENT.format(host="pg-svc")})
    assert "BR-001" in rules_of(findings_of(root))


@pytest.mark.xfail(strict=True, reason="R3-4: namespaced objects collide on the bare name")
def test_r3_same_name_in_two_namespaces_keeps_both(tmp_path):
    root = write(tmp_path / "ns", {"app.yaml": DS.format(name="pg", ns="prod", app="prod-pg")
                                   + "---\n" + DS.format(name="pg", ns="dev", app="dev-pg")
                                   + """---
apiVersion: v1
kind: Service
metadata: {name: lb, namespace: prod}
spec:
  type: LoadBalancer
  selector: {app: prod-pg}
"""})
    model = build_model(root)
    datastores = [node["meta"] for node in model["nodes"] if node["type"] == "datastore"]
    assert len(datastores) == 2, "prod and dev pg must stay distinct nodes"
    assert any(meta.get("exposed") for meta in datastores), "the prod Service must mark prod"


@pytest.mark.xfail(strict=True, reason="R3-5: privileged initContainers are not read")
def test_r3_privileged_init_container_is_reported(tmp_path):
    root = write(tmp_path / "init", {"app.yaml": """apiVersion: apps/v1
kind: Deployment
metadata:
  name: bot
  annotations: {blastradius.io/agent: "true"}
spec:
  template:
    spec:
      initContainers:
        - name: setup
          image: alpine:3
          securityContext: {privileged: true}
      containers: [{name: bot, image: python:3.12}]
"""})
    assert "BR-008" in rules_of(findings_of(root))


@pytest.mark.xfail(strict=True, reason="R3-6: manifests are ignored when a compose file exists")
def test_r3_manifests_are_not_ignored_beside_a_compose_file(tmp_path):
    root = write(tmp_path / "both", {
        "docker-compose.yml": "services:\n  api:\n    image: python:3.12\n",
        "app.yaml": DS.format(name="pg", ns="default", app="pg"),
    })
    model = build_model(root)
    assert "datastore:pg" in {node["id"] for node in model["nodes"]}
    assert not [w for w in model["warnings"] if "k8s" in w.lower() or "manifest" in w.lower()]


@pytest.mark.xfail(strict=True, reason="R3-7: manifests in subdirectories are not discovered")
def test_r3_nested_manifest_directory_is_scanned(tmp_path):
    root = write(tmp_path / "nested", {"k8s/base/pg.yaml": DS.format(name="pg", ns="default",
                                                                    app="pg")})
    model = build_model(root)
    assert "datastore:pg" in {node["id"] for node in model["nodes"]}


@pytest.mark.xfail(strict=True, reason="R3-8: k8s findings cite the first manifest, not theirs")
def test_r3_sarif_artifact_names_the_finding_file(tmp_path):
    root = write(tmp_path / "two", {
        "a-first.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: api}\n"
                        "spec: {template: {spec: {containers: [{name: c, image: python:3.12}]}}}\n",
        "b-second.yaml": DS.format(name="pg", ns="default", app="pg") + """---
apiVersion: v1
kind: Service
metadata: {name: pg}
spec:
  type: LoadBalancer
  selector: {app: pg}
""",
    })
    model = build_model(root)
    sarif = to_sarif(model, evaluate(model), root)
    uris = {result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for result in sarif["runs"][0]["results"] if result["ruleId"] == "BR-003"}
    assert uris == {"b-second.yaml"}
