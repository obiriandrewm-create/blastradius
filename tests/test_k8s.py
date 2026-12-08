import json

from blastradius.parse import build_model
from blastradius.rules import evaluate

MANIFESTS = """apiVersion: v1
kind: Secret
metadata:
  name: postgres-write
type: Opaque
stringData:
  password: example
  user: admin
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: postgres
  labels:
    app: postgres
spec:
  template:
    spec:
      containers:
        - name: postgres
          image: postgres:16
          ports:
            - containerPort: 5432
          env:
            - name: POSTGRES_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: postgres-write
                  key: password
---
apiVersion: v1
kind: Service
metadata:
  name: postgres
spec:
  type: LoadBalancer
  selector:
    app: postgres
  ports:
    - port: 5432
      targetPort: 5432
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: mcp-agent
  annotations:
    blastradius.io/agent: "true"
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: agent
          image: python:3.12
          env:
            - name: DB_URL
              value: postgres://writer:pw@postgres:5432/app
"""

SAFE = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: postgres
  labels:
    app: postgres
spec:
  template:
    spec:
      containers:
        - name: postgres
          image: postgres:16
---
apiVersion: v1
kind: Service
metadata:
  name: postgres
spec:
  type: ClusterIP
  selector:
    app: postgres
  ports:
    - port: 5432
"""


def project(tmp_path, text):
    (tmp_path / "app.yaml").write_text(text)
    return tmp_path


def test_k8s_model_nodes_and_edges(tmp_path):
    model = build_model(project(tmp_path, MANIFESTS))
    ids = {node["id"] for node in model["nodes"]}
    assert {"datastore:postgres", "agent:mcp-agent", "secret:postgres-write"} <= ids
    reached = model["hosts"]
    assert reached["postgres"] == "datastore:postgres"
    edges = {(e["from"], e["to"], e["type"]) for e in model["edges"]}
    assert ("agent:mcp-agent", "datastore:postgres", "network") in edges
    assert ("datastore:postgres", "secret:postgres-write", "credential") in edges


def test_k8s_rules_fire(tmp_path):
    findings = evaluate(build_model(project(tmp_path, MANIFESTS)))
    rules = {f["rule"] for f in findings}
    assert "BR-003" in rules
    br3 = next(f for f in findings if f["rule"] == "BR-003")
    assert "Kubernetes Service" in br3["title"]
    assert "BR-002" in rules
    assert "BR-007" in rules
    assert "BR-001" in rules


def test_k8s_safe_has_no_high(tmp_path):
    findings = evaluate(build_model(project(tmp_path, SAFE)))
    assert [f for f in findings if f["severity"] in ("high", "critical")] == []


def test_k8s_malformed_yaml_is_a_warning(tmp_path):
    (tmp_path / "bad.yaml").write_text("kind: [oops")
    model = build_model(tmp_path)
    assert model["warnings"]
