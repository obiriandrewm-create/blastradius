"""Second adversarial pass: verify the 0.1.1 fixes, then attack the detection logic.

Plain tests pin behaviour that holds. Strict-xfail tests each encode one open
finding from REVIEW-2.md (BUG-11..BUG-18); `--runxfail` turns them into real
failures with expected vs actual. When a fix lands, delete the marker.

    .venv/Scripts/python.exe -m pytest tests/test_review2.py -q -rx
    .venv/Scripts/python.exe -m pytest tests/test_review2.py -q --runxfail
"""

import json
import textwrap

import pytest

from blastradius.__main__ import main
from blastradius.parse import build_model
from blastradius.rules import evaluate


def write_project(tmp_path, compose=None, mcp=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    if compose is not None:
        (tmp_path / "docker-compose.yml").write_text(textwrap.dedent(compose))
    if mcp is not None:
        (tmp_path / "mcp.json").write_text(json.dumps(mcp))
    return tmp_path


def scan(tmp_path):
    model = build_model(tmp_path)
    return model, evaluate(model)


def rules(findings):
    return [f["rule"] for f in findings]


def by_rule(findings, rule):
    return [f for f in findings if f["rule"] == rule]


def run_cli(*args):
    return main(list(args))


DB_ONLY = """
services:
  db:
    image: postgres:16
"""


# ---------------------------------------------------------------- graph dedupe
# Brief item 5: seen_edges keys on (from, to, type). Verified NOT to hide a
# write path -- credential edges target distinct secret nodes, so scope and
# host survive. This is a plain test because it passes.

def test_dedupe_keeps_read_and_write_scopes(tmp_path):
    model, findings = scan(write_project(
        tmp_path,
        """\
        services:
          db:
            image: postgres:16
        """,
        {"mcpServers": {"bot": {"command": "python", "env": {
            "READ_URL": "postgres://reader:s3cret@db:5432/app",
            "WRITE_URL": "postgres://admin:s3cret@db:5432/app"},
            "tools": [{"name": "read_customers", "permissions": "read", "targets": ["db"]}]}}},
    ))
    creds = [(e["to"], e.get("scope"), e.get("host"))
             for e in model["edges"] if e["type"] == "credential"]
    assert ("secret:READ_URL", "read", "db") in creds
    assert ("secret:WRITE_URL", "write", "db") in creds
    assert by_rule(findings, "BR-001")[0]["severity"] == "high"


# ---------------------------------------------------------------- ports (BUG-4)
# Plain: the port normalizer covers the forms the brief lists.

@pytest.mark.parametrize("spec,exposed", [
    ("127.0.0.1:5432:5432/tcp", False),
    ("0.0.0.0:5432:5432/udp", True),
    ("[::]:5432:5432", True),
    ("[::1]:5432:5432", False),
    ({"target": 5432, "published": "5432"}, True),
    ({"target": 5433}, False),
])
def test_port_normalization(tmp_path, spec, exposed):
    project = write_project(tmp_path, f"""\
    services:
      db:
        image: postgres:16
        ports:
          - {json.dumps(spec)}
    """)
    _, findings = scan(project)
    assert ("BR-003" in rules(findings)) is exposed


# ------------------------------------------------- BUG-1 false-positive guard
# Plain: the exact-set fix must keep treating exporter/admin UIs as tools.

@pytest.mark.parametrize("image", ["postgres_exporter:v0.15", "dpage/pgadmin4",
                                   "redisinsight/redisinsight", "redis-commander:latest"])
def test_tool_image_is_not_a_datastore(tmp_path, image):
    project = write_project(tmp_path, f"""\
    services:
      ui:
        image: {image}
        ports: ["8080:8080"]
    """)
    _, findings = scan(project)
    assert "BR-003" not in rules(findings)


# ------------------------------------------------------- BUG-3 regression guard
# Plain: BUG-3's fix must stay spoof-resistant while BUG-13 widens real auth.

@pytest.mark.parametrize("env", [{"MONKEY": "banana"}, {"NO_AUTH_NEEDED": "1"},
                                 {"AUTHORIZATION": ""}])
def test_spoofed_auth_env_is_still_flagged(tmp_path, env):
    mcp = {"mcpServers": {"remote": {"url": "https://tools.example.com/mcp", "env": env}}}
    _, findings = scan(write_project(tmp_path, None, mcp))
    assert "BR-006" in rules(findings)


def test_exact_auth_env_is_still_silent(tmp_path):
    mcp = {"mcpServers": {"remote": {
        "url": "https://tools.example.com/mcp",
        "env": {"AUTHORIZATION": "Bearer abc"}}}}
    _, findings = scan(write_project(tmp_path, None, mcp))
    assert "BR-006" not in rules(findings)


# ---------------------------------------------------------------- BUG-11
@pytest.mark.xfail(strict=True, reason="BUG-11: tool targets only resolve against compose "
                                       "service keys; a container_name target makes no edge")
def test_tool_target_container_name_resolves(tmp_path):
    project = write_project(
        tmp_path,
        """\
        services:
          database:
            image: postgres:16
            container_name: db
        """,
        {"mcpServers": {"bot": {"command": "python", "tools": [
            {"name": "wipe", "permissions": "write", "targets": ["db"]}]}}},
    )
    model, findings = scan(project)
    assert any(e["type"] == "tool_call" for e in model["edges"]), "no tool_call edge to db"
    br1 = by_rule(findings, "BR-001")
    assert br1 and br1[0]["severity"] == "high"


# ---------------------------------------------------------------- BUG-12
@pytest.mark.xfail(strict=True, reason="BUG-12: a URL-less credential (PGHOST/PGUSER/"
                                       "PGPASSWORD) yields no host and no write scope")
def test_split_pg_env_write_credential_escalates(tmp_path):
    project = write_project(
        tmp_path,
        DB_ONLY,
        {"mcpServers": {"bot": {"command": "python", "env": {
            "PGHOST": "db", "PGUSER": "admin", "PGPASSWORD": "s3cret"},
            "tools": [{"name": "read_customers", "permissions": "read", "targets": ["db"]}]}}},
    )
    _, findings = scan(project)
    br1 = by_rule(findings, "BR-001")
    assert br1 and br1[0]["severity"] == "high", (
        "agent holds the admin DB password but BR-001 still says read-only")


@pytest.mark.xfail(strict=True, reason="BUG-12: jdbc: prefix defeats _host_of, and user=admin "
                                       "inside a DSN is not read for scope")
def test_jdbc_admin_dsn_is_write_scoped(tmp_path):
    project = write_project(
        tmp_path,
        DB_ONLY,
        {"mcpServers": {"bot": {"command": "python", "env": {
            "DATABASE_URL": "jdbc:postgresql://db:5432/app?user=admin&password=s3cret"},
            "tools": [{"name": "read_customers", "permissions": "read", "targets": ["db"]}]}}},
    )
    _, findings = scan(project)
    br1 = by_rule(findings, "BR-001")
    assert br1 and br1[0]["severity"] == "high"


# ---------------------------------------------------------------- BUG-13
@pytest.mark.xfail(strict=True, reason="BUG-13: BR-006 only reads exact env names; auth passed "
                                       "in args is a false positive")
def test_br006_auth_header_in_args_is_recognized(tmp_path):
    mcp = {"mcpServers": {"remote": {
        "url": "https://tools.example.com/mcp",
        "args": ["--header", "Authorization: Bearer abc"]}}}
    _, findings = scan(write_project(tmp_path, None, mcp))
    assert "BR-006" not in rules(findings)


@pytest.mark.xfail(strict=True, reason="BUG-13: load_mcp drops the headers field, so header "
                                       "auth is a false positive")
def test_br006_auth_headers_field_is_recognized(tmp_path):
    mcp = {"mcpServers": {"remote": {
        "url": "https://tools.example.com/mcp",
        "headers": {"Authorization": "Bearer abc"}}}}
    _, findings = scan(write_project(tmp_path, None, mcp))
    assert "BR-006" not in rules(findings)


@pytest.mark.xfail(strict=True, reason="BUG-13: AUTH_NAMES is an exact set, so prefixed names "
                                       "(MCP_API_KEY, GITHUB_PERSONAL_ACCESS_TOKEN) are false positives")
def test_br006_prefixed_auth_env_is_recognized(tmp_path):
    mcp = {"mcpServers": {"remote": {
        "url": "https://tools.example.com/mcp",
        "env": {"MCP_API_KEY": "abc"}}}}
    _, findings = scan(write_project(tmp_path, None, mcp))
    assert "BR-006" not in rules(findings)


# ---------------------------------------------------------------- BUG-14
@pytest.mark.xfail(strict=True, reason="BUG-14: a credential inside a JSON env block is not "
                                       "secret-shaped, so BR-004/BR-002 never fire")
def test_json_credential_block_is_detected(tmp_path):
    project = write_project(
        tmp_path,
        DB_ONLY,
        {"mcpServers": {"bot": {"command": "python", "env": {
            "PG_CONFIG": '{"host": "db", "user": "admin", "password": "s3cret"}'}}}},
    )
    model, findings = scan(project)
    assert any(n["type"] == "secret" for n in model["nodes"])
    assert "BR-004" in rules(findings)


# ---------------------------------------------------------------- BUG-15
@pytest.mark.xfail(strict=True, reason="BUG-15: BUG-5 validated container shapes but not field "
                                       "shapes; ports/environment scalars still crash with exit 1")
@pytest.mark.parametrize("compose", [
    "services:\n  db:\n    image: postgres:16\n    ports: 5432\n",
    "services:\n  db:\n    image: postgres:16\n    environment: 42\n",
])
def test_wrong_shape_field_exits_2(tmp_path, compose):
    project = write_project(tmp_path, compose)
    try:
        code = run_cli("scan", str(project), "--out", str(tmp_path / "out"), "--quiet")
    except Exception:  # noqa: BLE001 - a traceback is the bug
        code = -1
    assert code == 2, "bad field shape must exit 2, not crash"


# ---------------------------------------------------------------- BUG-16
@pytest.mark.xfail(strict=True, reason="BUG-16: BR-001 evidence names the read tool and "
                                       "unrelated secrets instead of the edge that escalated it")
def test_br001_evidence_names_the_escalating_tool(tmp_path):
    project = write_project(
        tmp_path,
        DB_ONLY,
        {"mcpServers": {"bot": {"command": "python", "tools": [
            {"name": "read_customers", "permissions": "read", "targets": ["db"]},
            {"name": "wipe", "permissions": "write", "targets": ["db"]}]}}},
    )
    _, findings = scan(project)
    br1 = by_rule(findings, "BR-001")[0]
    assert br1["severity"] == "high"
    assert any("wipe" in item for item in br1["evidence"]), (
        f"severity came from 'wipe' but evidence is {br1['evidence']}")


# ---------------------------------------------------------------- BUG-17
@pytest.mark.xfail(strict=True, reason="BUG-17: DATASTORE_REPOS misses mssql and other common "
                                       "stores, so a published MSSQL port scans clean")
def test_mssql_image_is_a_datastore(tmp_path):
    project = write_project(tmp_path, """\
    services:
      db:
        image: mcr.microsoft.com/mssql/server:2022-latest
        ports: ["1433:1433"]
    """)
    _, findings = scan(project)
    assert "BR-003" in rules(findings)


# ---------------------------------------------------------------- BUG-18
@pytest.mark.xfail(strict=True, reason="BUG-18: SECRET_NAME has no bare PWD alternative, so "
                                       "PWD=... is not secret-shaped")
def test_uppercase_pwd_env_is_a_secret(tmp_path):
    mcp = {"mcpServers": {"bot": {"command": "python", "env": {"PWD": "hunter2"}}}}
    _, findings = scan(write_project(tmp_path, None, mcp))
    assert "BR-004" in rules(findings)
