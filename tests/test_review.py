"""Independent adversarial tests for BlastRadius 0.1.0 (review/zeus).

Each test encodes the behaviour a user would reasonably expect from the README
and rule table. Tests that currently FAIL against the shipped code are marked
`xfail(strict=True)` with the BUG id from REVIEW.md, so:

    python -m pytest tests/test_review.py -q -rx     # suite stays green, reasons visible
    python -m pytest tests/test_review.py -q --runxfail  # show the real failures

`strict=True` means a fixed bug turns into an XPASS failure: flip the marker to a
plain test when the fix lands. Nothing here modifies the author's tests.
"""

import json
import textwrap
from pathlib import Path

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


def node_ids(model, node_type):
    return {n["id"] for n in model["nodes"] if n["type"] == node_type}


def run_cli(*args):
    return main(list(args))


# ---------------------------------------------------------------- a. images

@pytest.mark.xfail(strict=True, reason="BUG-1 (blocker): parse.py:111 splits the image on ':' "
                                       "and prefix-matches, so registry-prefixed images are "
                                       "never classified as datastores")
@pytest.mark.parametrize("image", ["bitnami/postgresql:16", "docker.io/library/postgres:16",
                                   "registry.example.com:5000/postgres:16"])
def test_registry_prefixed_image_is_a_datastore(tmp_path, image):
    compose = f"""\
    services:
      db:
        image: {image}
        ports: ["5432:5432"]
    """
    model, findings = scan(write_project(tmp_path, compose))
    assert "datastore:db" in node_ids(model, "datastore")
    assert "BR-003" in rules(findings)


@pytest.mark.xfail(strict=True, reason="BUG-1 (blocker): the same prefix match classifies "
                                       "look-alike images (mongo-express, redis-commander) as "
                                       "datastores and raises a spurious high BR-003")
@pytest.mark.parametrize("image", ["mongo-express:1", "redis-commander:latest"])
def test_lookalike_image_is_not_a_datastore(tmp_path, image):
    compose = f"""\
    services:
      ui:
        image: {image}
        ports: ["8081:8081"]
    """
    model, findings = scan(write_project(tmp_path, compose))
    assert "datastore:ui" not in node_ids(model, "datastore")
    assert "BR-003" not in rules(findings)


def test_postgres_image_is_a_datastore(tmp_path):
    """Control: the plain form works, which is why the registry gap is easy to miss."""
    model, findings = scan(write_project(tmp_path, """\
    services:
      db:
        image: postgres:16
        ports: ["5432:5432"]
    """))
    assert "datastore:db" in node_ids(model, "datastore")
    assert "BR-003" in rules(findings)


# --------------------------------------------------------------- b. secrets

def test_url_with_userinfo_becomes_a_secret_node(tmp_path):
    model, _ = scan(write_project(tmp_path, """\
    services:
      api:
        image: python:3.12
        environment:
          DATABASE_URL: postgres://app:s3cret@db:5432/app
      db:
        image: postgres:16
    """))
    assert "secret:DATABASE_URL" in node_ids(model, "secret")
    edges = {(e["from"], e["to"], e["type"]) for e in model["edges"]}
    assert ("service:api", "secret:DATABASE_URL", "credential") in edges
    assert ("service:api", "datastore:db", "network") in edges


@pytest.mark.xfail(strict=True, reason="BUG-10 (minor): _is_secret only understands "
                                       "userinfo URLs and secret-shaped names; JDBC and "
                                       "keyword/value DSNs carrying a password are invisible")
@pytest.mark.parametrize("value", [
    "jdbc:postgresql://db:5432/app?user=app&password=s3cret",
    "host=db port=5432 user=app password=s3cret dbname=app",
])
def test_credential_in_jdbc_or_dsn_value_is_detected(tmp_path, value):
    model, _ = scan(write_project(tmp_path, f"""\
    services:
      api:
        image: python:3.12
        environment:
          DATABASE_URL: {value}
    """))
    assert "secret:DATABASE_URL" in node_ids(model, "secret")


# ----------------------------------------------------------------- c. scope

@pytest.mark.xfail(strict=True, reason="BUG-2 (major): parse.py:165/171 folds every value of a "
                                       "secret name into one global scope, so a read-only holder "
                                       "inherits 'write' and draws a critical BR-002")
def test_credential_scope_is_per_holder(tmp_path):
    compose = """\
    services:
      reader-svc:
        image: python:3.12
        environment:
          DB_URL: postgres://reader:pw@db:5432/app
      writer-svc:
        image: python:3.12
        environment:
          DB_URL: postgres://writer:pw@db:5432/app
      db:
        image: postgres:16
    """
    mcp = {"mcpServers": {"bots": {
        "command": "python",
        "env": {"DB_URL": "postgres://reader:pw@db:5432/app"},
    }}}
    model, findings = scan(write_project(tmp_path, compose, mcp))
    br2 = [f for f in findings if f["rule"] == "BR-002"]
    assert br2, "the write holder should still be reported"
    assert br2[0]["severity"] == "critical"
    # The agent only ever presents the read-only credential, so no critical finding may
    # claim it. It may be reported as a read-scoped credential, never as a write one.
    assert not any("bots" in f["title"] for f in br2), (
        "BR-002 accuses an agent that only holds the read-only URL"
    )


# ------------------------------------------------------------------ d. graph

def test_depends_on_cycle_terminates(tmp_path):
    model, findings = scan(write_project(tmp_path, """\
    services:
      a:
        image: python:3.12
        depends_on: [b]
      b:
        image: python:3.12
        depends_on: [a]
      selfy:
        image: python:3.12
        depends_on: [selfy]
    """))
    edges = {(e["from"], e["to"]) for e in model["edges"]}
    assert ("service:a", "service:b") in edges and ("service:b", "service:a") in edges
    # evaluate() runs reachable()/shortest_path() over the cycle; reaching this assert
    # without hanging is the assertion.
    assert findings == []


# ------------------------------------------------------------------ e. ports

def test_port_on_all_interfaces_is_flagged(tmp_path):
    for spec in ("0.0.0.0:5432:5432", "5432:5432", "5432"):
        project = write_project(tmp_path / spec.replace(":", "_").replace(".", "_"), f"""\
        services:
          db:
            image: postgres:16
            ports: ["{spec}"]
        """)
        model, findings = scan(project)
        assert "BR-003" in rules(findings), f"{spec} should be flagged"


def test_loopback_port_is_not_flagged(tmp_path):
    model, findings = scan(write_project(tmp_path, """\
    services:
      db:
        image: postgres:16
        ports: ["127.0.0.1:5432:5432", "localhost:5432:5432"]
    """))
    assert "BR-003" not in rules(findings)


@pytest.mark.xfail(strict=True, reason="BUG-4 (major): BR-003 string-matches the raw port "
                                       "string, so an IPv6 loopback bind is reported as "
                                       "'all interfaces'")
def test_ipv6_loopback_port_is_not_flagged(tmp_path):
    model, findings = scan(write_project(tmp_path, """\
    services:
      db:
        image: postgres:16
        ports: ["[::1]:5432:5432"]
    """))
    assert "BR-003" not in rules(findings)


@pytest.mark.xfail(strict=True, reason="BUG-4 (major): long-form port mappings are stringified "
                                       "into a dict repr, so host_ip: 127.0.0.1 is flagged and "
                                       "a mapping without 'published' (no host port at all) is "
                                       "flagged too")
def test_longform_port_mapping_is_parsed(tmp_path):
    model, findings = scan(write_project(tmp_path, """\
    services:
      db:
        image: postgres:16
        ports:
          - target: 5432
            published: 5432
            host_ip: "127.0.0.1"
          - target: 5433
    """))
    assert "BR-003" not in rules(findings)


# ---------------------------------------------------------------- f. bad input

def test_compose_without_services_is_clean(tmp_path):
    model, findings = scan(write_project(tmp_path, "version: '3.8'\n"))
    assert model["services"] == {}
    assert any("no docker-compose services" in w for w in model["warnings"])
    assert findings == []


@pytest.mark.xfail(strict=True, reason="BUG-5 (major): yaml.YAMLError and non-dict compose "
                                       "shapes escape the CLI's except tuple, so 'bad input' "
                                       "exits 1 with a traceback instead of the documented 2")
@pytest.mark.parametrize("compose", [
    "services:\n\tagent: x\n",              # ScannerError (tab)
    "services:\n  - name\n",                 # AttributeError: list.items
    "- a\n- b\n",                            # AttributeError: list.get
    "services:\n  agent: python:3.12\n",     # AttributeError: str.get
])
def test_bad_compose_exits_2_without_traceback(tmp_path, compose):
    project = write_project(tmp_path, compose)
    assert run_cli("scan", str(project), "--out", str(tmp_path / "out"), "--quiet") == 2


# ------------------------------------------------------------------ g. BR-006

def test_remote_mcp_with_authorization_env_is_silent(tmp_path):
    mcp = {"mcpServers": {"remote": {
        "url": "https://tools.example.com/mcp",
        "env": {"AUTHORIZATION": "Bearer x"},
    }}}
    model, findings = scan(write_project(tmp_path, None, mcp))
    assert "BR-006" not in rules(findings)


@pytest.mark.xfail(strict=True, reason="BUG-3 (major): BR-006 treats any env NAME containing "
                                       "AUTH / ending in KEY (or an empty AUTHORIZATION value) as "
                                       "proof of auth, so the finding is trivially suppressed")
@pytest.mark.parametrize("env", [
    {"MONKEY": "banana"},
    {"AUTHORIZATION": ""},
    {"NO_AUTH_NEEDED": "1"},
    {"TURKEY": "x"},
])
def test_auth_heuristic_cannot_be_spoofed_by_env_name(tmp_path, env):
    mcp = {"mcpServers": {"remote": {
        "url": "https://tools.example.com/mcp",
        "env": env,
    }}}
    model, findings = scan(write_project(tmp_path, None, mcp))
    assert "BR-006" in rules(findings)


# --------------------------------------------------------- hostname resolution

@pytest.mark.xfail(strict=True, reason="BUG-6 (major): parse.py:178 resolves an env hostname "
                                       "only against the compose service key, so container_name "
                                       "and network aliases (and ${VAR} interpolation) hide a "
                                       "real agent -> datastore edge")
def test_container_name_alias_is_reachable(tmp_path):
    compose = """\
    services:
      database:
        image: postgres:16
        container_name: db
    """
    mcp = {"mcpServers": {"bot": {
        "command": "python",
        "env": {"DB_URL": "postgres://app:pw@db:5432/app"},
    }}}
    model, findings = scan(write_project(tmp_path, compose, mcp))
    assert "BR-001" in rules(findings), "the agent connects to db but no path is reported"


# ------------------------------------------------------------- BR-001 accuracy

@pytest.mark.xfail(strict=True, reason="BUG-7 (major): rules.py:40 escalates BR-001 to high if "
                                       "*any* reachable secret is write-scoped, even when it has "
                                       "nothing to do with the datastore")
def test_br001_escalation_needs_a_datastore_scoped_credential(tmp_path):
    compose = """\
    services:
      db:
        image: postgres:16
    """
    mcp = {"mcpServers": {"bot": {
        "command": "python",
        "env": {"ADMIN_TOKEN": "unrelated-to-db"},
        "tools": [{"name": "read_customers", "permissions": "read", "targets": ["db"]}],
    }}}
    model, findings = scan(write_project(tmp_path, compose, mcp))
    br1 = next(f for f in findings if f["rule"] == "BR-001")
    assert br1["severity"] == "medium", "read-only tool on db reported as write access"


@pytest.mark.xfail(strict=True, reason="BUG-8 (minor): rules.py:76 hardcodes evidence "
                                       "'mcp: servers.<name>.env' for BR-001 even when the agent "
                                       "declares no env; BR-002 fixed this, BR-001 did not")
def test_br001_evidence_names_a_real_key(tmp_path):
    mcp = {"mcpServers": {"bot": {
        "command": "python",
        "tools": [{"name": "read_customers", "permissions": "read", "targets": ["db"]}],
    }}}
    model, findings = scan(write_project(tmp_path,
                                         "services:\n  db:\n    image: postgres:16\n", mcp))
    br1 = next(f for f in findings if f["rule"] == "BR-001")
    assert not any(item.startswith("mcp: ") for item in br1["evidence"]), (
        "evidence points at an env block the agent does not have"
    )


# ---------------------------------------------------------------- CLI contract

def test_exit_codes_follow_fail_on(tmp_path):
    safe = str(Path(__file__).resolve().parents[1] / "fixtures" / "safe")  # 2 medium findings
    assert run_cli("scan", safe, "--out", str(tmp_path / "o1"), "--fail-on", "high", "--quiet") == 0
    assert run_cli("scan", safe, "--out", str(tmp_path / "o2"), "--fail-on", "medium", "--quiet") == 1
    assert run_cli("scan", safe, "--out", str(tmp_path / "o3"), "--fail-on", "none", "--quiet") == 0


@pytest.mark.xfail(strict=True, reason="BUG-9 (minor): model['warnings'] is written to the "
                                       "report files but never printed by the CLI, so a scan "
                                       "that parsed zero services looks like a clean pass")
def test_cli_surfaces_zero_service_warning(tmp_path, capsys):
    project = write_project(tmp_path, "version: '3.8'\n")
    run_cli("scan", str(project), "--out", str(tmp_path / "out"))
    assert "no docker-compose services" in capsys.readouterr().out


def test_unreadable_input_exits_2(tmp_path):
    assert run_cli("scan", str(tmp_path / "missing"), "--out", str(tmp_path / "out")) == 2
