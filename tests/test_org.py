"""Organization scan tests: discovery, cross-repo findings, partials, snapshots."""

import json
import sqlite3
import subprocess

from blastradius.__main__ import main
from blastradius.org import discover_repos, run_org

WRITE = ("services:\n  api:\n    image: api:1\n    environment:\n"
         "      DB_URL: postgres://writer:s3cr3t-token@db.prod.example.com:5432/app\n")
READ = ("services:\n  worker:\n    image: worker:1\n    environment:\n"
        "      DB_URL: postgres://app:s3cr3t-token@db.prod.example.com:5432/app\n")
SAFE = "services:\n  web:\n    image: nginx:1.27\n"
EXPOSED = ("services:\n  pg:\n    image: postgres:16\n"
           "    ports: [\"5432:5432\"]\n")


def make_repo(root, name, files=None):
    path = root / name
    path.mkdir(parents=True)
    subprocess.run(["git", "-C", str(path), "init", "-q"], check=True)
    for filename, content in (files or {}).items():
        (path / filename).write_text(content, encoding="utf-8")
    return path


def run(path, out, *extra):
    return main(["org", str(path), "--out", str(out), *extra])


def report(path):
    return json.loads((path / "org.json").read_text())


def test_discovery_ignores_plain_directories(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": SAFE})
    (tmp_path / "not-a-repo").mkdir()
    discovered = discover_repos(tmp_path)
    assert [name for name, _ in discovered] == ["a"]


def test_root_can_be_a_repository_too(tmp_path):
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True)
    (tmp_path / "docker-compose.yml").write_text(SAFE)
    make_repo(tmp_path, "a", {"docker-compose.yml": SAFE})
    names = [name for name, _ in discover_repos(tmp_path)]
    assert len(names) == 2
    assert names[0] == tmp_path.name
    assert "a" in names


def test_shared_read_endpoint_is_medium(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": READ})
    make_repo(tmp_path, "b", {"docker-compose.yml": READ})
    out = tmp_path / "out"
    assert run(tmp_path, out) == 0
    finding = report(out)["findings"][0]
    assert finding["rule"] == "ORG-001"
    assert finding["severity"] == "medium"
    assert finding["repos"] == ["a", "b"]
    assert finding["identity"] == "db.prod.example.com"
    for artifact in ("org.json", "org.md", "org.html"):
        assert "s3cr3t-token" not in (out / artifact).read_text(encoding="utf-8")


def test_fail_on_none_never_fails(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": WRITE})
    make_repo(tmp_path, "b", {"docker-compose.yml": WRITE})
    out = tmp_path / "out"
    assert run(tmp_path, out, "--fail-on", "none") == 0


def test_write_scope_in_two_repositories_is_critical(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": WRITE})
    make_repo(tmp_path, "b", {"docker-compose.yml": WRITE})
    out = tmp_path / "out"
    assert run(tmp_path, out) == 1
    finding = report(out)["findings"][0]
    assert finding["severity"] == "critical"
    assert finding["write_repos"] == ["a", "b"]
    assert report(out)["summary"]["org_findings"] == 1
    assert report(out)["summary"]["org_counts"]["critical"] == 1


def test_single_repository_endpoint_is_inventory_not_a_finding(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": READ})
    out = tmp_path / "out"
    assert run(tmp_path, out) == 0
    data = report(out)
    assert data["findings"] == []
    assert data["stores"][0]["identity"] == "db.prod.example.com"
    assert data["stores"][0]["severity"] == "info"


def test_repo_without_input_is_skipped_not_an_error(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": SAFE})
    make_repo(tmp_path, "empty")
    out = tmp_path / "out"
    assert run(tmp_path, out) == 0
    summary = report(out)["summary"]
    assert summary["skipped"] == 1
    assert summary["errors"] == 0


def test_error_repo_exits_2_and_allow_errors_continues(tmp_path):
    make_repo(tmp_path, "good", {"docker-compose.yml": EXPOSED})
    make_repo(tmp_path, "bad", {"docker-compose.yml": "services: ["})
    out = tmp_path / "out"
    assert run(tmp_path, out) == 2
    data = report(out)
    assert data["summary"]["errors"] == 1
    assert data["errors"][0]["repo"] == "bad"
    assert run(tmp_path, out, "--allow-errors") == 1


def test_partial_repo_exits_2_and_allow_errors_records_it(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": SAFE})
    docs = "".join(f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c{i}\n---\n"
                   for i in range(501))
    make_repo(tmp_path, "partial", {"docker-compose.yml": SAFE, "m.yaml": docs})
    out = tmp_path / "out"
    assert run(tmp_path, out) == 2
    assert report(out)["summary"]["partial_repos"] == 1
    assert run(tmp_path, out, "--allow-errors") == 0
    assert report(out)["partial"][0]["repo"] == "partial"


def test_no_repositories_is_an_error(tmp_path, capsys):
    (tmp_path / "empty").mkdir()
    assert run(tmp_path, tmp_path / "out") == 2
    assert "no git repositories" in capsys.readouterr().err


def test_snapshot_store_appends_each_run(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": WRITE})
    make_repo(tmp_path, "b", {"docker-compose.yml": READ})
    out = tmp_path / "out"
    assert run(tmp_path, out) == 1
    assert run(tmp_path, out) == 1
    conn = sqlite3.connect(out / "org.db")
    try:
        assert conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM repos").fetchone()[0] == 4
        assert conn.execute("SELECT COUNT(*) FROM stores").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM org_findings").fetchone()[0] == 2
        row = conn.execute("SELECT severity, identity FROM org_findings LIMIT 1").fetchone()
        assert row == ("high", "db.prod.example.com")
    finally:
        conn.close()


def test_html_is_self_contained_and_shows_the_finding(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": WRITE})
    make_repo(tmp_path, "b", {"docker-compose.yml": READ})
    out = tmp_path / "out"
    assert run(tmp_path, out) == 1
    page = (out / "org.html").read_text(encoding="utf-8")
    assert "ORG-001" in page and "db.prod.example.com" in page
    assert "<script" not in page.lower()
    assert "<link" not in page.lower()
    assert "<img" not in page.lower()


def test_markdown_and_json_are_deterministic(tmp_path):
    make_repo(tmp_path, "a", {"docker-compose.yml": WRITE})
    make_repo(tmp_path, "b", {"docker-compose.yml": READ})
    first, second = tmp_path / "out1", tmp_path / "out2"
    assert run(tmp_path, first) == 1
    assert run(tmp_path, second) == 1
    assert (first / "org.json").read_text() == (second / "org.json").read_text()
    assert (first / "org.md").read_text() == (second / "org.md").read_text()
    markdown = (first / "org.md").read_text()
    assert "## Repositories" in markdown
    assert "## Cross-repo findings" in markdown
    assert "ORG-001" in markdown
