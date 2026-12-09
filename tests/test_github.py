"""GitHub org crawler tests with an injected gh runner (no network)."""

import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

import blastradius.__main__ as cli
from blastradius.github import GitHubError, list_org_repos, run_github_org
from blastradius.org import run_org

WRITE = ("services:\n  api:\n    image: api:1\n    environment:\n"
         "      DB_URL: postgres://writer:pw@db.prod.example.com:5432/app\n")
READ = ("services:\n  worker:\n    image: worker:1\n    environment:\n"
        "      DB_URL: postgres://app:pw@db.prod.example.com:5432/app\n")
SAFE = "services:\n  web:\n    image: nginx:1.27\n"


def result(code=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)


class FakeGH:
    def __init__(self, repos, contents=None, failing=(), auth_fail=False):
        self.repos = repos
        self.contents = contents or {}
        self.failing = set(failing)
        self.auth_fail = auth_fail
        self.calls = []

    def __call__(self, args, cwd=None, timeout=120):
        self.calls.append(list(args))
        if args[:2] == ["auth", "status"]:
            return result(1, stderr="not logged in") if self.auth_fail else result()
        if args[:2] == ["repo", "list"]:
            return result(stdout=json.dumps(self.repos))
        if args[:2] == ["repo", "clone"]:
            full_name, destination = args[2], Path(args[3])
            if full_name in self.failing:
                return result(1, stderr="fatal: repository not found")
            destination.mkdir(parents=True, exist_ok=True)
            (destination / ".git").mkdir()
            (destination / "docker-compose.yml").write_text(
                self.contents.get(full_name, SAFE), encoding="utf-8")
            return result()
        return result(1, stderr="unexpected gh invocation")


def repo(name, archived=False, fork=False):
    return {"name": name, "nameWithOwner": f"acme/{name}",
            "isArchived": archived, "isFork": fork}


def test_list_filters_archived_and_forks():
    gh = FakeGH([repo("a"), repo("old", archived=True), repo("fork", fork=True)])
    assert [item["name"] for item in list_org_repos("acme", gh=gh)] == ["a"]
    assert [item["name"] for item in
            list_org_repos("acme", include_archived=True, include_forks=True, gh=gh)] == \
        ["a", "old", "fork"]


def test_list_requires_authenticated_gh():
    with pytest.raises(GitHubError) as error:
        list_org_repos("acme", gh=FakeGH([], auth_fail=True))
    assert "not logged in" in str(error.value)


def test_unsafe_repository_name_is_rejected():
    with pytest.raises(GitHubError):
        list_org_repos("acme", gh=FakeGH([repo("..")]))


def test_github_org_scans_clones_and_finds_shared_endpoint(tmp_path):
    workdir = tmp_path / "repos"
    gh = FakeGH([repo("a"), repo("b")],
                {"acme/a": WRITE, "acme/b": WRITE})
    report, scans, cleanup = run_github_org("acme", workdir=str(workdir), gh=gh)
    assert cleanup is None
    assert report["root"] == "github:acme"
    assert report["source"]["kind"] == "github"
    assert report["source"]["repositories"] == 2
    assert [scan.status for scan in scans] == ["scanned", "scanned"]
    assert report["summary"]["org_findings"] == 1
    assert report["findings"][0]["severity"] == "critical"
    assert report["findings"][0]["repos"] == ["a", "b"]
    assert (workdir / "a" / "docker-compose.yml").exists()


def test_clone_failure_is_recorded_and_fails_closed(tmp_path):
    workdir = tmp_path / "repos"
    gh = FakeGH([repo("a"), repo("b")], {"acme/a": WRITE},
                failing={"acme/b"})
    report, scans, _ = run_github_org("acme", workdir=str(workdir), gh=gh)
    assert [scan.status for scan in scans] == ["scanned", "error"]
    assert report["summary"]["errors"] == 1
    assert report["summary"]["exit_code"] == 2
    assert report["errors"][0]["repo"] == "b"

    allowed, _, _ = run_github_org("acme", workdir=str(workdir), gh=gh,
                                   allow_errors=True)
    assert allowed["summary"]["exit_code"] == 1


def test_temporary_clone_directory_is_returned_for_cleanup(tmp_path):
    gh = FakeGH([repo("a")], {"acme/a": SAFE})
    report, scans, cleanup = run_github_org("acme", gh=gh)
    try:
        assert cleanup is not None and Path(cleanup).exists()
        assert report["source"]["kept"] is False
        assert report["summary"]["scanned"] == 1
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)
    assert not Path(cleanup).exists()


def test_keep_repos_prevents_cleanup(tmp_path):
    workdir = tmp_path / "repos"
    gh = FakeGH([repo("a")], {"acme/a": SAFE})
    report, _, cleanup = run_github_org("acme", workdir=str(workdir),
                                        keep=True, gh=gh)
    assert cleanup is None
    assert report["source"]["kept"] is True
    assert (workdir / "a" / ".git").exists()


def test_cli_github_mode_writes_reports(tmp_path, monkeypatch):
    local = tmp_path / "local"
    local.mkdir()
    (local / "a").mkdir()
    (local / "a" / ".git").mkdir()
    (local / "a" / "docker-compose.yml").write_text(WRITE, encoding="utf-8")
    base_report, base_scans = run_org(local)

    def fake_run(org, **kwargs):
        base_report["root"] = f"github:{org}"
        base_report["source"] = {"kind": "github", "org": org, "limit": 200,
                                 "kept": False, "workdir": str(local),
                                 "repositories": 1}
        cleanup = tmp_path / "cleanup"
        cleanup.mkdir()
        (cleanup / "marker").write_text("x")
        return base_report, base_scans, cleanup

    monkeypatch.setattr(cli, "run_github_org", fake_run)
    out = tmp_path / "out"
    assert cli.main(["org", "--github", "acme", "--out", str(out), "--quiet"]) == 1
    assert (out / "org.json").exists()
    assert json.loads((out / "org.json").read_text())["source"]["kind"] == "github"
    assert not (tmp_path / "cleanup").exists()


def test_cli_rejects_a_path_and_github_together(tmp_path, capsys):
    assert cli.main(["org", str(tmp_path), "--github", "acme"]) == 2
    assert "not both" in capsys.readouterr().err


def test_cli_requires_a_source(capsys):
    assert cli.main(["org", "--quiet"]) == 2
    assert "or --github" in capsys.readouterr().err
