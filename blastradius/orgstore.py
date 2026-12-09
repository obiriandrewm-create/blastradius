"""SQLite snapshot store for organization scans.

Each run appends one snapshot: repositories, external endpoints, per-repo
findings and cross-repo findings. Nothing is mutated in place, so the history
answers "when did this endpoint become shared?" with plain SQL.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .report import artifact_for, finding_fingerprint

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  root TEXT NOT NULL,
  version TEXT NOT NULL,
  repos INTEGER NOT NULL,
  scanned INTEGER NOT NULL,
  errors INTEGER NOT NULL,
  findings INTEGER NOT NULL,
  shared_stores INTEGER NOT NULL,
  gate TEXT NOT NULL,
  exit_code INTEGER NOT NULL,
  summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repos (
  snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  path TEXT NOT NULL,
  status TEXT NOT NULL,
  findings_total INTEGER NOT NULL,
  shown INTEGER NOT NULL,
  critical INTEGER NOT NULL,
  high INTEGER NOT NULL,
  medium INTEGER NOT NULL,
  low INTEGER NOT NULL,
  exit_code INTEGER NOT NULL,
  error TEXT,
  PRIMARY KEY (snapshot_id, name)
);

CREATE TABLE IF NOT EXISTS stores (
  snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  identity TEXT NOT NULL,
  repos_json TEXT NOT NULL,
  write_repos_json TEXT NOT NULL,
  holders_json TEXT NOT NULL,
  severity TEXT NOT NULL,
  PRIMARY KEY (snapshot_id, identity)
);

CREATE TABLE IF NOT EXISTS org_findings (
  snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  rule TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  identity TEXT NOT NULL,
  repos_json TEXT NOT NULL,
  fingerprint TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  repo TEXT NOT NULL,
  rule TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  artifact TEXT NOT NULL,
  fingerprint TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_snapshots_created ON snapshots(created_at);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule);
CREATE INDEX IF NOT EXISTS idx_stores_identity ON stores(identity);
"""


def _stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _org_fingerprint(finding) -> str:
    """Identity of a cross-repo finding: rule + severity + endpoint."""
    data = "|".join([finding["rule"], finding["severity"], finding["identity"]])
    return hashlib.sha256(data.encode("utf-8")).hexdigest()[:16]


def save_snapshot(db_path, report, scans) -> int:
    """Append one snapshot; returns its id."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    summary = report["summary"]
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA)
        with conn:
            cursor = conn.execute(
                "INSERT INTO snapshots (created_at, root, version, repos, scanned, "
                "errors, findings, shared_stores, gate, exit_code, summary_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (_stamp(), report["root"], report["tool"]["version"],
                 summary["repos"], summary["scanned"], summary["errors"],
                 summary["findings_total"], summary["shared_stores"],
                 summary["gate"], summary["exit_code"],
                 json.dumps(summary, sort_keys=True)),
            )
            snapshot_id = int(cursor.lastrowid)

            for repo in report["repos"]:
                counts = repo["counts"]
                conn.execute(
                    "INSERT INTO repos (snapshot_id, name, path, status, "
                    "findings_total, shown, critical, high, medium, low, exit_code, error) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (snapshot_id, repo["name"], repo["path"], repo["status"],
                     repo["findings_total"], repo["shown"], counts["critical"],
                     counts["high"], counts["medium"], counts["low"],
                     repo["exit_code"], repo["error"] or None),
                )

            for store in report["stores"]:
                conn.execute(
                    "INSERT INTO stores (snapshot_id, identity, repos_json, "
                    "write_repos_json, holders_json, severity) VALUES (?, ?, ?, ?, ?, ?)",
                    (snapshot_id, store["identity"], json.dumps(store["repos"]),
                     json.dumps(store["write_repos"]), json.dumps(store["holders"]),
                     store["severity"]),
                )

            for finding in report["findings"]:
                conn.execute(
                    "INSERT INTO org_findings (snapshot_id, rule, severity, title, "
                    "identity, repos_json, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (snapshot_id, finding["rule"], finding["severity"],
                     finding["title"], finding["identity"],
                     json.dumps(finding["repos"]),
                     _org_fingerprint(finding)),
                )

            for scan in scans:
                if scan.model is None:
                    continue
                root = Path(scan.path)
                for finding in scan.findings:
                    conn.execute(
                        "INSERT INTO findings (snapshot_id, repo, rule, severity, title, "
                        "artifact, fingerprint) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (snapshot_id, scan.name, finding["rule"], finding["severity"],
                         finding["title"], artifact_for(scan.model, finding, root),
                         finding_fingerprint(finding)),
                    )
        return snapshot_id
    finally:
        conn.close()


def snapshot_count(db_path) -> int:
    conn = sqlite3.connect(db_path)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0])
    finally:
        conn.close()


def latest_snapshot(db_path):
    """Most recent snapshot summary, or None when the store is empty."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT id, created_at, summary_json FROM snapshots "
            "ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            return None
        return {"id": row["id"], "created_at": row["created_at"],
                "summary": json.loads(row["summary_json"])}
    finally:
        conn.close()
