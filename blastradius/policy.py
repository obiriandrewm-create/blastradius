"""Policy layer: config file, suppressions, grouping and output caps.

Raw findings come from :func:`blastradius.rules.evaluate`. This module applies
the repo's ``.blastradius.yaml`` (severity overrides, path ignores, owned and
expiring suppressions), groups repeated BR-001 reachability findings, and caps
how many findings are written to reports. The cap never changes gating: exit
codes are computed from the full, post-suppression list.

The policy file changes a security verdict, so its path, hash and effect counts
are carried into every artifact (``PolicyResult.meta``).
"""

import hashlib
import os
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

from .report import RULE_INFO, artifact_for, finding_fingerprint
from .rules import SEVERITY_RANK

CONFIG_NAMES = (".blastradius.yaml", ".blastradius.yml")
DEFAULT_MAX_FINDINGS = 1000
DEFAULT_GROUP_DETAIL = 10
_ALLOWED_KEYS = {"severity", "ignore", "suppress", "max_findings", "group", "group_detail"}
_SUPPRESS_KEYS = {"rule", "artifact", "path", "fingerprint", "reason", "owner", "expires"}


class PolicyError(ValueError):
    """Invalid policy configuration."""


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader subclass: safe constructors only, but duplicate keys fail.

    ``yaml.safe_load`` silently keeps the last duplicate mapping key, which can
    turn a reviewed ``max_findings: 500`` into a later ``max_findings: 5000``.
    This loader never enables arbitrary object construction (SafeLoader only).
    """

    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise PolicyError(f"duplicate key: {key}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


class _PolicyLoader(_UniqueKeyLoader):
    """Keep date-looking values as strings so ``expires`` is validated by us."""


# Drop PyYAML's implicit timestamp resolver: it raises a bare ValueError on
# impossible dates (2026-02-30) before our field-level message can run.
_PolicyLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers
            if tag != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in _UniqueKeyLoader.yaml_implicit_resolvers.items()
}


@dataclass
class PolicyResult:
    findings: list
    all_findings: list
    total: int
    suppressed: int
    truncated: int
    ignored: int = 0
    policy: dict = None
    changed: dict = None
    warnings: list = field(default_factory=list)

    def meta(self):
        # ``total`` and severity counts describe what the report shows;
        # ``findings_total`` is the pre-cap count, so neither is ambiguous.
        return {
            "total": len(self.findings),
            "findings_total": self.total,
            "shown": len(self.findings),
            "suppressed": self.suppressed,
            "ignored": self.ignored,
            "truncated": self.truncated,
            "policy": self.policy,
            "changed": self.changed,
        }


@dataclass
class Policy:
    severity: dict = field(default_factory=dict)
    ignore: list = field(default_factory=list)
    suppress: list = field(default_factory=list)
    max_findings: int = DEFAULT_MAX_FINDINGS
    group: bool = True
    group_detail: int = DEFAULT_GROUP_DETAIL
    path: Path = None
    sha256: str = ""
    warnings: list = field(default_factory=list)

    @classmethod
    def load(cls, root, path=None):
        warnings = []
        if path:
            config_path = Path(path)
            if not config_path.is_file():
                raise PolicyError(f"config not found: {config_path}")
        else:
            candidates = [root / name for name in CONFIG_NAMES if (root / name).is_file()]
            config_path = candidates[0] if candidates else None
            if len(candidates) > 1:
                warnings.append(f"both policy files exist; using {config_path.name}")
        if config_path is None:
            return cls()
        try:
            text = config_path.read_text(encoding="utf-8")
            data = yaml.load(text, Loader=_PolicyLoader) or {}
        except PolicyError as exc:
            raise PolicyError(f"config {config_path.name}: {exc}") from exc
        except (yaml.YAMLError, OSError, ValueError) as exc:
            raise PolicyError(f"config {config_path.name}: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyError(f"config {config_path.name}: top level must be a mapping")
        return cls(**_validate(data, config_path.name), path=config_path,
                   sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
                   warnings=warnings)

    def info(self):
        if self.path is None:
            return None
        return {
            "path": self.path.name,
            "sha256": self.sha256,
            "overrides": len(self.severity),
            "suppressions": len(self.suppress),
        }


def _positive_int(value, where, field_name):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PolicyError(f"config {where}: {field_name} must be a positive integer")
    return value


def _validate(data, where):
    unknown = sorted(set(data) - _ALLOWED_KEYS)
    if unknown:
        raise PolicyError(f"config {where}: unknown key(s): {', '.join(unknown)}")

    severity = data.get("severity") or {}
    if not isinstance(severity, dict):
        raise PolicyError(f"config {where}: severity must be a mapping")
    for rule, level in severity.items():
        if rule not in RULE_INFO:
            raise PolicyError(f"config {where}: unknown rule {rule}")
        if not isinstance(level, str) or level not in SEVERITY_RANK:
            raise PolicyError(f"config {where}: {rule} severity must be one of "
                              f"{', '.join(SEVERITY_RANK)}")

    ignore = data.get("ignore") or []
    if not isinstance(ignore, list) or not all(
            isinstance(item, str) and item.strip() for item in ignore):
        raise PolicyError(f"config {where}: ignore must be a list of non-empty globs")

    suppress = data.get("suppress") or []
    if not isinstance(suppress, list):
        raise PolicyError(f"config {where}: suppress must be a list")
    for index, item in enumerate(suppress, 1):
        label = f"{where} suppress[{index}]"
        if not isinstance(item, dict):
            raise PolicyError(f"config {label}: must be a mapping")
        extra = sorted(set(item) - _SUPPRESS_KEYS)
        if extra:
            raise PolicyError(f"config {label}: unknown key(s): {', '.join(extra)}")
        if item.get("rule") not in RULE_INFO:
            raise PolicyError(f"config {label}: rule is required and must be a known rule")
        for required in ("reason", "owner"):
            if not isinstance(item.get(required), str) or not item[required].strip():
                raise PolicyError(f"config {label}: {required} is required")
        if "artifact" in item and (not isinstance(item["artifact"], str)
                                   or not item["artifact"].strip()):
            raise PolicyError(f"config {label}: artifact must be a non-empty glob")
        if "fingerprint" in item and (not isinstance(item["fingerprint"], str)
                                      or not item["fingerprint"].strip()):
            raise PolicyError(f"config {label}: fingerprint must be a non-empty string")
        if "path" in item:
            value = item["path"]
            values = [value] if isinstance(value, str) else value
            if not isinstance(value, (str, list)) or not values or not all(
                    isinstance(part, str) and part for part in values):
                raise PolicyError(f"config {label}: path must be a node id or a "
                                  f"non-empty list of node ids")
        if "expires" in item:
            try:
                date.fromisoformat(str(item["expires"]))
            except ValueError as exc:
                raise PolicyError(f"config {label}: expires must be YYYY-MM-DD") from exc

    if "max_findings" in data:
        _positive_int(data["max_findings"], where, "max_findings")
    if "group_detail" in data:
        _positive_int(data["group_detail"], where, "group_detail")
    if "group" in data and not isinstance(data["group"], bool):
        raise PolicyError(f"config {where}: group must be true or false")

    return {
        "severity": severity,
        "ignore": ignore,
        "suppress": suppress,
        "max_findings": data.get("max_findings", DEFAULT_MAX_FINDINGS),
        "group": data.get("group", True),
        "group_detail": data.get("group_detail", DEFAULT_GROUP_DETAIL),
    }


def _glob_regex(pattern):
    """Segment-aware glob: ``*`` and ``?`` never cross ``/``; ``**/`` is any depth."""
    out, index = [], 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            out.append("(?:[^/]+/)*")
            index += 3
        elif pattern.startswith("**", index):
            out.append(".*")
            index += 2
        elif pattern[index] == "*":
            out.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            out.append("[^/]")
            index += 1
        else:
            out.append(re.escape(pattern[index]))
            index += 1
    return re.compile("^" + "".join(out) + "$")


def _artifact_match(artifact, pattern):
    pattern = pattern.replace("\\", "/")
    if pattern.startswith("./"):
        pattern = pattern[2:]
    pattern = pattern.lstrip("/")
    return bool(_glob_regex(pattern).match(artifact))


def _finding_artifacts(model, finding, root, nodes=None):
    """Every file that declares a node on the finding's path."""
    nodes = nodes or {node["id"]: node for node in model["nodes"]}
    artifacts = [artifact_for(model, finding, root, nodes)]
    for node_id in finding.get("path") or []:
        node = nodes.get(node_id)
        meta = (node or {}).get("meta") or {}
        if meta.get("artifact"):
            artifacts.append(str(meta["artifact"]).replace("\\", "/"))
        source = meta.get("source") or {}
        if source.get("path") or source.get("file"):
            artifacts.append(str(source.get("path") or source["file"]).replace("\\", "/"))
    return list(dict.fromkeys(artifacts))


def filter_changed(model, findings, root, changed):
    """Keep findings that touch at least one changed file."""
    nodes = {node["id"]: node for node in model["nodes"]}
    changed = {os.path.normcase(str(item).replace("\\", "/")) for item in changed}
    return [finding for finding in findings
            if any(os.path.normcase(artifact) in changed
                   for artifact in _finding_artifacts(model, finding, root, nodes))]


def _match_suppression(finding, alternate, artifacts, rules):
    """Index of the first matching suppression, or None.

    ``alternate`` is the finding after a severity override, so a fingerprint
    copied from report.json or SARIF still matches when an override is active.
    """
    for index, item in enumerate(rules):
        if item["rule"] != finding["rule"]:
            continue
        if item.get("fingerprint"):
            shown = {finding_fingerprint(finding), finding_fingerprint(alternate)}
            if item["fingerprint"] not in shown:
                continue
        if item.get("artifact") and not any(
                _artifact_match(artifact, item["artifact"]) for artifact in artifacts):
            continue
        if item.get("path"):
            prefix = [item["path"]] if isinstance(item["path"], str) else list(item["path"])
            if list(finding.get("path") or [])[:len(prefix)] != prefix:
                continue
        return index
    return None


def _target(finding):
    path = finding.get("path") or []
    if path:
        node = path[-1]
        return node.split(":", 1)[1] if ":" in node else node
    return finding.get("title", "?")


def group_findings(findings, detail=DEFAULT_GROUP_DETAIL):
    """Collapse the BR-001 cross-product to one finding per agent.

    A singleton group is returned untouched, so small repos keep the familiar
    per-pair output. A multi-target group keeps the worst member's severity,
    path and MITRE mapping. Each target carries its own severity, so a
    write-scoped pair is distinguishable from a read-only one.
    """
    out, groups = [], {}
    for finding in findings:
        if finding.get("rule") != "BR-001":
            out.append(finding)
            continue
        agent = (finding.get("path") or ["?"])[0]
        groups.setdefault(agent, []).append(finding)

    for members in groups.values():
        if len(members) == 1:
            out.append(members[0])
            continue
        members.sort(key=lambda item: (-SEVERITY_RANK[item["severity"]], _target(item)))
        worst = members[0]
        agent = worst["path"][0]
        label = agent.split(":", 1)[1] if ":" in agent else agent
        targets = [{"name": _target(item), "severity": item["severity"]}
                   for item in members[:detail]]
        writes = sum(1 for item in members if item["severity"] == "high")
        shown = ", ".join(f"{target['name']} ({target['severity']})" for target in targets)
        group = dict(worst)
        group.update({
            "title": f"{label} can reach {len(members)} data stores",
            "evidence": ([f"{len(members)} data stores reachable "
                          f"({writes} write, {len(members) - writes} read); "
                          f"showing {len(targets)}: " + shown]
                         + list(worst.get("evidence") or [])),
            "count": len(members),
            "targets": targets,
            "more_targets": len(members) - len(targets),
        })
        out.append(group)
    return out


def _sort_key(finding):
    return (-SEVERITY_RANK.get(finding.get("severity"), 0), finding.get("rule", ""),
            finding.get("title", ""))


def apply_policy(model, findings, root, policy=None, fail_on=None, changed=None):
    policy = policy or Policy()
    warnings = list(policy.warnings)
    today = date.today()
    active = []
    for item in policy.suppress:
        if item.get("expires"):
            expiry = date.fromisoformat(str(item["expires"]))
            if expiry < today:
                warnings.append(f"suppression for {item['rule']} expired on "
                                f"{expiry.isoformat()} ({item['owner']})")
                continue
        active.append(item)

    kept, suppressed, ignored = [], 0, 0
    matched = set()
    nodes = {node["id"]: node for node in model["nodes"]}
    for finding in findings:
        artifacts = _finding_artifacts(model, finding, root, nodes)
        if any(_artifact_match(artifact, pattern)
               for pattern in policy.ignore for artifact in artifacts):
            ignored += 1
            continue
        overridden = dict(finding)
        if finding["rule"] in policy.severity:
            overridden["severity"] = policy.severity[finding["rule"]]
        index = _match_suppression(finding, overridden, artifacts, active)
        if index is not None:
            matched.add(index)
            suppressed += 1
            continue
        kept.append(overridden)

    for index, item in enumerate(active):
        if index not in matched:
            warnings.append(f"suppression for {item['rule']} matched no finding "
                            f"({item['owner']})")

    if policy.group:
        kept = group_findings(kept, policy.group_detail)
    kept.sort(key=_sort_key)
    total = len(kept)

    # The cap trims the low-severity tail. Findings at/above the gate are always
    # written, so no report can understate a critical that failed the job.
    threshold = SEVERITY_RANK.get(fail_on or "", 0)
    protected = ([item for item in kept
                  if SEVERITY_RANK.get(item["severity"], 0) >= threshold]
                 if threshold else [])
    slots = max(0, policy.max_findings - len(protected))
    protected_ids = {id(item) for item in protected}
    tail = [item for item in kept if id(item) not in protected_ids][:slots]
    shown_ids = {id(item) for item in protected + tail}
    shown = [item for item in kept if id(item) in shown_ids]

    return PolicyResult(
        findings=shown,
        all_findings=kept,
        total=total,
        suppressed=suppressed,
        truncated=total - len(shown),
        ignored=ignored,
        policy=policy.info(),
        changed=changed,
        warnings=warnings,
    )
