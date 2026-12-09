"""Policy layer: config file, suppressions, grouping and output caps.

Raw findings come from :func:`blastradius.rules.evaluate`. This module applies
the repo's ``.blastradius.yaml`` (severity overrides, path ignores, owned and
expiring suppressions), groups repeated BR-001 reachability findings, and caps
how many findings are written to reports. The cap never changes gating: exit
codes are computed from the full, post-suppression list.
"""

import fnmatch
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


@dataclass
class PolicyResult:
    findings: list
    all_findings: list
    total: int
    suppressed: int
    truncated: int
    warnings: list = field(default_factory=list)

    def meta(self):
        return {
            "total": self.total,
            "shown": len(self.findings),
            "suppressed": self.suppressed,
            "truncated": self.truncated,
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

    @classmethod
    def load(cls, root, path=None):
        if path:
            config_path = Path(path)
            if not config_path.is_file():
                raise PolicyError(f"config not found: {config_path}")
        else:
            config_path = next(
                (root / name for name in CONFIG_NAMES if (root / name).is_file()), None
            )
        if config_path is None:
            return cls()
        try:
            data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except (yaml.YAMLError, OSError) as exc:
            raise PolicyError(f"config {config_path.name}: {exc.__class__.__name__}") from exc
        if not isinstance(data, dict):
            raise PolicyError(f"config {config_path.name}: top level must be a mapping")
        return cls(**_validate(data, config_path.name), path=config_path)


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
    if not isinstance(ignore, list) or not all(isinstance(item, str) and item for item in ignore):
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
        if "artifact" in item and not isinstance(item["artifact"], str):
            raise PolicyError(f"config {label}: artifact must be a glob string")
        if "fingerprint" in item and not isinstance(item["fingerprint"], str):
            raise PolicyError(f"config {label}: fingerprint must be a string")
        if "path" in item:
            path = item["path"]
            if not isinstance(path, (str, list)) or not all(isinstance(p, str) for p in
                                                             ([path] if isinstance(path, str) else path)):
                raise PolicyError(f"config {label}: path must be a node id or a list of node ids")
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


def _artifact_match(artifact, pattern):
    pattern = pattern.replace("\\", "/")
    if pattern.startswith("./"):
        pattern = pattern[2:]
    pattern = pattern.lstrip("/")
    if fnmatch.fnmatchcase(artifact, pattern):
        return True
    if pattern.endswith("/**") and artifact.startswith(pattern[:-3] + "/"):
        return True
    return False


def _is_suppressed(finding, artifact, rules):
    for item in rules:
        if item["rule"] != finding["rule"]:
            continue
        if item.get("fingerprint") and item["fingerprint"] != finding_fingerprint(finding):
            continue
        if item.get("artifact") and not _artifact_match(artifact, item["artifact"]):
            continue
        if item.get("path"):
            prefix = [item["path"]] if isinstance(item["path"], str) else list(item["path"])
            if list(finding.get("path") or [])[:len(prefix)] != prefix:
                continue
        return True
    return False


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
    path and MITRE mapping, lists the top ``detail`` targets, and records
    ``count`` / ``targets`` / ``more_targets``.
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
        targets = [_target(item) for item in members[:detail]]
        group = dict(worst)
        group.update({
            "title": f"{label} can reach {len(members)} data stores",
            "evidence": ([f"{len(members)} data stores reachable; showing "
                          f"{len(targets)}: " + ", ".join(targets)] + list(worst.get("evidence") or [])),
            "count": len(members),
            "targets": targets,
            "more_targets": len(members) - len(targets),
        })
        out.append(group)
    return out


def _sort_key(finding):
    return (-SEVERITY_RANK.get(finding.get("severity"), 0), finding.get("rule", ""),
            finding.get("title", ""))


def apply_policy(model, findings, root, policy=None):
    policy = policy or Policy()
    warnings, today = [], date.today()
    active = []
    for item in policy.suppress:
        if item.get("expires"):
            expiry = date.fromisoformat(str(item["expires"]))
            if expiry < today:
                warnings.append(f"suppression for {item['rule']} expired on "
                                f"{expiry.isoformat()} ({item['owner']})")
                continue
        active.append(item)

    kept, suppressed = [], 0
    for finding in findings:
        artifact = artifact_for(model, finding, root).replace("\\", "/")
        if any(_artifact_match(artifact, pattern) for pattern in policy.ignore):
            continue
        if _is_suppressed(finding, artifact, active):
            suppressed += 1
            continue
        finding = dict(finding)
        if finding["rule"] in policy.severity:
            finding["severity"] = policy.severity[finding["rule"]]
        kept.append(finding)

    if policy.group:
        kept = group_findings(kept, policy.group_detail)
    kept.sort(key=_sort_key)
    total = len(kept)
    shown = kept[:policy.max_findings]
    return PolicyResult(
        findings=shown,
        all_findings=kept,
        total=total,
        suppressed=suppressed,
        truncated=total - len(shown),
        warnings=warnings,
    )
