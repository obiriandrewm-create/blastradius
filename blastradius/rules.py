"""Detection rules over the model. Deterministic, no LLM."""

from .graph import reachable, shortest_path
from .parse import _is_secret as is_secret

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
WRITE_PERMS = {"write", "admin", "*", "readwrite"}


def _nodes(model, node_type):
    return [n for n in model["nodes"] if n["type"] == node_type]


def _secret_scope(model, secret_id):
    for node in model["nodes"]:
        if node["id"] == secret_id:
            return (node.get("meta") or {}).get("scope", "read")
    return "read"


def _holder_of(model, secret_id):
    holders = [e["from"] for e in model["edges"]
               if e["to"] == secret_id and e["type"] == "credential"]
    return holders


def _write_capable(model, agent_id, datastore_id, reached):
    for edge in model["edges"]:
        if edge["from"] != agent_id or edge["to"] != datastore_id or edge["type"] != "tool_call":
            continue
        label = edge.get("label", "")
        for node in _nodes(model, "agent"):
            if node["id"] != agent_id:
                continue
            for tool in (node.get("meta") or {}).get("tools") or []:
                if f"tool {tool}" in label:
                    spec = _tool_spec(model, agent_id, tool)
                    if spec and str(spec.get("permissions", "")).lower() in WRITE_PERMS:
                        return True
    return any(_secret_scope(model, sid) == "write" and sid in reached for sid in reached)


def _tool_spec(model, agent_id, tool_name):
    name = agent_id.split(":", 1)[-1]
    for tool in (model["agents"].get(name, {}).get("tools") or []):
        if isinstance(tool, dict) and tool.get("name") == tool_name:
            return tool
    return None


def _finding(rule, title, severity, evidence, path, why, fix, mitre):
    return {
        "rule": rule, "title": title, "severity": severity,
        "evidence": evidence, "path": path, "why": why, "fix": fix, "mitre": mitre,
    }


def evaluate(model):
    findings = []
    agents = _nodes(model, "agent")
    datastores = _nodes(model, "datastore")
    reached_by = {agent["id"]: reachable(model, agent["id"]) for agent in agents}

    # BR-001: an agent can reach a data store
    for agent in agents:
        reached = reached_by[agent["id"]]
        for ds in datastores:
            if ds["id"] not in reached:
                continue
            path = shortest_path(model, agent["id"], ds["id"]) or [agent["id"], ds["id"]]
            write = _write_capable(model, agent["id"], ds["id"], reached)
            findings.append(_finding(
                "BR-001",
                f"{agent['label']} can reach {ds['label']}",
                "high" if write else "medium",
                [f"mcp: servers.{agent['label']}.env", f"compose: services.{ds['label']}.image={ds['meta'].get('image', '')}"],
                path,
                "A compromise of the agent inherits every permission on the path, including write access to this data store." if write else "The agent can reach this data store; access is read-only on the declared path.",
                "Move the data store to a private network and scope the agent's credential to read-only." if write else "Confirm the read-only scope and keep the data store off the agent's shared network.",
                "T1021",
            ))

    # BR-002: a write-scoped credential is reachable from an agent
    for agent in agents:
        reached = reached_by[agent["id"]]
        for secret_id, _dist in reached.items():
            if not secret_id.startswith("secret:"):
                continue
            if _secret_scope(model, secret_id) != "write":
                continue
            path = shortest_path(model, agent["id"], secret_id) or [agent["id"], secret_id]
            holders = _holder_of(model, secret_id)
            labels = [e.get("label", "") for e in model["edges"]
                      if e["to"] == secret_id and e["type"] == "credential" and e.get("label")]
            findings.append(_finding(
                "BR-002",
                f"Write credential {secret_id.split(':', 1)[1]} reachable by {agent['label']}",
                "critical",
                [f"config: {label}" for label in labels] or [f"credential holder: {', '.join(holders)}"],
                path,
                "A prompt injection in the agent inherits a write-scoped credential; the attacker can modify or delete production data.",
                "Issue a read-only credential for the agent and rotate the write key.",
                "T1078",
            ))

    # BR-003: data store port published on all interfaces
    for ds in datastores:
        ports = (ds.get("meta") or {}).get("ports") or []
        for port in ports:
            spec = str(port)
            if spec.startswith("127.0.0.1:") or spec.startswith("localhost:"):
                continue
            findings.append(_finding(
                "BR-003",
                f"{ds['label']} publishes a port on all interfaces",
                "high",
                [f"compose: services.{ds['label']}.ports={spec}"],
                [ds["id"]],
                "The data store is reachable from outside the compose network, not just by the agent.",
                "Bind the port to 127.0.0.1 or remove the mapping; use an internal network.",
                "T1190",
            ))

    # BR-004: agent holds secrets in its own environment
    for agent in agents:
        env = model["agents"].get(agent["label"], {}).get("env") or {}
        secret_names = [name for name, value in env.items() if is_secret(name, value)]
        for name in secret_names:
            findings.append(_finding(
                "BR-004",
                f"{agent['label']} holds {name} in its environment",
                "medium",
                [f"mcp: servers.{agent['label']}.env.{name}"],
                [agent["id"], f"secret:{name}"],
                "Any code running in the agent process can read this value, and any crash dump or log may leak it.",
                "Inject the secret at call time from a vault or a scoped proxy; never keep it in the agent env.",
                "T1552.001",
            ))

    # BR-005: tool declared with write/admin permissions
    for agent in agents:
        tools = model["agents"].get(agent["label"], {}).get("tools") or []
        for index, tool in enumerate(tools):
            if not isinstance(tool, dict):
                continue
            perm = str(tool.get("permissions", "")).lower()
            if perm not in WRITE_PERMS:
                continue
            target = (tool.get("targets") or [None])[0]
            path = [agent["id"]]
            if target:
                path = shortest_path(model, agent["id"], f"service:{target}") or \
                    shortest_path(model, agent["id"], f"datastore:{target}") or path + [target]
            findings.append(_finding(
                "BR-005",
                f"Tool {tool.get('name', index)} has {perm} permission",
                "critical",
                [f"mcp: servers.{agent['label']}.tools[{index}].permissions={perm}"],
                path,
                "A write-capable tool turns any prompt injection into a data-modifying action.",
                "Split into read and write tools; require explicit approval before the write tool runs.",
                "T1565",
            ))

    # BR-006: remote MCP server without auth
    for agent in agents:
        cfg = model["agents"].get(agent["label"], {})
        url = cfg.get("url") or ""
        if not url.startswith(("http://", "https://")):
            continue
        env_names = {name.upper() for name in (cfg.get("env") or {})}
        has_auth = any("AUTH" in name or "TOKEN" in name or "HEADER" in name or name.endswith("KEY") for name in env_names)
        if not has_auth:
            findings.append(_finding(
                "BR-006",
                f"Remote MCP server {agent['label']} has no auth header configured",
                "high",
                [f"mcp: servers.{agent['label']}.url={url}"],
                [agent["id"]],
                "A remote tool server without auth can be called by anything that can reach it, not only this agent.",
                "Require a bearer token or mTLS and restrict the source network.",
                "T1190",
            ))

    findings.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["rule"], f["title"]))
    return findings
