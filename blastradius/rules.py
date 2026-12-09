"""Detection rules over the model. Deterministic, no LLM."""

from urllib.parse import parse_qs, urlsplit

from .graph import edge_index, path_from_tree, reachable_tree
from .parse import _is_secret as is_secret, is_exposed, port_bindings

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
WRITE_PERMS = {"write", "admin", "*", "readwrite"}
AUTH_SUFFIXES = ("AUTHORIZATION", "AUTH_TOKEN", "BEARER_TOKEN", "ACCESS_TOKEN",
                 "API_KEY", "_TOKEN", "_KEY")
AUTH_PARAMS = {"api_key", "apikey", "access_token", "token", "key"}


def _has_auth(cfg) -> bool:
    for mapping in (cfg.get("env") or {}, cfg.get("headers") or {}):
        for name, value in mapping.items():
            if str(name).upper().endswith(AUTH_SUFFIXES) and str(value).strip():
                return True
    args = " ".join(str(arg) for arg in (cfg.get("args") or [])).lower()
    if "authorization:" in args or "api-key" in args or "api_key" in args:
        return True
    try:
        params = {key.lower() for key in parse_qs(urlsplit(cfg.get("url") or "").query)}
    except ValueError:
        params = set()
    return bool(params & AUTH_PARAMS)


def _nodes(model, node_type):
    return [n for n in model["nodes"] if n["type"] == node_type]


def _evidence_for(node, field, value):
    source = (node.get("meta") or {}).get("source") or {}
    if source:
        return (f"{source.get('file', 'manifest')}: {source.get('kind', 'resource')} "
                f"{node['label']}.{field}={value}")
    return f"compose: services.{node['label']}.{field}={value}"


def _write_targets(model, agent_id):
    """Node ids the agent can write to through a declared tool."""
    name = agent_id.split(":", 1)[-1]
    hosts = model.get("hosts", {})
    ids = set()
    for tool in (model["agents"].get(name, {}).get("tools") or []):
        if not isinstance(tool, dict):
            continue
        if str(tool.get("permissions", "")).lower() in WRITE_PERMS:
            for target in tool.get("targets") or []:
                target = str(target)
                if target in hosts:
                    ids.add(hosts[target])
                elif target in {node["id"] for node in model["nodes"]}:
                    ids.add(target)
                else:
                    ids.update({f"service:{target}", f"datastore:{target}"})
    return ids


def _finding(rule, title, severity, evidence, path, why, fix, mitre, subject=None):
    finding = {
        "rule": rule, "title": title, "severity": severity,
        "evidence": evidence, "path": path, "why": why, "fix": fix, "mitre": mitre,
    }
    if subject is not None:
        finding["subject"] = subject
    return finding


def evaluate(model):
    findings = []
    agents = _nodes(model, "agent")
    datastores = _nodes(model, "datastore")
    adj = edge_index(model)
    trees = {agent["id"]: reachable_tree(model, agent["id"], adj) for agent in agents}
    reached_by = {agent_id: set(tree) for agent_id, tree in trees.items()}
    pair_labels = {}
    for edge in model["edges"]:
        if edge.get("label"):
            pair_labels.setdefault((edge["from"], edge["to"]), []).append(edge["label"])
    hosts = model.get("hosts", {})
    write_creds = {}
    for edge in model["edges"]:
        if edge["type"] == "credential" and edge.get("scope") == "write":
            datastore_id = hosts.get(edge.get("host") or "")
            if datastore_id:
                write_creds.setdefault(edge["from"], set()).add(datastore_id)

    # BR-001: an agent can reach a data store
    for agent in agents:
        reached = reached_by[agent["id"]]
        write_targets = _write_targets(model, agent["id"])
        for ds in datastores:
            if ds["id"] not in reached:
                continue
            path = path_from_tree(trees[agent["id"]], ds["id"])[0]
            write = ds["id"] in write_targets or ds["id"] in write_creds.get(agent["id"], ())
            labels = [label for pair in zip(path, path[1:])
                      for label in pair_labels.get(pair, [])]
            evidence = [f"config: {label}" for label in dict.fromkeys(labels)]
            evidence.append(_evidence_for(ds, "image", ds["meta"].get("image", "")))
            if len(evidence) == 1:
                evidence.insert(0, f"path: {' -> '.join(path)}")
            findings.append(_finding(
                "BR-001",
                f"{agent['label']} can reach {ds['label']}",
                "high" if write else "medium",
                evidence,
                path,
                "A write-capable tool sits on this path, so a compromised agent can modify the data store." if write else "The agent can reach this data store; the declared tool is read-only.",
                "Remove the write tool or gate it behind approval; move the data store to a private network." if write else "Confirm the read-only scope and keep the data store off the agent's shared network.",
                "T1565.001" if write else "T1213",
            ))

    # BR-002: a write-scoped credential exists in the config
    seen_credentials = set()
    for edge in model["edges"]:
        if edge["type"] != "credential" or edge.get("scope") != "write":
            continue
        key = (edge["from"], edge["to"])
        if key in seen_credentials:
            continue
        seen_credentials.add(key)
        holder, secret_id = edge["from"], edge["to"]
        severity = "critical" if holder.startswith("agent:") else "high"
        findings.append(_finding(
            "BR-002",
            f"Write credential {secret_id.split(':', 1)[1]} held by {holder.split(':', 1)[-1]}",
            severity,
            [f"config: {edge.get('label', '')}"],
            [holder, secret_id],
            "This credential can modify or delete production data; an agent holding it inherits that power." if severity == "critical" else "This credential can modify or delete production data and sits in a config file; any code running in that service can read it.",
            "Issue a read-only credential and rotate the write key.",
            "T1552.001",
        ))

    # BR-003: data store port published on all interfaces
    for ds in datastores:
        meta = ds.get("meta") or {}
        if meta.get("exposed"):
            findings.append(_finding(
                "BR-003",
                f"{ds['label']} is exposed by a Kubernetes Service",
                "high",
                [meta.get("exposure_evidence") or "k8s: Service type NodePort/LoadBalancer"],
                [ds["id"]],
                "A NodePort or LoadBalancer Service publishes this data store outside the cluster.",
                "Use a ClusterIP Service and a NetworkPolicy that allows only the agent's namespace.",
                "T1190",
            ))
            continue
        for binding in port_bindings(meta.get("ports") or []):
            if not is_exposed(binding):
                continue
            findings.append(_finding(
                "BR-003",
                f"{ds['label']} publishes a port on all interfaces",
                "high",
                [_evidence_for(ds, "ports", binding["raw"])],
                [ds["id"]],
                "The data store is reachable from outside its network boundary, so it is potentially internet-facing.",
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
                tree = trees[agent["id"]]
                node_id = next((candidate for candidate in
                                (f"service:{target}", f"datastore:{target}")
                                if candidate in tree), None)
                path = (path_from_tree(tree, node_id)[0] if node_id else path + [target])
            findings.append(_finding(
                "BR-005",
                f"Tool {tool.get('name', index)} has {perm} permission",
                "critical",
                [f"mcp: servers.{agent['label']}.tools[{index}].permissions={perm}"],
                path,
                "A write-capable tool turns any prompt injection into a data-modifying action.",
                "Split into read and write tools; require explicit approval before the write tool runs.",
                "T1565.001",
                subject=str(tool.get("name", index)),
            ))

    # BR-006: remote MCP server without auth
    for agent in agents:
        cfg = model["agents"].get(agent["label"], {})
        url = cfg.get("url") or ""
        if not url.startswith(("http://", "https://")):
            continue
        if not _has_auth(cfg):
            findings.append(_finding(
                "BR-006",
                f"Remote MCP server {agent['label']} has no auth credential configured",
                "high",
                [f"mcp: servers.{agent['label']}.url={url}"],
                [agent["id"]],
                "A remote tool server without authentication can be called by anything that can reach it, not only this agent.",
                "Require a bearer token or mTLS and restrict the source network.",
                "T1133",
            ))

    # BR-007: host networking on the agent's path removes the network boundary
    for agent in agents:
        reached = reached_by[agent["id"]]
        for node in model["nodes"]:
            if node["type"] not in ("service", "datastore", "agent") or node["id"] not in reached:
                continue
            if (node.get("meta") or {}).get("network_mode") != "host":
                continue
            path = path_from_tree(trees[agent["id"]], node["id"])[0]
            findings.append(_finding(
                "BR-007",
                f"{node['label']} uses host networking on {agent['label']}'s path",
                "high",
                [_evidence_for(node, "network_mode", "host")],
                path,
                "Host networking removes the compose network boundary, so this service shares the host's interfaces and can reach any network the host can.",
                "Use a dedicated bridge network and route egress through a proxy with an allowlist.",
                "T1021",
            ))

    # BR-008: a privileged container sits on the agent's path
    for agent in agents:
        reached = reached_by[agent["id"]]
        for node in model["nodes"]:
            if node["type"] not in ("service", "datastore", "agent") or node["id"] not in reached:
                continue
            if not (node.get("meta") or {}).get("privileged"):
                continue
            path = path_from_tree(trees[agent["id"]], node["id"])[0]
            findings.append(_finding(
                "BR-008",
                f"{node['label']} runs privileged on {agent['label']}'s path",
                "high",
                [_evidence_for(node, "privileged", "true")],
                path,
                "A privileged container can access host devices and escape the container boundary, turning a tool compromise into host compromise.",
                "Drop privileged; add cap_drop: [ALL] and grant only the capabilities the service needs.",
                "T1611",
            ))

    findings.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["rule"], f["title"]))
    return findings
