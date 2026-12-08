"""Parse docker-compose.yml + mcp.json into a normalized graph model."""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

COMPOSE_NAMES = ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"]
MCP_NAMES = ["mcp.json", ".mcp.json", "mcp-config.json"]
DATASTORE_REPOS = {
    "postgres", "postgresql", "mysql", "mariadb", "mongo", "mongodb",
    "redis", "valkey", "elasticsearch", "opensearch", "clickhouse",
    "minio", "cassandra", "neo4j", "rabbitmq",
}
SECRET_NAME = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|_KEY$)", re.I)
WRITE_HINT = re.compile(r"(WRITE|ADMIN|ROOT|OWNER|SUPERUSER)", re.I)
WRITE_USER = re.compile(r"(write|admin|root|owner|super)", re.I)
CREDS_IN_VALUE = re.compile(r"(?i)(password|passwd|pwd)\s*=")


def find_file(root: Path, names):
    for name in names:
        path = root / name
        if path.is_file():
            return path
    return None


def normalize_env(env) -> dict:
    if isinstance(env, dict):
        return {str(k): "" if v is None else str(v) for k, v in env.items()}
    out = {}
    for item in env or []:
        if isinstance(item, str):
            if "=" in item:
                key, value = item.split("=", 1)
                out[key] = value
            else:
                out[item] = ""
    return out


def load_compose(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"{path.name}: invalid YAML ({exc.__class__.__name__})") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: top level must be a mapping")
    services = data.get("services") or {}
    if not isinstance(services, dict):
        raise ValueError(f"{path.name}: 'services' must be a mapping")
    out = {}
    for name, svc in services.items():
        if not isinstance(svc, dict):
            raise ValueError(f"{path.name}: service '{name}' must be a mapping")
        depends = svc.get("depends_on") or []
        if isinstance(depends, dict):
            depends = list(depends.keys())
        out[name] = {
            "image": str(svc.get("image") or ""),
            "container_name": str(svc.get("container_name") or ""),
            "ports": list(svc.get("ports") or []),
            "env": normalize_env(svc.get("environment")),
            "depends_on": list(depends),
            "networks": list(svc.get("networks") or []),
            "volumes": list(svc.get("volumes") or []),
            "privileged": bool(svc.get("privileged")),
        }
    return out


def load_mcp(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: top level must be an object")
    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        raise ValueError(f"{path.name}: 'mcpServers' must be an object")
    out = {}
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            raise ValueError(f"{path.name}: server '{name}' must be an object")
        out[name] = {
            "command": str(cfg.get("command") or ""),
            "args": [str(a) for a in (cfg.get("args") or [])],
            "url": str(cfg.get("url") or ""),
            "env": normalize_env(cfg.get("env")),
            "tools": list(cfg.get("tools") or []),
        }
    return out


def _host_of(value: str):
    try:
        host = urlsplit(value).hostname
    except ValueError:
        return None
    return host


def _is_secret(name: str, value: str = "") -> bool:
    """A secret is a credential-shaped env name, a URL with userinfo,
    or a DSN carrying an inline password."""
    if SECRET_NAME.search(name):
        return True
    if value and CREDS_IN_VALUE.search(value):
        return True
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return bool(parts.hostname and parts.username)


def _secret_scope(name: str, values) -> str:
    if WRITE_HINT.search(name):
        return "write"
    for value in values:
        try:
            user = urlsplit(value).username
        except ValueError:
            user = None
        if user and WRITE_USER.search(user):
            return "write"
    return "read"


def _node_type(name: str, service: dict) -> str:
    image = service["image"].split("@")[0]
    repo = image.rsplit("/", 1)[-1].split(":")[0].lower()
    return "datastore" if repo in DATASTORE_REPOS else "service"


def port_bindings(ports) -> list:
    """Normalize short and long compose port syntax into host_ip/published."""
    out = []
    for entry in ports:
        if isinstance(entry, dict):
            out.append({
                "host_ip": str(entry.get("host_ip") or ""),
                "published": entry.get("published"),
                "raw": str(entry),
            })
            continue
        spec = str(entry).split("/")[0]
        host_ip = ""
        if spec.startswith("["):
            end = spec.find("]")
            host_ip = spec[1:end]
            rest = spec[end + 1:].lstrip(":")
            parts = rest.split(":") if rest else []
        else:
            parts = spec.split(":")
            if len(parts) == 3:
                host_ip, parts = parts[0], parts[1:]
        out.append({"host_ip": host_ip,
                    "published": parts[0] if parts else None,
                    "raw": str(entry)})
    return out


def is_exposed(binding: dict) -> bool:
    if binding.get("published") in (None, ""):
        return False
    host_ip = (binding.get("host_ip") or "").lower()
    if host_ip in ("", "0.0.0.0", "::"):
        return True
    return not (host_ip.startswith("127.") or host_ip in ("localhost", "::1"))


def build_model(root) -> dict:
    root = Path(root)
    compose_path = find_file(root, COMPOSE_NAMES)
    mcp_path = find_file(root, MCP_NAMES)
    if not compose_path and not mcp_path:
        raise FileNotFoundError(f"no docker-compose or mcp config found in {root}")

    services = load_compose(compose_path) if compose_path else {}
    agents = load_mcp(mcp_path) if mcp_path else {}

    nodes, edges, assets, warnings = [], [], [], []
    seen_edges = set()

    def add_node(node_id, node_type, label, meta=None):
        if any(n["id"] == node_id for n in nodes):
            return
        nodes.append({"id": node_id, "type": node_type, "label": label, "meta": meta or {}})

    def add_edge(src, dst, edge_type, label="", scope=None, host=None):
        key = (src, dst, edge_type)
        if src == dst or key in seen_edges:
            return
        seen_edges.add(key)
        edge = {"from": src, "to": dst, "type": edge_type, "label": label}
        if scope:
            edge["scope"] = scope
        if host:
            edge["host"] = host
        edges.append(edge)

    service_ids = {}
    for name, svc in services.items():
        ntype = _node_type(name, svc)
        node_id = f"{ntype}:{name}"
        service_ids[name] = node_id
        add_node(node_id, ntype, name, {
            "image": svc["image"], "ports": svc["ports"],
            "privileged": svc["privileged"],
        })
        if ntype == "datastore":
            assets.append({"id": node_id, "value": "high", "reason": f"data store ({svc['image']})"})

    agent_ids = {}
    for name, agent in agents.items():
        node_id = f"agent:{name}"
        agent_ids[name] = node_id
        add_node(node_id, "agent", name, {
            "command": agent["command"], "url": agent["url"],
            "tools": [t.get("name") for t in agent["tools"] if isinstance(t, dict)],
        })

    host_map = {}
    for name, svc in services.items():
        host_map[name] = service_ids[name]
        if svc.get("container_name"):
            host_map[svc["container_name"]] = service_ids[name]

    def link_env(holder_id, env, source_label):
        for env_name, value in env.items():
            host = _host_of(value)
            if _is_secret(env_name, value):
                secret_id = f"secret:{env_name}"
                scope = _secret_scope(env_name, [value])
                add_node(secret_id, "secret", env_name, {"scope": scope})
                add_edge(holder_id, secret_id, "credential", f"{source_label}.{env_name}",
                         scope=scope, host=host)
                if scope == "write":
                    assets.append({"id": secret_id, "value": "high",
                                   "reason": "write-scoped credential"})
            if host and host in host_map:
                add_edge(holder_id, host_map[host], "network", f"{source_label}.{env_name}")

    for name, svc in services.items():
        link_env(service_ids[name], svc["env"], f"services.{name}.environment")
        for dep in svc["depends_on"]:
            if dep in service_ids:
                add_edge(service_ids[name], service_ids[dep], "depends_on", "depends_on")

    for name, agent in agents.items():
        link_env(agent_ids[name], agent["env"], f"servers.{name}.env")
        for tool in agent["tools"]:
            if not isinstance(tool, dict):
                continue
            for target in tool.get("targets") or []:
                if target in service_ids:
                    add_edge(agent_ids[name], service_ids[target], "tool_call",
                             f"tool {tool.get('name', '?')}")

    # A shared secret is as strong as its weakest holder; the node keeps the max
    # only for asset valuation. Rule evaluation reads the per-edge scope.
    for node in nodes:
        if node["type"] != "secret":
            continue
        scopes = {edge.get("scope") for edge in edges
                  if edge["to"] == node["id"] and edge["type"] == "credential"}
        node["meta"]["scope"] = "write" if "write" in scopes else "read"

    if not services:
        warnings.append("no docker-compose services found")
    if not agents:
        warnings.append("no MCP servers found")

    return {
        "root": str(root),
        "services": services,
        "agents": agents,
        "nodes": nodes,
        "edges": edges,
        "assets": _dedupe_assets(assets),
        "hosts": host_map,
        "warnings": warnings,
        "files": {"compose": str(compose_path) if compose_path else None,
                  "mcp": str(mcp_path) if mcp_path else None},
    }


def _dedupe_assets(assets):
    seen, out = set(), []
    for asset in assets:
        if asset["id"] in seen:
            continue
        seen.add(asset["id"])
        out.append(asset)
    return out
