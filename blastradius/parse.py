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
    "minio", "cassandra", "neo4j", "rabbitmq", "mssql", "timescaledb",
    "influxdb", "cockroach", "cockroachdb", "memcached", "etcd", "couchdb",
    "dynamodb-local",
}
SECRET_NAME = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY|_KEY$|^PWD$)", re.I
)
WRITE_HINT = re.compile(r"(WRITE|ADMIN|ROOT|OWNER|SUPERUSER)", re.I)
WRITE_USER = re.compile(r"(write|admin|root|owner|super)", re.I)
CREDS_IN_VALUE = re.compile(r"(?i)(password|passwd|pwd)\s*[\"']?\s*[:=]")
DSN_USER = re.compile(r"(?i)(?:user|username)=([^&;\s]+)")
DSN_HOST = re.compile(r"(?i)(?:^|[\s;])host=([^\s;&]+)")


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
        if isinstance(depends, str):
            raise ValueError(f"{path.name}: service '{name}'.depends_on must be a list or mapping")
        if isinstance(depends, dict):
            depends = list(depends.keys())
        if not isinstance(depends, list):
            raise ValueError(f"{path.name}: service '{name}'.depends_on must be a list or mapping")

        ports = svc.get("ports") or []
        if not isinstance(ports, list):
            raise ValueError(f"{path.name}: service '{name}'.ports must be a list")
        volumes = svc.get("volumes") or []
        if not isinstance(volumes, list):
            raise ValueError(f"{path.name}: service '{name}'.volumes must be a list")
        networks = svc.get("networks") or []
        if isinstance(networks, dict):
            networks = list(networks.keys())
        if not isinstance(networks, list):
            raise ValueError(f"{path.name}: service '{name}'.networks must be a list or mapping")
        env_raw = svc.get("environment")
        if env_raw is not None and not isinstance(env_raw, (dict, list)):
            raise ValueError(
                f"{path.name}: service '{name}'.environment must be a mapping or a list"
            )
        network_mode = svc.get("network_mode")
        if network_mode is not None and not isinstance(network_mode, str):
            raise ValueError(f"{path.name}: service '{name}'.network_mode must be a string")

        out[name] = {
            "image": str(svc.get("image") or ""),
            "container_name": str(svc.get("container_name") or ""),
            "network_mode": str(network_mode or ""),
            "ports": ports,
            "env": normalize_env(env_raw),
            "depends_on": depends,
            "networks": networks,
            "volumes": volumes,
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
            "headers": normalize_env(cfg.get("headers")),
            "tools": list(cfg.get("tools") or []),
        }
    return out


def _host_of(value: str):
    if not value:
        return None
    if value.startswith("jdbc:"):
        value = value[5:]
    if value.lstrip().startswith("{"):
        try:
            data = json.loads(value)
        except ValueError:
            data = None
        if isinstance(data, dict):
            return str(data.get("host") or "") or None
    match = DSN_HOST.search(value)
    if match:
        return match.group(1)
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
        candidate = value[5:] if value and value.startswith("jdbc:") else (value or "")
        try:
            user = urlsplit(candidate).username
        except ValueError:
            user = None
        if not user:
            match = DSN_USER.search(candidate)
            user = match.group(1) if match else None
        if user and WRITE_USER.search(user):
            return "write"
    return "read"


def _node_type(name: str, service: dict) -> str:
    image = service["image"].split("@")[0].lower()
    segments = image.split("/")
    segments[-1] = segments[-1].split(":")[0]
    return "datastore" if any(segment in DATASTORE_REPOS for segment in segments) else "service"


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


def _pod_spec(doc: dict) -> dict:
    if doc.get("kind") == "Pod":
        return doc.get("spec") or {}
    if doc.get("kind") == "CronJob":
        spec = ((doc.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}
        return ((spec.get("template") or {}).get("spec")) or {}
    return ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}


def load_k8s(root: Path) -> dict:
    """Read Kubernetes manifests: workloads, Services, Secrets."""
    services, agents, secrets, warnings = {}, {}, {}, []
    files = sorted(path for path in root.glob("*.y*ml") if path.name not in COMPOSE_NAMES)
    workloads = []
    k8s_services = []

    for path in files:
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except (yaml.YAMLError, OSError) as exc:
            warnings.append(f"{path.name}: unreadable ({exc.__class__.__name__})")
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind")
            meta = doc.get("metadata") or {}
            name = meta.get("name") or ""
            if not name:
                continue

            if kind == "Secret":
                keys = list((doc.get("data") or {}).keys()) + list((doc.get("stringData") or {}).keys())
                write = any(WRITE_HINT.search(key) for key in keys) or bool(WRITE_HINT.search(name))
                secrets[name] = "write" if write else "read"

            elif kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
                          "Pod", "Job", "CronJob"):
                spec = _pod_spec(doc)
                containers = [c for c in (spec.get("containers") or []) if isinstance(c, dict)]
                env, refs = {}, []
                for container in containers:
                    for item in container.get("env") or []:
                        if not isinstance(item, dict):
                            continue
                        if "value" in item:
                            env[str(item.get("name") or "")] = str(item.get("value") or "")
                        ref = ((item.get("valueFrom") or {}).get("secretKeyRef") or {})
                        if ref.get("name"):
                            refs.append(str(ref["name"]))
                    for item in container.get("envFrom") or []:
                        ref = (item or {}).get("secretRef") or {}
                        if ref.get("name"):
                            refs.append(str(ref["name"]))
                privileged = any((c.get("securityContext") or {}).get("privileged") for c in containers)
                ports = [str(p.get("containerPort")) for c in containers
                         for p in (c.get("ports") or []) if p.get("containerPort")]
                entry = {
                    "image": str(containers[0].get("image") or "") if containers else "",
                    "container_name": "",
                    "network_mode": "host" if spec.get("hostNetwork") else "",
                    "ports": ports,
                    "env": env,
                    "depends_on": [],
                    "networks": [],
                    "volumes": [],
                    "privileged": bool(privileged),
                    "secret_refs": list(dict.fromkeys(refs)),
                    "labels": meta.get("labels") or {},
                    "exposed": False,
                    "exposure_evidence": "",
                }
                annotations = meta.get("annotations") or {}
                if str(annotations.get("blastradius.io/agent", "")).lower() == "true":
                    agents[name] = {
                        "command": "", "args": [], "url": "", "env": env, "headers": {},
                        "tools": [], "secret_refs": entry["secret_refs"],
                        "meta": {"privileged": entry["privileged"],
                                 "network_mode": entry["network_mode"]},
                    }
                else:
                    services[name] = entry
                workloads.append((name, entry["labels"], entry))

            elif kind == "Service":
                k8s_services.append(doc)

    for doc in k8s_services:
        spec = doc.get("spec") or {}
        service_type = str(spec.get("type") or "ClusterIP")
        if service_type not in ("NodePort", "LoadBalancer"):
            continue
        selector = spec.get("selector") or {}
        name = (doc.get("metadata") or {}).get("name", "service")
        for _workload_name, labels, entry in workloads:
            if selector and all(labels.get(key) == value for key, value in selector.items()):
                if not entry["exposed"]:
                    entry["exposed"] = True
                    entry["exposure_evidence"] = f"k8s: Service {name} type {service_type}"

    return {"services": services, "agents": agents, "secrets": secrets, "warnings": warnings}


def build_model(root) -> dict:
    root = Path(root)
    compose_path = find_file(root, COMPOSE_NAMES)
    mcp_path = find_file(root, MCP_NAMES)
    k8s = {"services": {}, "agents": {}, "secrets": {}, "warnings": []}
    if not compose_path:
        k8s = load_k8s(root)
    k8s_file = None
    if not compose_path:
        candidates = [p for p in sorted(root.glob("*.y*ml")) if p.name not in COMPOSE_NAMES]
        k8s_file = str(candidates[0]) if candidates else None
    if not compose_path and not mcp_path and not k8s_file:
        raise FileNotFoundError(
            f"no docker-compose, MCP config or Kubernetes manifests found in {root}"
        )

    services = load_compose(compose_path) if compose_path else k8s["services"]
    agents = load_mcp(mcp_path) if mcp_path else {}
    agents.update(k8s["agents"])
    secret_scopes = k8s["secrets"]

    nodes, edges, assets = [], [], []
    warnings = list(k8s["warnings"])
    seen_edges = set()

    def add_node(node_id, node_type, label, meta=None):
        if any(n["id"] == node_id for n in nodes):
            return
        nodes.append({"id": node_id, "type": node_type, "label": label, "meta": meta or {}})

    def add_edge(src, dst, edge_type, label="", scope=None, host=None):
        key = (src, dst, edge_type, label)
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
            "privileged": svc["privileged"], "network_mode": svc["network_mode"],
            "exposed": svc.get("exposed", False),
            "exposure_evidence": svc.get("exposure_evidence", ""),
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
            **(agent.get("meta") or {}),
        })

    host_map = {}
    for name, svc in services.items():
        host_map[name] = service_ids[name]
        if svc.get("container_name"):
            host_map[svc["container_name"]] = service_ids[name]

    def link_env(holder_id, env, source_label):
        upper = {str(key).upper(): value for key, value in env.items()}
        for env_name, value in env.items():
            host = _host_of(value)
            if not host:
                host = next((str(val).strip() for key, val in upper.items()
                             if key.endswith("HOST") and val), None)
            if _is_secret(env_name, value):
                secret_id = f"secret:{env_name}"
                scope = _secret_scope(env_name, [value])
                if scope == "read" and any(
                    key.endswith("USER") and val and WRITE_USER.search(str(val))
                    for key, val in upper.items()
                ):
                    scope = "write"
                add_node(secret_id, "secret", env_name, {"scope": scope})
                add_edge(holder_id, secret_id, "credential", f"{source_label}.{env_name}",
                         scope=scope, host=host)
                if scope == "write":
                    assets.append({"id": secret_id, "value": "high",
                                   "reason": "write-scoped credential"})
            if host and host in host_map:
                add_edge(holder_id, host_map[host], "network", f"{source_label}.{env_name}")

    def link_secrets(holder_id, names, source_label):
        for name in names:
            scope = secret_scopes.get(name, "read")
            secret_id = f"secret:{name}"
            add_node(secret_id, "secret", name, {"scope": scope})
            add_edge(holder_id, secret_id, "credential",
                     f"{source_label}.secretRef.{name}", scope=scope)
            if scope == "write":
                assets.append({"id": secret_id, "value": "high",
                               "reason": "write-scoped credential"})

    for name, svc in services.items():
        link_env(service_ids[name], svc["env"], f"services.{name}.environment")
        link_secrets(service_ids[name], svc.get("secret_refs") or [], f"services.{name}")
        for dep in svc["depends_on"]:
            if dep in service_ids:
                add_edge(service_ids[name], service_ids[dep], "depends_on", "depends_on")

    for name, agent in agents.items():
        link_env(agent_ids[name], agent["env"], f"servers.{name}.env")
        link_secrets(agent_ids[name], agent.get("secret_refs") or [], f"servers.{name}")
        for index, tool in enumerate(agent["tools"]):
            if not isinstance(tool, dict):
                continue
            label = f"servers.{name}.tools[{index}] ({tool.get('name', '?')})"
            for target in tool.get("targets") or []:
                target_id = host_map.get(str(target)) or service_ids.get(str(target))
                if target_id:
                    add_edge(agent_ids[name], target_id, "tool_call", label)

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
                  "mcp": str(mcp_path) if mcp_path else None,
                  "k8s": k8s_file},
    }


def _dedupe_assets(assets):
    seen, out = set(), []
    for asset in assets:
        if asset["id"] in seen:
            continue
        seen.add(asset["id"])
        out.append(asset)
    return out
