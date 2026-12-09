"""Parse docker-compose.yml + mcp.json into a normalized graph model."""

import json
import re
from itertools import islice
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


MAX_FILE_BYTES = 2_000_000
MAX_DOCS = 500
MAX_MANIFESTS = 2000

SCALAR_TYPES = (str, int, float, bool)


def _scalar(value, where: str):
    """Require a scalar for a field the parser stringifies (R5-13).

    PyYAML aliases share objects, so ``str()`` of an aliased list is
    exponential in the alias depth while the file stays tiny. Every scalar
    field goes through here first, so a container is rejected instead of
    formatted; the message names the type, never the value.
    """
    if value is None or isinstance(value, SCALAR_TYPES):
        return value
    raise ValueError(f"{where} must be a scalar, not a {type(value).__name__}")


def _text(value, where: str) -> str:
    """String form of an optional scalar field; ``None`` becomes ``""``."""
    value = _scalar(value, where)
    return "" if value is None else str(value)


def _read_text(path: Path) -> str:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{path.name}: larger than {MAX_FILE_BYTES} bytes")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path.name}: not valid UTF-8") from exc


def find_file(root: Path, names):
    for name in names:
        path = root / name
        if path.is_file():
            return path
    return None


def normalize_env(env, where="environment") -> dict:
    """Environment mapping/list normalized to ``str -> str``.

    Values must be scalars, so a container value is rejected before it can be
    stringified (R5-13).
    """
    if isinstance(env, dict):
        return {str(key): _text(value, f"{where}.{key}") for key, value in env.items()}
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
        data = yaml.safe_load(_read_text(path))
    except RecursionError as exc:
        raise ValueError(f"{path.name}: nesting too deep") from exc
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
        for index, entry in enumerate(ports):
            where = f"{path.name}: service '{name}'.ports[{index}]"
            if isinstance(entry, dict):
                # port_bindings formats the whole mapping, so every value the
                # mapping holds has to be a scalar (R5-13).
                for key, value in entry.items():
                    _scalar(value, f"{where}.{key}")
            else:
                _scalar(entry, where)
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
        depends = [_text(dep, f"{path.name}: service '{name}'.depends_on")
                   for dep in depends]
        network_mode = svc.get("network_mode")
        if network_mode is not None and not isinstance(network_mode, str):
            raise ValueError(f"{path.name}: service '{name}'.network_mode must be a string")

        out[name] = {
            "image": _text(svc.get("image"), f"{path.name}: service '{name}'.image"),
            "container_name": _text(svc.get("container_name"),
                                    f"{path.name}: service '{name}'.container_name"),
            "network_mode": str(network_mode or ""),
            "ports": ports,
            "env": normalize_env(env_raw, f"{path.name}: service '{name}'.environment"),
            "depends_on": depends,
            "networks": networks,
            "volumes": volumes,
            "privileged": bool(svc.get("privileged")),
        }
    return out


def load_mcp(path: Path) -> dict:
    try:
        data = json.loads(_read_text(path))
    except RecursionError as exc:
        raise ValueError(f"{path.name}: nesting too deep") from exc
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
            "command": _text(cfg.get("command"), f"{path.name}: server '{name}'.command"),
            "args": [_text(arg, f"{path.name}: server '{name}'.args[{index}]")
                     for index, arg in enumerate(cfg.get("args") or [])],
            "url": _text(cfg.get("url"), f"{path.name}: server '{name}'.url"),
            "env": normalize_env(cfg.get("env"), f"{path.name}: server '{name}'.env"),
            "headers": normalize_env(cfg.get("headers"),
                                     f"{path.name}: server '{name}'.headers"),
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
                "raw": str(entry.get("raw") or entry),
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


SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "out", ".pytest_cache"}


def _manifest_files(root: Path):
    return sorted(
        path for path in root.rglob("*.y*ml")
        if path.name not in COMPOSE_NAMES
        and path.name not in (".blastradius.yaml", ".blastradius.yml")
        and not (SKIP_DIRS & set(path.relative_to(root).parts))
    )


def _mapping(value, path: Path, where: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{path.name}: {where} must be a mapping")
    return value


def _list(value, path: Path, where: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{path.name}: {where} must be a list")
    return value


def _pod_spec(doc: dict, path: Path) -> dict:
    if doc.get("kind") == "Pod":
        return _mapping(doc.get("spec"), path, "spec")
    if doc.get("kind") == "CronJob":
        spec = _mapping(_mapping(doc.get("spec"), path, "spec").get("jobTemplate"),
                        path, "spec.jobTemplate")
        spec = _mapping(spec.get("spec"), path, "spec.jobTemplate.spec")
        return _mapping(_mapping(spec.get("template"), path, "template").get("spec"),
                        path, "template.spec")
    spec = _mapping(doc.get("spec"), path, "spec")
    template = _mapping(spec.get("template"), path, "spec.template")
    return _mapping(template.get("spec"), path, "spec.template.spec")


def load_k8s(root: Path) -> dict:
    """Read Kubernetes manifests: workloads, Services, Secrets.

    A skipped or truncated input is recorded in ``partial``: the caller has to
    treat the scan as incomplete, because a gating finding can live in the part
    that was not read (R5-14).
    """
    services, agents, secrets, warnings, partial = {}, {}, {}, [], []
    aliases = {}
    files = _manifest_files(root)
    workloads = []
    k8s_services = []
    ignored = set()

    if len(files) > MAX_MANIFESTS:
        reason = f"only the first {MAX_MANIFESTS} manifests scanned ({len(files)} found)"
        partial.append(reason)
        warnings.append(f"partial scan: {reason}")
        files = files[:MAX_MANIFESTS]

    for path in files:
        if path.stat().st_size > MAX_FILE_BYTES:
            reason = f"{path.name}: skipped (larger than {MAX_FILE_BYTES} bytes)"
            partial.append(reason)
            warnings.append(f"partial scan: {reason}")
            continue
        try:
            docs = list(islice(yaml.safe_load_all(_read_text(path)), MAX_DOCS + 1))
        except (yaml.YAMLError, OSError, RecursionError, ValueError) as exc:
            reason = f"{path.name}: unreadable ({exc.__class__.__name__})"
            partial.append(reason)
            warnings.append(f"partial scan: {reason}")
            continue
        if len(docs) > MAX_DOCS:
            reason = f"{path.name}: only the first {MAX_DOCS} documents scanned"
            partial.append(reason)
            warnings.append(f"partial scan: {reason}")
            docs = docs[:MAX_DOCS]
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind")
            if not kind:
                continue
            kind = _text(kind, f"{path.name}: kind")
            meta = _mapping(doc.get("metadata"), path, "metadata")
            name = _text(meta.get("name"), f"{path.name}: metadata.name")
            namespace = _text(meta.get("namespace"), f"{path.name}: metadata.namespace")
            if namespace == "default":
                namespace = ""
            if not name:
                continue
            key = f"{namespace}/{name}" if namespace else name

            if kind == "Secret":
                data = _mapping(doc.get("data"), path, f"Secret {key}.data")
                string_data = _mapping(doc.get("stringData"), path, f"Secret {key}.stringData")
                keys = [str(item) for item in list(data.keys()) + list(string_data.keys())]
                write = any(WRITE_HINT.search(item) for item in keys) or bool(WRITE_HINT.search(name))
                secrets[key] = "write" if write else "read"

            elif kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
                          "Pod", "Job", "CronJob"):
                spec = _pod_spec(doc, path)
                containers = [c for c in _list(spec.get("containers"), path, f"{key}.containers")
                              if isinstance(c, dict)]
                init_containers = [c for c in _list(spec.get("initContainers"), path,
                                                    f"{key}.initContainers")
                                   if isinstance(c, dict)]
                env, refs = {}, []
                for container in containers + init_containers:
                    for item in _list(container.get("env"), path, f"{key}.env"):
                        if not isinstance(item, dict):
                            continue
                        if "value" in item:
                            env[_text(item.get("name"), f"{path.name}: {key}.env[].name")] = _text(
                                item.get("value"), f"{path.name}: {key}.env[].value")
                        value_from = _mapping(item.get("valueFrom"), path, f"{key}.env.valueFrom")
                        ref = _mapping(value_from.get("secretKeyRef"), path,
                                       f"{key}.env.secretKeyRef")
                        if ref.get("name"):
                            refs.append(_text(ref["name"], f"{path.name}: {key}.env.secretKeyRef.name"))
                    for item in _list(container.get("envFrom"), path, f"{key}.envFrom"):
                        ref = _mapping((item or {}).get("secretRef"), path,
                                       f"{key}.envFrom.secretRef")
                        if ref.get("name"):
                            refs.append(_text(ref["name"], f"{path.name}: {key}.envFrom.secretRef.name"))
                privileged = any(
                    _mapping(c.get("securityContext"), path, f"{key}.securityContext")
                    .get("privileged") is True
                    for c in containers + init_containers
                )
                ports = []
                for container in containers + init_containers:
                    for index, port in enumerate(_list(container.get("ports"), path, f"{key}.ports")):
                        if not isinstance(port, dict) or not port.get("hostPort"):
                            continue
                        where = f"{path.name}: {key}.ports[{index}]"
                        host_ip = _text(port.get("hostIP"), f"{where}.hostIP")
                        published = _scalar(port.get("hostPort"), f"{where}.hostPort")
                        ports.append({
                            "host_ip": host_ip,
                            "published": published,
                            "raw": f"hostPort={published} hostIP={host_ip or '0.0.0.0'}",
                        })
                labels = _mapping(meta.get("labels"), path, f"{key}.metadata.labels")
                annotations = _mapping(meta.get("annotations"), path, f"{key}.metadata.annotations")
                source = {"file": path.name,
                          "path": str(path.relative_to(root)).replace("\\", "/"),
                          "kind": str(kind)}
                entry = {
                    "name": name,
                    "namespace": namespace,
                    "source": source,
                    "image": (_text(containers[0].get("image"),
                                    f"{path.name}: {key}.containers[0].image")
                              if containers else ""),
                    "container_name": "",
                    "network_mode": "host" if spec.get("hostNetwork") is True else "",
                    "ports": ports,
                    "env": env,
                    "depends_on": [],
                    "networks": [],
                    "volumes": [],
                    "privileged": bool(privileged),
                    "secret_refs": list(dict.fromkeys(refs)),
                    "labels": labels,
                    "exposed": False,
                    "exposure_evidence": "",
                }
                if _text(annotations.get("blastradius.io/agent", ""),
                         f"{path.name}: {key}.metadata.annotations").lower() == "true":
                    agents[key] = {
                        "command": "", "args": [], "url": "", "env": env, "headers": {},
                        "tools": [], "secret_refs": entry["secret_refs"],
                        "namespace": namespace,
                        "meta": {"privileged": entry["privileged"],
                                 "network_mode": entry["network_mode"],
                                 "source": source},
                    }
                else:
                    services[key] = entry
                workloads.append((key, labels, entry))

            elif kind == "Service":
                k8s_services.append((path, doc, key, name))

            else:
                ignored.add(str(kind))

    for kind in sorted(ignored):
        warnings.append(f"unsupported kind {kind} (ignored)")

    for path, doc, key, name in k8s_services:
        spec = _mapping(doc.get("spec"), path, f"Service {key}.spec")
        service_type = _text(spec.get("type"), f"{path.name}: Service {key}.spec.type") or "ClusterIP"
        selector = _mapping(spec.get("selector"), path, f"Service {key}.selector")
        external_ips = [_text(ip, f"{path.name}: Service {key}.spec.externalIPs")
                        for ip in _list(spec.get("externalIPs"), path, f"Service {key}.externalIPs")]
        exposed = service_type in ("NodePort", "LoadBalancer") or bool(external_ips)
        for workload_key, labels, entry in workloads:
            if selector and all(labels.get(k) == v for k, v in selector.items()):
                aliases.setdefault(name, workload_key)
                if exposed and not entry["exposed"]:
                    entry["exposed"] = True
                    detail = f"type {service_type}"
                    if external_ips:
                        detail += f", externalIPs {', '.join(external_ips)}"
                    entry["exposure_evidence"] = f"k8s: Service {key} {detail}"

    return {"services": services, "agents": agents, "secrets": secrets,
            "aliases": aliases, "warnings": warnings, "partial": partial}


def build_model(root) -> dict:
    root = Path(root)
    compose_path = find_file(root, COMPOSE_NAMES)
    mcp_path = find_file(root, MCP_NAMES)
    k8s = load_k8s(root)
    manifest_files = _manifest_files(root)
    k8s_file = str(manifest_files[0]) if manifest_files else None
    if not compose_path and not mcp_path and not k8s_file:
        raise FileNotFoundError(
            f"no docker-compose, MCP config or Kubernetes manifests found in {root}"
        )

    warnings = list(k8s["warnings"])
    services = dict(k8s["services"])
    if compose_path:
        compose_services = load_compose(compose_path)
        for name in sorted(set(compose_services) & set(services)):
            warnings.append(f"{name}: defined in compose and Kubernetes; using compose")
        services.update(compose_services)
    agents = dict(k8s["agents"])
    mcp_agents = load_mcp(mcp_path) if mcp_path else {}
    agents.update(mcp_agents)
    secret_scopes = k8s["secrets"]

    nodes, edges, assets = [], [], []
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
            "source": svc.get("source"),
            "artifact": ((svc.get("source") or {}).get("path")
                         or (compose_path.name if compose_path else None)),
        })
        if ntype == "datastore":
            assets.append({"id": node_id, "value": "high", "reason": f"data store ({svc['image']})"})

    agent_ids = {}
    for name, agent in agents.items():
        node_id = f"agent:{name}"
        agent_ids[name] = node_id
        agent_meta = dict(agent.get("meta") or {})
        agent_meta.setdefault(
            "artifact",
            ((agent_meta.get("source") or {}).get("path")
             or (mcp_path.name if mcp_path and name in mcp_agents else None)),
        )
        add_node(node_id, "agent", name, {
            "command": agent["command"], "url": agent["url"],
            "tools": [t.get("name") for t in agent["tools"] if isinstance(t, dict)],
            **agent_meta,
        })

    host_map = {}
    bare_counts = {}
    for name, svc in services.items():
        bare = svc.get("name") or name
        bare_counts[bare] = bare_counts.get(bare, 0) + 1
    for name, svc in services.items():
        host_map[name] = service_ids[name]
        bare = svc.get("name") or name
        if bare_counts[bare] == 1:
            host_map.setdefault(bare, service_ids[name])
        if svc.get("container_name"):
            host_map.setdefault(svc["container_name"], service_ids[name])
    for alias, workload_key in k8s.get("aliases", {}).items():
        if workload_key in service_ids:
            host_map.setdefault(alias, service_ids[workload_key])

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

    def link_secrets(holder_id, names, source_label, namespace=""):
        for ref in names:
            qualified = f"{namespace}/{ref}" if namespace and f"{namespace}/{ref}" in secret_scopes else ref
            scope = secret_scopes.get(qualified, "read")
            secret_id = f"secret:{qualified}"
            add_node(secret_id, "secret", qualified, {"scope": scope})
            add_edge(holder_id, secret_id, "credential",
                     f"{source_label}.secretRef.{ref}", scope=scope)
            if scope == "write":
                assets.append({"id": secret_id, "value": "high",
                               "reason": "write-scoped credential"})

    for name, svc in services.items():
        link_env(service_ids[name], svc["env"], f"services.{name}.environment")
        link_secrets(service_ids[name], svc.get("secret_refs") or [],
                     f"services.{name}", svc.get("namespace", ""))
        for dep in svc["depends_on"]:
            if dep in service_ids:
                add_edge(service_ids[name], service_ids[dep], "depends_on", "depends_on")

    for name, agent in agents.items():
        link_env(agent_ids[name], agent["env"], f"servers.{name}.env")
        link_secrets(agent_ids[name], agent.get("secret_refs") or [],
                     f"servers.{name}", agent.get("namespace", ""))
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
        "partial": list(dict.fromkeys(k8s.get("partial") or [])),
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
