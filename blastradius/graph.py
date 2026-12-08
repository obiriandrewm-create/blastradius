"""Reachability and shortest paths over the model graph."""

from collections import deque


def adjacency(model):
    adj = {}
    for edge in model["edges"]:
        adj.setdefault(edge["from"], []).append(edge["to"])
    return adj


def shortest_path(model, src, dst):
    if src == dst:
        return [src]
    adj = adjacency(model)
    prev = {src: None}
    queue = deque([src])
    while queue:
        node = queue.popleft()
        for nxt in adj.get(node, []):
            if nxt in prev:
                continue
            prev[nxt] = node
            if nxt == dst:
                path = [dst]
                while path[-1] != src:
                    path.append(prev[path[-1]])
                return list(reversed(path))
            queue.append(nxt)
    return None


def reachable(model, src):
    adj = adjacency(model)
    seen = {}
    queue = deque([(src, 0)])
    seen[src] = 0
    while queue:
        node, dist = queue.popleft()
        for nxt in adj.get(node, []):
            if nxt in seen:
                continue
            seen[nxt] = dist + 1
            queue.append((nxt, dist + 1))
    return seen


def agent_paths(model):
    """Shortest path from every agent to every high-value asset."""
    paths = []
    agents = [n for n in model["nodes"] if n["type"] == "agent"]
    for agent in agents:
        for asset in model["assets"]:
            path = shortest_path(model, agent["id"], asset["id"])
            if path:
                paths.append({"agent": agent["id"], "asset": asset["id"], "path": path})
    return paths
