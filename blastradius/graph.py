"""Reachability and shortest paths over the model graph."""

from collections import deque


def adjacency(model):
    adj = {}
    for edge in model["edges"]:
        adj.setdefault(edge["from"], []).append(edge["to"])
    return adj


def edge_index(model):
    """Adjacency with the edge object kept, built once per scan."""
    adj = {}
    for edge in model["edges"]:
        adj.setdefault(edge["from"], []).append(edge)
    return adj


def reachable_tree(model, src, adj=None):
    """BFS tree from ``src``: node -> (parent, edge_that_reached_it).

    Pass ``adj`` (from :func:`edge_index`) to reuse one index across agents.
    """
    adj = adj if adj is not None else edge_index(model)
    tree = {src: (None, None)}
    queue = deque([src])
    while queue:
        node = queue.popleft()
        for edge in adj.get(node, []):
            nxt = edge["to"]
            if nxt in tree:
                continue
            tree[nxt] = (node, edge)
            queue.append(nxt)
    return tree


def path_from_tree(tree, dst):
    """Shortest path and its edge labels from a :func:`reachable_tree`."""
    path, labels = [], []
    node = dst
    while node is not None:
        parent, edge = tree[node]
        path.append(node)
        if edge is not None and edge.get("label"):
            labels.append(edge["label"])
        node = parent
    path.reverse()
    labels.reverse()
    return path, labels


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
    seen = {src: 0}
    queue = deque([src])
    while queue:
        node = queue.popleft()
        for nxt in adj.get(node, []):
            if nxt in seen:
                continue
            seen[nxt] = seen[node] + 1
            queue.append(nxt)
    return seen
