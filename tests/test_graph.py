from blastradius.graph import path_from_tree, reachable_tree, shortest_path

MODEL = {"edges": [
    {"from": "a", "to": "b", "label": "ab"},
    {"from": "b", "to": "c", "label": "bc"},
    {"from": "c", "to": "a", "label": "ca"},
    {"from": "a", "to": "d", "label": "ad"},
    {"from": "d", "to": "e", "label": "de"},
    {"from": "b", "to": "e", "label": "be"},
]}


def test_tree_paths_match_shortest_path_for_every_reachable_pair():
    for src in ("a", "b", "c", "d", "e"):
        tree = reachable_tree(MODEL, src)
        for dst in tree:
            assert path_from_tree(tree, dst)[0] == shortest_path(MODEL, src, dst)


def test_tree_includes_only_reachable_nodes():
    tree = reachable_tree(MODEL, "e")
    assert set(tree) == {"e"}
    assert path_from_tree(tree, "e")[0] == ["e"]
