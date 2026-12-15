"""Definition 9 and exact coverage annotations for the pruned graph."""
from dataclasses import dataclass
from fractions import Fraction

import networkx as nx


@dataclass
class Analysis:
    components: dict
    entrances: set
    exits: set
    values: dict
    summary: list


def classify(g, nodes, exits, attacks):
    if not exits:
        return "sink"
    choices = nodes & attacks
    if not exits & attacks and all(g.out_degree(u) == 1 for u in choices):
        return "alpha"
    if exits <= attacks and all(len(set(g[u]) & nodes) == 1 for u in choices):
        return "beta"
    return "complex"


def solve_linear(rows):
    """Gauss-Jordan elimination on an augmented matrix of Fractions."""
    for i in range(len(rows)):
        pivot = next(j for j in range(i, len(rows)) if rows[j][i])
        rows[i], rows[pivot] = rows[pivot], rows[i]
        rows[i] = [x / rows[i][i] for x in rows[i]]
        for j, row in enumerate(rows):
            if j != i and row[i]:
                rows[j] = [a - row[i] * b for a, b in zip(row, rows[i])]
    return [row[-1] for row in rows]


def solve_component(g, nodes, attacks, m, values):
    """Solve Eq. (1) by exact policy iteration, using only strict improvements.

    A fixed policy can have closed zero-reward cycles. Assign zero to all
    states unable to reach a positive boundary before solving the transient
    system. This selects the least nonnegative solution even for ties.
    """
    choices = [u for u in nodes if u in attacks]
    policy = {u: next(iter(g[u])) for u in choices}
    while True:
        fixed = nx.DiGraph()
        fixed.add_nodes_from(nodes)
        for u in nodes:
            targets = [policy[u]] if u in policy else g[u]
            fixed.add_edges_from((u, v) for v in targets)
        positive = [v for v in fixed if v not in nodes and values[v]]
        live = set(positive)
        while positive:
            for u in fixed.predecessors(positive.pop()):
                if u not in live:
                    live.add(u)
                    positive.append(u)
        for u in nodes - live:
            values[u] = Fraction(0)
        unknown = [u for u in fixed if u in nodes and u in live]
        index = {u: i for i, u in enumerate(unknown)}
        rows = []
        for u in unknown:
            row = [Fraction(0)] * (len(unknown) + 1)
            row[index[u]] = Fraction(1 if u in attacks else m)
            for v in fixed[u]:
                if v in index:
                    row[index[v]] -= 1
                else:
                    row[-1] += values[v]
            rows.append(row)
        values.update(zip(unknown, solve_linear(rows)))
        improved = False
        for u in choices:
            best = max(g[u], key=values.__getitem__)
            if values[best] > values[u]:
                policy[u] = best
                improved = True
        if not improved:
            return


def analyze(graph, success):
    g = nx.DiGraph()
    g.add_nodes_from(graph.environment)
    g.add_edges_from((u, v) for u, _, v in graph.edges())
    attacks = set(graph.attack)
    result = Analysis({}, set(), set(), {}, [])
    m = graph.observable_count
    values = result.values
    condensation = nx.condensation(g)
    for i in reversed(list(nx.topological_sort(condensation))):
        nodes = condensation.nodes[i]["members"]
        if len(nodes) == 1:
            u, = nodes
            if not g[u]:
                values[u] = Fraction(int(u in success))
            elif u in attacks:
                values[u] = max(values[v] for v in g[u])
            else:
                values[u] = sum(values[v] for v in g[u]) / m
            continue
        exits = {u for u in nodes if any(v not in nodes for v in g[u])}
        entrances = {u for u in nodes if any(v not in nodes for v in g.predecessors(u))}
        kind = classify(g, nodes, exits, attacks)
        result.components.update({u: (i, kind) for u in nodes})
        result.entrances.update(entrances)
        result.exits.update(exits)
        result.summary.append(dict(type=kind, node_count=len(nodes),
                                   exit_node_types=sorted({"Qa" if u in attacks else "Qe"
                                                           for u in exits})))
        if kind == "sink":
            values.update(dict.fromkeys(nodes, Fraction(0)))
        else:
            solve_component(g, nodes, attacks, m, values)
    return result
