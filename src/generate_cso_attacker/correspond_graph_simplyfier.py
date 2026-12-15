"""Select a connected paper excerpt without renumbering or dangling arcs."""
from collections import deque

from .ao_graph import AOGraph


def excerpt(graph, start, max_states):
    """Keep complete decisions within the budget. Mark omitted branches."""
    view = AOGraph(observable_count=graph.observable_count)
    view.environment[start] = {}
    omitted = set()
    queue = deque([start])
    while queue:
        u = queue.popleft()
        for event, a in graph.environment[u].items():
            targets = graph.attack[a]
            new = set(targets.values()) - view.environment.keys()
            if len(view.environment) + len(new) > max_states:
                omitted.add(u)
                continue
            view.environment[u][event] = a
            view.attack[a] = targets
            for v in targets.values():
                if v not in view.environment:
                    view.environment[v] = {}
                    queue.append(v)
    view.exposed = graph.exposed & view.environment.keys()
    return view, omitted
