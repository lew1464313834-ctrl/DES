"""Algorithm 2. Losing a physical event invalidates its entire input Qe."""
from collections import defaultdict, deque

from .ao_graph import AOGraph


def prune(graph, start):
    parents = defaultdict(set)
    for u, _, v in graph.edges():
        parents[v].add(u)

    # Count distinct targets so parallel reports to one target disappear together.
    remaining = {qa: len(set(edges.values())) for qa, edges in graph.attack.items()}
    losing = set(graph.exposed) | {qa for qa, n in remaining.items() if not n}
    queue = deque(losing)
    while queue:
        node = queue.popleft()
        for prev in parents[node]:
            if prev in losing:
                continue
            if prev in remaining:
                remaining[prev] -= 1
                if remaining[prev]:
                    continue
            losing.add(prev)
            queue.append(prev)

    result = AOGraph(observable_count=graph.observable_count)
    if start in losing or start is None:
        return result, None

    # Keep reachable nodes only. A terminal Qe is a legitimate sink.
    queue = deque([start])
    seen = {start}
    while queue:
        u = queue.popleft()
        if u in graph.environment:
            source, target = graph.environment, result.environment
        else:
            source, target = graph.attack, result.attack
        target[u] = {e: v for e, v in source[u].items() if v not in losing}
        for v in target[u].values():
            if v not in seen:
                seen.add(v)
                queue.append(v)
    return result, start


class PrunedAOACAGSystemCreater:
    @staticmethod
    def generate_pruned_AO_ACAG_transition(ao_transitions, q0_tags):
        if isinstance(ao_transitions, AOGraph):
            return prune(ao_transitions, q0_tags)
        graph, start = prune(AOGraph.from_decisions(ao_transitions, q0_tags), q0_tags)
        return {(qa, t): v for qa, edges in graph.attack.items()
                for t, v in edges.items()}, start
