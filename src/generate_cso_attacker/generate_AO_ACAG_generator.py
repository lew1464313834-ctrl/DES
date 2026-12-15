"""Algorithm 1. Group by the attacker's observation, then by report."""
from collections import defaultdict, deque

from .ao_graph import AOGraph
from .generate_ACAG_helper import AX, event_order


class AOACAGSystemCreater:
    @staticmethod
    def generate_AO_ACAG_transition(all_ACAG_transition, initial_env_state,
                                    lable_ACAG_map, event_attacker_unobservable,
                                    observable_events=None):
        adj = defaultdict(dict)
        for (u, event), v in all_ACAG_transition.items():
            adj[u][event] = v
        invisible = event_attacker_unobservable
        rank = {state: i for i, state in enumerate(lable_ACAG_map)}
        states = {tag: state for state, tag in lable_ACAG_map.items()}
        graph = AOGraph()
        queue = deque()

        def discover(seeds):
            # Θ_A consumes a pair (unobservable physical event, report).
            closure = set(seeds)
            stack = list(closure)
            while stack:
                for sigma, ya in adj[stack.pop()].items():
                    if sigma in invisible:
                        for y in adj[ya].values():
                            if y not in closure:
                                closure.add(y)
                                stack.append(y)
            q = tuple(lable_ACAG_map[y] for y in sorted(closure, key=rank.__getitem__))
            if q not in graph.environment:
                graph.environment[q] = {}
                if any(y[0] == AX for y in closure):
                    # Preserve the actual exposed set, even if rendered as AX.
                    graph.exposed.add(q)
                else:
                    queue.append(q)
            return q

        start = discover([initial_env_state])
        observed = set()
        while queue:
            q = queue.popleft()
            groups = defaultdict(set)
            for tag in q:
                for sigma, ya in adj[states[tag]].items():
                    if sigma not in invisible:
                        groups[sigma].add(ya)
            observed.update(groups)
            # First visit events with a single report, then vulnerable events.
            def order(event):
                return max(len(adj[ya]) for ya in groups[event]), event

            for sigma in sorted(groups, key=order):
                qa = frozenset(groups[sigma])
                graph.environment[q][sigma] = qa
                if qa in graph.attack:
                    continue
                by_report = defaultdict(set)
                for ya in qa:
                    for report, dest in adj[ya].items():
                        by_report[report].add(dest)
                graph.attack[qa] = {t: discover(by_report[t])
                                    for t in sorted(by_report, key=event_order)}

        graph.observable_count = len(observed if observable_events is None else observable_events)
        return graph, start
