"""Explicit bipartite adjacency, including sinks and shared attack states."""
from dataclasses import dataclass, field


@dataclass
class AOGraph:
    # Qe is a tuple of ye identifiers. Qa is the actual frozenset of Ya.
    environment: dict = field(default_factory=dict)
    attack: dict = field(default_factory=dict)
    exposed: set = field(default_factory=set)
    observable_count: int = 0

    def edges(self):
        for side in (self.environment, self.attack):
            for u, outgoing in side.items():
                for event, v in outgoing.items():
                    yield u, event, v

    def labels(self):
        ordered = sorted(self.environment, key=lambda q: q in self.exposed)
        return {q: f"qe{i}" for i, q in enumerate(ordered)}

    @classmethod
    def from_decisions(cls, decisions, start):
        """Read the former ((Qe,sigma),report) -> Qe or AX encoding."""
        graph = cls(environment={start: {}})
        for (qa, report), dest in decisions.items():
            qe, sigma = qa
            graph.environment.setdefault(qe, {})[sigma] = qa
            graph.attack.setdefault(qa, {})[report] = dest
            graph.environment.setdefault(dest, {})
            if dest == "AX":
                graph.exposed.add(dest)
        return graph
