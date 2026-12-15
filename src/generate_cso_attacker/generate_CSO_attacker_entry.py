"""Build all three automata independently of layout and output files."""
from dataclasses import dataclass
import json
from pathlib import Path

from .ao_graph import AOGraph
from .system_DFA_basic import ClosedLoopSystem
from .generate_ACAG_generator import ACAGSystemCreater, environment_labels, estimate_labels
from .generate_ACAG_helper import AX
from .generate_AO_ACAG_generator import AOACAGSystemCreater
from .generate_pruned_AO_ACAG_generator import prune
from .system_assumption import assumption_one


@dataclass
class Graphs:
    closed_loop: dict
    initial_pairs: list
    acag: dict
    y0: tuple
    ye: dict
    ao: AOGraph
    q0: tuple
    pruned: AOGraph
    pruned_start: tuple | None

    def attack_ids(self):
        attacks = dict.fromkeys(v for v in self.acag.values() if v not in self.ye)
        return ({u: f"ya{i}" for i, u in enumerate(attacks)},
                {u: f"qa{i}" for i, u in enumerate(self.ao.attack)})


def build_graphs(a=assumption_one):
    ua = ClosedLoopSystem.generate_unobservable_events(a.event_system, a.event_attacker_observable)
    us = ClosedLoopSystem.generate_unobservable_events(a.event_system, a.event_supervisor_observable)
    if not a.event_vulnerable <= a.event_supervisor_observable & a.event_attacker_observable:
        raise ValueError("A2 requires vulnerable events to be observable to both parties")
    if a.event_vulnerable and a.event_alterable != a.event_vulnerable | {"empty"}:
        raise ValueError("A3 requires exactly the vulnerable events and erasure")
    if any(z != dest and event in ua for (z, event), dest in a.transition_supervisor.items()):
        raise ValueError("A4 requires supervisor state changes to be attacker-observable")
    x0, = a.state_initial_origin_ststem
    z0, = a.state_initial_supervisor
    initial = [(z0, x0)]
    closed = ClosedLoopSystem.generate_transition_closed_loop_system(
        a.state_oringin_system, {x0}, {z0}, a.event_system,
        a.transition_origin_system, a.transition_supervisor)
    ac, y0 = ACAGSystemCreater.build(
        ua, a.event_vulnerable, a.event_alterable, us, a.transition_origin_system,
        a.transition_supervisor, initial, a.state_system_secret)
    ye = environment_labels(ac, y0)
    ao, q0 = AOACAGSystemCreater.generate_AO_ACAG_transition(
        ac, y0, ye, ua, a.event_attacker_observable)
    pruned, start = prune(ao, q0)
    return Graphs(closed, initial, ac, y0, ye, ao, q0, pruned, start)


def write_index(path, data, info):
    """Record what each printed tag denotes, including the sets abbreviated AX."""
    sup, atk = estimate_labels(data.ye)
    labels = data.ao.labels()
    ya, qa = data.attack_ids()
    y_ids, q_ids = data.ye | ya, labels | qa
    index = {
        "supervisor": {k: sorted(xs) for k, xs in sup.items()},
        "attacker": {k: sorted(xs) for k, xs in atk.items()},
        "Ye": {name: dict(xi_S="AX" if s == AX else sorted(x for _, x in s),
                          xi_A=sorted(a), x=x, z=z)
               for (s, a, z, x), name in data.ye.items()},
        "Qe": {name: q for q, name in labels.items()},
        "Qa": {name: sorted(ya[u] for u in group) for group, name in qa.items()},
        "exposed": [name for q, name in labels.items() if q in data.ao.exposed],
        "ACAG": [(y_ids[u], e, y_ids[v]) for (u, e), v in data.acag.items()],
        "AO-ACAG": [(q_ids[u], e, q_ids[v]) for u, e, v in data.ao.edges()],
        "pruned-AO-ACAG": [(q_ids[u], e, q_ids[v]) for u, e, v in data.pruned.edges()],
        "SCC": info.summary,
        "entrances": [name for q, name in q_ids.items() if q in info.entrances],
        "exits": [name for q, name in q_ids.items() if q in info.exits],
        "V": {name: str(info.values[q]) for q, name in q_ids.items() if q in info.values},
    }
    path.write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class CSO_Attacker_Generator:
    @staticmethod
    def generate_cso_attacker(output_dir="resources/cso-attacker-revised", assumption=assumption_one):
        from .paper_graph import export, render_all

        a = assumption
        data = build_graphs(a)
        folder = Path(output_dir)
        folder.mkdir(parents=True, exist_ok=True)
        closed = ClosedLoopSystem.generate_closed_loop_system_graph(
            data.closed_loop, data.initial_pairs, a.event_system, a.event_attacker_observable,
            a.event_vulnerable, a.event_supervisor_observable, a.event_supervisor_controllable,
            a.state_system_secret, file_name=None)
        export(closed, folder, "closed_loop_graph")
        info = render_all(data, a.state_system_secret, folder)
        write_index(folder / "graph-index.json", data, info)
        print(f"ACAG: {len(data.ye)} Ye, {len(data.acag)} transitions")
        for name, graph in (("AO-ACAG", data.ao), ("pruned-AO-ACAG", data.pruned)):
            print(f"{name}: {len(graph.environment)} Qe, {len(graph.attack)} Qa, "
                  f"{sum(1 for _ in graph.edges())} transitions")
        print("V(q0) =", info.values.get(data.pruned_start, "empty graph"))
        print("Output:", folder.resolve())
        return data
