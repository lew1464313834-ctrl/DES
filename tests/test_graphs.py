from copy import deepcopy
from fractions import Fraction
import unittest

from src.generate_cso_attacker.active_attacker_generator import analyze
from src.generate_cso_attacker.ao_graph import AOGraph
from src.generate_cso_attacker.correspond_graph_simplyfier import excerpt
from src.generate_cso_attacker.generate_ACAG_generator import cs_detected, estimate_labels
from src.generate_cso_attacker.generate_ACAG_helper import AX, reach
from src.generate_cso_attacker.generate_CSO_attacker_entry import build_graphs
from src.generate_cso_attacker.generate_pruned_AO_ACAG_generator import (
    PrunedAOACAGSystemCreater, prune,
)
from src.generate_cso_attacker.system_assumption import assumption_one


class RunningExample(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = build_graphs()
        cls.y = {tag: state for state, tag in cls.data.ye.items()}
        cls.q = {tag: state for state, tag in cls.data.ao.labels().items()}

    def step(self, y, event, report):
        f = self.data.acag
        return f[f[y, event], report]

    def test_new_control_after_report(self):
        y = self.data.y0
        self.assertEqual(self.step(y, "o3", "o3")[1], {4, 6, 7})
        y = self.step(self.step(y, "o3", "empty"), "o3", "empty")
        self.assertEqual(y, self.y["ye12"])
        self.assertEqual(self.step(y, "o3", "o2")[1:], ({4, 6}, 2, 4))
        affected = [u for u in self.data.ye if u[1:] == ({8}, 0, 8)]
        self.assertEqual(len(affected), 3)
        for u in affected:
            self.assertEqual(self.step(u, "o3", "o2")[1], {4, 6})

    def test_acag_and_table_i(self):
        d = self.data
        self.assertEqual((len(d.ye), len(d.acag)), (110, 288))
        sup, atk = estimate_labels(d.ye)
        self.assertEqual(sup["S6"], {3, 6})
        self.assertEqual(atk["A4"], {4, 6})
        for (u, event), v in d.acag.items():
            if len(u) == 4:
                self.assertEqual(v, (*u, event))
                self.assertNotEqual(u[0], AX)
                self.assertFalse(cs_detected(u, {5}))
            else:
                self.assertIn(v[3], v[1])

    def test_observer_and_shared_decision(self):
        ao = self.data.ao
        self.assertEqual(set(self.data.q0), {"ye0", "ye1", "ye8", "ye19"})
        self.assertEqual(ao.environment[self.q["qe0"]]["o4"],
                         ao.environment[self.q["qe1"]]["o4"])
        self.assertEqual((len(ao.environment), len(ao.exposed), len(ao.attack)), (54, 17, 40))
        self.assertEqual(len(list(ao.edges())), 131)
        for q in ao.environment:
            self.assertEqual(len({self.y[tag][1] for tag in q}), 1)
            self.assertEqual(q in ao.exposed, any(self.y[t][0] == AX for t in q))

    def test_pruned_and_coverage(self):
        d = self.data
        g = d.pruned
        self.assertEqual((len(g.environment), len(g.attack), len(list(g.edges()))), (37, 40, 100))
        for u, edges in g.environment.items():
            self.assertNotIn(u, d.ao.exposed)
            self.assertEqual(edges, d.ao.environment[u])
        self.assertTrue(all(g.attack.values()))
        wins = {q for q in g.environment if any(cs_detected(self.y[t], {5}) for t in q)}
        self.assertEqual(len(wins), 2)
        info = analyze(g, wins)
        self.assertEqual(sorted((c["type"], c["node_count"]) for c in info.summary),
                         [("alpha", 2), ("alpha", 13), ("complex", 19), ("sink", 9)])
        v = info.values
        self.assertEqual(v[d.q0], Fraction(1, 11))
        for u, outgoing in g.environment.items():
            expected = sum(v[a] for a in outgoing.values()) / 3 if outgoing else int(u in wins)
            self.assertEqual(v[u], expected)
        for a, outgoing in g.attack.items():
            self.assertEqual(v[a], max(v[u] for u in outgoing.values()))

    def test_excerpt_preserves_all_reports(self):
        sub, omitted = excerpt(self.data.ao, self.data.q0, 20)
        self.assertTrue(omitted)
        self.assertLessEqual(len(sub.environment), 20)
        for a, outgoing in sub.attack.items():
            self.assertEqual(outgoing, self.data.ao.attack[a])
            self.assertTrue(set(outgoing.values()) <= sub.environment.keys())


class EdgeCases(unittest.TestCase):
    def test_cascade_and_reachability(self):
        mini = {(("q0", "a"), "a"): "q1", (("q0", "a"), "empty"): "end",
                (("q1", "b"), "b"): "AX", (("q1", "c"), "c"): "q2",
                (("q2", "d"), "d"): "q2"}
        prune_old = PrunedAOACAGSystemCreater.generate_pruned_AO_ACAG_transition
        self.assertEqual(prune_old(mini, "q0"), ({(("q0", "a"), "empty"): "end"}, "q0"))
        del mini[(("q0", "a"), "empty")]
        self.assertEqual(prune_old(mini, "q0"), ({}, None))

    def test_all_predecessors_and_parallel_reports(self):
        g = AOGraph({"s": {"a": "first"}, "x": {"b": "same"}, "y": {"b": "same"},
                     "AX": {}}, {"first": {"a": "x", "b": "y"},
                                  "same": {"a": "AX", "b": "AX"}}, {"AX"})
        result, start = prune(g, "s")
        self.assertIsNone(start)
        self.assertFalse(result.environment)
        self.assertEqual(g.environment["s"], {"a": "first"})

    def test_nonzero_initial_and_long_cycle(self):
        a = deepcopy(assumption_one)
        a.state_initial_origin_ststem = {3}
        a.state_initial_supervisor = {2}
        d = build_graphs(a)
        self.assertEqual(d.y0[0], {(2, 3), (2, 6)})
        chain = {(i, "u"): (i + 1) % 32 for i in range(32)}
        self.assertEqual(reach({0}, chain, {"u"}), set(range(32)))

    def test_terminal_start(self):
        a = deepcopy(assumption_one)
        a.state_system_secret = set(a.state_oringin_system)
        d = build_graphs(a)
        self.assertEqual(d.acag, {})
        self.assertEqual(d.pruned.environment, {d.q0: {}})
        self.assertEqual(analyze(d.pruned, {d.q0}).values[d.q0], 1)

    def test_least_solution_for_cycle_with_exit(self):
        g = AOGraph({"s": {"a": "u"}, "win": {}},
                    {"u": {"a": "s", "empty": "win"}}, observable_count=1)
        result = analyze(g, {"win"})
        self.assertEqual(result.summary[0]["type"], "beta")
        self.assertEqual(result.values["s"], 1)
        self.assertEqual(analyze(g, set()).values["s"], 0)
