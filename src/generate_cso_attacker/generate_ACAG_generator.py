"""Accessible ACAG (Definition 6). Stored order is (xi_S, xi_A, z, x)."""
from collections import defaultdict, deque

from .generate_ACAG_helper import (
    AX, DETECTED, EPSILON, GenerateACAGFunctionTools, event_order, make_observer,
)


def cs_detected(y, secrets):
    return bool(y[1]) and y[1] <= secrets


def environment_labels(transitions, start):
    """BFS insertion order, including isolated and terminal states."""
    labels = {start: "ye0"}
    for y in transitions.values():
        if len(y) == 4 and y not in labels:
            labels[y] = f"ye{len(labels)}"
    return labels


def estimate_labels(labels):
    # Project (z,x) pairs onto X, as in Table I of the main paper.
    # Order by the first (z,x) representation, merging equal projections.
    pairs = sorted({y[0] for y in labels if y[0] != AX}, key=lambda s: str(sorted(s)))
    sup = dict.fromkeys(frozenset(x for _, x in group) for group in pairs)
    atk = {y[1] for y in labels if y[2] != DETECTED}
    extra = {y[1] for y in labels} - atk
    key = lambda s: (len(s), sorted(s))
    return ({f"S{i}": s for i, s in enumerate(sup)},
            {f"A{i}": s for i, s in enumerate(sorted(atk, key=key) + sorted(extra, key=key))})


class ACAGSystemCreater:
    @staticmethod
    def generate_ACAG_transition(
        event_attacker_unobservable, event_vulnerable, event_attacker_alterable,
        event_supervisor_unobservable, transition_closed_loop_system,
        transition_origin_system, transition_supervisor, state_initial_origin,
        state_initial_closed_loop_system, state_initial_supervisor,
        estimation_result_supervisor, estimation_result_attacker, secret_states,
    ):
        # Keep the original entry signature. A fixed-z transition table cannot
        # represent a change of control between NX and UR, so compute on demand.
        return ACAGSystemCreater.build(
            event_attacker_unobservable, event_vulnerable, event_attacker_alterable,
            event_supervisor_unobservable, transition_origin_system, transition_supervisor,
            state_initial_closed_loop_system, secret_states)

    @staticmethod
    def build(event_attacker_unobservable, event_vulnerable, event_attacker_alterable,
              event_supervisor_unobservable, plant, supervisor,
              state_initial_closed_loop_system, secret_states):
        (z0, x0), = state_initial_closed_loop_system
        closure_s, advance_s = make_observer(plant, supervisor, event_supervisor_unobservable)
        closure_a, advance_a = make_observer(plant, supervisor, event_attacker_unobservable)
        initial = frozenset({x0})

        def pairs(xs, z):
            return frozenset((z, x) for x in xs)

        start = (pairs(closure_s(initial, z0), z0), closure_a(initial, z0), z0, x0)
        events = defaultdict(list)
        for x, sigma in plant:
            events[x].append(sigma)
        for outgoing in events.values():
            outgoing.sort(key=event_order)

        transitions = {}
        seen = {start}
        queue = deque([start])
        while queue:
            y = queue.popleft()
            xi_s, xi_a, z, x = y
            if xi_s == AX or cs_detected(y, secret_states):
                continue
            estimate_s = frozenset(u for _, u in xi_s)
            for sigma in events[x]:
                if (z, sigma) not in supervisor:
                    continue
                # Ya records the origin x. Distinct predecessors may share x'.
                ya = (*y, sigma)
                transitions[y, sigma] = ya
                new_x = plant[x, sigma]
                choices = GenerateACAGFunctionTools.tamper_events(
                    event_vulnerable, event_attacker_alterable, sigma)
                for report in choices:
                    invisible = report == EPSILON or report in event_supervisor_unobservable
                    new_z = z if invisible else supervisor.get((z, report), DETECTED)
                    next_s = advance_s(estimate_s, report, new_z)
                    new_s = AX if new_z == DETECTED or not next_s else pairs(next_s, new_z)
                    new_a = advance_a(xi_a, sigma, new_z)
                    if new_x not in new_a:
                        raise ValueError(f"Physical state {new_x} missing from estimate {new_a}")
                    dest = (new_s, new_a, new_z, new_x)
                    transitions[ya, report] = dest
                    if dest not in seen:
                        seen.add(dest)
                        queue.append(dest)
        return transitions, start
