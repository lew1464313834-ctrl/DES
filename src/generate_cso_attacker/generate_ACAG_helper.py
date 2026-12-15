"""Reachability operators of Definition 6. Caches belong to one plant only."""
from collections import deque
from functools import lru_cache

AX = frozenset({"AX"})
DETECTED = "z_det"
EPSILON = "empty"


def event_order(sigma):
    return sigma != EPSILON, sigma


def reach(seeds, transitions, events):
    """Least fixed point, including the seeds and all finite invisible paths."""
    seen = set(seeds)
    queue = deque(seen)
    while queue:
        x = queue.popleft()
        for event in events:
            y = transitions.get((x, event))
            if y is not None and y not in seen:
                seen.add(y)
                queue.append(y)
    return frozenset(seen)


def make_observer(plant, supervisor, unobservable):
    """NX depends on the physical event, UR on the *new* control state."""
    @lru_cache(maxsize=None)
    def closure(seeds, z):
        # z_det is terminal. With no enabled events only NX remains.
        allowed = tuple(e for e in unobservable if (z, e) in supervisor)
        return reach(seeds, plant, allowed)

    @lru_cache(maxsize=None)
    def advance(estimate, event, new_z):
        if event == EPSILON or event in unobservable:
            return estimate
        seeds = frozenset(plant[x, event] for x in estimate if (x, event) in plant)
        return closure(seeds, new_z)

    return closure, advance


class GenerateACAGFunctionTools:
    @staticmethod
    def cal_unobservable_reach_supervisor(states_current_estimation, transition,
                                          events_unobeservable):
        return reach(states_current_estimation, transition, events_unobeservable)

    @staticmethod
    def cal_unobservable_reach_attacker(states_current_estimation, transition,
                                        events_unobeservable, transition_supervisor,
                                        current_state_supervisor):
        if isinstance(current_state_supervisor, (set, frozenset)):
            current_state_supervisor, = current_state_supervisor
        allowed = tuple(e for e in events_unobeservable
                        if (current_state_supervisor, e) in transition_supervisor)
        return reach(states_current_estimation, transition, allowed)

    @staticmethod
    def tamper_events(event_vulnerable, event_alterable, event):
        if event in event_vulnerable:
            return tuple(sorted(event_alterable, key=event_order))
        return (event,)
