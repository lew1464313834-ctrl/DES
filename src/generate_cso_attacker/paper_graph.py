"""Shared vector rendering of the full graphs and paper excerpts."""
from collections import deque
from html import escape
from pathlib import Path
import re
import subprocess

import networkx as nx
from graphviz import Digraph

from .active_attacker_generator import analyze
from .ao_graph import AOGraph
from .correspond_graph_simplyfier import excerpt
from .generate_ACAG_generator import cs_detected, estimate_labels
from .generate_ACAG_helper import AX, DETECTED, EPSILON

INK = "#20262F"
MUTED = "#485467"
BLUE = "#164675"
GREEN = "#D9EDB8"
RED = "#F6D2CA"
SCC = {"alpha": "#7643BD", "beta": "#1679B7", "complex": "#008458", "sink": "#D06114"}
FONT = "Cambria"


def math_id(text):
    """Format identifiers like ye12, o2, uo3 and S1 with typographic indices."""
    match = re.fullmatch(r"([a-zA-Z]+?)([ea]?\d+)", str(text))
    if match:
        symbol, index = match.groups()
        return f'<I>{symbol}</I><FONT POINT-SIZE="10"><SUB>{index}</SUB></FONT>'
    return "ε" if text == EPSILON else escape(str(text))


def small(body, color=MUTED, size=10):
    return f'<FONT POINT-SIZE="{size}" COLOR="{color}">{body}</FONT>'


def acag_view(data, secrets):
    g = AOGraph(environment={y: {} for y in data.ye})
    for (u, event), v in data.acag.items():
        if u in g.environment:
            g.environment[u][event] = v
        else:
            g.attack.setdefault(u, {})[event] = v
    g.exposed = {u for u in g.environment if u[0] == AX}
    success = {u for u in g.environment if cs_detected(u, secrets)}
    sup, atk = estimate_labels(data.ye)
    s_tag = {v: k for k, v in sup.items()}
    a_tag = {v: k for k, v in atk.items()}
    body = {}
    for y in g.environment:
        s, a, z, x = y
        s_name = "AX" if s == AX else math_id(s_tag[frozenset(k for _, k in s)])
        z_name = '<I>z</I><FONT POINT-SIZE="10"><SUB>det</SUB></FONT>' if z == DETECTED else escape(str(z))
        body[y] = f"{s_name}, {math_id(a_tag[a])}, {escape(str(x))}, {z_name}"
    return g, success, body, (sup, atk)


def member_list(q):
    # Limit long rows without changing the identities or order of members.
    width = (len(q) + 1) // 2 if len(q) > 6 else 6
    return "{" + ",<BR/>".join(", ".join(map(math_id, q[i:i+width]))
                               for i in range(0, len(q), width)) + "}"


def legend(exposed, marked, truncated):
    parts = [f'<TD BGCOLOR="{GREEN}">CS-detected</TD>']
    if exposed:
        parts.append(f'<TD BGCOLOR="{RED}">Attack-exposed</TD>')
    if marked:
        parts.append('<TD BORDER="1">Double border = entrance</TD>')
        for name, letter in [("alpha", "α"), ("beta", "β"), ("complex", "Complex"), ("sink", "Sink")]:
            if any(kind == name for _, kind in marked.components.values()):
                parts.append(f'<TD>{small(letter + "-SCC", SCC[name], 12)}</TD>')
    if truncated:
        parts.append("<TD>⋯  omitted branches</TD>")
    return ('<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="7" CELLPADDING="4"><TR>'
            + "".join(parts) + "</TR></TABLE>>")


def estimate_table(tables):
    def cell(name, values):
        return f'<TD ALIGN="LEFT">{math_id(name)} = ' + "{" + ", ".join(
            escape(str(x)) for x in sorted(values)) + "}</TD>"
    rows = []
    for title, mapping in zip(("Supervisor", "Attacker"), tables):
        cells = [cell(k, v) for k, v in mapping.items()]
        for i in range(0, len(cells), 5):
            rows.append("<TR><TD ALIGN=\"LEFT\"><B>" + (title if not i else "&#160;") +
                        "</B></TD>" + "".join(cells[i:i+5]) + "</TR>")
    return ('<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="5" CELLPADDING="2">'
            + "".join(rows) + "</TABLE>>")


def levels(graph, start):
    depth = {start: 0}
    queue = deque([start])
    while queue:
        u = queue.popleft()
        adj = graph.environment if u in graph.environment else graph.attack
        for v in adj[u].values():
            if v not in depth:
                depth[v] = depth[u] + 1
                queue.append(v)
    return depth


def draw(graph, start, labels, body, success, *, omitted=None, marked=None, tables=None):
    """Keep parallel branches in an SCC level while routing return edges freely."""
    omitted = omitted or set()
    dot = Digraph(format="svg")
    pruned = not graph.exposed and not tables and not omitted
    dot.attr(rankdir="TB", nodesep="0.38" if pruned else "0.28",
             ranksep="0.17" if pruned or omitted else "0.24", pad="0.12",
             splines="spline", bgcolor="white", fontname=FONT, fontsize="12",
             labelloc="t", label=legend(graph.exposed, marked, omitted),
             outputorder="edgesfirst", mclimit="5")
    dot.attr("node", fontname=FONT, fontsize="13", fontcolor=INK, color=INK,
             margin="0.085,0.035", width="0", height="0", penwidth="0.9")
    dot.attr("edge", fontname=FONT, fontsize="12", arrowsize="0.55", penwidth="0.9")
    if start is None:
        dot.node("void", label="No reachable state after pruning", shape="plaintext")
        return dot
    ids = {u: labels[u] for u in (*graph.environment, *graph.attack)}
    dot.node("start", label="", shape="point", width="0.025")
    dot.edge("start", ids[start], color=INK)
    components = marked.components if marked else {}

    def color(u):
        return SCC[components[u][1]] if u in components else INK

    for u in ids:
        entry = marked and u in marked.entrances
        attrs = dict(color=color(u), peripheries="2" if entry else "1",
                     penwidth="1.4" if u in components else "0.9")
        if u in graph.environment:
            fill = RED if u in graph.exposed else GREEN if u in success else "white"
            name = small(math_id(labels[u]), INK, 12)
            if marked:
                name += "  " + small(f" <B>V={marked.values[u]}</B>", BLUE, 11)
            content = "AX" if u in graph.exposed and tables is None else body[u]
            text = ('<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="1">'
                    f'<TR><TD>{name}</TD></TR><TR><TD>{content}</TD></TR>')
            if u in omitted:
                text += "<TR><TD>⋯</TD></TR>"
            tooltip = ids[u] if tables else ids[u] + " = {" + ", ".join(u) + "}"
            dot.node(ids[u], label=f"<{text}</TABLE>>", tooltip=tooltip,
                     shape="box", style="rounded,filled",
                     fillcolor=fill, **attrs)
        else:
            dot.node(ids[u], label="", shape="circle", style="filled", fixedsize="true",
                     width="0.108", height="0.108",
                     fillcolor=color(u) if u in components else "white", **attrs)
    # Avoid stretching a single SCC into a vertical chain of return paths.
    cyclic = {}
    if pruned:
        depth = levels(graph, start)
        network = nx.DiGraph((u, v) for u, _, v in graph.edges())
        with dot.subgraph() as first_row:
            first_row.attr(rank="same")
            for qa in graph.environment[start].values():
                first_row.node(ids[qa])
        for i, component in enumerate(nx.strongly_connected_components(network)):
            if len(component) < 2:
                continue
            # Branching attack states need all entrances on comparable ranks.
            if all(len(graph.attack[u]) == 1 for u in component if u in graph.attack):
                first = min((u for u in ids if u in component), key=depth.get)
                depth.update(nx.single_source_shortest_path_length(network.subgraph(component), first))
            cyclic.update(dict.fromkeys(component, i))
            if len(component) > 2:
                dot.attr(newrank="true")
                with dot.subgraph(name=f"cluster_{i}") as block:
                    block.attr(style="invis", label="", margin="16")
                    for u in ids:
                        if u in component:
                            block.node(ids[u])
            layers = {}
            for u in ids:
                if u in component:
                    layers.setdefault(depth[u], []).append(ids[u])
            for layer in sorted(layers):
                with dot.subgraph() as row:
                    row.attr(rank="same")
                    for node_id in layers[layer]:
                        row.node(node_id)
    for u, event, v in graph.edges():
        decision = u in graph.attack
        internal = u in components and components[u] == components.get(v)
        back = pruned and u in cyclic and cyclic[u] == cyclic.get(v) and depth[u] > depth[v]
        stroke = color(u) if internal else INK
        text = math_id(event)
        if marked and not decision:
            text += " " + small(f"V={marked.values[v]}", BLUE)
        dot.edge(ids[u], ids[v], label=f"<{text}>", color=stroke, fontcolor=stroke,
                 style="dashed" if decision else "solid",
                 constraint="false" if back else "true")
    if tables and not omitted:
        with dot.subgraph() as bottom:
            bottom.attr(rank="sink")
            bottom.node("estimates", shape="plain", label=estimate_table(tables))
    return dot


def export(dot, folder, stem):
    subprocess.run(["dot", "-Tsvg", "-o", str(folder / f"{stem}.svg"),
                    "-Tpdf", "-o", str(folder / f"{stem}.pdf")],
                   input=dot.source.encode("utf-8"), check=True)


def render_all(data, secrets, folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    ac, wins, bodies, tables = acag_view(data, secrets)
    ya, qa = data.attack_ids()
    y_ids = data.ye | ya
    export(draw(ac, data.y0, y_ids, bodies, wins, tables=tables), folder, "ACAG")
    sub, missing = excerpt(ac, data.y0, 32)
    export(draw(sub, data.y0, y_ids, bodies, wins, tables=tables, omitted=missing),
           folder, "simplified-ACAG")

    labels = data.ao.labels()
    detected = {data.ye[y] for y in wins}
    success = {q for q in labels if detected.intersection(q)}
    members = {q: member_list(q) for q in labels}
    labels.update(qa)
    export(draw(data.ao, data.q0, labels, members, success), folder, "AO-ACAG")
    sub, missing = excerpt(data.ao, data.q0, 29)
    export(draw(sub, data.q0, labels, members, success, omitted=missing),
           folder, "simplified-AO-ACAG")
    args = data.pruned, data.pruned_start, labels, members, success
    export(draw(*args), folder, "pruned-AO-ACAG")
    info = analyze(data.pruned, success)
    export(draw(*args, marked=info), folder, "marked-SCC-pruned-AO-ACAG")
    return info
