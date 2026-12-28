#!/usr/bin/env python3
"""Validate the Route B OPM views, render them, and write one OPL sentence per link.

The views are in ``docs/architecture/route_b``. They follow the DOT profile of ``docs/architecture`` with one
difference: every transforming link has the same closed arrowhead, as in ISO 19450. The 22 older views and
their validator (``validate_architecture.py``) are not touched. ``--figure`` compares the TikZ source of Fig. 1
of the paper with ``study_system.dot``, link by link. Needs Graphviz on PATH.
"""
import argparse
from collections import defaultdict, deque
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.validate_architecture import read_model, require, workspace_environment

MODELS = ROOT / "docs/architecture/route_b"
VIEWS = ("study_system", "answering_query", "headroom_repair", "type_information")
PROTOCOL = "symbai-route-b-v1"
ZONES = ("runtime", "evaluation", "development")
RELATIONS = {  # endpoints, label, arrowhead, arrowtail
    "instrument": (("object", "process"), "requires", "odot", None),
    "consumption": (("object", "process"), "consumes", "normal", None),
    "result": (("process", "object"), "yields", "normal", None),
    "effect": (("object", "process"), "affects", "normal", "normal"),
}
TIKZ = {"needed": "instrument", "yields": "result", "affects": "effect"}


def name_of(node):
    """The first line of a label is the name in OPL; processes may break their name."""
    text = node["label"].replace("\\n", "\n")
    return " ".join(text.split("\n")) if node["kind"] == "process" else text.split("\n")[0]


def load(view, dot, env):
    model = read_model(MODELS / (view + ".dot"), dot, env)
    require(model.get("protocol") == PROTOCOL and model.get("view") == view, view + ": wrong protocol or view name")
    # Clusters are layout only and carry no kind.
    nodes = {n["name"]: n for n in model["objects"] if not n["name"].startswith("cluster")}
    ids = {n["_gvid"]: n["name"] for n in nodes.values()}
    links = [(ids[e["tail"]], e["relation"], ids[e["head"]]) for e in model.get("edges", [])]
    for e in model.get("edges", []):
        source, target = nodes[ids[e["tail"]]], nodes[ids[e["head"]]]
        require(e.get("relation") in RELATIONS, view + ": unknown relation")
        kinds, label, head, tail = RELATIONS[e["relation"]]
        where = "%s: %s -> %s" % (view, source["name"], target["name"])
        require((source["kind"], target["kind"]) == kinds, where + ": endpoints do not fit the relation")
        require((e.get("label"), e.get("arrowhead"), e.get("arrowtail")) == (label, head, tail), where + ": wrong rendering")
        require((e.get("dir") == "both") == (e["relation"] == "effect"), where + ": wrong direction")
        require(e["relation"] != "effect" or source.get("stateful") == "true", where + ": affected object without states")
    require(len(set(links)) == len(links), view + ": a link occurs twice")
    return model, nodes, links


def check(view, model, nodes, links):
    parts = {p for n in nodes.values() for p in n.get("zooms_into", "").split(",") if p}
    require(parts <= set(nodes), view + ": an in-zoomed part is missing")
    for name, node in nodes.items():
        where = "%s: %s" % (view, name)
        require(node.get("kind") in ("object", "process") and node.get("label") not in (None, "", "\\N"), where + ": no kind or label")
        require(node["shape"] == ("box" if node["kind"] == "object" else "ellipse"), where + ": wrong shape")
        require(any(name in (a, b) for a, _, b in links), where + ": not linked")
        require(node.get("stateful") != "true" or node.get("states"), where + ": no states")
        if node.get("environmental") == "true":
            require("dashed" in node["style"], where + ": environmental objects are dashed")
        if node["kind"] == "process":
            require(node.get("zone") in ZONES and node.get("role"), where + ": no zone or role")
            require(node.get("zooms_into") or any(a == name and r == "result" or b == name and r in ("effect", "consumption")
                                                  for a, r, b in links), where + ": transforms no object")
    # Correct answers: read by evaluation only, and no way back to a checker except through a repair.
    after = defaultdict(list)
    for a, relation, b in links:
        after[a].append(b)
        if relation == "effect":
            after[b].append(a)
    for name, node in nodes.items():
        if node.get("data_role") != "evaluation_only":
            continue
        require(all(nodes[b]["zone"] == "evaluation" for b in after[name]), "%s: %s is read outside the evaluation" % (view, name))
        queue, seen = deque([name]), set()
        while queue:
            current = queue.popleft()
            if current in seen or nodes[current].get("role") == "repairing":
                continue
            seen.add(current)
            require(nodes[current].get("zone") != "runtime", "%s: %s reaches %s without a repair" % (view, name, current))
            queue.extend(after[current])


def check_refinement(models):
    """``answering_query`` has the same inputs, outputs and parts as the process that it refines."""
    _, parent, up = models["study_system"]
    model, child, _ = models["answering_query"]
    process = model["refines"]
    parts = parent[process]["zooms_into"].split(",")
    require(set(parts) == {n for n, v in child.items() if v["kind"] == "process"}, "answering_query: other parts than in study_system")
    inner = set(parts) | {process}
    produced = {b for a, r, b in up if a in inner and r == "result"}
    outputs = {o for o in produced if any(a == o and b not in inner for a, _, b in up)}
    inputs = {a for a, r, b in up if b in inner and r == "instrument"} - produced
    for kind, expected in (("input", inputs), ("output", outputs)):
        require({n for n, v in child.items() if v.get("interface") == kind} == expected, "answering_query: other %ss than in study_system" % kind)
    for name in set(child) & set(parent):
        for key in ("label", "kind", "states", "environmental"):
            require(child[name].get(key) == parent[name].get(key), "answering_query: %s differs in %s" % (name, key))
    states = {m[1]["Checkers"]["states"] for m in models.values() if "Checkers" in m[1]}
    require(len(states) == 1, "The views name different states of Checkers")


def joined(words, last="and"):
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + (" %s " % last if len(words) == 2 else ", %s " % last) + words[-1]


def sentences(nodes, links):
    """Statements about things first, then one sentence per link in the order of the source."""
    things, per_link = [], []
    for node in nodes.values():
        if node.get("zooms_into"):
            things.append("%s zooms into %s." % (name_of(node), joined([name_of(nodes[p]) for p in node["zooms_into"].split(",")])))
        if node.get("environmental") == "true":
            things.append("%s %s environmental." % (name_of(node), "are" if name_of(node).endswith("s") else "is"))
        if node.get("states"):
            things.append("%s can be %s." % (name_of(node), joined(node["states"].split(","), "or")))
    for a, relation, b in links:
        first, second = (a, b) if relation == "result" else (b, a)
        per_link.append("%s %s %s." % (name_of(nodes[first]), RELATIONS[relation][1], name_of(nodes[second])))
    return things, per_link


def opl(models):
    out = ["# OPL sentences of the Route B views", "",
           "Generated by `python -B scripts/route_b_opm.py --write`. Every link of a view has exactly one sentence. The",
           "verbs are those of the Object-Process Language: *requires* (instrument link), *consumes*, *yields* and *affects*",
           "(transforming links). Conditions of a process are attributes of the DOT source and are listed separately.", ""]
    for view, (model, nodes, links) in models.items():
        things, per_link = sentences(nodes, links)
        require(len(set(per_link)) == len(links), view + ": two links have the same sentence")
        out += ["## `%s`" % view, "", model["label"].replace("\\n", ". ") + ".", "", "**Things and states**", ""]
        out += ["- " + s for s in things] + ["", "**Links**", ""] + ["%d. %s" % (i, s) for i, s in enumerate(per_link, 1)] + [""]
        guards = [(name_of(n), n["guard"]) for n in nodes.values() if n.get("guard")]
        if guards:
            out += ["**Conditions**", ""] + ["- %s occurs if: %s." % g for g in guards] + [""]
    return "\n".join(out)


def compare_figure(path, links):
    """Every link in the TikZ source ends with '% link: Source relation Target' and uses the matching style."""
    drawn = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        style = re.match(r"\\draw\[(needed|yields|affects)\b", line)
        tag = re.search(r"% link: (\w+) (\w+) (\w+)\s*$", line)
        if "% legend" in line:
            continue
        require(bool(style) == bool(tag), "Link without a tag, or tag without a link: " + line)
        if tag:
            require(TIKZ[style.group(1)] == tag.group(2), "Style and tag differ: " + line)
            drawn.append(tag.groups())
    require(len(set(drawn)) == len(drawn), "A link is drawn twice")
    missing, extra = set(links) - set(drawn), set(drawn) - set(links)
    require(not missing and not extra, "The figure differs from study_system.dot: missing %s, extra %s" % (sorted(missing), sorted(extra)))
    return len(drawn)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write OPL.md and the SVG previews")
    parser.add_argument("--figure", type=Path, action="append", default=[], help="TikZ source of Fig. 1")
    args = parser.parse_args()
    dot, env = shutil.which("dot"), workspace_environment()
    require(dot is not None, "Graphviz 'dot' is required on PATH")
    models = {view: load(view, dot, env) for view in VIEWS}
    for view, model in models.items():
        check(view, *model)
    check_refinement(models)
    text = opl(models)
    if args.write:
        (MODELS / "OPL.md").write_text(text, encoding="utf-8", newline="\n")
        for view in VIEWS:
            subprocess.run([dot, "-Tsvg", str(MODELS / (view + ".dot")), "-o", str(MODELS / (view + ".svg"))], env=env, check=True, timeout=30)
    require((MODELS / "OPL.md").read_text(encoding="utf-8") == text, "OPL.md is not up to date; run with --write")
    for figure in args.figure:
        print("%s: %d links, the same as in study_system.dot" % (figure, compare_figure(figure, models["study_system"][2])))
    print("PASS: %d views, %d things, %d links with one OPL sentence each" % (
        len(models), sum(len(m[1]) for m in models.values()), sum(len(m[2]) for m in models.values())))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        sys.exit("Route B views failed: %s" % error)
