#!/usr/bin/env python3
"""Run the checkers at several input widths and measure the headroom of the order. Run in WSL angr-env.

Protocol of Study 11: benchmarks/selective_analysis/route_b/width_protocol.md. ``develop`` runs on the development
functions (project functions of Studies 4 and 5 rebuilt by ``build_width_panel.py``) and fixes the reference orders and
the repair. ``freeze`` hashes the panels, the programs and the tool and counts the groups with a table function; it
needs a passed overlap check. ``run`` checks the freeze, needs the record of the registration, and runs once. The
references are parsed only after every trial is collected. SYMBAI_UNICORN_PATH names the folder with Unicorn if it is
not installed in the environment.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.run_early_stop import check_witnesses, new_dir, read
from scripts.run_emulation import emulator, share_bound
from scripts.run_external_baseline import audit_witnesses, bootstrap
from scripts.run_route_b_v5_panel import BOOTSTRAP, DELTA_T, DELTA_V, SEED, audit, write
from src.selective_analysis import v4_selector as sel
from src.selective_analysis.contracts import Query, file_hash
from src.selective_analysis.emulated_enumeration import EmulatedWorker
from src.selective_analysis.external_tools import BinsecTool

ORDERS = {"FU": sel.F_ORDER, "CU": sel.C_ORDER, "FX": sel.F_ORDER, "CX": sel.C_ORDER}
PAIRS = {"OU": ("FU", "CU"), "OX": ("FX", "CX")}
BEST = {order: best for best, pair in PAIRS.items() for order in pair}
LEFT = ("FU-OU", "FX-OX")  # headroom of the symbolic-first order before and after the repair, per trial (rule H)
# ---- fixed by the protocol
WIDTHS = ("8", "12", "14", "16")
ALL_ARMS = ("FU", "CU", "FX", "CX", "BINSEC")
STUDY_ARMS = {w: ("FU", "CU", "BINSEC") if w == "8" else ALL_ARMS for w in WIDTHS}
REFERENCES = {"8": {"OU": "CU"}, "12": {"OU": "CU", "OX": "FX"}, "14": {"OU": "FU", "OX": "FX"}, "16": {"OU": "FU", "OX": "FX"}}
MIN_GROUPS, MIN_QUERIES, MIN_TABLE_GROUPS = 30, 120, 3
GAIN = 0.5  # seconds of a group in all its trials together
BUDGETS = (0.5, 1.0, 1.5, 2.0, 2.5)
PINNED_CODE = ("scripts/run_width_study.py", "scripts/assemble_width_panels.py", "scripts/build_width_panel.py",
               "scripts/prepare_width_candidates.py", "scripts/check_width_overlap.py", "scripts/prepare_external_binsec.py",
               "scripts/run_emulation.py", "scripts/run_early_stop.py", "scripts/run_external_baseline.py",
               "scripts/run_route_b_v5_panel.py", "scripts/run_table_reads.py",
               "src/selective_analysis/address_cases.py", "src/selective_analysis/emulated_enumeration.py",
               "src/selective_analysis/table_reads.py", "src/selective_analysis/early_stop.py",
               "src/selective_analysis/external_tools.py", "src/selective_analysis/structural_features.py",
               "src/selective_analysis/v4_runner.py", "src/selective_analysis/v4_selector.py",
               "src/selective_analysis/finite_backends.py", "src/selective_analysis/path_certificate.py",
               "src/selective_analysis/local_bounds.py", "src/selective_analysis/operations.py",
               "src/selective_analysis/contracts.py", "benchmarks/selective_analysis/route_b/width_protocol.md")


def arms_of(arms, width):
    """``arms`` is one list for every width or a list per width."""
    return arms[width] if isinstance(arms, dict) else arms


def worker_for(arm):
    if arm in ("FX", "CX"):
        from src.selective_analysis.address_cases import AddressCaseWorker
        return AddressCaseWorker()
    return EmulatedWorker()


def run_trials(records, memory, manifests, tool, arms, budget, save, repetitions=2):
    """One session. Combinations of width and arm rotate over groups; the second repetition is reversed."""
    combinations = [(width, arm) for arm in ALL_ARMS for width in records if arm in arms_of(arms, width)]
    groups = sorted({r["binary_group"] for rows in records.values() for r in rows})
    rows, replaced, starts = [], 0, []
    for repetition in range(repetitions):
        for g_index, group in enumerate(groups):
            shift = (g_index + repetition) % len(combinations)
            for width, arm in combinations[shift:] + combinations[:shift]:
                members = [r for r in records[width] if r["binary_group"] == group]
                if not members:
                    continue
                if repetition % 2:
                    members.reverse()
                started = time.monotonic()
                worker = worker_for(arm) if arm in ORDERS else None
                if worker:
                    starts.append({"arm": arm, "width": width, "group": group, "repetition": repetition,
                                   "seconds": time.monotonic() - started})
                try:
                    for record in members:
                        case = record["case_id"]
                        binary = memory / width / record["query"]["binary"]
                        row = {"width": width, "case": case, "group": group, "arm": arm, "repetition": repetition}
                        if worker:
                            result = worker.run("{}|{}|{}|{}".format(repetition, width, arm, case),
                                                dict(record["query"], binary=str(binary)), ORDERS[arm], budget)
                            final = result["final"]
                            row.update(reason=final.get("route"), backend=final.get("backend"),
                                       witness=final.get("witness"), inputs_run=final.get("inputs_run"),
                                       table_reads=final.get("table_reads"),
                                       unresolved_reasons=final.get("unresolved_reasons"))
                        else:
                            result = tool.run(memory / width / manifests[width]["cases"][case]["file"], budget, binary)
                            row.update({k: result[k] for k in ("reason", "witness", "warnings")})
                        row.update({k: result[k] for k in ("status", "admitted", "charged_seconds", "attempts")})
                        rows.append(row)
                finally:
                    if worker:
                        replaced += len(worker.replacements)
                        worker.stop()
            save(rows)
            print("repetition {}, group {} of {}".format(repetition, g_index + 1, len(groups)), flush=True)
    return rows, replaced, starts


# ---------------- report

def trial_table(rows, arms, budget):
    table = {}
    for r in rows:
        table.setdefault((r["width"], r["case"], r["repetition"]), {})[r["arm"]] = r
    trials = {}
    for (width, case, repetition), entry in sorted(table.items()):
        mine = arms_of(arms, width)
        if set(entry) != set(mine):
            raise ValueError("Incomplete trial: %s %s %d" % (width, case, repetition))
        cost = {a: entry[a]["charged_for_m2"] for a in mine}
        verified = {a: 1.0 if entry[a]["correct"] else 0.0 for a in mine}
        for best, pair in PAIRS.items():
            if set(pair) <= set(mine):
                ok = [cost[a] for a in pair if entry[a]["correct"]]
                cost[best], verified[best] = (min(ok), 1.0) if ok else (budget, 0.0)
        trials.setdefault(width, {})[case, repetition] = {"group": entry[mine[0]]["group"], "cost": cost, "verified": verified}
    return trials


def better_order(total, pair):
    """More verified trials, then less charged time."""
    return min(pair, key=lambda a: (-total[a]["verified"], total[a]["charged_seconds"]))


def contrasts(columns):
    """Every pair once: D_t(a,b) is the time that b saves over a, D_v(b,a) the share that b verifies more."""
    pairs = [(a, b) for i, a in enumerate(columns) for b in columns[i + 1:]]
    return [("t", a, b) for a, b in pairs] + [("v", b, a) for a, b in pairs]


def headroom_rule(stats, reference, best):
    t, v = stats["D_t(%s,%s)" % (reference, best)], stats["D_v(%s,%s)" % (best, reference)]
    if t["lower90"] > DELTA_T or v["lower90"] > DELTA_V:
        return "relevant"
    if -DELTA_T < t["lower90"] and t["upper90"] < DELTA_T and -DELTA_V < v["lower90"] and v["upper90"] < DELTA_V:
        return "within the margins"
    return "not decided"


def summarize(rows, arms, budget, unconfirmed=(), references=None):
    """``references`` maps a width to the fixed reference order per pair; without it the better order is taken."""
    out = {}
    for width, table in trial_table(rows, arms, budget).items():
        subset, here = [table[k] for k in sorted(table)], arms_of(arms, width)
        columns = list(here) + [best for best, pair in PAIRS.items() if set(pair) <= set(here)]
        total = {a: {"verified": sum(t["verified"][a] for t in subset),
                     "charged_seconds": sum(t["cost"][a] for t in subset)} for a in columns}
        wanted = contrasts(columns)
        if set(BEST) <= set(here):
            wanted.append(("t",) + LEFT)
            subset = [dict(t, cost=dict(t["cost"], **{LEFT[0]: t["cost"]["FU"] - t["cost"]["OU"], LEFT[1]: t["cost"]["FX"] - t["cost"]["OX"]})) for t in subset]
        stats = bootstrap(subset, wanted)
        mine = [r for r in rows if r["width"] == width]
        groups = {t["group"] for t in subset}
        entry = {"trials_per_arm": len(subset), "groups": len(groups), "totals": total, "contrasts": stats, "headroom": {},
                 "wrong_decisions": [{k: r[k] for k in ("case", "arm", "repetition", "status")} for r in mine if r["correct"] is False],
                 "unconfirmed_witnesses": [b for b in unconfirmed if b["width"] == width],
                 "unknown_reasons": {a: dict(Counter(str(r["reason"]) for r in mine if r["arm"] == a and not r["decisive"])) for a in here}}
        for best, pair in PAIRS.items():
            if not set(pair) <= set(here):
                continue
            better = better_order(total, pair)
            reference = references[width][best] if references else better
            saving, more = Counter(), Counter()
            for (case, _), t in table.items():
                saving[case] += t["cost"][reference] - t["cost"][best]
                more[t["group"]] += t["verified"][best] - t["verified"][reference]
            found = sum(n > 0 for n in more.values())
            entry["headroom"][best] = {
                "reference_order": reference, "better_order_in_this_set": better, "rule": headroom_rule(stats, reference, best),
                "groups_with_a_further_verified_trial": found, "upper95_of_share": share_bound(found, len(groups)),
                "share_of_time": 1 - total[best]["charged_seconds"] / total[reference]["charged_seconds"],
                "saving_by_case": {c: s for c, s in saving.most_common() if s > 0}}
        out[width] = entry
    return {"schema": "symbai.width_summary.v1", "budget_seconds": budget, "widths": out,
            "bootstrap": {"resamples": BOOTSTRAP, "seed": SEED, "unit": "binary group", "interval": "percentile 90%"}}


def score(rows, panels, arms, budget, references=None):
    """Parses the references. Call it only when all trials are collected."""
    unconfirmed = []
    for width, panel in panels.items():
        truth = read(panel / "offline-references.json")["references"]
        capacities = {r["case_id"]: r["query"]["capacity"] for r in read(panel / "panel.json")["records"]}
        subset = [r for r in rows if r["width"] == width]
        audit(subset, truth, budget)
        for bad in check_witnesses(subset, truth, capacities, budget) + audit_witnesses(subset, truth, capacities, budget):
            unconfirmed.append(dict(bad, width=width))
    return summarize(rows, arms, budget, unconfirmed, references)


def difference(stats, kind, a, b):
    """D_t(a,b) or D_v(a,b) with its interval, in either direction."""
    key = "D_%s(%s,%s)"
    if key % (kind, a, b) in stats:
        return {k: stats[key % (kind, a, b)][k] for k in ("estimate", "lower90", "upper90")}
    other = stats[key % (kind, b, a)]
    return {"estimate": -other["estimate"], "lower90": -other["upper90"], "upper90": -other["lower90"]}


def is_better(stats, a, b, bad):
    """Rule B(a, b): a has no wrong decision, saves time, and does not verify fewer trials beyond the margin."""
    return a not in bad and difference(stats, "t", b, a)["lower90"] > 0 and difference(stats, "v", a, b)["lower90"] > -DELTA_V


def headroom_over(stats, reference, best, bad):
    rule = headroom_rule(stats, reference, best)
    return "not decided" if rule == "within the margins" and reference in bad else rule


def function_of(case):
    return case.rsplit("-cap", 1)[0]


def wide_functions(panels):
    return {function_of(r["case_id"]) for r in read(panels["14"] / "panel.json")["records"]}


def same_functions(rows, panels, budget):
    """FU against CU at 2^8 on the functions of the wide panels."""
    wide = wide_functions(panels)
    table = trial_table([r for r in rows if r["width"] == "8"], STUDY_ARMS, budget)["8"]
    return bootstrap([t for (case, _), t in sorted(table.items()) if function_of(case) in wide], [("t", "FU", "CU"), ("v", "CU", "FU")])


def with_starts(rows, starts, budget):
    """Every order against BINSEC with one start of the worker per group and repetition charged to the order."""
    seconds = {(x["width"], x["arm"], x["group"], x["repetition"]): x["seconds"] for x in starts}
    out = {}
    for width, table in trial_table(rows, STUDY_ARMS, budget).items():
        size = Counter((t["group"], repetition) for (_, repetition), t in table.items())
        orders = [a for a in STUDY_ARMS[width] if a in ORDERS]
        trials = [dict(t, cost=dict(t["cost"], **{a: t["cost"][a] + seconds[width, a, t["group"], repetition] / size[t["group"], repetition]
                                                 for a in orders})) for (_, repetition), t in sorted(table.items())]
        out[width] = bootstrap(trials, [("t", a, "BINSEC") for a in orders] + [("v", "BINSEC", a) for a in orders])
    return out


class Results:
    """The rules of the protocol on the intervals of one session. ``stats``, ``wrong`` and ``unconfirmed`` are per width."""

    def __init__(self, stats, wrong, unconfirmed, same, starts, table_groups):
        self.stats, self.wrong, self.unconfirmed = stats, wrong, unconfirmed
        self.same, self.starts, self.table_groups = same, starts, table_groups

    def E(self, w, order):
        return headroom_over(self.stats[w], order, BEST[order], self.wrong[w]) == "within the margins"

    def M(self, w, order):
        return headroom_over(self.stats[w], order, BEST[order], self.wrong[w]) == "relevant"

    def B(self, w, a, b, same=False):
        return is_better(self.same if same else self.stats[w], a, b, self.wrong[w])

    def H(self, w):
        return not {"FU", "FX"} & self.wrong[w] and self.stats[w]["D_t(%s,%s)" % LEFT]["lower90"] > 0

    def repair_gains_more(self, w):
        """Rule C+."""
        return ("FX" not in self.wrong[w] and difference(self.stats[w], "t", "OU", "FX")["lower90"] > 0
                and difference(self.stats[w], "v", "FX", "OU")["lower90"] > -DELTA_V)

    def choice_gains_more(self, w):
        """Rule C-."""
        return difference(self.stats[w], "t", "OU", "FX")["upper90"] < 0

    def T(self, w, a, b, starts=False):
        return is_better((self.starts if starts else self.stats)[w], a, b, self.wrong[w] | self.unconfirmed[w])

    def tool_wins(self, w):
        """BINSEC is better than every order of the width. The starts are left out, which favors the orders."""
        return all(self.T(w, "BINSEC", a) for a in STUDY_ARMS[w] if a in ORDERS)

    def order_wins(self, w):
        """A reference order is better than BINSEC, without and with the starts."""
        return any(self.T(w, a, "BINSEC") and self.T(w, a, "BINSEC", True) for a in REFERENCES[w].values())


# One entry per row of the table "What each result allows us to say": question, widths, [(result, condition)]. The rows
# of a question are conditions of their own, so that ``answers`` can check that exactly one of them holds.
TABLE = (
    ("Q1", ("8",), (
        ("Q1 holds", lambda r, w: r.B(w, "CU", "FU") and r.E(w, "CU")),
        ("Q1 does not hold", lambda r, w: not (r.B(w, "CU", "FU") and r.E(w, "CU"))))),
    ("Q2a", ("14",), (
        ("B(FU, CU) at 2^14, and B(CU, FU) at 2^8 on the same functions", lambda r, w: r.B(w, "FU", "CU") and r.B("8", "CU", "FU", True)),
        ("B(FU, CU) at 2^14 only", lambda r, w: r.B(w, "FU", "CU") and not r.B("8", "CU", "FU", True)),
        ("B(CU, FU) at 2^14, or neither", lambda r, w: not r.B(w, "FU", "CU")))),
    ("Q2b", ("12", "14", "16"), (
        ("M over CU and FU", lambda r, w: r.M(w, "CU") and r.M(w, "FU")),
        ("E over CU or over FU", lambda r, w: r.E(w, "CU") or r.E(w, "FU")),
        ("any other result", lambda r, w: not (r.M(w, "CU") and r.M(w, "FU")) and not r.E(w, "CU") and not r.E(w, "FU")))),
    ("Q3", ("14",), (
        ("B(FX, FU) at 2^14", lambda r, w: r.table_groups >= MIN_TABLE_GROUPS and r.B(w, "FX", "FU")),
        ("B(FX, FU) does not hold, with three or more such groups", lambda r, w: r.table_groups >= MIN_TABLE_GROUPS and not r.B(w, "FX", "FU")),
        ("Fewer than three groups with a table function", lambda r, w: r.table_groups < MIN_TABLE_GROUPS))),
    ("Q4", WIDTHS, (
        ("T for BINSEC against every order", lambda r, w: r.tool_wins(w)),
        ("T for a reference order, in both versions", lambda r, w: r.order_wins(w)),
        ("any other result", lambda r, w: not r.tool_wins(w) and not r.order_wins(w)))),
    ("Effect of the repair on the headroom", ("12", "14", "16"), (
        ("H holds", lambda r, w: r.H(w)),
        ("H does not hold", lambda r, w: not r.H(w)))),
    ("Headroom after the repair", ("12", "14", "16"), (
        ("M over FX and CX", lambda r, w: r.M(w, "FX") and r.M(w, "CX")),
        ("E over FX or over CX", lambda r, w: r.E(w, "FX") or r.E(w, "CX")),
        ("any other result", lambda r, w: not (r.M(w, "FX") and r.M(w, "CX")) and not r.E(w, "FX") and not r.E(w, "CX")))),
    ("Repair against choice", ("12", "14", "16"), (
        ("C+", lambda r, w: r.repair_gains_more(w)),
        ("C-", lambda r, w: r.choice_gains_more(w)),
        ("neither", lambda r, w: not r.repair_gains_more(w) and not r.choice_gains_more(w)))),
)
# Further statements that hold in addition to the rows above.
IN_ADDITION = (
    ("M over FU and CU before the repair, H holds, and E over FX after it", ("12", "14", "16"),
     lambda r, w: r.M(w, "FU") and r.M(w, "CU") and r.H(w) and r.E(w, "FX")),
    ("E over CU or over FU at 2^12 and at 2^14, before the repair", ("14",),
     lambda r, w: all(r.E(x, "CU") or r.E(x, "FU") for x in ("12", "14"))),
)


def answers(results):
    """The row of the table that holds for each question and width. Exactly one must hold."""
    out = {}
    for question, widths, rows in TABLE:
        for w in widths:
            found = [name for name, condition in rows if condition(results, w)]
            if len(found) != 1:
                raise ValueError("%s at 2^%s: %d rows hold: %s" % (question, w, len(found), found))
            out.setdefault(question, {})["2^" + w] = found[0]
    out["In addition"] = {name: ["2^" + w for w in widths if condition(results, w)] for name, widths, condition in IN_ADDITION}
    return out


def verdicts(summary, table_groups, same, starts):
    """The answers by the rules of the protocol, and the rules they come from. ``table_groups``: groups with a table function at 2^14."""
    widths = summary["widths"]
    r = Results({w: s["contrasts"] for w, s in widths.items()}, {w: {x["arm"] for x in s["wrong_decisions"]} for w, s in widths.items()},
                {w: {x["arm"] for x in s["unconfirmed_witnesses"]} for w, s in widths.items()}, same, starts, table_groups)
    orders = {w: [a for a in STUDY_ARMS[w] if a in ORDERS] for w in WIDTHS}
    return {
        "wrong_decisions": {"2^" + w: dict(Counter(x["arm"] for x in s["wrong_decisions"])) for w, s in widths.items()},
        "answers": answers(r),
        "wide_panel_large_enough": widths["14"]["groups"] >= MIN_GROUPS and widths["14"]["trials_per_arm"] >= 2 * MIN_QUERIES,
        "groups_with_a_table_function": table_groups,
        "headroom": {"2^" + w: {a: "relevant" if r.M(w, a) else "within the margins" if r.E(w, a) else "not decided" for a in orders[w]} for w in WIDTHS},
        "better_order": {"2^" + w: {"%s, %s" % pair: next((a for a, b in (pair, pair[::-1]) if r.B(w, a, b)), "not decided")
                                    for pair in PAIRS.values() if set(pair) <= set(orders[w])} for w in WIDTHS},
        "against_BINSEC": {"2^" + w: {a: {name: a if r.T(w, a, "BINSEC", s) else "BINSEC" if r.T(w, "BINSEC", a, s) else "not decided"
                                          for name, s in (("without starts", False), ("with starts", True))} for a in orders[w]} for w in WIDTHS},
        "contrasts_with_starts": starts, "contrasts_at_2^8_on_the_same_functions": same}


def secondary(rows, panels, starts, budget):
    """Values without a rule: start of the worker, wide functions at 2^8, functions with both queries, smaller budgets, kinds."""
    out, wide = {}, wide_functions(panels)
    for width, table in trial_table(rows, STUDY_ARMS, budget).items():
        arms, truth = STUDY_ARMS[width], read(panels[width] / "offline-references.json")["references"]
        queries = Counter(function_of(c) for c, _ in table if _ == 0)
        entry = {"start_seconds": {}, "headroom_by_answer": {}, "smaller_budgets": {}}
        total = {a: sum(t["cost"][a] for t in table.values()) for a in list(arms) + [best for best, pair in PAIRS.items() if set(pair) <= set(arms)]}
        entry["headroom_as_share_of_time"] = {"%s over %s" % (BEST[a], a): 1 - total[BEST[a]] / total[a] for a in arms if a in ORDERS}
        if set(BEST) <= set(arms):
            gain = Counter()
            for t in table.values():
                gain[t["group"]] += t["cost"]["FU"] - t["cost"]["FX"]
            most = gain.most_common(1)[0][0]
            rest = bootstrap([t for _, t in sorted(table.items()) if t["group"] != most], [("t", "FU", "FX"), ("v", "FX", "FU")])
            entry["repair"] = {"groups_that_gain_more_than_%s_s" % GAIN: sorted(g for g, s in gain.items() if s > GAIN), "seconds_by_group": dict(gain.most_common(6)),
                               "seconds": sum(gain.values()), "group_that_gains_most": most, "without_this_group": rest}
        for a in arms:
            if a in ORDERS:
                mine = [x["seconds"] for x in starts if x["arm"] == a and x["width"] == width]
                entry["start_seconds"][a] = {"starts": len(mine), "mean": sum(mine) / len(mine), "charged_seconds_with_starts": total[a] + sum(mine)}
        subsets = {"functions with both queries": lambda c: queries[function_of(c)] == 2}
        if width == "8":
            subsets["functions of the wide panel"] = lambda c: function_of(c) in wide
        for name, keep in subsets.items():
            subset = [t for (c, _), t in sorted(table.items()) if keep(c)]
            stats = bootstrap(subset, contrasts(list(subset[0]["cost"]))) if subset else {}
            entry[name] = {"trials": len(subset), "groups": len({t["group"] for t in subset}), "headroom": {
                "%s over %s" % (best, r): {"t": difference(stats, "t", r, best), "v": difference(stats, "v", best, r)}
                for best, pair in PAIRS.items() if set(pair) <= set(arms) for r in pair} if subset else {}}
        for best, r in REFERENCES[width].items():
            split = Counter()
            for (case, _), t in table.items():
                split[truth[case]["outcome"]] += t["cost"][r] - t["cost"][best]
            entry["headroom_by_answer"]["%s over %s" % (best, r)] = dict(split)
        for small in BUDGETS:
            verified = {a: sum(t["verified"][a] and t["cost"][a] <= small for t in table.values()) for a in arms}
            cost = {a: sum(t["cost"][a] if t["verified"][a] and t["cost"][a] <= small else small for t in table.values()) for a in arms}
            entry["smaller_budgets"][str(small)] = {a: {"verified": verified[a], "charged_seconds": cost[a]} for a in arms}
        out[width] = entry
    return out


# ---------------- freeze

def table_function_groups(panel):
    """Groups of the panel with a function that loads from memory at an address in a register other than the stack pointer."""
    from src.selective_analysis.structural_features import extract_features

    groups = set()
    for record in read(panel / "panel.json")["records"]:
        query = Query.from_dict(record["query"], panel)
        if extract_features(query, (panel / record["query"]["binary"]).read_bytes())["other_load_count"]:
            groups.add(record["binary_group"])
    return sorted(groups)


def freeze_record(panels, scripts, tool, overlap):
    checked = read(overlap)
    if not checked["passed"] or checked["panels"] != {w: file_hash(panels[w] / "panel.json") for w in WIDTHS}:
        raise ValueError("The overlap check failed or belongs to other panels")
    functions = {w: {r["case_id"].rsplit("-cap", 1)[0] for r in read(panels[w] / "panel.json")["records"]} for w in WIDTHS}
    if not (functions["12"] == functions["14"] <= functions["8"] and functions["16"] <= functions["14"]):
        raise ValueError("The panels do not hold the same functions")
    record = {"schema": "symbai.width_freeze.v1", "panels": {}, "arms": {w: list(a) for w, a in STUDY_ARMS.items()},
              "references": REFERENCES, "budget_seconds": sel.BUDGET_SECONDS, "overlap_sha256": file_hash(overlap),
              "table_function_groups": table_function_groups(panels["14"]), "emulator": emulator(),
              "code": {name: file_hash(ROOT / name) for name in PINNED_CODE},
              "binsec": {"version": tool.version(), "settings": tool.settings(), "files": {p.name: file_hash(p) for p in tool.files()}}}
    for w in WIDTHS:
        if read(scripts[w] / "manifest.json")["panel_sha256"] != file_hash(panels[w] / "panel.json"):
            raise ValueError("Inputs do not belong together: " + w)
        record["panels"][w] = {"panel": panels[w].name, "scripts": scripts[w].name,
                               "panel_files": {p.name: file_hash(p) for p in sorted(panels[w].iterdir()) if p.is_file()},
                               "script_files": {p.name: file_hash(p) for p in sorted(scripts[w].iterdir()) if p.is_file()}}
    return record


def registered(path, freeze_path):
    """The author's record of the registration: link, time stamp and the hashes that were registered."""
    entry = read(path)
    if (not str(entry.get("url", "")).startswith("https://") or not entry.get("time_stamp")
            or entry.get("protocol_sha256") != file_hash(ROOT / PINNED_CODE[-1]) or entry.get("freeze_sha256") != file_hash(freeze_path)):
        raise ValueError("The registration is incomplete or covers other files")
    return entry


def print_summary(summary):
    for width, s in summary["widths"].items():
        print("== 2^%s: %d trials, %d groups; wrong %d, unconfirmed %d" % (
            width, s["trials_per_arm"], s["groups"], len(s["wrong_decisions"]), len(s["unconfirmed_witnesses"])))
        print("   " + "; ".join("%s %d / %.1f s" % (a, t["verified"], t["charged_seconds"]) for a, t in s["totals"].items()))
        for best, h in s["headroom"].items():
            t, v = (s["contrasts"][k % ((h["reference_order"], best) if k[2] == "t" else (best, h["reference_order"]))]
                    for k in ("D_t(%s,%s)", "D_v(%s,%s)"))
            print("   headroom over %s: %.4f [%.4f, %.4f] s; %.4f [%.4f, %.4f] verified; %s; %.0f %% of the time" % (
                h["reference_order"], t["estimate"], t["lower90"], t["upper90"], v["estimate"], v["lower90"], v["upper90"],
                h["rule"], 100 * h["share_of_time"]))


def collect(panels, scripts, tool, arms, repetitions, output, memory_dir):
    """Copies the inputs into memory, runs every trial and returns the rows. No reference is read."""
    records = {w: read(p / "panel.json")["records"] for w, p in panels.items()}
    manifests = {w: read(p / "manifest.json") for w, p in scripts.items()}
    memory = Path(tempfile.mkdtemp(prefix="width-", dir=str(memory_dir)))
    try:
        for w, members in records.items():
            (memory / w).mkdir()
            for r in members:
                shutil.copy(str(panels[w] / r["query"]["binary"]), str(memory / w))
                if tool:
                    shutil.copy(str(scripts[w] / manifests[w]["cases"][r["case_id"]]["file"]), str(memory / w))
        return run_trials(records, memory, manifests, tool, arms, sel.BUDGET_SECONDS, lambda r: write(output / "records.json", r), repetitions)
    finally:
        shutil.rmtree(str(memory))


def develop(args, panels, scripts, tool):
    if ("BINSEC" in args.arms) != (tool is not None and set(scripts) == set(panels)):
        raise ValueError("BINSEC needs its folder and one script folder per width")
    for w in scripts:
        if read(scripts[w] / "manifest.json")["panel_sha256"] != file_hash(panels[w] / "panel.json"):
            raise ValueError("Inputs do not belong together: " + w)
    output = new_dir("width-development")
    write(output / "plan.json", {"schema": "symbai.width_development.v1", "arms": args.arms, "budget_seconds": sel.BUDGET_SECONDS,
                                 "panels": {w: {"folder": p.name, "panel_sha256": file_hash(p / "panel.json")} for w, p in panels.items()},
                                 "code": {n: file_hash(ROOT / n) for n in ("scripts/run_width_study.py", "scripts/build_width_panel.py")}})
    started = time.monotonic()
    rows, replaced, starts = collect(panels, scripts, tool, args.arms, args.repetitions, output, args.memory_dir)
    summary = score(rows, panels, args.arms, sel.BUDGET_SECONDS)
    write(output / "records.json", rows)
    summary.update(worker_replacements=replaced, session_seconds=time.monotonic() - started, worker_start_seconds={
        a: sum(x["seconds"] for x in starts if x["arm"] == a) for a in args.arms if a in ORDERS})
    write(output / "summary.json", summary)
    print_summary(summary)
    print(output)
    return 0


def run(args, panels, scripts, tool):
    """The formal run, or with --rehearsal the same steps on the development panels without a registration."""
    freeze_path = args.freeze / "freeze.json"
    frozen = read(freeze_path)

    def verify():
        if json.loads(json.dumps(freeze_record(panels, scripts, tool, args.overlap))) != frozen:
            raise ValueError("Something changed since the freeze")

    verify()
    registration = None if args.rehearsal else registered(args.registration, freeze_path)
    output = new_dir("width-rehearsal" if args.rehearsal else "width-run")
    write(output / "plan.json", {"schema": "symbai.width_plan.v1", "freeze": args.freeze.name, "freeze_sha256": file_hash(freeze_path),
                                 "registration": registration, "rehearsal": args.rehearsal, "arms": frozen["arms"], "references": REFERENCES,
                                 "panels": {w: panels[w].name for w in WIDTHS}, "budget_seconds": sel.BUDGET_SECONDS})
    started = time.monotonic()
    rows, replaced, starts = collect(panels, scripts, tool, STUDY_ARMS, 2, output, args.memory_dir)
    seconds = time.monotonic() - started
    write(output / "starts.json", starts)
    # ---------------- offline audit: the references are parsed only here
    verify()
    summary = score(rows, panels, STUDY_ARMS, sel.BUDGET_SECONDS, REFERENCES)
    write(output / "records.json", rows)
    summary.update(worker_replacements=replaced, session_seconds=seconds,
                   verdicts=verdicts(summary, len(frozen["table_function_groups"]), same_functions(rows, panels, sel.BUDGET_SECONDS),
                                     with_starts(rows, starts, sel.BUDGET_SECONDS)),
                   secondary=secondary(rows, panels, starts, sel.BUDGET_SECONDS))
    write(output / "summary.json", summary)
    print_summary(summary)
    print(json.dumps({k: summary["verdicts"][k] for k in ("wrong_decisions", "answers", "headroom", "better_order", "against_BINSEC")}, indent=1))
    print(output)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("develop", "freeze", "run"))
    parser.add_argument("--panel", nargs=2, action="append", required=True, metavar=("WIDTH", "FOLDER"))
    parser.add_argument("--scripts", nargs=2, action="append", default=[], metavar=("WIDTH", "FOLDER"))
    parser.add_argument("--arms", nargs="+", default=["FU", "CU"], choices=ALL_ARMS, help="develop only")
    parser.add_argument("--binsec", type=Path)
    parser.add_argument("--repetitions", type=int, default=2, help="develop only")
    parser.add_argument("--overlap", type=Path, help="report of check_width_overlap.py")
    parser.add_argument("--freeze", type=Path)
    parser.add_argument("--registration", type=Path, help="JSON with url, time_stamp, protocol_sha256 and freeze_sha256")
    parser.add_argument("--rehearsal", action="store_true")
    parser.add_argument("--memory-dir", type=Path, default=Path("/dev/shm"))
    args = parser.parse_args()
    panels = {w: Path(p).resolve() for w, p in args.panel}
    scripts = {w: Path(p).resolve() for w, p in args.scripts}
    tool = BinsecTool(args.binsec.resolve()) if args.binsec else None
    if args.command == "develop":
        return develop(args, panels, scripts, tool)
    if set(panels) != set(WIDTHS) or set(scripts) != set(WIDTHS) or tool is None or args.overlap is None:
        raise ValueError("The study needs four panels, four script folders, BINSEC and the overlap report")
    if args.command == "run":
        return run(args, panels, scripts, tool)
    output = new_dir("width-freeze")
    record = freeze_record(panels, scripts, tool, args.overlap)
    write(output / "freeze.json", record)
    print("groups with a table function at 2^14: %d %s" % (len(record["table_function_groups"]), record["table_function_groups"]))
    print(file_hash(output / "freeze.json"), output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
