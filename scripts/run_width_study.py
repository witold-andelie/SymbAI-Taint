#!/usr/bin/env python3
"""Run the checkers at several input widths and measure the headroom of the order. Run in WSL angr-env.

Written for Study 11. ``develop`` runs on the development functions (project functions of Studies 4 and 5 rebuilt by
``build_width_panel.py``) and fixes the reference order and the repair. The references are parsed only after every
trial is collected. SYMBAI_UNICORN_PATH names the folder with Unicorn if it is not installed in the environment.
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
from scripts.run_emulation import share_bound
from scripts.run_external_baseline import audit_witnesses, bootstrap
from scripts.run_route_b_v5_panel import BOOTSTRAP, DELTA_T, DELTA_V, SEED, audit, write
from src.selective_analysis import v4_selector as sel
from src.selective_analysis.contracts import file_hash
from src.selective_analysis.emulated_enumeration import EmulatedWorker
from src.selective_analysis.external_tools import BinsecTool

ORDERS = {"FU": sel.F_ORDER, "CU": sel.C_ORDER, "FX": sel.F_ORDER, "CX": sel.C_ORDER}
PAIRS = {"OU": ("FU", "CU"), "OX": ("FX", "CX")}


def worker_for(arm):
    if arm in ("FX", "CX"):
        from src.selective_analysis.address_cases import AddressCaseWorker
        return AddressCaseWorker()
    return EmulatedWorker()


def run_trials(records, memory, manifests, tool, arms, budget, save, repetitions=2):
    """One session. Combinations of width and arm rotate over groups; the second repetition is reversed."""
    combinations = [(width, arm) for arm in arms for width in records]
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
                    starts.append({"arm": arm, "width": width, "seconds": time.monotonic() - started})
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
        if set(entry) != set(arms):
            raise ValueError("Incomplete trial: %s %s %d" % (width, case, repetition))
        cost = {a: entry[a]["charged_for_m2"] for a in arms}
        verified = {a: 1.0 if entry[a]["correct"] else 0.0 for a in arms}
        for best, pair in PAIRS.items():
            if set(pair) <= set(arms):
                ok = [cost[a] for a in pair if entry[a]["correct"]]
                cost[best], verified[best] = (min(ok), 1.0) if ok else (budget, 0.0)
        trials.setdefault(width, {})[case, repetition] = {"group": entry[arms[0]]["group"], "cost": cost, "verified": verified}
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
        subset = [table[k] for k in sorted(table)]
        columns = list(arms) + [best for best, pair in PAIRS.items() if set(pair) <= set(arms)]
        total = {a: {"verified": sum(t["verified"][a] for t in subset),
                     "charged_seconds": sum(t["cost"][a] for t in subset)} for a in columns}
        stats = bootstrap(subset, contrasts(columns))
        mine = [r for r in rows if r["width"] == width]
        groups = {t["group"] for t in subset}
        entry = {"trials_per_arm": len(subset), "groups": len(groups), "totals": total, "contrasts": stats, "headroom": {},
                 "wrong_decisions": [{k: r[k] for k in ("case", "arm", "repetition", "status")} for r in mine if r["correct"] is False],
                 "unconfirmed_witnesses": [b for b in unconfirmed if b["width"] == width],
                 "unknown_reasons": {a: dict(Counter(str(r["reason"]) for r in mine if r["arm"] == a and not r["decisive"])) for a in arms}}
        for best, pair in PAIRS.items():
            if not set(pair) <= set(arms):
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("develop",))
    parser.add_argument("--panel", nargs=2, action="append", required=True, metavar=("WIDTH", "FOLDER"))
    parser.add_argument("--scripts", nargs=2, action="append", default=[], metavar=("WIDTH", "FOLDER"))
    parser.add_argument("--arms", nargs="+", default=["FU", "CU"], choices=list(ORDERS) + ["BINSEC"])
    parser.add_argument("--binsec", type=Path)
    parser.add_argument("--repetitions", type=int, default=2)
    parser.add_argument("--memory-dir", type=Path, default=Path("/dev/shm"))
    args = parser.parse_args()
    panels = {w: Path(p).resolve() for w, p in args.panel}
    scripts = {w: Path(p).resolve() for w, p in args.scripts}
    records = {w: read(p / "panel.json")["records"] for w, p in panels.items()}
    tool = BinsecTool(args.binsec.resolve()) if args.binsec else None
    if ("BINSEC" in args.arms) != (tool is not None and set(scripts) == set(panels)):
        raise ValueError("BINSEC needs its folder and one script folder per width")
    manifests = {w: read(p / "manifest.json") for w, p in scripts.items()}
    for w in manifests:
        if manifests[w]["panel_sha256"] != file_hash(panels[w] / "panel.json"):
            raise ValueError("Inputs do not belong together: " + w)
    output = new_dir("width-development")
    write(output / "plan.json", {"schema": "symbai.width_development.v1", "arms": args.arms, "budget_seconds": sel.BUDGET_SECONDS,
                                 "panels": {w: {"folder": p.name, "panel_sha256": file_hash(p / "panel.json")} for w, p in panels.items()},
                                 "code": {n: file_hash(ROOT / n) for n in ("scripts/run_width_study.py", "scripts/build_width_panel.py")}})
    memory = Path(tempfile.mkdtemp(prefix="width-", dir=str(args.memory_dir)))
    started = time.monotonic()
    try:
        for w, rows in records.items():
            (memory / w).mkdir()
            for r in rows:
                shutil.copy(str(panels[w] / r["query"]["binary"]), str(memory / w))
                if tool:
                    shutil.copy(str(scripts[w] / manifests[w]["cases"][r["case_id"]]["file"]), str(memory / w))
        rows, replaced, starts = run_trials(records, memory, manifests, tool, args.arms, sel.BUDGET_SECONDS,
                                            lambda r: write(output / "records.json", r), args.repetitions)
    finally:
        shutil.rmtree(str(memory))
    summary = score(rows, panels, args.arms, sel.BUDGET_SECONDS)
    write(output / "records.json", rows)
    summary.update(worker_replacements=replaced, session_seconds=time.monotonic() - started, worker_start_seconds={
        a: sum(x["seconds"] for x in starts if x["arm"] == a) for a in args.arms if a in ORDERS})
    write(output / "summary.json", summary)
    print_summary(summary)
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
