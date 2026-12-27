#!/usr/bin/env python3
"""Early-stop study on the frozen v5 panel: label and refit, freeze, run and report.

Protocol: benchmarks/selective_analysis/route_b/early_stop_protocol.md. This study is supplementary to
v5 and changes no v5 decision. Run in WSL angr-env. The references are hashed for the freeze check and
parsed only after every trial is collected.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.run_external_baseline import bootstrap, session_check
from scripts.run_route_b_v5_panel import BOOTSTRAP, DELTA_T, DELTA_V, SEED, audit, write
from src.selective_analysis import v4_selector as sel
from src.selective_analysis.contracts import Query, file_hash
from src.selective_analysis.early_stop import EarlyStopWorker
from src.selective_analysis.structural_features import extract_features, feature_names, feature_vector
from src.selective_analysis.v4_runner import DECISIVE, WarmWorker

SCRATCH = (ROOT.parent / ".scratch/selective_analysis").resolve()
ARMS = ("F", "C", "FE", "CE", "LE")
EARLY = ("FE", "CE", "LE")
CONTRASTS = (("t", "FE", "OE"), ("v", "OE", "FE"), ("t", "FE", "LE"), ("v", "LE", "FE"),
             ("t", "CE", "OE"), ("v", "OE", "CE"), ("t", "CE", "LE"), ("v", "LE", "CE"),
             ("t", "F", "O"), ("v", "O", "F"), ("t", "F", "FE"), ("v", "FE", "F"),
             ("t", "C", "CE"), ("v", "CE", "C"), ("t", "FE", "CE"), ("v", "CE", "FE"))
PINNED_CODE = ("scripts/run_early_stop.py", "scripts/run_external_baseline.py",
               "scripts/run_route_b_v5_panel.py", "scripts/label_route_b_v5_development.py",
               "src/selective_analysis/early_stop.py", "src/selective_analysis/external_tools.py",
               "src/selective_analysis/v4_runner.py", "src/selective_analysis/v4_selector.py",
               "src/selective_analysis/finite_backends.py", "src/selective_analysis/path_certificate.py",
               "src/selective_analysis/local_bounds.py", "src/selective_analysis/operations.py",
               "src/selective_analysis/contracts.py", "src/selective_analysis/structural_features.py",
               "benchmarks/selective_analysis/route_b/early_stop_protocol.md")


def read(path):
    return json.loads(Path(path).read_bytes())


def new_dir(name):
    path = SCRATCH / (name + datetime.now(timezone.utc).strftime("-%Y%m%dT%H%M%SZ"))
    path.mkdir()
    return path


# ---------------- development: label with the new checker, compare, refit

def disagreements(new_runs, old_runs):
    """Development requests that both checkers decide, with different answers."""
    old = {(r["id"], r["repetition"], r["backend"]): r for r in old_runs}
    bad, compared = [], 0
    for r in new_runs:
        o = old[(r["id"], r["repetition"], r["backend"])]
        if all(x["admitted"] and x["status"] in DECISIVE for x in (r, o)):
            compared += 1
            if r["status"] != o["status"]:
                bad.append({"id": r["id"], "backend": r["backend"], "new": r["status"], "old": o["status"]})
    return bad, compared


def fit_model(rows, runs):
    """As v5 step 4: one training row per query and repetition."""
    by_key = {(r["id"], r["repetition"], r["backend"]): r for r in runs}
    features, labels = [], []
    for repetition in (0, 1):
        for row in rows:
            entry = {}
            for backend in sel.BACKENDS:
                r = by_key[(row["id"], repetition, backend)]
                decisive = r["admitted"] and r["status"] in DECISIVE
                entry[backend] = {"decisive": decisive,
                                  "seconds": r["charged_seconds"] if decisive else sel.BUDGET_SECONDS}
            features.append(row["features"])
            labels.append(entry)
    return dict(sel.fit(features, labels), feature_names=feature_names(), training_rows=len(labels),
                development_queries=len(rows))


def label(previous):
    from scripts.label_route_b_v5_development import development_queries

    rows = development_queries()
    if [r["features"] for r in rows] != [r["features"] for r in read(previous / "development-queries.json")["rows"]]:
        raise ValueError("Development features differ from the v5 labelling run")
    output = new_dir("early-stop-selector")
    worker, runs = EarlyStopWorker(), []
    try:
        for repetition in (0, 1):
            order = rows if repetition == 0 else list(reversed(rows))
            backends = sel.BACKENDS if repetition == 0 else tuple(reversed(sel.BACKENDS))
            for row in order:
                for backend in backends:
                    result = worker.run("{}|{}|{}".format(repetition, row["id"], backend), row["query"],
                                        (backend,), sel.BUDGET_SECONDS)
                    runs.append({"id": row["id"], "repetition": repetition, "backend": backend,
                                 "status": result["status"], "admitted": result["admitted"],
                                 "charged_seconds": result["charged_seconds"],
                                 "route": result["final"].get("route"),
                                 "inputs_run": result["final"].get("inputs_run"),
                                 "worker_replaced": result["worker_replaced"]})
            write(output / "runs.json", runs)
    finally:
        worker.stop()
    bad, compared = disagreements(runs, read(previous / "runs.json"))
    model = fit_model(rows, runs)
    write(output / "model.json", model)
    summary = {"schema": "symbai.early_stop_selector.v1", "development_queries": len(rows), "runs": len(runs),
               "compared_with_v5_labels": compared, "disagreements": bad,
               "decisive_by_backend": {b: sum(r["admitted"] and r["status"] in DECISIVE for r in runs
                                              if r["backend"] == b) for b in sel.BACKENDS},
               "charged_seconds_by_backend": {b: sum(r["charged_seconds"] for r in runs if r["backend"] == b)
                                              for b in sel.BACKENDS},
               "model_sha256": file_hash(output / "model.json"), "previous": previous.name,
               "held_out_read": False}
    write(output / "summary.json", summary)
    print(json.dumps(summary, indent=1))
    print(output)
    return 1 if bad else 0


# ---------------- freeze

def freeze_record(selector, panel):
    summary = read(selector / "summary.json")
    if summary["disagreements"] or summary["model_sha256"] != file_hash(selector / "model.json"):
        raise ValueError("Selector is not usable")
    return {"schema": "symbai.early_stop_freeze.v1", "panel": panel.name, "selector": selector.name,
            "panel_files": {p.name: file_hash(p) for p in sorted(panel.iterdir()) if p.is_file()},
            "selector_files": {p.name: file_hash(p) for p in sorted(selector.iterdir()) if p.is_file()},
            "code": {name: file_hash(ROOT / name) for name in PINNED_CODE}}


# ---------------- run

def run_trials(records, panel_dir, orders, save):
    groups = sorted({r["binary_group"] for r in records})
    rows, replaced = [], 0
    for repetition in (0, 1):
        for g_index, group in enumerate(groups):
            members = [r for r in records if r["binary_group"] == group]
            if repetition == 1:
                members.reverse()
            shift = (g_index + repetition) % len(ARMS)
            for arm in ARMS[shift:] + ARMS[:shift]:
                worker = EarlyStopWorker() if arm in EARLY else WarmWorker()
                try:
                    for record in members:
                        case = record["case_id"]
                        query = dict(record["query"], binary=str(panel_dir / record["query"]["binary"]))
                        result = worker.run("{}|{}|{}".format(repetition, arm, case), query,
                                            orders[case][arm], sel.BUDGET_SECONDS)
                        final = result["final"]
                        rows.append({"case": case, "group": group, "stratum": record["stratum"], "arm": arm,
                                     "repetition": repetition, "order": list(orders[case][arm]),
                                     "status": result["status"], "admitted": result["admitted"],
                                     "charged_seconds": result["charged_seconds"],
                                     "backend": final.get("backend"), "reason": final.get("route"),
                                     "witness": final.get("witness"), "inputs_run": final.get("inputs_run"),
                                     "inputs_unresolved": final.get("inputs_unresolved"),
                                     "attempts": result["attempts"], "worker_replaced": result["worker_replaced"]})
                finally:
                    replaced += len(worker.replacements)
                    worker.stop()
            save(rows)
        print("repetition {} collected ({} records)".format(repetition, len(rows)), flush=True)
    return rows, replaced


# ---------------- report

def check_witnesses(rows, references, capacities, budget):
    """An early-stop violation must name an input whose native index breaks the bound."""
    bad = []
    for r in rows:
        if r["reason"] != "early_stop" or not r["admitted"]:
            continue
        indices, x = references[r["case"]]["indices"], r["witness"]
        index = indices[x] if x is not None and 0 <= x < len(indices) else None
        r["witness_confirmed"] = index is not None and not 0 <= index < capacities[r["case"]]
        if not r["witness_confirmed"]:
            r.update(correct=None if r["correct"] else r["correct"], charged_for_m2=budget)
            bad.append({"case": r["case"], "arm": r["arm"], "repetition": r["repetition"], "witness": x})
    return bad


def trial_table(rows, budget):
    """Cost and verified indicator per arm, with O of (F, C) and OE of (FE, CE) by the v5 rule."""
    table = {}
    for r in rows:
        table.setdefault((r["case"], r["repetition"]), {})[r["arm"]] = r
    trials = []
    for (case, repetition), entry in sorted(table.items()):
        if set(entry) != set(ARMS):
            raise ValueError("Incomplete trial for %s repetition %d" % (case, repetition))
        cost = {a: entry[a]["charged_for_m2"] for a in ARMS}
        verified = {a: 1.0 if entry[a]["correct"] else 0.0 for a in ARMS}
        for best, pair in (("O", ("F", "C")), ("OE", ("FE", "CE"))):
            ok = [cost[a] for a in pair if entry[a]["correct"]]
            cost[best], verified[best] = (min(ok), 1.0) if ok else (budget, 0.0)
        trials.append({"case": case, "repetition": repetition, "group": entry["F"]["group"],
                       "stratum": entry["F"]["stratum"], "cost": cost, "verified": verified})
    return trials


def reading_rules(stats, wrong_arms):
    def rules(base):
        t, v = stats["D_t(%s,OE)" % base], stats["D_v(OE,%s)" % base]
        lt, lv = stats["D_t(%s,LE)" % base], stats["D_v(LE,%s)" % base]
        h1 = (base not in wrong_arms and -DELTA_T < t["lower90"] and t["upper90"] < DELTA_T
              and -DELTA_V < v["lower90"] and v["upper90"] < DELTA_V)
        h2 = t["lower90"] > DELTA_T or v["lower90"] > DELTA_V
        ok = "LE" not in wrong_arms
        return {"H1_equivalent_to_hindsight": h1, "H2_material_headroom": h2, "H3_neither": not h1 and not h2,
                "L1_learned_faster_without_losing_verified": ok and lt["lower90"] > 0 and lv["lower90"] > -DELTA_V,
                "L2_learned_not_better_beyond_margins": ok and lt["upper90"] < DELTA_T and lv["upper90"] < DELTA_V}
    return {base: rules(base) for base in ("FE", "CE")}


def summarize(rows, budget, recorded=None, unconfirmed=()):
    trials = trial_table(rows, budget)
    columns = ARMS + ("O", "OE")
    total = {a: {"verified": sum(t["verified"][a] for t in trials),
                 "charged_seconds": sum(t["cost"][a] for t in trials)} for a in columns}
    stats = bootstrap(trials, list(CONTRASTS))
    wrong = [{"case": r["case"], "arm": r["arm"], "repetition": r["repetition"], "status": r["status"]}
             for r in rows if r["correct"] is False]
    better = min(("FE", "CE"), key=lambda a: (-total[a]["verified"], total[a]["charged_seconds"]))
    savings = {}
    for t in trials:
        gain = t["cost"]["FE"] - t["cost"]["OE"]
        if gain > 0:
            entry = savings.setdefault(t["case"], {"group": t["group"], "trials": 0, "seconds": 0.0})
            entry["trials"] += 1
            entry["seconds"] += gain
    by_case = {}
    for t in trials:
        by_case.setdefault(t["case"], []).append(t["verified"])
    out = {"schema": "symbai.early_stop_summary.v1", "trials_per_arm": len(trials),
           "groups": len({t["group"] for t in trials}), "budget_seconds": budget, "totals": total,
           "contrasts": stats, "better_fixed_order": better,
           "rules": reading_rules(stats, {w["arm"] for w in wrong} | {b["arm"] for b in unconfirmed}),
           "wrong_decisions": wrong, "unconfirmed_witnesses": list(unconfirmed),
           "headroom_by_case": dict(sorted(savings.items(), key=lambda kv: -kv[1]["seconds"])),
           "verified_changes": {pair: sorted(c for c, v in by_case.items() if any(x[a] != x[b] for x in v))
                                for pair, a, b in (("F/FE", "F", "FE"), ("C/CE", "C", "CE"),
                                                   ("FE/OE", "FE", "OE"), ("FE/LE", "FE", "LE"))},
           "early_stops": {a: sum(r["reason"] == "early_stop" and r["admitted"] for r in rows if r["arm"] == a)
                           for a in EARLY},
           "bootstrap": {"resamples": BOOTSTRAP, "seed": SEED, "unit": "binary group", "interval": "percentile 90%"}}
    if recorded:
        out["session_check"] = session_check(total, recorded)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("label", "freeze", "run"))
    parser.add_argument("--previous-selector", type=Path, help="v5 selector run (label)")
    parser.add_argument("--selector", type=Path)
    parser.add_argument("--panel", type=Path)
    parser.add_argument("--freeze", type=Path)
    parser.add_argument("--v5-run", type=Path, help="recorded v5 run, for the session check")
    parser.add_argument("--memory-dir", type=Path, default=Path("/dev/shm"))
    args = parser.parse_args()
    if args.command == "label":
        return label(args.previous_selector.resolve())
    selector, panel = args.selector.resolve(), args.panel.resolve()
    if args.command == "freeze":
        output = new_dir("early-stop-freeze")
        write(output / "freeze.json", freeze_record(selector, panel))
        print(output)
        return 0
    frozen = read(args.freeze / "freeze.json")

    def verify():
        current = freeze_record(selector, panel)
        changed = [key for key in frozen if frozen[key] != current.get(key)]
        if changed or set(current) != set(frozen):
            raise ValueError("Changed since the freeze: " + ", ".join(changed))

    verify()
    model = read(selector / "model.json")
    records = read(panel / "panel.json")["records"]
    orders = {}
    for record in records:
        query = Query.from_dict(dict(record["query"], binary=str(panel / record["query"]["binary"])))
        learned, _ = sel.choose_order(model, feature_vector(extract_features(query)))
        orders[record["case_id"]] = {"F": sel.F_ORDER, "C": sel.C_ORDER, "FE": sel.F_ORDER, "CE": sel.C_ORDER,
                                     "LE": learned}
    output = new_dir("early-stop-run")
    write(output / "plan.json", {"schema": "symbai.early_stop_plan.v1", "freeze": args.freeze.name,
                                 "freeze_sha256": file_hash(args.freeze / "freeze.json"), "arms": list(ARMS),
                                 "budget_seconds": sel.BUDGET_SECONDS,
                                 "LE_concrete_first": sorted(c for c, o in orders.items() if o["LE"] == sel.C_ORDER)})
    memory = Path(tempfile.mkdtemp(prefix="early-stop-", dir=str(args.memory_dir)))
    started = time.monotonic()
    try:
        for record in records:
            shutil.copy(str(panel / record["query"]["binary"]), str(memory))
        rows, replaced = run_trials(records, memory, orders, lambda r: write(output / "records.json", r))
    finally:
        shutil.rmtree(str(memory))
    # ---------------- offline audit: the references are parsed only here
    verify()
    references = read(panel / "offline-references.json")["references"]
    audit(rows, references, sel.BUDGET_SECONDS)
    bad = check_witnesses(rows, references, {r["case_id"]: r["query"]["capacity"] for r in records},
                          sel.BUDGET_SECONDS)
    write(output / "records.json", rows)
    recorded = read(args.v5_run / "summary.json")["totals"] if args.v5_run else None
    summary = summarize(rows, sel.BUDGET_SECONDS, recorded, bad)
    summary.update(worker_replacements=replaced, session_seconds=time.monotonic() - started)
    write(output / "summary.json", summary)
    print(json.dumps(summary, indent=1))
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
