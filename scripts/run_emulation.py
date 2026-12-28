#!/usr/bin/env python3
"""Emulation study: development check, freeze, run and report. Run in WSL angr-env.

Protocol: benchmarks/selective_analysis/route_b/emulation_protocol.md. Supplementary to v5. The references
are hashed for the freeze check and parsed only after every trial is collected. SYMBAI_UNICORN_PATH names
the folder with Unicorn if it is not installed in the environment.
"""
import argparse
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
from scripts.run_external_baseline import audit_witnesses, bootstrap
from scripts.run_route_b_v5_panel import BOOTSTRAP, DELTA_T, DELTA_V, SEED, audit, write
from scripts.run_table_reads import disagreements
from src.selective_analysis import v4_selector as sel
from src.selective_analysis.contracts import file_hash
from src.selective_analysis.emulated_enumeration import EmulatedWorker, load_unicorn
from src.selective_analysis.external_tools import BinsecTool
from src.selective_analysis.table_reads import TableReadWorker
from src.selective_analysis.v4_runner import DECISIVE

SETS = ("main", "O0", "O2")
ARMS = ("FR", "FU", "CU", "BINSEC")
ORDERS = {"FR": sel.F_ORDER, "FU": sel.F_ORDER, "CU": sel.C_ORDER}
WORKERS = {"FR": TableReadWorker, "FU": EmulatedWorker, "CU": EmulatedWorker}
CONTRASTS = tuple(c for a in ("FU", "CU") for c in (
    ("t", a, "OU"), ("v", "OU", a), ("t", "FR", a), ("v", a, "FR"), ("t", a, "BINSEC"), ("v", "BINSEC", a))) + (
    ("t", "FU", "CU"), ("v", "CU", "FU"), ("t", "FR", "BINSEC"), ("v", "BINSEC", "FR"))
MODULE = "src/selective_analysis/emulated_enumeration.py"
PINNED_CODE = ("scripts/run_emulation.py", "scripts/run_table_reads.py", "scripts/run_early_stop.py",
               "scripts/run_external_baseline.py", "scripts/run_route_b_v5_panel.py", MODULE,
               "src/selective_analysis/table_reads.py", "src/selective_analysis/early_stop.py",
               "src/selective_analysis/external_tools.py", "src/selective_analysis/v4_runner.py",
               "src/selective_analysis/v4_selector.py", "src/selective_analysis/finite_backends.py",
               "src/selective_analysis/path_certificate.py", "src/selective_analysis/local_bounds.py",
               "src/selective_analysis/operations.py", "src/selective_analysis/contracts.py",
               "benchmarks/selective_analysis/route_b/emulation_protocol.md")


def emulator():
    unicorn, _ = load_unicorn()
    folder = Path(unicorn.__file__).parent
    return {"version": unicorn.__version__, "files": {
        p.relative_to(folder).as_posix(): file_hash(p) for p in sorted(folder.rglob("*"))
        if p.is_file() and (p.suffix == ".py" or ".so" in p.name)}}


# ---------------- development check and choice of the reference order

def better_order(totals):
    """More decided trials, then less charged time. Used on development queries only."""
    return min(("FU", "CU"), key=lambda a: (-totals[a]["decided"], totals[a]["charged_seconds"]))


def check(development, labels, repaired):
    rows, old = read(development)["rows"], read(labels)
    old = old + [dict(r, backend="symbolic_table_reads") for r in read(repaired)]
    output = new_dir("emulation-check")
    methods = {"concrete": ("concrete_enumeration",), "FU": sel.F_ORDER, "CU": sel.C_ORDER}
    worker, runs = EmulatedWorker(), []
    try:
        for repetition in (0, 1):
            for name in (list(methods) if repetition == 0 else reversed(list(methods))):
                for row in (rows if repetition == 0 else reversed(rows)):
                    result = worker.run("{}|{}|{}".format(repetition, name, row["id"]), row["query"], methods[name],
                                        sel.BUDGET_SECONDS)
                    final = result["final"]
                    runs.append({"id": row["id"], "method": name, "repetition": repetition,
                                 "status": result["status"], "admitted": result["admitted"],
                                 "charged_seconds": result["charged_seconds"], "route": final.get("route"),
                                 "backend": final.get("backend"), "inputs_run": final.get("inputs_run"),
                                 "unresolved_reasons": final.get("unresolved_reasons")})
            write(output / "runs.json", runs)
    finally:
        worker.stop()
    bad, compared = disagreements(runs, old)
    totals = {}
    for name in methods:
        mine = [r for r in runs if r["method"] == name]
        decided = [r["admitted"] and r["status"] in DECISIVE for r in mine]
        totals[name] = {"decided": sum(decided), "charged_seconds": sum(
            r["charged_seconds"] if d else sel.BUDGET_SECONDS for r, d in zip(mine, decided))}
    previous = {}
    for r in old:
        if r["backend"] == "concrete_enumeration" and r["admitted"] and r["status"] in DECISIVE:
            previous.setdefault(r["id"], set()).add(r["status"])
    lost = sorted({r["id"] for r in runs if r["method"] == "concrete" and r["status"] not in DECISIVE} & set(previous))
    summary = {"schema": "symbai.emulation_check.v1", "development_queries": len(rows), "runs": len(runs),
               "compared": compared, "disagreements": bad, "totals": totals, "reference_order": better_order(totals),
               "decided_by_the_angr_version_only": lost, "module_sha256": file_hash(ROOT / MODULE),
               "emulator": emulator()["version"], "held_out_read": False}
    write(output / "summary.json", summary)
    print(json.dumps(summary, indent=1))
    print(output)
    return 1 if bad else 0


# ---------------- freeze

def freeze_record(panels, scripts, tool, checked):
    summary = read(checked / "summary.json")
    if summary["disagreements"] or summary["module_sha256"] != file_hash(ROOT / MODULE):
        raise ValueError("The development check does not cover this module")
    record = {"schema": "symbai.emulation_freeze.v1", "sets": {}, "check": checked.name,
              "reference_order": summary["reference_order"], "emulator": emulator(),
              "check_files": {p.name: file_hash(p) for p in sorted(checked.iterdir()) if p.is_file()},
              "code": {name: file_hash(ROOT / name) for name in PINNED_CODE},
              "binsec": {"version": tool.version(), "settings": tool.settings(),
                         "files": {p.name: file_hash(p) for p in tool.files()}}}
    for name in SETS:
        if read(scripts[name] / "manifest.json")["panel_sha256"] != file_hash(panels[name] / "panel.json"):
            raise ValueError("Inputs do not belong together: " + name)
        record["sets"][name] = {
            "panel": panels[name].name, "scripts": scripts[name].name,
            "panel_files": {p.name: file_hash(p) for p in sorted(panels[name].iterdir()) if p.is_file()},
            "script_files": {p.name: file_hash(p) for p in sorted(scripts[name].iterdir()) if p.is_file()}}
    return record


# ---------------- run

def run_trials(records, memory, manifests, tool, budget, save):
    """As in the table-read study: records and manifests per set, prepared inputs only."""
    combinations = [(name, arm) for arm in ARMS for name in SETS]
    groups = sorted({r["binary_group"] for rows in records.values() for r in rows})
    rows, replaced, starts = [], 0, []
    for repetition in (0, 1):
        for g_index, group in enumerate(groups):
            shift = (g_index + repetition) % len(combinations)
            for name, arm in combinations[shift:] + combinations[:shift]:
                members = [r for r in records[name] if r["binary_group"] == group]
                if repetition == 1:
                    members.reverse()
                started = time.monotonic()
                worker = WORKERS[arm]() if arm in WORKERS and members else None
                if worker:
                    starts.append({"arm": arm, "seconds": time.monotonic() - started})
                try:
                    for record in members:
                        case = record["case_id"]
                        binary = memory / name / record["query"]["binary"]
                        row = {"set": name, "case": case, "group": group, "stratum": record["stratum"],
                               "arm": arm, "repetition": repetition}
                        if worker:
                            result = worker.run("{}|{}|{}|{}".format(repetition, name, arm, case),
                                                dict(record["query"], binary=str(binary)), ORDERS[arm], budget)
                            final = result["final"]
                            row.update(reason=final.get("route"), backend=final.get("backend"),
                                       witness=final.get("witness"), inputs_run=final.get("inputs_run"),
                                       table_reads=final.get("table_reads"),
                                       unresolved_reasons=final.get("unresolved_reasons"))
                        else:
                            result = tool.run(memory / name / manifests[name]["cases"][case]["file"], budget, binary)
                            row.update({k: result[k] for k in ("reason", "witness", "warnings")})
                        row.update({k: result[k] for k in ("status", "admitted", "charged_seconds", "attempts")})
                        rows.append(row)
                finally:
                    if worker:
                        replaced += len(worker.replacements)
                        worker.stop()
            save(rows)
        print("repetition {} collected ({} records)".format(repetition, len(rows)), flush=True)
    return rows, replaced, starts


# ---------------- report

def trial_table(rows, budget):
    """One trial per set, case and repetition, with OU by the v5 hindsight rule over FU and CU."""
    table = {}
    for r in rows:
        table.setdefault((r["set"], r["case"], r["repetition"]), {})[r["arm"]] = r
    trials = {name: {} for name in SETS}
    for (name, case, repetition), entry in sorted(table.items()):
        if set(entry) != set(ARMS):
            raise ValueError("Incomplete trial: %s %s %d" % (name, case, repetition))
        cost = {a: entry[a]["charged_for_m2"] for a in ARMS}
        verified = {a: 1.0 if entry[a]["correct"] else 0.0 for a in ARMS}
        ok = [cost[a] for a in ("FU", "CU") if entry[a]["correct"]]
        cost["OU"], verified["OU"] = (min(ok), 1.0) if ok else (budget, 0.0)
        trials[name][(case, repetition)] = {"group": entry["FU"]["group"], "cost": cost, "verified": verified}
    return trials


def share_bound(found, groups, level=0.95):
    """One-sided upper confidence bound (Clopper and Pearson) for a share of groups, by bisection."""
    from math import comb

    if found >= groups:
        return 1.0
    low, high = found / groups, 1.0
    for _ in range(60):
        p = (low + high) / 2
        tail = sum(comb(groups, k) * p ** k * (1 - p) ** (groups - k) for k in range(found + 1))
        low, high = (p, high) if tail > 1 - level else (low, p)
    return high


def reading_rules(stats, bad_arms, reference):
    t, v = stats["D_t(%s,OU)" % reference], stats["D_v(OU,%s)" % reference]
    h1 = (reference not in bad_arms and -DELTA_T < t["lower90"] and t["upper90"] < DELTA_T
          and -DELTA_V < v["lower90"] and v["upper90"] < DELTA_V)
    h2 = t["lower90"] > DELTA_T or v["lower90"] > DELTA_V
    tool_t, tool_v = stats["D_t(%s,BINSEC)" % reference], stats["D_v(BINSEC,%s)" % reference]
    return {"H1_equivalent_to_hindsight": h1, "H2_material_headroom": h2, "H3_neither": not h1 and not h2,
            "S_faster_than_FR_without_losing_verified": reference not in bad_arms
            and stats["D_t(FR,%s)" % reference]["lower90"] > 0 and stats["D_v(%s,FR)" % reference]["lower90"] > -DELTA_V,
            "A_BINSEC_faster_without_losing_verified": "BINSEC" not in bad_arms
            and tool_t["lower90"] > 0 and tool_v["lower90"] > -DELTA_V,
            "B_faster_than_BINSEC_without_losing_verified": reference not in bad_arms
            and tool_t["upper90"] < 0 and tool_v["upper90"] < DELTA_V}


def summarize(rows, budget, reference, unconfirmed=()):
    trials, sets = trial_table(rows, budget), {}
    for name in SETS:
        subset = [trials[name][k] for k in sorted(trials[name])]
        total = {a: {"verified": sum(t["verified"][a] for t in subset),
                     "charged_seconds": sum(t["cost"][a] for t in subset)} for a in ARMS + ("OU",)}
        stats = bootstrap(subset, list(CONTRASTS))
        mine = [r for r in rows if r["set"] == name]
        wrong = [{"case": r["case"], "arm": r["arm"], "repetition": r["repetition"], "status": r["status"]}
                 for r in mine if r["correct"] is False]
        bad = [b for b in unconfirmed if b["set"] == name]
        groups = {t["group"] for t in subset}
        further = {a: len({t["group"] for t in subset if t["verified"]["OU"] > t["verified"][a]}) for a in ("FU", "CU")}
        savings, reasons = {a: {} for a in ("FU", "CU")}, {a: {} for a in ARMS}
        for (case, _), t in trials[name].items():
            for a in savings:
                gain = t["cost"][a] - t["cost"]["OU"]
                if gain > 0:
                    savings[a][case] = savings[a].get(case, 0.0) + gain
        for r in mine:
            if not r["decisive"]:
                reasons[r["arm"]][str(r["reason"])] = reasons[r["arm"]].get(str(r["reason"]), 0) + 1
        bad_arms = {x["arm"] for x in wrong + bad}
        sets[name] = {
            "trials_per_arm": len(subset), "groups": len(groups), "totals": total, "contrasts": stats,
            "wrong_decisions": wrong, "unconfirmed_witnesses": bad,
            "rules": reading_rules(stats, bad_arms, reference),
            "rules_for_the_other_order": reading_rules(stats, bad_arms, "FU" if reference == "CU" else "CU"),
            "better_fixed_order_in_this_set": min(("FU", "CU"), key=lambda a: (-total[a]["verified"], total[a]["charged_seconds"])),
            "groups_with_a_further_verified_trial": {
                a: {"groups": n, "upper95_of_share": share_bound(n, len(groups))} for a, n in further.items()},
            "headroom_share_of_time": {a: 1 - total["OU"]["charged_seconds"] / total[a]["charged_seconds"] for a in ("FU", "CU")},
            "headroom_by_case": {a: dict(sorted(s.items(), key=lambda kv: -kv[1])) for a, s in savings.items()},
            "decided_by_second_checker": {a: sum(r["arm"] == a and bool(r["decisive"]) and r["backend"] != ORDERS[a][0]
                                                 for r in mine) for a in ORDERS},
            "unknown_reasons": reasons}
    return {"schema": "symbai.emulation_summary.v1", "budget_seconds": budget, "reference_order": reference, "sets": sets,
            "bootstrap": {"resamples": BOOTSTRAP, "seed": SEED, "unit": "binary group", "interval": "percentile 90%"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "freeze", "run"))
    parser.add_argument("--development", type=Path, help="development-queries.json of the v5 selector run")
    parser.add_argument("--labels", type=Path, help="runs.json of the early-stop labelling run")
    parser.add_argument("--repaired", type=Path, help="runs.json of the table-read development check")
    parser.add_argument("--check", type=Path, help="finished development check")
    parser.add_argument("--panels", type=Path, nargs=3, help="v5 panel and the level panels for O0 and O2")
    parser.add_argument("--scripts", type=Path, nargs=3, help="BINSEC inputs for the three panels")
    parser.add_argument("--binsec", type=Path)
    parser.add_argument("--freeze", type=Path)
    parser.add_argument("--memory-dir", type=Path, default=Path("/dev/shm"))
    args = parser.parse_args()
    if args.command == "check":
        return check(args.development, args.labels, args.repaired)
    tool, checked = BinsecTool(args.binsec.resolve()), args.check.resolve()
    panels = dict(zip(SETS, (p.resolve() for p in args.panels)))
    scripts = dict(zip(SETS, (p.resolve() for p in args.scripts)))
    if args.command == "freeze":
        output = new_dir("emulation-freeze")
        write(output / "freeze.json", freeze_record(panels, scripts, tool, checked))
        print(output)
        return 0
    frozen = read(args.freeze / "freeze.json")

    def verify():
        if freeze_record(panels, scripts, tool, checked) != frozen:
            raise ValueError("Something changed since the freeze")

    verify()
    records = {name: read(panels[name] / "panel.json")["records"] for name in SETS}
    manifests = {name: read(scripts[name] / "manifest.json") for name in SETS}
    output = new_dir("emulation-run")
    write(output / "plan.json", {"schema": "symbai.emulation_plan.v1", "freeze": args.freeze.name,
                                 "freeze_sha256": file_hash(args.freeze / "freeze.json"),
                                 "reference_order": frozen["reference_order"],
                                 "sets": {name: panels[name].name for name in SETS}, "arms": list(ARMS),
                                 "budget_seconds": sel.BUDGET_SECONDS})
    memory = Path(tempfile.mkdtemp(prefix="emulation-", dir=str(args.memory_dir)))
    started = time.monotonic()
    try:
        for name in SETS:
            (memory / name).mkdir()
            for record in records[name]:
                shutil.copy(str(panels[name] / record["query"]["binary"]), str(memory / name))
                shutil.copy(str(scripts[name] / manifests[name]["cases"][record["case_id"]]["file"]),
                            str(memory / name))
        rows, replaced, starts = run_trials(records, memory, manifests, tool, sel.BUDGET_SECONDS,
                                            lambda r: write(output / "records.json", r))
    finally:
        shutil.rmtree(str(memory))
    # ---------------- offline audit: the references are parsed only here
    verify()
    unconfirmed = []
    for name in SETS:
        references = read(panels[name] / "offline-references.json")["references"]
        capacities = {r["case_id"]: r["query"]["capacity"] for r in records[name]}
        subset = [r for r in rows if r["set"] == name]
        audit(subset, references, sel.BUDGET_SECONDS)
        for bad in (check_witnesses(subset, references, capacities, sel.BUDGET_SECONDS)
                    + audit_witnesses(subset, references, capacities, sel.BUDGET_SECONDS)):
            unconfirmed.append(dict(bad, set=name))
    write(output / "records.json", rows)
    summary = summarize(rows, sel.BUDGET_SECONDS, frozen["reference_order"], unconfirmed)
    summary.update(worker_replacements=replaced, session_seconds=time.monotonic() - started, worker_start_seconds={
        a: {"starts": len(s), "mean": sum(s) / len(s)} for a in WORKERS for s in [[x["seconds"] for x in starts if x["arm"] == a]]})
    write(output / "summary.json", summary)
    print(json.dumps(summary, indent=1))
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
