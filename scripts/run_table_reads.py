#!/usr/bin/env python3
"""Table-read study: development check, freeze, run and report. Run in WSL angr-env.

Protocol: benchmarks/selective_analysis/route_b/table_read_protocol.md. Supplementary to v5. The
references are hashed for the freeze check and parsed only after every trial is collected.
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
from src.selective_analysis import v4_selector as sel
from src.selective_analysis.contracts import file_hash
from src.selective_analysis.early_stop import EarlyStopWorker
from src.selective_analysis.external_tools import BinsecTool
from src.selective_analysis.table_reads import TableReadWorker
from src.selective_analysis.v4_runner import DECISIVE

SETS = ("main", "O0", "O2")
ARMS = ("FE", "FR", "CR", "BINSEC")
ORDERS = {"FE": sel.F_ORDER, "FR": sel.F_ORDER, "CR": sel.C_ORDER}
WORKERS = {"FE": EarlyStopWorker, "FR": TableReadWorker, "CR": TableReadWorker}
CONTRASTS = (("t", "FR", "OR"), ("v", "OR", "FR"), ("t", "CR", "OR"), ("v", "OR", "CR"),
             ("t", "FE", "FR"), ("v", "FR", "FE"), ("t", "FR", "BINSEC"), ("v", "BINSEC", "FR"),
             ("t", "FE", "BINSEC"), ("v", "BINSEC", "FE"), ("t", "FR", "CR"), ("v", "CR", "FR"))
PINNED_CODE = ("scripts/run_table_reads.py", "scripts/run_early_stop.py", "scripts/run_external_baseline.py",
               "scripts/run_route_b_v5_panel.py", "src/selective_analysis/table_reads.py",
               "src/selective_analysis/early_stop.py", "src/selective_analysis/external_tools.py",
               "src/selective_analysis/v4_runner.py", "src/selective_analysis/v4_selector.py",
               "src/selective_analysis/finite_backends.py", "src/selective_analysis/path_certificate.py",
               "src/selective_analysis/local_bounds.py", "src/selective_analysis/operations.py",
               "src/selective_analysis/contracts.py",
               "benchmarks/selective_analysis/route_b/table_read_protocol.md")


# ---------------- development check

def disagreements(new_runs, old_runs):
    """Requests that the repaired checker and a recorded checker decide with different answers."""
    recorded = {}
    for r in old_runs:
        if r["admitted"] and r["status"] in DECISIVE:
            recorded.setdefault(r["id"], []).append(r)
    bad, compared = [], 0
    for r in new_runs:
        if r["admitted"] and r["status"] in DECISIVE:
            for o in recorded.get(r["id"], ()):
                compared += 1
                if o["status"] != r["status"]:
                    bad.append({"id": r["id"], "new": r["status"], "old": o["status"], "old_backend": o["backend"]})
    return bad, compared


def check(development, labels):
    rows, old = read(development)["rows"], read(labels)
    output = new_dir("table-read-check")
    worker, runs = TableReadWorker(), []
    try:
        for repetition in (0, 1):
            for row in (rows if repetition == 0 else reversed(rows)):
                result = worker.run("{}|{}".format(repetition, row["id"]), row["query"],
                                    ("symbolic_certificate",), sel.BUDGET_SECONDS)
                runs.append({"id": row["id"], "repetition": repetition, "status": result["status"],
                             "admitted": result["admitted"], "charged_seconds": result["charged_seconds"],
                             "route": result["final"].get("route"),
                             "table_reads": result["final"].get("table_reads")})
    finally:
        worker.stop()
    write(output / "runs.json", runs)
    bad, compared = disagreements(runs, old)
    symbolic = [r for r in old if r["backend"] == "symbolic_certificate"]
    decided = {name: sum(r["admitted"] and r["status"] in DECISIVE for r in group)
               for name, group in (("repaired", runs), ("frozen", symbolic))}
    summary = {"schema": "symbai.table_read_check.v1", "development_queries": len(rows), "runs": len(runs),
               "compared": compared, "disagreements": bad, "decided": decided,
               "charged_seconds": {"repaired": sum(r["charged_seconds"] for r in runs),
                                   "frozen": sum(r["charged_seconds"] for r in symbolic)},
               "runs_with_table_reads": sum(bool(r["table_reads"]) for r in runs),
               "module_sha256": file_hash(ROOT / "src/selective_analysis/table_reads.py"), "held_out_read": False}
    write(output / "summary.json", summary)
    print(json.dumps(summary, indent=1))
    print(output)
    return 1 if bad else 0


# ---------------- freeze

def freeze_record(panels, scripts, tool, checked):
    summary = read(checked / "summary.json")
    if summary["disagreements"] or summary["module_sha256"] != file_hash(ROOT / "src/selective_analysis/table_reads.py"):
        raise ValueError("The development check does not cover this module")
    record = {"schema": "symbai.table_read_freeze.v1", "sets": {}, "check": checked.name,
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
    """records and manifests per set. Opens fixtures and prepared scripts only."""
    combinations = [(name, arm) for arm in ARMS for name in SETS]
    groups = sorted({r["binary_group"] for rows in records.values() for r in rows})
    rows, replaced = [], 0
    for repetition in (0, 1):
        for g_index, group in enumerate(groups):
            shift = (g_index + repetition) % len(combinations)
            for name, arm in combinations[shift:] + combinations[:shift]:
                members = [r for r in records[name] if r["binary_group"] == group]
                if repetition == 1:
                    members.reverse()
                worker = WORKERS[arm]() if arm in WORKERS and members else None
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
                                       table_reads=final.get("table_reads"))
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
    return rows, replaced


# ---------------- report

def trial_table(rows, budget):
    """One trial per set, case and repetition, with OR by the v5 hindsight rule."""
    table = {}
    for r in rows:
        table.setdefault((r["set"], r["case"], r["repetition"]), {})[r["arm"]] = r
    trials = {name: {} for name in SETS}
    for (name, case, repetition), entry in sorted(table.items()):
        if set(entry) != set(ARMS):
            raise ValueError("Incomplete trial: %s %s %d" % (name, case, repetition))
        cost = {a: entry[a]["charged_for_m2"] for a in ARMS}
        verified = {a: 1.0 if entry[a]["correct"] else 0.0 for a in ARMS}
        ok = [cost[a] for a in ("FR", "CR") if entry[a]["correct"]]
        cost["OR"], verified["OR"] = (min(ok), 1.0) if ok else (budget, 0.0)
        trials[name][(case, repetition)] = {"group": entry["FR"]["group"], "cost": cost, "verified": verified}
    return trials


def reading_rules(stats, bad_arms):
    t, v = stats["D_t(FR,OR)"], stats["D_v(OR,FR)"]
    h1 = ("FR" not in bad_arms and -DELTA_T < t["lower90"] and t["upper90"] < DELTA_T
          and -DELTA_V < v["lower90"] and v["upper90"] < DELTA_V)
    h2 = t["lower90"] > DELTA_T or v["lower90"] > DELTA_V

    def faster(slow, fast):
        return (fast not in bad_arms and stats["D_t(%s,%s)" % (slow, fast)]["lower90"] > 0
                and stats["D_v(%s,%s)" % (fast, slow)]["lower90"] > -DELTA_V)
    return {"H1_equivalent_to_hindsight": h1, "H2_material_headroom": h2, "H3_neither": not h1 and not h2,
            "R_repair_faster_without_losing_verified": faster("FE", "FR"),
            "A_BINSEC_faster_without_losing_verified": faster("FR", "BINSEC")}


def summarize(rows, budget, unconfirmed=()):
    trials, sets = trial_table(rows, budget), {}
    for name in SETS:
        subset = [trials[name][k] for k in sorted(trials[name])]
        total = {a: {"verified": sum(t["verified"][a] for t in subset),
                     "charged_seconds": sum(t["cost"][a] for t in subset)} for a in ARMS + ("OR",)}
        stats = bootstrap(subset, list(CONTRASTS))
        mine = [r for r in rows if r["set"] == name]
        wrong = [{"case": r["case"], "arm": r["arm"], "repetition": r["repetition"], "status": r["status"]}
                 for r in mine if r["correct"] is False]
        bad = [b for b in unconfirmed if b["set"] == name]
        savings, reasons = {}, {a: {} for a in ARMS}
        for (case, _), t in trials[name].items():
            gain = t["cost"]["FR"] - t["cost"]["OR"]
            if gain > 0:
                savings[case] = savings.get(case, 0.0) + gain
        for r in mine:
            if not r["decisive"]:
                reasons[r["arm"]][str(r["reason"])] = reasons[r["arm"]].get(str(r["reason"]), 0) + 1
        sets[name] = {
            "trials_per_arm": len(subset), "groups": len({t["group"] for t in subset}), "totals": total,
            "contrasts": stats, "wrong_decisions": wrong, "unconfirmed_witnesses": bad,
            "rules": reading_rules(stats, {x["arm"] for x in wrong + bad}),
            "better_fixed_order": min(("FR", "CR"), key=lambda a: (-total[a]["verified"], total[a]["charged_seconds"])),
            "headroom_by_case": dict(sorted(savings.items(), key=lambda kv: -kv[1])),
            "verdict_changes_FE_to_FR": sorted({case for (case, _), t in trials[name].items()
                                                if t["verified"]["FE"] != t["verified"]["FR"]}),
            "FR_trials_with_table_reads": sum(bool(r.get("table_reads")) for r in mine if r["arm"] == "FR"),
            "unknown_reasons": reasons}
    return {"schema": "symbai.table_read_summary.v1", "budget_seconds": budget, "sets": sets,
            "bootstrap": {"resamples": BOOTSTRAP, "seed": SEED, "unit": "binary group", "interval": "percentile 90%"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "freeze", "run"))
    parser.add_argument("--development", type=Path, help="development-queries.json of the v5 selector run")
    parser.add_argument("--labels", type=Path, help="runs.json of the early-stop labelling run")
    parser.add_argument("--check", type=Path, help="finished development check")
    parser.add_argument("--panels", type=Path, nargs=3, help="v5 panel and the level panels for O0 and O2")
    parser.add_argument("--scripts", type=Path, nargs=3, help="BINSEC inputs for the three panels")
    parser.add_argument("--binsec", type=Path)
    parser.add_argument("--freeze", type=Path)
    parser.add_argument("--memory-dir", type=Path, default=Path("/dev/shm"))
    args = parser.parse_args()
    if args.command == "check":
        return check(args.development, args.labels)
    tool, checked = BinsecTool(args.binsec.resolve()), args.check.resolve()
    panels = dict(zip(SETS, (p.resolve() for p in args.panels)))
    scripts = dict(zip(SETS, (p.resolve() for p in args.scripts)))
    if args.command == "freeze":
        output = new_dir("table-read-freeze")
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
    output = new_dir("table-read-run")
    write(output / "plan.json", {"schema": "symbai.table_read_plan.v1", "freeze": args.freeze.name,
                                 "freeze_sha256": file_hash(args.freeze / "freeze.json"),
                                 "sets": {name: panels[name].name for name in SETS}, "arms": list(ARMS),
                                 "budget_seconds": sel.BUDGET_SECONDS})
    memory = Path(tempfile.mkdtemp(prefix="table-read-", dir=str(args.memory_dir)))
    started = time.monotonic()
    try:
        for name in SETS:
            (memory / name).mkdir()
            for record in records[name]:
                shutil.copy(str(panels[name] / record["query"]["binary"]), str(memory / name))
                shutil.copy(str(scripts[name] / manifests[name]["cases"][record["case_id"]]["file"]),
                            str(memory / name))
        rows, replaced = run_trials(records, memory, manifests, tool, sel.BUDGET_SECONDS,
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
    summary = summarize(rows, sel.BUDGET_SECONDS, unconfirmed)
    summary.update(worker_replacements=replaced, session_seconds=time.monotonic() - started)
    write(output / "summary.json", summary)
    print(json.dumps(summary, indent=1))
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
