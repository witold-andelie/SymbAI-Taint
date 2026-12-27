#!/usr/bin/env python3
"""Compile-level study: freeze, run and report. Run in WSL angr-env.

Protocol: benchmarks/selective_analysis/route_b/compile_level_protocol.md. Supplementary to v5. The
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
from scripts.build_compile_level_panel import LEVELS
from scripts.run_early_stop import check_witnesses, new_dir, read
from scripts.run_external_baseline import audit_witnesses, bootstrap
from scripts.run_route_b_v5_panel import BOOTSTRAP, DELTA_T, DELTA_V, SEED, audit, write
from src.selective_analysis import v4_selector as sel
from src.selective_analysis.contracts import file_hash
from src.selective_analysis.early_stop import EarlyStopWorker
from src.selective_analysis.external_tools import BinsecTool

ARMS = ("FE", "CE", "BINSEC")
ORDERS = {"FE": sel.F_ORDER, "CE": sel.C_ORDER}
CONTRASTS = (("t", "FE", "OE"), ("v", "OE", "FE"), ("t", "CE", "OE"), ("v", "OE", "CE"),
             ("t", "FE", "BINSEC"), ("v", "BINSEC", "FE"), ("t", "FE", "CE"), ("v", "CE", "FE"))
PINNED_CODE = ("scripts/run_compile_levels.py", "scripts/build_compile_level_panel.py",
               "scripts/run_early_stop.py", "scripts/run_external_baseline.py",
               "scripts/run_route_b_v5_panel.py", "scripts/prepare_external_binsec.py",
               "src/selective_analysis/early_stop.py", "src/selective_analysis/external_tools.py",
               "src/selective_analysis/v4_runner.py", "src/selective_analysis/v4_selector.py",
               "src/selective_analysis/finite_backends.py", "src/selective_analysis/path_certificate.py",
               "src/selective_analysis/local_bounds.py", "src/selective_analysis/operations.py",
               "src/selective_analysis/contracts.py",
               "benchmarks/selective_analysis/route_b/compile_level_protocol.md")


def freeze_record(panels, scripts, tool):
    record = {"schema": "symbai.compile_level_freeze.v1", "levels": {},
              "code": {name: file_hash(ROOT / name) for name in PINNED_CODE},
              "binsec": {"version": tool.version(), "settings": tool.settings(),
                         "files": {p.name: file_hash(p) for p in tool.files()}}}
    for level in LEVELS:
        build = read(panels[level] / "build.json")
        if build["level"] != level or read(scripts[level] / "manifest.json")["panel_sha256"] != file_hash(
                panels[level] / "panel.json"):
            raise ValueError("Inputs do not belong together: " + level)
        if level == "O1" and build["identical_to_source_panel"] != build["queries"]:
            raise ValueError("The -O1 control does not reproduce the panel")
        record["levels"][level] = {
            "panel": panels[level].name, "scripts": scripts[level].name,
            "panel_files": {p.name: file_hash(p) for p in sorted(panels[level].iterdir()) if p.is_file()},
            "script_files": {p.name: file_hash(p) for p in sorted(scripts[level].iterdir()) if p.is_file()}}
    return record


def run_trials(records, memory, manifests, tool, budget, save):
    """records and manifests per level. Opens fixtures and prepared scripts only."""
    combinations = [(level, arm) for arm in ARMS for level in LEVELS]
    groups = sorted({r["binary_group"] for rows in records.values() for r in rows})
    rows, replaced = [], 0
    for repetition in (0, 1):
        for g_index, group in enumerate(groups):
            shift = (g_index + repetition) % len(combinations)
            for level, arm in combinations[shift:] + combinations[:shift]:
                members = [r for r in records[level] if r["binary_group"] == group]
                if repetition == 1:
                    members.reverse()
                worker = EarlyStopWorker() if arm in ORDERS and members else None
                try:
                    for record in members:
                        case = record["case_id"]
                        binary = memory / level / record["query"]["binary"]
                        row = {"case": case, "group": group, "stratum": record["stratum"], "level": level,
                               "arm": arm, "repetition": repetition}
                        if worker:
                            result = worker.run("{}|{}|{}|{}".format(repetition, level, arm, case),
                                                dict(record["query"], binary=str(binary)), ORDERS[arm], budget)
                            final = result["final"]
                            row.update(reason=final.get("route"), backend=final.get("backend"),
                                       witness=final.get("witness"), inputs_run=final.get("inputs_run"))
                        else:
                            result = tool.run(memory / level / manifests[level]["cases"][case]["file"],
                                              budget, binary)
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


def trial_table(rows, budget):
    """One trial per level, case and repetition, with OE by the v5 hindsight rule."""
    table = {}
    for r in rows:
        table.setdefault((r["level"], r["case"], r["repetition"]), {})[r["arm"]] = r
    trials = {level: {} for level in LEVELS}
    for (level, case, repetition), entry in sorted(table.items()):
        if set(entry) != set(ARMS):
            raise ValueError("Incomplete trial: %s %s %d" % (level, case, repetition))
        cost = {a: entry[a]["charged_for_m2"] for a in ARMS}
        verified = {a: 1.0 if entry[a]["correct"] else 0.0 for a in ARMS}
        ok = [cost[a] for a in ("FE", "CE") if entry[a]["correct"]]
        cost["OE"], verified["OE"] = (min(ok), 1.0) if ok else (budget, 0.0)
        trials[level][(case, repetition)] = {"group": entry["FE"]["group"], "cost": cost, "verified": verified}
    return trials


def reading_rules(stats, bad_arms):
    t, v = stats["D_t(FE,OE)"], stats["D_v(OE,FE)"]
    bt, bv = stats["D_t(FE,BINSEC)"], stats["D_v(BINSEC,FE)"]
    h1 = ("FE" not in bad_arms and -DELTA_T < t["lower90"] and t["upper90"] < DELTA_T
          and -DELTA_V < v["lower90"] and v["upper90"] < DELTA_V)
    h2 = t["lower90"] > DELTA_T or v["lower90"] > DELTA_V
    return {"H1_equivalent_to_hindsight": h1, "H2_material_headroom": h2, "H3_neither": not h1 and not h2,
            "A_BINSEC_faster_without_losing_verified":
                "BINSEC" not in bad_arms and bt["lower90"] > 0 and bv["lower90"] > -DELTA_V}


def level_change(trials):
    """Headroom of FE at O0 and O2 minus that at O1, on trials present at all levels."""
    common = sorted(set.intersection(*(set(trials[level]) for level in LEVELS)))
    merged = []
    for key in common:
        cost, verified = {}, {}
        for level in LEVELS:
            t = trials[level][key]
            cost[level] = t["cost"]["FE"] - t["cost"]["OE"]
            verified[level] = t["verified"]["OE"] - t["verified"]["FE"]
        merged.append({"group": trials["O1"][key]["group"], "cost": cost, "verified": verified})
    contrasts = [(kind, level, "O1") for level in ("O0", "O2") for kind in ("t", "v")]
    totals = {level: {a: {"verified": sum(trials[level][k]["verified"][a] for k in common),
                          "charged_seconds": sum(trials[level][k]["cost"][a] for k in common)}
                      for a in ARMS + ("OE",)} for level in LEVELS}
    return {"trials": len(common), "totals": totals, "headroom_minus_O1": bootstrap(merged, contrasts)}


def summarize(rows, budget, unconfirmed=()):
    trials, levels = trial_table(rows, budget), {}
    for level in LEVELS:
        subset = [trials[level][k] for k in sorted(trials[level])]
        total = {a: {"verified": sum(t["verified"][a] for t in subset),
                     "charged_seconds": sum(t["cost"][a] for t in subset)} for a in ARMS + ("OE",)}
        stats = bootstrap(subset, list(CONTRASTS))
        wrong = [{"case": r["case"], "arm": r["arm"], "repetition": r["repetition"], "status": r["status"]}
                 for r in rows if r["level"] == level and r["correct"] is False]
        bad = [b for b in unconfirmed if b["level"] == level]
        savings, reasons = {}, {a: {} for a in ARMS}
        for (case, _), t in trials[level].items():
            gain = t["cost"]["FE"] - t["cost"]["OE"]
            if gain > 0:
                savings[case] = savings.get(case, 0.0) + gain
        for r in rows:
            if r["level"] == level and not r["decisive"]:
                reasons[r["arm"]][str(r["reason"])] = reasons[r["arm"]].get(str(r["reason"]), 0) + 1
        levels[level] = {
            "trials_per_arm": len(subset), "groups": len({t["group"] for t in subset}), "totals": total,
            "contrasts": stats, "wrong_decisions": wrong, "unconfirmed_witnesses": bad,
            "rules": reading_rules(stats, {x["arm"] for x in wrong + bad}),
            "better_fixed_order": min(ORDERS, key=lambda a: (-total[a]["verified"], total[a]["charged_seconds"])),
            "headroom_by_case": dict(sorted(savings.items(), key=lambda kv: -kv[1])), "unknown_reasons": reasons}
    outcomes = {json.dumps(levels[level]["rules"], sort_keys=True) for level in LEVELS}
    return {"schema": "symbai.compile_level_summary.v1", "budget_seconds": budget, "levels": levels,
            "stable": len(outcomes) == 1, "common": level_change(trials),
            "bootstrap": {"resamples": BOOTSTRAP, "seed": SEED, "unit": "binary group", "interval": "percentile 90%"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("freeze", "run"))
    parser.add_argument("--panels", type=Path, nargs=3, required=True, help="level panels for O0, O1 and O2")
    parser.add_argument("--scripts", type=Path, nargs=3, required=True, help="BINSEC inputs for O0, O1 and O2")
    parser.add_argument("--binsec", type=Path, required=True)
    parser.add_argument("--freeze", type=Path)
    parser.add_argument("--memory-dir", type=Path, default=Path("/dev/shm"))
    args = parser.parse_args()
    tool = BinsecTool(args.binsec.resolve())
    panels = dict(zip(LEVELS, (p.resolve() for p in args.panels)))
    scripts = dict(zip(LEVELS, (p.resolve() for p in args.scripts)))
    if args.command == "freeze":
        output = new_dir("compile-level-freeze")
        write(output / "freeze.json", freeze_record(panels, scripts, tool))
        print(output)
        return 0
    frozen = read(args.freeze / "freeze.json")

    def verify():
        if freeze_record(panels, scripts, tool) != frozen:
            raise ValueError("Something changed since the freeze")

    verify()
    records = {level: read(panels[level] / "panel.json")["records"] for level in LEVELS}
    manifests = {level: read(scripts[level] / "manifest.json") for level in LEVELS}
    output = new_dir("compile-level-run")
    write(output / "plan.json", {"schema": "symbai.compile_level_plan.v1", "freeze": args.freeze.name,
                                 "freeze_sha256": file_hash(args.freeze / "freeze.json"),
                                 "levels": list(LEVELS), "arms": list(ARMS), "budget_seconds": sel.BUDGET_SECONDS})
    memory = Path(tempfile.mkdtemp(prefix="compile-level-", dir=str(args.memory_dir)))
    started = time.monotonic()
    try:
        for level in LEVELS:
            (memory / level).mkdir()
            for record in records[level]:
                shutil.copy(str(panels[level] / record["query"]["binary"]), str(memory / level))
                shutil.copy(str(scripts[level] / manifests[level]["cases"][record["case_id"]]["file"]),
                            str(memory / level))
        rows, replaced = run_trials(records, memory, manifests, tool, sel.BUDGET_SECONDS,
                                    lambda r: write(output / "records.json", r))
    finally:
        shutil.rmtree(str(memory))
    # ---------------- offline audit: the references are parsed only here
    verify()
    unconfirmed = []
    for level in LEVELS:
        references = read(panels[level] / "offline-references.json")["references"]
        capacities = {r["case_id"]: r["query"]["capacity"] for r in records[level]}
        subset = [r for r in rows if r["level"] == level]
        audit(subset, references, sel.BUDGET_SECONDS)
        for bad in (check_witnesses(subset, references, capacities, sel.BUDGET_SECONDS)
                    + audit_witnesses(subset, references, capacities, sel.BUDGET_SECONDS)):
            unconfirmed.append(dict(bad, level=level))
    write(output / "records.json", rows)
    summary = summarize(rows, sel.BUDGET_SECONDS, unconfirmed)
    summary.update(worker_replacements=replaced, session_seconds=time.monotonic() - started)
    write(output / "summary.json", summary)
    print(json.dumps(summary, indent=1))
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
