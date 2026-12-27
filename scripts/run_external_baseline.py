#!/usr/bin/env python3
"""External baseline on the frozen v5 panel: preflight, freeze, run and report.

Protocol: benchmarks/selective_analysis/route_b/external_baseline_protocol.md. This study is
supplementary to v5 and changes no v5 decision. Run in WSL angr-env. Arms: F and C are the v5 fixed
orders on the unchanged v5 worker, run again in this session; CBMC and BINSEC are the external tools.
The references are hashed for the freeze check and parsed only after every trial is collected.
"""
import argparse
from collections import Counter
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
from scripts.run_route_b_v5_panel import BOOTSTRAP, DELTA_T, DELTA_V, SEED, audit, write
from src.selective_analysis.contracts import file_hash
from src.selective_analysis.external_tools import BinsecTool, CbmcTool, run_process

SCRATCH = (ROOT.parent / ".scratch/selective_analysis").resolve()
TOOLS = ("CBMC", "BINSEC")
ARMS = ("F", "C") + TOOLS
SESSION_LIMIT = 0.20
PINNED_CODE = ("scripts/run_external_baseline.py", "scripts/run_route_b_v5_panel.py",
               "src/selective_analysis/external_tools.py", "src/selective_analysis/v4_runner.py",
               "src/selective_analysis/v4_selector.py", "src/selective_analysis/finite_backends.py",
               "src/selective_analysis/local_bounds.py", "src/selective_analysis/operations.py",
               "src/selective_analysis/contracts.py", "src/selective_analysis/structural_features.py",
               "benchmarks/selective_analysis/route_b/external_baseline_protocol.md")


def read(path):
    return json.loads(Path(path).read_bytes())


def stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# ---------------- preflight and freeze

def preflight(inputs, executable):
    """Parse and convert every CBMC input without solving. No verdict is produced here."""
    rejected = []
    cases = read(inputs / "manifest.json")["cases"]
    for case, row in sorted(cases.items()):
        out, err, code = run_process([str(executable), "--LLP64", "--function", "cbmc_harness",
                                      "--show-loops", str(inputs / row["file"])], 60)
        if code != 0:
            rejected.append({"case": case, "exit_code": code, "tail": (out + err).strip()[-400:]})
    return {"schema": "symbai.external_preflight.v1", "inputs": len(cases), "rejected": rejected}


def hashes(directory):
    return {p.name: file_hash(p) for p in sorted(directory.iterdir()) if p.is_file()}


def freeze_record(tools, inputs, panel):
    record = {"schema": "symbai.external_freeze.v1", "panel": panel.name, "panel_files": hashes(panel),
              "code": {name: file_hash(ROOT / name) for name in PINNED_CODE}, "tools": {}}
    for name, tool in tools.items():
        manifest = read(inputs[name] / "manifest.json")
        if manifest["panel_sha256"] != record["panel_files"]["panel.json"]:
            raise ValueError("Inputs were prepared for another panel: " + name)
        record["tools"][name] = {
            "version": tool.version(), "settings": tool.settings(), "inputs": inputs[name].name,
            "files": {p.name: file_hash(p) for p in tool.files()}, "input_files": hashes(inputs[name])}
    return record


def verify_freeze(frozen, tools, inputs, panel):
    current = freeze_record(tools, inputs, panel)
    changed = [key for key in frozen if frozen[key] != current.get(key)]
    if changed or set(current) != set(frozen):
        raise ValueError("Changed since the freeze: " + ", ".join(changed))


# ---------------- run

def run_trials(records, panel_dir, input_dirs, manifests, tools, budget, save):
    """Collect every trial. Opens fixtures and prepared inputs only."""
    from src.selective_analysis.v4_runner import WarmWorker
    from src.selective_analysis import v4_selector as sel

    orders = {"F": sel.F_ORDER, "C": sel.C_ORDER}
    groups = sorted({r["binary_group"] for r in records})
    rows, replacements = [], []
    for repetition in (0, 1):
        for g_index, group in enumerate(groups):
            members = [r for r in records if r["binary_group"] == group]
            if repetition == 1:
                members.reverse()
            shift = (g_index + repetition) % len(ARMS)
            for arm in ARMS[shift:] + ARMS[:shift]:
                worker = WarmWorker() if arm in orders else None
                try:
                    for record in members:
                        case = record["case_id"]
                        row = {"case": case, "group": group, "stratum": record["stratum"], "arm": arm,
                               "repetition": repetition}
                        if worker:
                            query = dict(record["query"])
                            query["binary"] = str(panel_dir / query["binary"])
                            result = worker.run("{}|{}|{}".format(repetition, arm, case), query,
                                                orders[arm], budget)
                            row.update(status=result["status"], admitted=result["admitted"],
                                       charged_seconds=result["charged_seconds"],
                                       reason=result["final"].get("route"),
                                       backend=result["final"].get("backend"))
                        else:
                            result = tools[arm].run(input_dirs[arm] / manifests[arm]["cases"][case]["file"],
                                                    budget, panel_dir / record["query"]["binary"])
                            row.update({k: result[k] for k in (
                                "status", "admitted", "charged_seconds", "reason", "witness",
                                "attempts", "warnings")})
                        rows.append(row)
                finally:
                    if worker:
                        replacements.extend(worker.replacements)
                        worker.stop()
            save(rows)
        print("repetition {} collected ({} records)".format(repetition, len(rows)), flush=True)
    return rows, len(replacements)


def audit_witnesses(rows, references, capacities, budget):
    """A violation reported by a tool must name an input whose native index breaks the bound.

    Otherwise the trial is not verified and is charged at the budget, whether or not the outcome
    matches the reference. A wrong decision stays a wrong decision.
    """
    bad = []
    for r in rows:
        if r["arm"] not in TOOLS or r["status"] != "violation" or not r["admitted"]:
            continue
        indices, x = references[r["case"]]["indices"], r["witness"]
        index = indices[x] if x is not None and 0 <= x < len(indices) else None
        r["witness_confirmed"] = index is not None and index >= capacities[r["case"]]
        if not r["witness_confirmed"]:
            r.update(correct=None if r["correct"] else r["correct"], charged_for_m2=budget)
            bad.append({"case": r["case"], "arm": r["arm"], "repetition": r["repetition"], "witness": x})
    return bad


# ---------------- report

def best_of(entry, arms):
    """Hindsight choice: the cheaper correct arm, or the cheaper arm if none is correct."""
    costs = [entry[a]["charged_for_m2"] for a in arms if entry[a]["correct"]]
    return (min(costs), 1.0) if costs else (min(entry[a]["charged_for_m2"] for a in arms), 0.0)


def trial_table(rows):
    table = {}
    for r in rows:
        table.setdefault((r["case"], r["repetition"]), {})[r["arm"]] = r
    trials = []
    for (case, repetition), entry in sorted(table.items()):
        if set(entry) != set(ARMS):
            raise ValueError("Incomplete trial for %s repetition %d" % (case, repetition))
        cost = {a: entry[a]["charged_for_m2"] for a in ARMS}
        verified = {a: 1.0 if entry[a]["correct"] else 0.0 for a in ARMS}
        for tool in TOOLS:  # P for each pair of F and one tool
            cost["P_" + tool], verified["P_" + tool] = best_of(entry, ("F", tool))
        trials.append({"case": case, "repetition": repetition, "group": entry["F"]["group"],
                       "stratum": entry["F"]["stratum"], "cost": cost, "verified": verified})
    return trials


def totals(trials, arms):
    return {a: {"verified": sum(t["verified"][a] for t in trials),
                "charged_seconds": sum(t["cost"][a] for t in trials)} for a in arms}


def better_single(total, tool):
    """S: more verified trials, then less charged time."""
    return min(("F", tool), key=lambda a: (-total[a]["verified"], total[a]["charged_seconds"]))


def differences(trials, contrasts):
    """Per group: trial count and summed cost (t: x - y) or verified (v: x - y) differences."""
    groups = {}
    for t in trials:
        g = groups.setdefault(t["group"], [0] + [0.0] * len(contrasts))
        g[0] += 1
        for i, (kind, x, y) in enumerate(contrasts, 1):
            field = t["cost" if kind == "t" else "verified"]
            g[i] += field[x] - field[y]
    return groups


def bootstrap(trials, contrasts, resamples=BOOTSTRAP, seed=SEED):
    """v5 method: percentile cluster bootstrap over binary groups, one shared resample."""
    import random
    import numpy as np

    groups = differences(trials, contrasts)
    names = sorted(groups)
    rng = random.Random(seed)
    draws = []
    for _ in range(resamples):
        sample = [groups[rng.choice(names)] for _ in names]
        n = sum(g[0] for g in sample)
        draws.append([sum(g[i] for g in sample) / n for i in range(1, len(contrasts) + 1)])
    lower, upper = np.percentile(np.array(draws), [5, 95], axis=0)
    n = sum(g[0] for g in groups.values())
    return {"D_%s(%s,%s)" % c: {"estimate": sum(g[i + 1] for g in groups.values()) / n,
                                "lower90": float(lower[i]), "upper90": float(upper[i])}
            for i, c in enumerate(contrasts)}


def reading_rules(stats, wrong_arms, tool, single):
    pair = "P_" + tool
    t, v = stats["D_t(F,%s)" % tool], stats["D_v(%s,F)" % tool]
    room_t, room_v = stats["D_t(%s,%s)" % (single, pair)], stats["D_v(%s,%s)" % (pair, single)]
    a = tool not in wrong_arms and t["lower90"] > 0 and v["lower90"] > -DELTA_V
    b = "F" not in wrong_arms and t["upper90"] < DELTA_T and v["upper90"] < DELTA_V
    return {"A_T_faster_without_losing_verified": a, "B_T_not_better_beyond_margins": b,
            "C_no_clear_order": not a and not b,
            "selector_room_shown": room_t["lower90"] > DELTA_T or room_v["lower90"] > DELTA_V}


def session_check(new, recorded):
    out = {a: new[a]["charged_seconds"] / recorded[a]["M2_charged_seconds"] - 1 for a in ("F", "C")}
    return {"relative_change": out, "comparable": all(abs(x) <= SESSION_LIMIT for x in out.values())}


def summarize(rows, budget, recorded=None, unconfirmed=()):
    trials = trial_table(rows)
    columns = ARMS + tuple("P_" + tool for tool in TOOLS)
    total = totals(trials, columns)
    wrong = [{"case": r["case"], "arm": r["arm"], "repetition": r["repetition"], "status": r["status"]}
             for r in rows if r["correct"] is False]
    comparisons = {}
    for tool in TOOLS:
        single, pair = better_single(total, tool), "P_" + tool
        stats = bootstrap(trials, [("t", "F", tool), ("v", tool, "F"), ("t", single, pair),
                                   ("v", pair, single)])
        comparisons[tool] = {
            "better_single_arm": single, "contrasts": stats,
            "rules": reading_rules(stats, {w["arm"] for w in wrong} | {b["arm"] for b in unconfirmed},
                                   tool, single),
            "exactly_one_verified": [
                {"case": t["case"], "repetition": t["repetition"],
                 "verified": "F" if t["verified"]["F"] else tool}
                for t in trials if t["verified"]["F"] != t["verified"][tool]]}
    strata = {}
    for stratum in sorted({t["stratum"] for t in trials}):
        subset = [t for t in trials if t["stratum"] == stratum]
        strata[stratum] = dict(totals(subset, columns), trials_per_arm=len(subset))
    out = {"schema": "symbai.external_summary.v1", "trials_per_arm": len(trials),
           "groups": len({t["group"] for t in trials}), "budget_seconds": budget, "totals": total,
           "comparisons": comparisons, "by_stratum": strata, "wrong_decisions": wrong,
           "unconfirmed_witnesses": list(unconfirmed),
           "unknown_reasons": {a: dict(Counter(str(r["reason"]) for r in rows
                                               if r["arm"] == a and not r["decisive"])) for a in ARMS},
           "bootstrap": {"resamples": BOOTSTRAP, "seed": SEED, "unit": "binary group",
                         "interval": "percentile 90%"}}
    if recorded:
        out["recorded_v5_totals"] = recorded
        out["session_check"] = session_check(total, recorded)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("preflight", "freeze", "run"))
    parser.add_argument("--cbmc", type=Path, required=True, help="CBMC executable")
    parser.add_argument("--cbmc-inputs", type=Path, required=True)
    parser.add_argument("--binsec", type=Path, help="directory with binsec and lib/")
    parser.add_argument("--binsec-inputs", type=Path)
    parser.add_argument("--panel", type=Path)
    parser.add_argument("--freeze", type=Path, help="frozen directory (run)")
    parser.add_argument("--v5-run", type=Path, help="recorded v5 run, for the session check (run)")
    parser.add_argument("--memory-dir", type=Path, default=Path("/dev/shm"))
    args = parser.parse_args()
    if args.command == "preflight":
        result = preflight(args.cbmc_inputs.resolve(), args.cbmc)
        print(json.dumps(result, indent=1))
        return 1 if result["rejected"] else 0
    tools = {"CBMC": CbmcTool(args.cbmc.resolve()), "BINSEC": BinsecTool(args.binsec.resolve())}
    inputs = {"CBMC": args.cbmc_inputs.resolve(), "BINSEC": args.binsec_inputs.resolve()}
    panel = args.panel.resolve()
    if args.command == "freeze":
        record = freeze_record(tools, inputs, panel)
        output = SCRATCH / ("external-freeze-" + stamp())
        output.mkdir()
        write(output / "freeze.json", record)
        print(output)
        return 0
    from src.selective_analysis import v4_selector as sel

    frozen = read(args.freeze / "freeze.json")
    verify_freeze(frozen, tools, inputs, panel)
    records = read(panel / "panel.json")["records"]
    manifests = {name: read(path / "manifest.json") for name, path in inputs.items()}
    output = SCRATCH / ("external-run-" + stamp())
    output.mkdir()
    write(output / "plan.json", {"schema": "symbai.external_run_plan.v1", "freeze": args.freeze.name,
                                 "freeze_sha256": file_hash(args.freeze / "freeze.json"),
                                 "arms": list(ARMS), "budget_seconds": sel.BUDGET_SECONDS})
    memory = Path(tempfile.mkdtemp(prefix="external-", dir=str(args.memory_dir)))
    started = time.monotonic()
    try:
        for name in ("panel",) + TOOLS:
            (memory / name).mkdir()
        for record in records:
            shutil.copy(str(panel / record["query"]["binary"]), str(memory / "panel"))
            for name in TOOLS:
                shutil.copy(str(inputs[name] / manifests[name]["cases"][record["case_id"]]["file"]),
                            str(memory / name))
        rows, replaced = run_trials(records, memory / "panel", {n: memory / n for n in TOOLS}, manifests,
                                    tools, sel.BUDGET_SECONDS, lambda r: write(output / "records.json", r))
    finally:
        shutil.rmtree(str(memory))
    # ---------------- offline audit: the references are parsed only here
    verify_freeze(frozen, tools, inputs, panel)
    references = read(panel / "offline-references.json")["references"]
    audit(rows, references, sel.BUDGET_SECONDS)
    bad = audit_witnesses(rows, references, {r["case_id"]: r["query"]["capacity"] for r in records},
                          sel.BUDGET_SECONDS)
    write(output / "records.json", rows)
    recorded = read(args.v5_run / "summary.json")["totals"] if args.v5_run else None
    summary = summarize(rows, sel.BUDGET_SECONDS, recorded, bad)
    summary.update(worker_replacements=replaced, session_seconds=time.monotonic() - started)
    write(output / "summary.json", summary)
    print(output)
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
