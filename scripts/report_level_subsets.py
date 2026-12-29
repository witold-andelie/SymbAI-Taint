"""Report-only: headroom of the optimization-level and table-read studies on comparable subsets.

Added after both runs. It reads the published records only and prints, for each study and level, the
saving of the better order in hindsight over the symbolic-first order: on all queries of the set, on the
160 project queries built at -O1, and on the queries that are usable at all three levels. Bootstrap:
program groups, 10,000 resamples, seed 0, 90% percentile intervals.
"""
import json
from pathlib import Path

import numpy as np

RECORDS = Path(__file__).resolve().parents[1] / "benchmarks/selective_analysis/route_b/records"


def load(study):
    return json.loads((RECORDS / study / "records.json").read_text(encoding="utf-8"))


def table(rows, arms):
    trials = {}
    for x in rows:
        if x["arm"] in arms:
            trial = trials.setdefault((x["case"], x["repetition"]), {"group": x["group"]})
            trial[x["arm"]] = (x["charged_for_m2"], bool(x["correct"]))
    return trials


def hindsight(a, b):
    """The cheaper correct arm, or the cheaper arm if none is correct."""
    return min([t for t in (a, b) if t[1]] or [a, b])


def interval(trials, value):
    groups = {}
    for v in trials.values():
        groups.setdefault(v["group"], []).append(value(v))
    total = np.array([sum(groups[g]) for g in sorted(groups)])
    size = np.array([len(groups[g]) for g in sorted(groups)])
    pick = np.random.default_rng(0).integers(0, len(size), (10000, len(size)))
    means = total[pick].sum(1) / size[pick].sum(1)
    return (total.sum() / size.sum(), *np.percentile(means, [5, 95]))


def report(name, trials, first, second):
    best = {k: hindsight(v[first], v[second]) for k, v in trials.items()}
    time = interval(trials, lambda v: v[first][0] - hindsight(v[first], v[second])[0])
    verified = interval(trials, lambda v: hindsight(v[first], v[second])[1] - v[first][1])
    print(
        f"{name}: {len(trials)} trials, {len({k[0] for k in trials})} queries, "
        f"{len({v['group'] for v in trials.values()})} groups; "
        f"{first} {sum(v[first][1] for v in trials.values())} / {sum(v[first][0] for v in trials.values()):.1f} s; "
        f"hindsight {sum(b[1] for b in best.values())} / {sum(b[0] for b in best.values()):.1f} s; "
        "D_t %.4f [%.4f, %.4f] s; D_v %.4f [%.4f, %.4f]" % (*time, *verified)
    )


def main():
    studies = (
        ("study8-optimization-levels", "level", ("O0", "O1", "O2"), "FE", "CE"),
        ("study9-table-reads", "set", ("O0", "main", "O2"), "FR", "CR"),
        ("study10-emulation", "set", ("O0", "main", "O2"), "CU", "FU"),  # concrete-first is the reference here
        ("study10-emulation", "set", ("O0", "main", "O2"), "FU", "CU"),
    )
    for study, key, levels, first, second in studies:
        rows = load(study)
        sets = {l: table([x for x in rows if x[key] == l], (first, second)) for l in levels}
        for level, trials in sets.items():
            report(f"{study} {level}", trials, first, second)
        if "main" in sets:
            project = {k: v for k, v in sets["main"].items() if not k[0].startswith("CWE")}
            report(f"{study} main, project queries at -O1", project, first, second)
        shared = set.intersection(*({k[0] for k in t} for t in sets.values()))
        for level, trials in sets.items():
            report(f"{study} {level}, shared queries", {k: v for k, v in trials.items() if k[0] in shared}, first, second)


if __name__ == "__main__":
    main()
