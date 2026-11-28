#!/usr/bin/env python3
"""Report-only budget sensitivity of the recorded Route B v5 run (not pre-registered).

No backend is run. The v5 runner gives each request one deadline that the whole cascade shares,
and every solver call inside a backend is limited to the time that remains before that deadline.
A trial that became decisive after t seconds under the 3 s budget therefore executes the same
prefix, and gives the same answer, under any budget B >= t. Under a budget B below the recorded
budget, each recorded trial is truncated:
- decisive with charged time <= B: unchanged;
- otherwise: unknown, charged at B (the pre-registered rule for unknown or late requests).
The truncation ignores timing noise near B. Budgets above the recorded budget cannot be
reconstructed and are refused. At B equal to the recorded budget the script checks that it
reproduces the recorded summary totals and contrasts exactly.

--output is a new directory receiving budget.json, budget.md and, with --figure, budget.png.
"""
import argparse
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.run_route_b_v5_panel import (ARMS, BOOTSTRAP, SEED, bootstrap, contrast_sums,
                                         named, trial_table)

DEFAULT_BUDGETS = (0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 2.0, 2.5, 3.0)
REPORT_ARMS = ARMS + ("O",)


def file_sha256(path):
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def truncate(rows, budget):
    """Rows as they would have been audited under a smaller shared deadline."""
    out = []
    for r in rows:
        keep = bool(r["decisive"]) and r["charged_seconds"] <= budget
        t = dict(r)
        t["decisive"] = keep
        t["correct"] = r["correct"] if keep else None
        t["charged_for_m2"] = r["charged_seconds"] if keep else budget
        out.append(t)
    return out


def evaluate(rows, budget, resamples=BOOTSTRAP, seed=SEED):
    trials = trial_table(truncate(rows, budget), budget)
    totals = {a: {"M1_verified": sum(t["verified"][a] for t in trials),
                  "M2_charged_seconds": sum(t["cost"][a] for t in trials)} for a in REPORT_ARMS}
    stats = named(bootstrap(contrast_sums(trials), resamples, seed))
    return {"budget_seconds": budget, "trials_per_arm": len(trials), "totals": totals,
            "contrasts": stats}


def check_reproduces(result, summary, tolerance=1e-9):
    """At the recorded budget the reconstruction must equal the recorded summary."""
    for arm in REPORT_ARMS:
        for field in ("M1_verified", "M2_charged_seconds"):
            if abs(result["totals"][arm][field] - summary["totals"][arm][field]) > tolerance:
                raise ValueError("Reconstruction differs from the recorded totals: %s %s" % (arm, field))
    for name, value in summary["contrasts"].items():
        for field in ("estimate", "lower90", "upper90"):
            if abs(result["contrasts"][name][field] - value[field]) > tolerance:
                raise ValueError("Reconstruction differs from the recorded contrast: %s %s" % (name, field))


def render(report):
    lines = ["# Route B v5 budget sensitivity (report-only, not pre-registered)", "",
             "Source run: `%s` (records.json SHA-256 `%s`)." % (report["run"], report["records_sha256"]),
             "Recorded budget: %.2f s. Budgets below it are reconstructed by truncating each recorded "
             "trial at the shared request deadline; see the script docstring." % report["recorded_budget"],
             "Reconstruction at the recorded budget reproduces the recorded summary: %s." %
             ("yes" if report["reproduces_recorded_summary"] else "no"), "",
             "Totals over %d trials per arm (verified / charged seconds):" % report["rows"][0]["trials_per_arm"], "",
             "| Budget (s) | F | C | L | O |", "|---:|---|---|---|---|"]
    for row in report["rows"]:
        cells = ["%d / %.1f" % (row["totals"][a]["M1_verified"], row["totals"][a]["M2_charged_seconds"])
                 for a in REPORT_ARMS]
        lines.append("| %.2f | %s |" % (row["budget_seconds"], " | ".join(cells)))
    lines += ["", "Per-trial contrasts, point estimate [90%% group-bootstrap interval, %d resamples, seed %d]:"
              % (report["bootstrap"]["resamples"], report["bootstrap"]["seed"]), "",
              "| Budget (s) | D_t(F,O) s | D_v(O,F) | D_t(F,L) s | D_v(L,F) |", "|---:|---|---|---|---|"]
    for row in report["rows"]:
        c = row["contrasts"]
        cells = []
        for name, fmt in (("D_t(F,O)", "%.3f"), ("D_v(O,F)", "%.3f"), ("D_t(F,L)", "%.3f"), ("D_v(L,F)", "%.3f")):
            v = c[name]
            cells.append((fmt + " [" + fmt + ", " + fmt + "]") % (v["estimate"], v["lower90"], v["upper90"]))
        lines.append("| %.2f | %s |" % (row["budget_seconds"], " | ".join(cells)))
    lines += ["", "D_t(X,Y) is the mean charged-time difference X minus Y per trial; D_v(X,Y) is the mean "
              "verified-indicator difference X minus Y. No decision is computed here; the pre-registered "
              "decision is the one at the recorded budget in the run summary."]
    return "\n".join(lines) + "\n"


def plot(report, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    colors = {"F": "#eb6834", "C": "#9a9893", "L": "#2a78d6", "O": "#52514e"}
    labels = {"F": "F fixed: symbolic first", "C": "C fixed: concrete first", "L": "L learned order",
              "O": "O oracle (hindsight)"}
    n = report["rows"][0]["trials_per_arm"]
    budgets = [r["budget_seconds"] for r in report["rows"]]
    fig, (left, right) = plt.subplots(1, 2, figsize=(12, 4.6))
    for arm in REPORT_ARMS:
        ys = [100.0 * r["totals"][arm]["M1_verified"] / n for r in report["rows"]]
        left.plot(budgets, ys, marker="o", color=colors[arm], lw=2, ms=6, mec="#fcfcfb", mew=1.5,
                  ls="--" if arm == "O" else "-", label=labels[arm], zorder=3)
    left.set_xlabel("Budget per query (s)")
    left.set_ylabel("Verified trials (%% of %d)" % n)
    left.set_title("Verified trials by budget", loc="left", fontsize=11, weight="bold")
    left.legend(frameon=False, fontsize=9, loc="lower right")

    right.axhspan(-0.05, 0.05, color="#f3f2ee", zorder=0)
    right.axhline(0, color="#9a9893", lw=1, zorder=1)
    for name, color, label in (("D_t(F,O)", colors["F"], "F minus oracle (time O saves)"),
                               ("D_t(F,L)", colors["L"], "F minus L (negative: L slower)")):
        est = [r["contrasts"][name]["estimate"] for r in report["rows"]]
        lo = [r["contrasts"][name]["lower90"] for r in report["rows"]]
        hi = [r["contrasts"][name]["upper90"] for r in report["rows"]]
        right.fill_between(budgets, lo, hi, color=color, alpha=0.18, lw=0, zorder=2)
        right.plot(budgets, est, marker="o", color=color, lw=2, ms=6, mec="#fcfcfb", mew=1.5,
                   label=label, zorder=3)
    right.set_xlabel("Budget per query (s)")
    right.set_ylabel("Charged-time difference per trial (s)")
    right.set_title("Contrasts with 90% group-bootstrap bands", loc="left", fontsize=11, weight="bold")
    right.legend(frameon=False, fontsize=9, loc="lower left")
    right.text(budgets[0], 0.052, "pre-registered margin ±0.05 s (shaded)", fontsize=8.5,
               color="#52514e", va="bottom")
    for ax in (left, right):
        ax.grid(True, color="#e4e3df", lw=0.8, zorder=0)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
    fig.suptitle("Route B v5 budget sensitivity (report-only, reconstructed from the 3 s run)",
                 x=0.01, ha="left", fontsize=12.5, weight="bold")
    fig.tight_layout()
    fig.savefig(path, dpi=170, bbox_inches="tight")
    plt.close(fig)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--run", required=True, type=Path, help="v5 run directory (records.json, summary.json)")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--budgets", default=",".join(str(b) for b in DEFAULT_BUDGETS))
    parser.add_argument("--resamples", type=int, default=BOOTSTRAP)
    parser.add_argument("--figure", action="store_true")
    args = parser.parse_args(argv)

    if args.output.exists() and any(args.output.iterdir()):
        raise SystemExit("Output directory exists and is not empty: %s" % args.output)
    records_path, summary_path = args.run / "records.json", args.run / "summary.json"
    plan = json.loads((args.run / "plan.json").read_bytes())
    rows = json.loads(records_path.read_bytes())
    summary = json.loads(summary_path.read_bytes())
    recorded = float(plan["budget_seconds"])
    budgets = sorted({float(b) for b in args.budgets.split(",") if b.strip()} | {recorded})
    if budgets[0] <= 0 or budgets[-1] > recorded:
        raise SystemExit("Budgets must lie in (0, %.2f]" % recorded)

    results = [evaluate(rows, b, args.resamples) for b in budgets]
    reproduces = False
    if args.resamples == BOOTSTRAP:
        check_reproduces(results[-1], summary)
        reproduces = True
    report = {"schema": "symbai.route_b_v5_budget_sensitivity.v1", "report_only": True,
              "run": str(args.run), "records_sha256": file_sha256(records_path),
              "summary_sha256": file_sha256(summary_path), "recorded_budget": recorded,
              "bootstrap": {"resamples": args.resamples, "seed": SEED, "unit": "binary group",
                            "interval": "percentile 90%"},
              "reproduces_recorded_summary": reproduces, "rows": results}
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "budget.json").write_bytes((json.dumps(report, indent=2) + "\n").encode("ascii"))
    (args.output / "budget.md").write_bytes(render(report).encode("ascii"))
    if args.figure:
        plot(report, args.output / "budget.png")
    print(render(report))


if __name__ == "__main__":
    main()
