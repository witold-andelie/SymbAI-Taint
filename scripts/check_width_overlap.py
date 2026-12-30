#!/usr/bin/env python3
"""Overlap check of Study 11: do the new panels share a project, an author family or a function with an earlier study?

It repeats the exclusion of ``prepare_width_candidates.py`` on the finished panel and adds two checks that do not
use that inventory: every ``github.com/owner/name`` that occurs in the metadata of the earlier studies, and the text
of every function of the panel against all sources of the earlier studies and against the other functions of the
panel. The freeze of the study needs a report without findings. Files with a sealed name are never opened.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.assemble_width_panels import earlier_text, plain_text
from scripts.build_width_panel import WIDTHS
from scripts.prepare_width_candidates import SEALED, exclusion, function_text, plain, previous_names, stanzas
from scripts.run_early_stop import read
from src.selective_analysis.contracts import file_hash

LINK = re.compile(r"(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)[/:]([\w.-]+)/([\w.-]+)", re.I)
METADATA = ("cohort.json", "manifest.json", "plan.json", "panel.json", "sources.json", "sources-manifest.json")


def links(text):
    return {(owner.lower(), re.sub(r"\.git$", "", name.lower())) for owner, name in LINK.findall(text)}


def earlier_links(folders):
    """Repositories named in the metadata files of earlier studies, at most two levels below each folder."""
    found = set()
    for folder in folders:
        for path in sorted(p for name in METADATA for p in Path(folder).glob(name)):
            found |= links(path.read_text(encoding="utf-8", errors="replace"))
    return found


def check(panel_functions, packages, rows, inventory, listing, repositories, known):
    """Findings as text. ``rows`` maps a function to its plan row, ``packages`` a package to its stanza in the index."""
    findings, names_owners = [], previous_names(inventory)
    listed = {re.sub(r"[^A-Za-z0-9_-]", "_", p["package"]): p for p in listing["packages"]}
    owners, names = {o for o, _ in repositories}, {plain(n) for _, n in repositories}
    texts = {}
    for name, package in sorted(panel_functions.items()):
        text = plain_text(rows[name])
        if text in texts:
            findings.append("same text: %s and %s" % (name, texts[text]))
        texts[text] = name
        if text in known:
            findings.append("function of an earlier study: " + name)
    for package in sorted(set(panel_functions.values())):
        entry = listed.get(package)
        if entry is None or entry["excluded"] or "rank" not in entry:
            findings.append("not an eligible package of the list: " + package)
            continue
        stanza = packages[entry["package"]]
        reason = exclusion(entry["package"], stanza, *names_owners)
        if reason:
            findings.append("%s: %s" % (reason, package))
        mine = links(" ".join(stanza.get(k, "") for k in ("Homepage", "Vcs-Git", "Vcs-Browser")))
        if any(o in owners for o, _ in mine):
            findings.append("owner in the metadata of an earlier study: " + package)
        if plain(package) in names or any(plain(n) in names for _, n in mine):
            findings.append("project in the metadata of an earlier study: " + package)
        if any(word in plain(package) for word in SEALED):
            findings.append("sealed name: " + package)
    return findings


def families(packages, members):
    """Packages of the panel with the same repository owner. Reported, not a finding."""
    owners = {}
    for package in members:
        for owner, _ in links(" ".join(packages[package].get(k, "") for k in ("Homepage", "Vcs-Git", "Vcs-Browser"))):
            owners.setdefault(owner, set()).add(package)
    return {o: sorted(p) for o, p in sorted(owners.items()) if len(p) > 1}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panels", required=True, help="folder pattern of the finished panels with {width}")
    parser.add_argument("--plan", type=Path, nargs="+", required=True, help="plan.json of every batch at 2^8")
    parser.add_argument("--list", type=Path, required=True)
    parser.add_argument("--sources-index", type=Path, required=True, help="Sources.xz of the release")
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--earlier", type=Path, nargs="+", required=True, help="folders of the earlier studies")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    import scripts.build_route_b_v5_panel as builder

    folders = {str(w): Path(args.panels.format(width=w)) for w in WIDTHS}
    functions = {}
    for folder in folders.values():
        for d in read(folder / "selection.json")["decisions"]:
            if d["decision"] == "kept":
                functions[d["function"]] = d["package"]
    present = {r["case_id"].rsplit("-cap", 1)[0] for f in folders.values() for r in read(f / "panel.json")["records"]}
    if present != set(functions):
        raise ValueError("The panels and their selection differ")
    rows = {r["case_id"]: r for path in args.plan for r in read(path)["candidates"] if r["case_id"] in functions}
    listing = read(args.list)
    wanted = {p["package"] for p in listing["packages"]}
    packages = {s["Package"]: s for s in stanzas(args.sources_index) if s["Package"] in wanted}
    known, files = earlier_text(args.earlier)
    repositories = earlier_links(args.earlier)
    findings = check(functions, packages, {n: function_text(r, builder) for n, r in rows.items()}, read(args.inventory), listing, repositories, known)
    original = {re.sub(r"[^A-Za-z0-9_-]", "_", p["package"]): p["package"] for p in listing["packages"]}
    report = {"schema": "symbai.width_overlap.v1", "passed": not findings, "findings": findings,
              "panels": {w: file_hash(f / "panel.json") for w, f in folders.items()},
              "functions": len(functions), "packages": len(set(functions.values())), "earlier_source_files": files,
              "earlier_repositories": len(repositories), "earlier_projects": len(read(args.inventory)["projects"]),
              "same_owner_within_the_panel": families(packages, {original[p] for p in functions.values()}),
              "functions_per_package": dict(sorted(Counter(functions.values()).items()))}
    args.output.write_bytes((json.dumps(report, indent=1) + "\n").encode("ascii"))
    print(json.dumps({k: v for k, v in report.items() if k != "functions_per_package"}, indent=1))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
