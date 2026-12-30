#!/usr/bin/env python3
"""Candidate projects of Study 11 from a Debian release, in a fixed random order (native, Windows).

``list`` reads the source and package indices of one Debian point release and writes every C package in the order of
the SHA-256 of its name, with the reason if it is excluded. ``fetch`` downloads a range of this list, checks the
SHA-256 of the index, and selects translation units by one rule for all packages. ``plan`` lists the functions for
the v5 panel builder. Nothing here compiles, runs or analyzes project code, and no checker is started.
"""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path
import re
import subprocess
import sys
import tarfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SALT = "symbai-study11:"
MIRROR = "https://deb.debian.org/debian/"
AGENT = "Mozilla/5.0 (compatible; research-script)"
MAX_ARCHIVE = 5_000_000
MAX_UNITS = 200
SEALED = ("utf8", "b64", "base64")
DIRECTORY_WORDS = ("test", "example", "bench", "fuzz", "demo", "tool")  # as in v5
BUNDLED = re.compile(r"^(third[-_]?party|3rd[-_]?party|vendor(ed)?|externals?|extern|deps|contrib|bundled|subprojects|gnulib|gl)$", re.I)
SOURCE = re.compile(r"\.(c|h|inc|def|tab)$", re.I)
INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"\n]+)[>"]', re.M)
MAIN = re.compile(r"\bmain\s*\([^;{}]*\)\s*\{", re.M)
COMMENT = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    Path(path).write_bytes((json.dumps(value, indent=1) + "\n").encode("ascii"))


def stanzas(path):
    with lzma.open(str(path), "rt", encoding="utf-8") as stream:
        for text in stream.read().split("\n\n"):
            entry, key = {}, None
            for line in text.split("\n"):
                if line[:1] in (" ", "\t") and key:
                    entry[key] += "\n" + line.strip()
                elif ":" in line:
                    key, value = line.split(":", 1)
                    entry[key] = value.strip()
            if entry:
                yield entry


def plain(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def previous_names(inventory):
    """Names and owners of every project that an earlier study used or looked at."""
    names, owners = set(), set()
    for item in inventory["projects"]:
        parts = item.lower().split("/")
        if len(parts) == 2:
            owners.add(parts[0])
        names.add(plain(parts[-1]))
        names.add(plain(re.sub(r"\.(c|h)$", "", parts[-1])))
    owners |= {o.lower() for o in inventory["owners"]}
    return {n for n in names if n}, owners


def exclusion(name, fields, names, owners):
    """Conservative: a shared name part of four letters or more excludes the package."""
    short = plain(name)
    stem = re.sub(r"^lib|[0-9.]+$|c$", "", short)
    if any(word in short for word in SEALED):
        return "sealed_name"
    if short in names or stem in names or any(len(n) >= 4 and n in short for n in names):
        return "earlier_project"
    links = " ".join(fields.get(k, "") for k in ("Homepage", "Vcs-Git", "Vcs-Browser")).lower()
    hosts = re.findall(r"(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/([\w.-]+)/([\w.-]+)", links)
    if any(owner in owners for owner, _ in hosts):
        return "earlier_author_family"
    if any(plain(re.sub(r"\.git$", "", repo)) in names for _, repo in hosts):
        return "earlier_project"
    return None


def make_list(snapshot, inventory):
    release = (snapshot / "Release").read_text(encoding="utf-8")
    pinned = dict((path, digest) for digest, path in re.findall(r"^ ([0-9a-f]{64}) +\d+ (\S+)$", release, re.M))
    for path in ("main/source/Sources.xz", "main/binary-amd64/Packages.xz"):
        if sha((snapshot / path.rsplit("/", 1)[1]).read_bytes()) != pinned[path]:
            raise ValueError("Index differs from the release file: " + path)
    languages = {}
    for entry in stanzas(snapshot / "Packages.xz"):
        source = entry.get("Source", entry["Package"]).split()[0]
        languages.setdefault(source, set()).update(re.findall(r"implemented-in::([\w+-]+)", entry.get("Tag", "")))
    names, owners = previous_names(inventory)
    rows = {}
    for entry in stanzas(snapshot / "Sources.xz"):
        name = entry["Package"]
        if languages.get(name) != {"c"} or entry.get("Extra-Source-Only") == "yes":
            continue
        archives = [line.split() for line in entry["Checksums-Sha256"].split("\n") if line]
        main = [a for a in archives if re.search(r"\.orig\.tar\.(gz|xz|bz2)$", a[2])] or [
            a for a in archives if re.search(r"\.tar\.(gz|xz|bz2)$", a[2]) and ".debian." not in a[2] and ".orig-" not in a[2]]
        row = {"package": name, "version": entry["Version"], "order": sha((SALT + name).encode()),
               "homepage": entry.get("Homepage", "")}
        reason = exclusion(name, entry, names, owners)
        if len(main) != 1:
            reason = reason or "no_single_archive"
        else:
            row.update(archive=entry["Directory"] + "/" + main[0][2], sha256=main[0][0], bytes=int(main[0][1]))
            if row["bytes"] > MAX_ARCHIVE:
                reason = reason or "archive_too_large"
        rows[name] = dict(row, excluded=reason)
    ordered = sorted(rows.values(), key=lambda r: r["order"])
    rank = 0
    for row in ordered:
        if not row["excluded"]:
            rank += 1
            row["rank"] = rank
    return {"schema": "symbai.width_candidates.v1", "release": dict(re.findall(r"^(Version|Codename|Date): (.+)$", release, re.M)),
            "release_sha256": sha((snapshot / "Release").read_bytes()), "indices": {k: pinned[k] for k in ("main/source/Sources.xz", "main/binary-amd64/Packages.xz")},
            "rule": "debtag implemented-in::c and no other language; order by SHA-256 of '%s' + package name" % SALT,
            "previous": {"projects": sorted(inventory["projects"]), "owners": sorted(owners)},
            "counts": {"c_packages": len(ordered), "eligible": rank}, "packages": ordered}


# ---------------- fetch

def unit_reason(path, text):
    parts = path.lower().split("/")
    if any(word in part for part in parts[:-1] for word in DIRECTORY_WORDS):
        return "excluded_directory"
    if any(BUNDLED.match(part) for part in parts[:-1]):
        return "bundled_code"
    if any(word in parts[-1] for word in ("test",) + SEALED):
        return "excluded_file_name"
    if MAIN.search(COMMENT.sub(" ", text)):
        return "defines_main"
    return None


def unpack(data, target):
    """Regular source files only, without the top folder, never outside the target."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as bundle:
        for member in bundle:
            parts = [p for p in member.name.split("/") if p not in ("", ".")][1:]
            if (not member.isfile() or not parts or ".." in parts or not SOURCE.search(parts[-1]) or member.size > 2_000_000
                    or any(re.search(r'[<>:"\\|?*\x00-\x1f]', p) or p.endswith((".", " ")) for p in parts)
                    or any(word in p.lower() for p in parts for word in SEALED)):
                continue
            path = target.joinpath(*parts)
            path.resolve().relative_to(target.resolve())
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(bundle.extractfile(member).read())
            files["/".join(parts)] = path
    return files


def include_directories(units, files, texts):
    """Every directory from which an include of a unit, or of a header it reaches, can be resolved."""
    headers = [f for f in files if not f.lower().endswith(".c")]
    found, seen, queue = set(), set(), list(units)
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        for wanted in INCLUDE.findall(texts(name)):
            wanted = re.sub(r"^(\.\.?/)+", "", wanted)
            for header in headers:
                if header == wanted or header.endswith("/" + wanted):
                    found.add(header[:-len(wanted)].rstrip("/") or ".")
                    queue.append(header)
    return sorted(found | {u.rsplit("/", 1)[0] if "/" in u else "." for u in units}), seen


def prepare(row, sources, cache):
    project = re.sub(r"[^A-Za-z0-9_-]", "_", row["package"])
    entry = {"project_id": project, "package": row["package"], "version": row["version"], "rank": row["rank"],
             "repository": MIRROR + row["archive"], "archive_sha256": row["sha256"], "unit_roots": ["**"], "defines": []}
    archive = cache / row["archive"].rsplit("/", 1)[1]
    if not archive.exists():
        subprocess.run(["curl", "-sS", "-f", "-L", "-A", AGENT, "--max-time", "600", "-o", str(archive), MIRROR + row["archive"]], check=True)
    data = archive.read_bytes()
    if sha(data) != row["sha256"]:
        raise ValueError("Archive differs from the index: " + row["package"])
    target = sources / project
    target.mkdir()
    files = unpack(data, target)
    texts = lambda name: files[name].read_text(encoding="utf-8", errors="replace")
    units, rejected = [], []
    for name in sorted(f for f in files if f.lower().endswith(".c")):
        reason = unit_reason(name, texts(name))
        (rejected.append({"unit": name, "reason": reason}) if reason else units.append(name))
    if len(units) > MAX_UNITS:
        keep = set(sorted(units, key=lambda u: sha((SALT + project + "/" + u).encode()))[:MAX_UNITS])
        rejected += [{"unit": u, "reason": "unit_cap"} for u in units if u not in keep]
        units = [u for u in units if u in keep]
    directories, reached = include_directories(units, files, texts)
    generated = []
    if any("config.h" in INCLUDE.findall(texts(u)) for u in reached) and not any(f.rsplit("/", 1)[-1] == "config.h" for f in files):
        folder = target / "symbai-generated"
        folder.mkdir()
        (folder / "config.h").write_bytes(b"/* empty: the package was not configured */\n")
        files["symbai-generated/config.h"] = folder / "config.h"
        reached.add("symbai-generated/config.h")
        directories.append("symbai-generated")
        generated.append("config.h")
    kept = sorted(set(units) | reached)
    entry.update(source_directory=relative(target), translation_units=units, rejected_units=rejected,
                 include_directories=directories, generated=generated, source_files={f: sha(files[f].read_bytes()) for f in kept},
                 dwarf_elf=None, status="pinned" if units else "dropped")
    if not units:
        entry["drop_reason"] = "no_translation_unit"
    return entry


def relative(path):
    import os
    return Path(os.path.relpath(str(Path(path).resolve()), str(ROOT))).as_posix()


def fetch(listing, first, last, output, cache):
    chosen = [r for r in listing["packages"] if first <= r.get("rank", 0) <= last]
    sources = output / "sources"
    sources.mkdir(parents=True)
    cache.mkdir(exist_ok=True)
    projects = []
    for row in chosen:
        try:
            entry = prepare(row, sources, cache)
        except (subprocess.CalledProcessError, tarfile.TarError, OSError) as error:
            entry = {"project_id": re.sub(r"[^A-Za-z0-9_-]", "_", row["package"]), "package": row["package"], "rank": row["rank"],
                     "status": "dropped", "drop_reason": "fetch_failed", "detail": str(error)[:300]}
        projects.append(entry)
        print("{:5} {:28} {:8} units={:3} dirs={:3} {}".format(entry["rank"], entry["project_id"][:28], entry["status"],
              len(entry.get("translation_units", [])), len(entry.get("include_directories", [])), entry.get("drop_reason", "")), flush=True)
    write(output / "sources-manifest.json", {"schema": "symbai.route_b_v5_sources.v1", "purpose": "width_study", "ranks": [first, last],
          "projects": projects, "compilation_performed": False})
    return projects


# ---------------- plan for the v5 panel builder

def body_key(definition):
    """The function text without comments and spaces, to find the same function in two projects."""
    return sha(re.sub(r"\s+", "", re.sub(r"/\*.*?\*/|//[^\n]*", " ", definition, flags=re.S)).encode())


def function_text(row, builder):
    source = (ROOT / row["source"]).read_text(encoding="utf-8-sig")
    first, last = builder.v4.definition_span(source, row["name"], row["line"])
    return source[first:last]


def earlier_functions(builder, plans):
    keys = {}
    for path in plans:
        plan = json.loads(path.read_bytes())
        mark = "study11:" if plan.get("purpose") == "width_study" else ""
        for row in plan["candidates"]:
            if row["stratum"] == "S2":
                try:
                    keys[body_key(function_text(row, builder))] = mark + row["case_id"]
                except (OSError, ValueError):
                    raise ValueError("Cannot read an earlier function: " + row["case_id"])
    return keys


def make_plan(manifest_path, earlier_plans):
    from scripts import build_route_b_v5_panel as builder

    fixture, manifest = builder.fixture, json.loads(manifest_path.read_bytes())
    plan = {"schema": "symbai.route_b_v5_plan.v1", "mode": "plan-only", "purpose": "width_study", "hashes": {}, "candidates": [],
            "rejections": [], "domain": {"minimum": 0, "maximum": 255}, "overlap_check": {"projects": {}},
            "compiler": {"version": fixture.cmd(["gcc", "--version"], ROOT).splitlines()[0],
                         "target": fixture.cmd(["gcc", "-dumpmachine"], ROOT).strip(), "default_flags": list(fixture.FLAGS)},
            "selection_inputs": {"sources_manifest": builder.relative(manifest_path)}}
    for path in (Path(__file__), builder.V4_PATH, Path(builder.__file__), manifest_path):
        builder.pin(plan, path)
    known = earlier_functions(builder, earlier_plans)
    for project in manifest["projects"]:
        single = dict(project)
        first = len(plan["candidates"])
        try:
            builder.select_projects(plan, [single], set())
        except (ValueError, UnicodeError, KeyError, IndexError) as error:
            del plan["candidates"][first:]
            builder.v4.reject(plan, {"case_id": project["project_id"], "stratum": "S2", "project": project["project_id"],
                                     "binary_group": project["project_id"]}, "project_not_readable", error)
            continue
        kept, seen = [], set()
        for row in plan["candidates"][first:]:
            key = body_key(function_text(row, builder))
            reason = ("duplicate_name" if row["case_id"] in seen else None if key not in known else
                      "function_of_an_earlier_study" if not known[key].startswith("study11:") else "function_of_an_earlier_candidate")
            if reason:
                builder.v4.reject(plan, {k: v for k, v in row.items() if k != "spec"}, reason, known.get(key))
                continue
            seen.add(row["case_id"])
            known[key] = "study11:" + row["case_id"]
            kept.append(row)
        plan["candidates"][first:] = kept
    plan["summary"] = builder.v4.summary(plan)
    builder.v4.verify_pins(plan)
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("list", "fetch", "plan"))
    parser.add_argument("--snapshot", type=Path, help="folder with Release, Sources.xz and Packages.xz")
    parser.add_argument("--inventory", type=Path, help="JSON with the projects and owners of earlier studies")
    parser.add_argument("--list", type=Path)
    parser.add_argument("--ranks", type=int, nargs=2)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--earlier", type=Path, nargs="*", default=[], help="plan.json files of earlier studies")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "list":
        listing = make_list(args.snapshot, json.loads(args.inventory.read_bytes()))
        write(args.output, listing)
        print(json.dumps(listing["counts"]), json.dumps({r: sum(p["excluded"] == r for p in listing["packages"])
              for r in sorted({p["excluded"] for p in listing["packages"] if p["excluded"]})}))
    elif args.command == "fetch":
        fetch(json.loads(args.list.read_bytes()), args.ranks[0], args.ranks[1], args.output.resolve(), args.cache.resolve())
    else:
        from scripts.build_route_b_v5_panel import fixture
        plan = make_plan(args.manifest.resolve(), args.earlier)
        args.output.mkdir()
        fixture.write_json(args.output / "plan.json", plan)
        print(json.dumps(plan["summary"]["rejections_by_reason"]), "candidates", len(plan["candidates"]),
              "in", len({r["project"] for r in plan["candidates"]}), "projects")


if __name__ == "__main__":
    main()
