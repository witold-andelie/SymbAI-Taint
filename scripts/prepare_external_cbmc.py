#!/usr/bin/env python3
"""Prepare CBMC inputs for a Route B panel (runs on Windows, with the fixture compiler).

Each archived adapter is preprocessed by the compiler and flags that built the fixture, so headers
and macros are those of the binary. A harness then asserts the declared bound for x in [0, 255].
The Windows calling-convention keywords are defined as empty: x86-64 has one Windows convention and
CBMC does not parse them inside declarators. The GCC type names __uint128_t and __int128_t are
spelled as unsigned __int128 and __int128, which CBMC accepts. No reference or outcome is read or written.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SCRATCH = (ROOT.parent / ".scratch/selective_analysis").resolve()

CONVENTIONS = ("cdecl", "stdcall", "fastcall", "thiscall")
TYPE_NAMES = ("-D__uint128_t=unsigned __int128", "-D__int128_t=__int128")
HARNESS = {
    "S2": """
void cbmc_harness(void) {
    unsigned long long x;
    __CPROVER_assume(x <= 255ULL);
    unsigned long long index = probe_index(x);
    __CPROVER_assert(index < %dULL, "query");
}
""",
    # Juliet kernels may skip the write, and their native mode records the index of the write.
    "S1": """
void cbmc_harness(void) {
    unsigned long long x;
    __CPROVER_assume(x <= 255ULL);
    native_visited = 0;
    benchmark_step(x);
    __CPROVER_assert(!native_visited || native_index < %dULL, "query");
}
"""}


def harness(stratum, capacity):
    return HARNESS[stratum] % capacity


def find_spec(case_id, candidates):
    """Return (kernel id, spec): the case itself or the case without its capacity suffix."""
    if case_id in candidates:
        return case_id, candidates[case_id]["spec"]
    kernel, mark, capacity = case_id.rpartition("-cap")
    if not mark or not capacity.isdigit() or kernel not in candidates:
        raise ValueError("No build specification for " + case_id)
    return kernel, candidates[kernel]["spec"]


def find_adapter(case_id, kernel, spec, capacity, build):
    """The adapter of the case; the kernel adapter only at the kernel's default capacity."""
    if (build / (case_id + "-adapter.c")).exists():
        return case_id + "-adapter.c"
    if capacity != spec.get("capacity", 65536) or not (build / (kernel + "-adapter.c")).exists():
        raise ValueError("No adapter with the declared capacity for " + case_id)
    return kernel + "-adapter.c"


def dialect_flags():
    flags = list(TYPE_NAMES)
    for word in CONVENTIONS:
        for prefix in ("__", "_"):
            flags += ["-U" + prefix + word, "-D" + prefix + word + "="]
    return flags


def main():
    from src.selective_analysis import fixture_build as fixture
    from src.selective_analysis.contracts import file_hash

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--panel", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    panel, build, output = (p.resolve() for p in (args.panel, args.build, args.output))
    output.relative_to(SCRATCH)
    output.mkdir()
    records = json.loads((panel / "panel.json").read_bytes())["records"]
    candidates = {r["case_id"]: r for r in json.loads((build / "plan.json").read_bytes())["candidates"]}
    pins = {}
    if (panel / "selection.json").exists():
        pins = json.loads((panel / "selection.json").read_bytes())["pins"]["build_files"]
    cases = {}
    for record in records:
        case, capacity, stratum = record["case_id"], record["query"]["capacity"], record["stratum"]
        kernel, spec = find_spec(case, candidates)
        adapter = find_adapter(case, kernel, spec, capacity, build)
        adapter_hash = file_hash(build / adapter)
        if pins and pins.get(adapter) != adapter_hash:
            raise ValueError("Adapter differs from the panel pin: " + adapter)
        flags = list(spec.get("flags", fixture.FLAGS))
        for directory in spec.get("include_directories", []):
            flags += ["-I", os.path.relpath(str(ROOT / directory), str(build))]
        flags += dialect_flags() + (["-DCHECK_NATIVE"] if stratum == "S1" else [])
        done = subprocess.run(["gcc", "-E", "-P"] + flags + [adapter], cwd=str(build),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if done.returncode:
            raise RuntimeError(case + ": " + done.stderr.decode("utf-8", "replace")[-500:])
        text = done.stdout.replace(b"\r\n", b"\n") + harness(stratum, capacity).encode("ascii")
        (output / (case + ".i")).write_bytes(text)
        cases[case] = {"file": case + ".i", "sha256": file_hash(output / (case + ".i")),
                       "adapter": adapter, "adapter_sha256": adapter_hash, "capacity": capacity,
                       "stratum": stratum, "group": record["binary_group"]}
    manifest = {"schema": "symbai.external_cbmc_inputs.v1", "panel": panel.name, "build": build.name,
                "panel_sha256": file_hash(panel / "panel.json"), "script_sha256": file_hash(__file__),
                "compiler": {"version": fixture.cmd(["gcc", "--version"], ROOT).splitlines()[0],
                             "target": fixture.cmd(["gcc", "-dumpmachine"], ROOT).strip()},
                "neutralized_keywords": list(CONVENTIONS), "type_names": list(TYPE_NAMES),
                "cases": cases}
    (output / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("ascii"))
    print("prepared {} inputs in {}".format(len(cases), output))


if __name__ == "__main__":
    main()
