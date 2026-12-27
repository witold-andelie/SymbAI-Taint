"""Adapters that run an external verifier on one finite-domain query under a shared deadline.

Every adapter returns the same record: status (``excluded_within_scope``, ``violation`` or
``unknown``), reason, witness, charged wall time, admission and the attempts. Charged time includes
process start and parsing. The process group is killed at the deadline, and a result that arrives
later is not admitted. Adapters read the prepared input only, never references.
"""
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import time

SAFE, VIOLATION, UNKNOWN = "excluded_within_scope", "violation", "unknown"
CBMC_OPTIONS = ("--LLP64", "--function", "cbmc_harness", "--no-standard-checks",
                "--unwinding-assertions", "--trace")
CBMC_STEPS = (2, 9, 33, 65, 257)
BINSEC_OPTIONS = ("-sse", "-sse-no-screen", "-sse-depth", "100000", "-sse-jump-enum", "256")
RETURN_ADDRESS = 0xF0000000

_QUERY = re.compile(r"^\[cbmc_harness\.assertion\.\d+\].*\bquery: (SUCCESS|FAILURE)\s*$", re.M)
_UNWIND = re.compile(r"^\[.*\bunwinding assertion\b.*: (SUCCESS|FAILURE)\s*$", re.M)  # loops, recursion
_NO_BODY = re.compile(r"no body for (?:function|callee) '?([\w.$]+)")
# The first value of x in the harness; kernels often have their own variable x.
_X = re.compile(r"^State \d+ [^\n]*\bfunction cbmc_harness\b[^\n]*\n-+\n\s+x=(\d+)", re.M)


def run_process(command, seconds, cwd=None):
    """Return (stdout, stderr, exit code or None on timeout); kill the whole group at the limit."""
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, cwd=cwd, start_new_session=os.name == "posix")
    try:
        out, err = process.communicate(timeout=max(seconds, 0.001))
        code = process.returncode
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
        out, err = process.communicate()
        code = None
    return out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), code


def parse_cbmc(out, err, code):
    """Verdict of one CBMC call: a failed query is final; safe needs all loops fully unwound."""
    warnings = sorted(set(_NO_BODY.findall(out + "\n" + err)))
    base = {"witness": None, "warnings": warnings}
    if code == 6:
        return dict(base, status=UNKNOWN, reason="parse_error")
    if code not in (0, 10):
        return dict(base, status=UNKNOWN, reason="tool_error")
    query = _QUERY.findall(out)
    if len(query) != 1:
        return dict(base, status=UNKNOWN, reason="no_verdict")
    if query[0] == "FAILURE":
        # Several traces may be printed; the one of the query names its assertion in the header.
        section = re.search(r"^Trace for cbmc_harness\.assertion\.\d+:$(.*?)(?=^Trace for |\Z)",
                            out, re.M | re.S)
        values = _X.findall(section.group(1) if section else "")
        return dict(base, status=VIOLATION, reason=None, witness=int(values[0]) if values else None)
    if "FAILURE" in _UNWIND.findall(out):
        return dict(base, status=UNKNOWN, reason="unwinding_incomplete")
    if code != 0:
        return dict(base, status=UNKNOWN, reason="tool_error")
    if warnings:  # CBMC ignores the side effects of a function without a body
        return dict(base, status=UNKNOWN, reason="missing_body")
    return dict(base, status=SAFE, reason=None)


def finish(result, started, budget_seconds, attempts, warnings):
    """Common record; a decisive result after the deadline is not admitted."""
    charged = time.monotonic() - started
    admitted = charged <= budget_seconds
    if not admitted and result["status"] != UNKNOWN:
        result = {"status": UNKNOWN, "reason": "late_result", "witness": None}
    return dict(result, charged_seconds=charged, admitted=admitted, attempts=attempts,
                warnings=sorted(warnings))


class CbmcTool:
    name = "CBMC"

    def __init__(self, executable, steps=CBMC_STEPS):
        self.executable, self.steps = str(executable), tuple(steps)

    def settings(self):
        return {"options": list(CBMC_OPTIONS), "unwind_steps": list(self.steps)}

    def files(self):
        return [Path(self.executable)]

    def version(self):
        return run_process([self.executable, "--version"], 60)[0].strip()

    def run(self, path, budget_seconds, binary=None):
        started = time.monotonic()
        deadline = started + budget_seconds
        attempts, result = [], {"status": UNKNOWN, "reason": "timeout", "witness": None}
        warnings = set()
        for step in self.steps:
            now = time.monotonic()
            if now >= deadline:
                result = {"status": UNKNOWN, "reason": "timeout", "witness": None}
                break
            out, err, code = run_process([self.executable, str(path)] + list(CBMC_OPTIONS)
                                         + ["--unwind", str(step)], deadline - now)
            verdict = ({"status": UNKNOWN, "reason": "timeout", "witness": None, "warnings": []}
                       if code is None else parse_cbmc(out, err, code))
            warnings.update(verdict.pop("warnings"))
            result = verdict
            attempts.append({"step": step, "seconds": time.monotonic() - now, "exit_code": code,
                             "status": verdict["status"], "reason": verdict["reason"]})
            if verdict["reason"] != "unwinding_incomplete":
                break
        return finish(result, started, budget_seconds, attempts, warnings)


# ---------------- BINSEC

def binsec_script(query, image):
    """Script for one query, from the query contract and the ELF bytes only.

    Segments are loaded with their memory size, so BINSEC fills uninitialized data with zeros as a
    loader does. The path stops at the first visit of the write or at the return of the function.
    """
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs, x86_const as x86

    count, = struct.unpack_from("<H", image, 56)
    segments = [struct.unpack_from("<IIQQQQQQ", image, 64 + 56 * i) for i in range(count)]
    base = min(s[3] for s in segments)
    write, target = base + query["write_rva"], base + query["object_rva"]
    code = next(s for s in segments if s[1] & 1 and s[3] <= write < s[3] + s[5])
    offset = code[2] + write - code[3]
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    store = next(decoder.disasm(image[offset:offset + 15], write))
    memory = store.operands[0].mem
    if store.operands[0].type != x86.X86_OP_MEM or store.operands[0].size != 1 or memory.segment:
        raise ValueError("The query write is not a plain one-byte store")
    terms, displacement = [], memory.disp
    if memory.base == x86.X86_REG_RIP:
        displacement += store.address + store.size
    elif memory.base:
        terms.append(store.reg_name(memory.base))
    if memory.index:
        index = store.reg_name(memory.index)
        terms.append(index if memory.scale == 1 else "(%s * %d<64>)" % (index, memory.scale))
    terms.append("0x%x<64>" % (displacement % (1 << 64)))
    bounds, = query["inputs"]
    if bounds["register"] != "rdi" or bounds["minimum"] != 0:
        raise ValueError("Unsupported input contract")
    lines = ["starting from 0x%x" % (base + query["entry_rva"]), "with concrete stack pointer"]
    lines += ["@[0x%x, %d] from file" % (s[3], s[6]) for s in segments if s[3] != base and s[6]]
    lines += ["@[rsp, 8] := 0x%x<64>" % RETURN_ADDRESS, "rdi := nondet as x",
              "assume x <=u %d" % bounds["maximum"],
              "at 0x%x assert (%s) - 0x%x <u %d" % (write, " + ".join(terms), target, query["capacity"]),
              "halt at 0x%x" % write, "halt at 0x%x" % RETURN_ADDRESS, "explore all"]
    return "\n".join(lines) + "\n"


def _count(name, text):
    found = re.findall(r"^\s+%s\s+(\d+)\s*$" % re.escape(name), text, re.M)
    return [int(x) for x in found]


def parse_binsec(out, err, code):
    """A failed assertion with a model is a violation; safe needs a complete, clean exploration."""
    text = out + "\n" + err
    warnings = sorted({line.strip()[:160] for line in text.splitlines() if ":warning]" in line})
    base = {"witness": None, "warnings": warnings}
    if code != 0 or ":fatal]" in text:
        return dict(base, status=UNKNOWN, reason="tool_error")
    failure = re.search(r"Assertion failed @ 0x[0-9a-f]+.*?--- Model ---.*?^\s+x!1 : 0x([0-9a-f]+)\s*$",
                        text, re.M | re.S)
    if failure:
        return dict(base, status=VIOLATION, reason=None, witness=int(failure.group(1), 16))
    paths = _count("completed/cut paths", text)
    clean = ("Empty path worklist" in text and len(paths) == 1 and paths[0] > 0
             and _count("pending paths", text) == [0] and _count("discontinued paths", text) == [0]
             and _count("unknown", text) == [0] and _count("failed assertions", text) == [0]
             and ":error]" not in text and "Threat to completeness" not in text and not warnings)
    return dict(base, status=SAFE, reason=None) if clean else dict(
        base, status=UNKNOWN, reason="incomplete_exploration")


class BinsecTool:
    """BINSEC from the official container image, started through the runtime libraries of the image."""
    name = "BINSEC"

    def __init__(self, directory):
        self.directory = Path(directory)
        library = self.directory / "lib"
        self.command = [str(library / "ld-linux-x86-64.so.2"), "--library-path", str(library),
                        str(self.directory / "binsec")]
        self.executable = str(self.directory)

    def settings(self):
        return {"options": list(BINSEC_OPTIONS)}

    def files(self):
        return [self.directory / "binsec"] + sorted((self.directory / "lib").iterdir())

    def version(self):
        return run_process(self.command + ["-version"], 60)[0].strip()

    def run(self, path, budget_seconds, binary=None):
        started = time.monotonic()
        out, err, code = run_process(self.command + list(BINSEC_OPTIONS)
                                     + ["-sse-script", str(path), str(binary)], budget_seconds)
        result = ({"status": UNKNOWN, "reason": "timeout", "witness": None, "warnings": []}
                  if code is None else parse_binsec(out, err, code))
        warnings = result.pop("warnings")
        attempts = [{"seconds": time.monotonic() - started, "exit_code": code,
                     "status": result["status"], "reason": result["reason"]}]
        return finish(result, started, budget_seconds, attempts, warnings)
