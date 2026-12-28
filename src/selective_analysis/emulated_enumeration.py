"""Concrete checker that runs the function in the Unicorn CPU emulator, and a worker that uses it.

``finite_backends.ConcreteFirstWrite`` executes every input in angr, one lifted block after the other in
Python. This module answers the same question with an emulator, for the supplementary study in
``benchmarks/selective_analysis/route_b/emulation_protocol.md``. The frozen modules are not changed:
``EmulatedWorker`` replaces the functions inside its own child process.

The meaning of an answer is that of ``early_stop.concrete_early_stop``: inputs in ascending order, only the
first visit of the write counts, at most ``MAX_STEPS`` instructions per input, violation at the first write
outside the object, and safe only if every input reaches the write inside it.

angr treats a register or a byte that nobody has written as unknown and stops if the result depends on it.
An emulator has some value everywhere. Every input is therefore run once for each of the ``FILLS``, which
give all such places a different content, and an input counts only if the path and the write address are the
same in all runs. This finds a dependence that shows for one of the fills. It is a test and not a proof.
"""
import os
import sys
import time

from . import finite_backends as fb
from . import table_reads
from . import v4_runner
from .local_bounds import LocalBoundsChecker

PAGE = 0x1000
STACK, STACK_SIZE = 0x7FFF_0000_0000, 0x10000
STACK_POINTER = STACK + STACK_SIZE - 0x1008  # as after a call: 16 n + 8
RETURN_ADDRESS = 0x7EEE_0000_0000  # never mapped
# All zero, all one, and a value that is positive at every operand width.
FILLS = (bytes(8), b"\xff" * 8, bytes.fromhex("351d29476b1e3c5a"))
FLAGS_FIXED, FLAGS_FREE = 0x202, 0x8D5  # interrupt flag and constant bit; CF PF AF ZF SF OF
GENERAL = ("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15")
# Results that depend on the machine and not on the program, or that leave the function.
OUTSIDE = frozenset(("syscall", "sysenter", "sysexit", "sysret", "int", "int1", "int3", "into", "ud2", "hlt",
                     "cpuid", "rdtsc", "rdtscp", "rdrand", "rdseed", "rdpmc", "rdpid", "xgetbv", "in", "out",
                     "insb", "insd", "insw", "outsb", "outsd", "outsw", "wrfsbase", "wrgsbase", "rdfsbase",
                     "rdgsbase"))


def load_unicorn():
    """Import Unicorn after angr, so that angr is the same with and without it.

    ``SYMBAI_UNICORN_PATH`` names a folder with Unicorn if it is not installed in the environment.
    """
    import angr  # noqa: F401
    extra = os.environ.get("SYMBAI_UNICORN_PATH")
    if extra and extra not in sys.path:
        sys.path.append(extra)
    import unicorn
    from unicorn import x86_const
    return unicorn, x86_const


class Machine:
    """One emulator whose registers and memory start from one fill for every input."""

    def __init__(self, image, target, entry, address_of, inspect_block, fill):
        self.uc_module, self.regs = load_unicorn()
        uc, x86 = self.uc_module, self.regs
        self.target, self.entry, self.address_of, self.inspect_block = target, entry, address_of, inspect_block
        self.uc = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        self.uc.ctl_set_cpu_model(x86.UC_CPU_X86_HASWELL)  # tzcnt and lzcnt as on current processors
        self.memory = {}
        stack = bytearray(fill * (STACK_SIZE // 8))
        offset = STACK_POINTER - STACK
        stack[offset:offset + 8] = RETURN_ADDRESS.to_bytes(8, "little")
        for base, size, protection, parts in image + [(STACK, STACK_SIZE, 6, [(0, bytes(stack))])]:
            content = bytearray(fill * (size // 8))
            for start, data in parts:
                content[start:start + len(data)] = data
            self.uc.mem_map(base, size, (uc.UC_PROT_READ if protection & 4 else 0)
                            | (uc.UC_PROT_WRITE if protection & 2 else 0) | (uc.UC_PROT_EXEC if protection & 1 else 0))
            self.uc.mem_write(base, bytes(content))
            self.memory[base] = bytes(content)
        value = int.from_bytes(fill, "little")
        for name in GENERAL:
            self.uc.reg_write(getattr(x86, "UC_X86_REG_" + name), value)
        for n in range(16):
            self.uc.reg_write(getattr(x86, "UC_X86_REG_XMM%d" % n), value | value << 64)
        self.uc.reg_write(x86.UC_X86_REG_EFLAGS, FLAGS_FIXED | (value & FLAGS_FREE))
        self.uc.reg_write(x86.UC_X86_REG_RSP, STACK_POINTER)
        self.initial = self.uc.context_save()
        self.path, self.written, self.reason = [], [], None
        self.uc.hook_add(uc.UC_HOOK_BLOCK, self._block)
        self.uc.hook_add(uc.UC_HOOK_MEM_WRITE, self._write)

    def _block(self, machine, address, size, _):
        self.path.append(address)
        reason = self.inspect_block(address, size)
        if reason:
            self.reason = reason
            machine.emu_stop()

    def _write(self, machine, access, address, size, value, _):
        self.written.append((address, size))

    def restore(self):
        """Undo every write of the last input. A write that crosses a region restores both parts."""
        for address, size in self.written:
            for base, content in self.memory.items():
                start, end = max(address, base), min(address + size, base + len(content))
                if start < end:
                    self.uc.mem_write(start, content[start - base:end - base])
        self.written = []

    def run(self, value):
        """The path and the address of the first write for one input."""
        self.path, self.reason = [], None
        self.uc.context_restore(self.initial)
        self.uc.reg_write(self.regs.UC_X86_REG_RDI, value)
        try:
            if self.entry != self.target:
                # The frozen checker needs the write as instruction MAX_STEPS at the latest.
                self.uc.emu_start(self.entry, self.target, count=fb.MAX_STEPS - 1)
                if self.reason:
                    raise fb.IncompleteExecution(self.reason)
                if self.uc.reg_read(self.regs.UC_X86_REG_RIP) != self.target:
                    raise fb.IncompleteExecution("instruction_depth")
            return tuple(self.path), self.address_of(self)
        except self.uc_module.UcError as error:
            raise fb.IncompleteExecution("emulator_%d" % error.errno) from error
        finally:
            self.restore()


class EmulatedFirstWrite:
    """The first write of a query for one input, or ``IncompleteExecution`` where angr would not know it."""

    def __init__(self, query):
        self.loader = LocalBoundsChecker(query)  # hash, layout and form of the write, as the other checkers
        self.query, self.object = query, self.loader.object
        target, entry = self.loader.target, self.loader.base + query.entry_rva
        insn = self.loader.decode(target)
        if insn.mnemonic != "mov" or insn.operands[0].size != 1:
            raise ValueError("Expected the frozen ordinary byte marker write")
        self.known_blocks = {}
        image, address_of = self._image(), self._address(insn)
        self.machines = [Machine(image, target, entry, address_of, self.inspect_block, fill) for fill in FILLS]

    def _image(self):
        """Page-aligned regions as (base, size, protection, [(offset, bytes)]); what no segment sets is left out."""
        from io import BytesIO
        from pathlib import Path
        from elftools.elf.elffile import ELFFile

        elf = ELFFile(BytesIO(Path(self.query.binary).read_bytes()))
        loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        bias = self.loader.base - (min(s["p_vaddr"] for s in loads) & ~(PAGE - 1))
        regions = []
        for s in sorted(loads, key=lambda s: s["p_vaddr"]):
            start = s["p_vaddr"] + bias
            base, end = start & ~(PAGE - 1), (start + s["p_memsz"] + PAGE - 1) & ~(PAGE - 1)
            if regions and base < regions[-1][0] + regions[-1][1]:
                raise fb.IncompleteExecution("segments_share_a_page")
            if end > base:
                regions.append((base, end - base, s["p_flags"],
                                [(start - base, s.data() + bytes(s["p_memsz"] - s["p_filesz"]))]))
        return regions

    @staticmethod
    def _address(insn):
        _, x86 = load_unicorn()
        memory, parts = insn.operands[0].mem, []
        constant = memory.disp
        for register, scale in ((memory.base, 1), (memory.index, memory.scale)):
            if register:
                name = insn.reg_name(register)
                if name == "rip":
                    constant += insn.address + insn.size
                else:
                    parts.append((getattr(x86, "UC_X86_REG_" + name.upper()), scale))

        def address(machine):
            return (constant + sum(machine.uc.reg_read(r) * scale for r, scale in parts)) % (1 << 64)
        return address

    def inspect_block(self, address, size):
        """The reason why a block is outside the subset, or None. Every block is decoded once."""
        key = address, size
        if key not in self.known_blocks:
            self.known_blocks[key] = self._judge(address, size)
        return self.known_blocks[key]

    def _judge(self, address, size):
        code = [data[address - start:address - start + size] for start, data in self.loader.segments
                if start <= address and address + size <= start + len(data)]
        if len(code) != 1:
            return "execution_outside_initialized_code"
        decoded = 0
        for insn in self.loader.decoder.disasm(code[0], address):
            decoded += insn.size
            if insn.mnemonic.split()[-1] in OUTSIDE or insn.mnemonic in OUTSIDE:
                return "system_or_machine_dependent_instruction"
            if any(o.type == self.loader.x86.X86_OP_MEM and o.mem.segment in (self.loader.x86.X86_REG_FS,
                   self.loader.x86.X86_REG_GS) for o in insn.operands):
                return "thread_local_access"
        return None if decoded == size else "instruction_decode_failed"

    def observe(self, value):
        first = None
        for machine in self.machines:
            outcome = machine.run(value)
            if first is None:
                first = outcome
            elif outcome != first:
                raise fb.IncompleteExecution("depends_on_uninitialized_state")
        path, address = first
        return {"input": value, "address": address, "within_object": 0 <= address - self.object < self.query.capacity,
                "blocks": len(path)}


def concrete_emulated(query, deadline, emit=fb._noop):
    """As ``early_stop.concrete_early_stop``, with the emulator."""
    unknown = observed = 0
    started = time.monotonic()
    emit("producer_started")
    try:
        checker = EmulatedFirstWrite(query)
    except fb.IncompleteExecution as error:
        return {"status": "unknown", "route": "concrete_incomplete", "in_time": time.monotonic() < deadline,
                "witness": None, "inputs_run": 0, "inputs_unresolved": 0, "unresolved_reasons": [str(error)]}
    (bounds,) = query.inputs
    if bounds.register != "rdi":
        raise ValueError("The concrete checkers pass the input in rdi")
    reasons = set()
    for value in range(bounds.minimum, bounds.maximum + 1):
        if time.monotonic() >= deadline:
            return {"status": "unknown", "route": "budget_expired", "in_time": False}
        try:
            observation = checker.observe(value)
        except fb.IncompleteExecution as error:
            emit("input_unresolved", input=value, reason=str(error))
            reasons.add(str(error))
            unknown += 1
            continue
        observed += 1
        emit("first_write_observed", **observation)
        if not observation["within_object"]:
            emit("producer_finished", status="violation", complete=False, paths_checked=observed,
                 producer_seconds=time.monotonic() - started)
            return {"status": "violation", "route": "early_stop", "in_time": time.monotonic() < deadline,
                    "witness": value, "inputs_run": observed + unknown, "inputs_unresolved": unknown,
                    "unresolved_reasons": sorted(reasons)}
    status = fb.PROVEN if observed and not unknown else "unknown"
    emit("producer_finished", status=status, complete=not unknown, paths_checked=observed,
         producer_seconds=time.monotonic() - started)
    return {"status": status, "route": "exact_enumeration" if status == fb.PROVEN else "concrete_incomplete",
            "in_time": time.monotonic() < deadline, "witness": None, "inputs_run": observed + unknown,
            "inputs_unresolved": unknown, "unresolved_reasons": sorted(reasons)}


def _worker(connection):
    load_unicorn()  # before the worker reports that it is ready
    fb.symbolic_certificate = table_reads.symbolic_table_reads  # this child process only
    fb.concrete_enumeration = concrete_emulated
    v4_runner._worker(connection)


class EmulatedWorker(v4_runner.WarmWorker):
    """The symbolic checker with exact table reads and the emulated concrete checker."""

    def start(self):
        """As ``WarmWorker.start``, with the child that uses these two checkers."""
        started = time.monotonic()
        parent, child = self.context.Pipe()
        self.process = self.context.Process(target=_worker, args=(child,), daemon=True)
        self.process.start()
        self.connection = parent
        if not parent.poll(300) or parent.recv().get("event") != "ready":
            raise RuntimeError("Worker did not become ready")
        return time.monotonic() - started
