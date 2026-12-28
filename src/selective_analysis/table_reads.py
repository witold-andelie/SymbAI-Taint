"""Symbolic checker that reads tables exactly, and a worker that uses it.

The frozen symbolic checker answers ``unknown`` instead of safe as soon as angr has to resolve a read
address that depends on the input, and angr asks the solver for one address after the other. A query has
one input with a small finite domain, so such a read can be evaluated without the solver: the address and
the value are computed for every input, and the result is an expression that is exact on the domain. This
module holds that variant for the supplementary table-read study
(``benchmarks/selective_analysis/route_b/table_read_protocol.md``). The frozen modules are not changed:
``TableReadWorker`` replaces the functions inside its own child process.

A read is left to the frozen behavior, and so ends in ``unknown`` instead of safe, if its address depends
on anything but the input, if the domain has more than ``MAX_INPUTS`` values, if the read is conditional,
or if the value is not constant for an input that can reach the read.
"""
import time

from . import early_stop
from . import finite_backends as fb
from . import v4_runner
from .operations import BinaryChecker

MAX_INPUTS = 1024  # width up to which angr itself resolves a symbolic read
_symbolic_certificate = fb.symbolic_certificate


class TableReadChecker(BinaryChecker):
    """``BinaryChecker`` whose symbolic states answer table reads before angr resolves the address."""

    def __init__(self, query):
        super().__init__(query)
        self.table_reads = 0
        self._addresses = {}

    def new_state(self, concrete=None):
        state, symbols = super().new_state(concrete)
        if concrete is None and len(self.query.inputs) == 1:
            (bounds,) = self.query.inputs
            if bounds.maximum - bounds.minimum < MAX_INPUTS:
                symbol, domain = symbols[bounds.register], range(bounds.minimum, bounds.maximum + 1)
                state.inspect.b("mem_read", when=self.angr.BP_BEFORE,
                                action=lambda current: self._read(current, symbol, domain))
        return state, symbols

    def _address_values(self, address, symbol, domain):
        """The address for every input, or None if it is not a function of the input alone."""
        key = address.hash()
        if key not in self._addresses:
            values = []
            for value in domain:
                concrete = self.claripy.replace(address, symbol, self.claripy.BVV(value, 64))
                if concrete.op != "BVV":
                    values = None
                    break
                values.append(concrete.args[0])
            self._addresses[key] = values
        return self._addresses[key]

    def _read(self, state, symbol, domain):
        attrs = getattr(state.inspect, "attrs", state.inspect)
        address, length = attrs.mem_read_address, attrs.mem_read_length
        if (isinstance(address, int) or not address.symbolic or attrs.mem_read_condition is not None
                or not isinstance(length, int) or address.variables != symbol.variables):
            return
        addresses = self._address_values(address, symbol, domain)
        if addresses is None:
            return
        loaded = {}
        for concrete in set(addresses):
            value = state.memory.load(concrete, length, endness=attrs.mem_read_endness, inspect=False,
                                      disable_actions=True)
            loaded[concrete] = value.args[0] if value.op == "BVV" else None
        values = [loaded[concrete] for concrete in addresses]
        missing = [x for x, value in zip(domain, values) if value is None]
        if missing and (len(missing) == len(values) or state.solver.satisfiable(
                extra_constraints=(self.claripy.Or(*[symbol == x for x in missing]),))):
            return
        # One case per run of equal values; an input that cannot get here joins the run before it.
        runs = []
        for x, value in zip(domain, values):
            if runs and (value is None or value == runs[-1][1] or runs[-1][1] is None):
                runs[-1] = (x, runs[-1][1] if value is None else value)
            else:
                runs.append((x, value))
        self.table_reads += 1
        state.inspect.mem_read_expr = self._cases(symbol, runs, 8 * length)

    def _cases(self, symbol, runs, bits):
        """Balanced case split over the runs, since a chain of 1,024 cases exceeds the recursion limit."""
        if len(runs) == 1:
            return self.claripy.BVV(runs[0][1], bits)
        middle = len(runs) // 2
        return self.claripy.If(self.claripy.ULE(symbol, runs[middle - 1][0]),
                               self._cases(symbol, runs[:middle], bits), self._cases(symbol, runs[middle:], bits))


def symbolic_table_reads(query, deadline, emit=fb._noop):
    """The frozen symbolic checker, run on ``TableReadChecker`` states."""
    used = []

    def build(contract):
        used.append(TableReadChecker(contract))
        return used[-1]

    frozen, fb.BinaryChecker = fb.BinaryChecker, build
    try:
        result = _symbolic_certificate(query, deadline, emit)
    finally:
        fb.BinaryChecker = frozen
    return dict(result, table_reads=sum(checker.table_reads for checker in used))


def _worker(connection):
    fb.symbolic_certificate = symbolic_table_reads  # this child process only
    fb.concrete_enumeration = early_stop.concrete_early_stop
    v4_runner._worker(connection)


class TableReadWorker(v4_runner.WarmWorker):
    """Both checkers in their improved form: exact table reads and early stop."""

    def start(self):
        """As ``WarmWorker.start``, with the child that uses the two improved checkers."""
        started = time.monotonic()
        parent, child = self.context.Pipe()
        self.process = self.context.Process(target=_worker, args=(child,), daemon=True)
        self.process.start()
        self.connection = parent
        if not parent.poll(300) or parent.recv().get("event") != "ready":
            raise RuntimeError("Worker did not become ready")
        return time.monotonic() - started
