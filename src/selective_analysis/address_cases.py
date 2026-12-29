"""Symbolic checker that reads tables by address, for input ranges that are too wide to list.

``table_reads.TableReadChecker`` evaluates a read address for every input and stops at 1,024 inputs. A table usually
has far fewer cells than the function has inputs. This module therefore asks the solver for the smallest and the
largest address that the read can have on the current path, reads every cell between them, and splits by the address.
The result is exact without looking at single inputs, because the address is always one of the cells. The input range
only enters through the path condition.

A read is left to the older behavior, and so ends in ``unknown`` instead of safe, if it is conditional, if it can hit
more than ``MAX_CELLS`` cells, or if one byte in the range is not a constant, for example because nobody has written it.
Ranges of at most 1,024 inputs are handled by ``table_reads`` as before. No earlier module is changed:
``AddressCaseWorker`` replaces the functions inside its own child process.
"""
import time

from . import finite_backends as fb
from . import table_reads
from . import v4_runner

MAX_CELLS = 1024  # as many as angr itself lists for one read


class AddressCaseChecker(table_reads.TableReadChecker):
    """``TableReadChecker`` that splits by address when the input range is too wide for it."""

    def new_state(self, concrete=None):
        state, symbols = super().new_state(concrete)
        if concrete is None and any(b.maximum - b.minimum >= table_reads.MAX_INPUTS for b in self.query.inputs):
            state.inspect.b("mem_read", when=self.angr.BP_BEFORE, action=self._read_cells)
        return state, symbols

    def _limit(self, state, address, start, sign):
        """The largest distance d such that the address can be start + sign * d, or None beyond the cell limit."""
        solver, bv = state.solver, self.claripy.BVV
        offset = address - start if sign > 0 else start - address
        # Distances are taken modulo 2^64, so every address lies within 2^63 in at least one direction.
        beyond = lambda d: solver.satisfiable(extra_constraints=(
            self.claripy.UGT(offset, bv(d, 64)), self.claripy.ULE(offset, bv(1 << 63, 64))))
        low, high = 0, 1
        while beyond(high - 1):
            low, high = high, 2 * high
            if low > 8 * MAX_CELLS:
                return None
        # Invariant: some distance is at least ``low`` (or low is 0), and none is ``high`` or more.
        while high - low > 1:
            middle = (low + high) // 2
            if beyond(middle - 1):
                low = middle
            else:
                high = middle
        return low

    def _read_cells(self, state):
        import claripy

        attrs = getattr(state.inspect, "attrs", state.inspect)
        address, length = attrs.mem_read_address, attrs.mem_read_length
        if (isinstance(address, int) or not address.symbolic or address.size() != 64
                or attrs.mem_read_condition is not None or not isinstance(length, int)
                or attrs.mem_read_endness not in ("Iend_LE", "Iend_BE")):
            return
        try:
            cells = self._cells_of(state, address, length, attrs.mem_read_endness)
        except (claripy.errors.ClaripyError, self.angr.errors.AngrError):
            return  # for example a solver timeout: the older behavior then marks the loss of precision
        if cells is not None:
            self.table_reads += 1
            state.inspect.mem_read_expr = self._cases(address, cells, 8 * length)

    def _cells_of(self, state, address, length, endness):
        """Runs (last address, value) that cover every address of the read, or None."""
        start = state.solver.eval(address)
        up, down = self._limit(state, address, start, 1), self._limit(state, address, start, -1)
        if up is None or down is None:
            return None
        low, high = start - down, start + up
        # Usually all addresses are a multiple of the element size away from each other.
        step = length if length > 1 and not state.solver.satisfiable(
            extra_constraints=((address - low) & (length - 1) != 0,)) else 1
        if low < 0 or high + length > 1 << 64 or (high - low) // step >= MAX_CELLS:
            return None
        block = state.memory.load(low, high - low + length, endness="Iend_BE", inspect=False, disable_actions=True)
        if block.op != "BVV":
            return None
        data = block.args[0].to_bytes(high - low + length, "big")
        order = "little" if endness == "Iend_LE" else "big"
        runs = []
        for offset in range(0, high - low + 1, step):
            value = int.from_bytes(data[offset:offset + length], order)
            if runs and runs[-1][1] == value:
                runs[-1] = (low + offset, value)
            else:
                runs.append((low + offset, value))
        return runs


def symbolic_address_cases(query, deadline, emit=fb._noop):
    """The frozen symbolic checker, run on ``AddressCaseChecker`` states."""
    used = []

    def build(contract):
        used.append(AddressCaseChecker(contract))
        return used[-1]

    frozen, fb.BinaryChecker = fb.BinaryChecker, build
    try:
        result = table_reads._symbolic_certificate(query, deadline, emit)
    finally:
        fb.BinaryChecker = frozen
    return dict(result, table_reads=sum(checker.table_reads for checker in used))


def _worker(connection):
    from . import emulated_enumeration

    emulated_enumeration.load_unicorn()  # before the worker reports that it is ready
    fb.symbolic_certificate = symbolic_address_cases  # this child process only
    fb.concrete_enumeration = emulated_enumeration.concrete_emulated
    v4_runner._worker(connection)


class AddressCaseWorker(v4_runner.WarmWorker):
    """The symbolic checker with reads by address and the emulated concrete checker."""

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
