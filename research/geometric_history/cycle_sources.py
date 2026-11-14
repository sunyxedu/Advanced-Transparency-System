"""Resettable native sources for causal, cycle-major local matrices.

The block callback's own computation, inputs and workspace must be charged.
Only current/previous blocks are retained here. This is not a RAM compiler.
"""

from .counted_history import require
from .cycle_index import slot_at
from .recomputed_lincheck import LincheckStreams


class CycleSources:
    def __init__(self, index, blocks):
        self.index, self.field, self.blocks = index, index.field, blocks
        self.stats = dict(passes=0, blocks=0, wire_values=0, row_values=0,
                          active_terms=0, peak_adapter_blocks=0)

    def checked_blocks(self):
        missing, stream = object(), iter(self.blocks())
        self.stats['passes'] += 1
        for _ in range(self.index.cycles):
            block = next(stream, missing)
            require(type(block) is tuple and len(block) == self.index.side
                    and all(type(x) is int and 0 <= x < self.field.size for x in block),
                    'cycle block')
            self.stats['blocks'] += 1
            yield block
        require(next(stream, missing) is missing, 'extra cycle block')

    def wires(self):
        self.stats['peak_adapter_blocks'] = max(1, self.stats['peak_adapter_blocks'])
        for block in self.checked_blocks():
            for value in block:
                self.stats['wire_values'] += 1
                yield value

    def products(self):
        previous = None
        index, field = self.index, self.field
        for cycle, current in enumerate(self.checked_blocks()):
            live = 1 + (previous is not None)
            self.stats['peak_adapter_blocks'] = max(live, self.stats['peak_adapter_blocks'])
            for group in index.rows:
                out = 0
                for slot in group:
                    _, target, wire, coefficient = slot_at(slot, cycle, index.cycles)
                    if not coefficient:
                        continue
                    if target == cycle:
                        block = current
                    elif previous is not None and target == cycle - 1:
                        block = previous
                    else:
                        raise ValueError('noncausal matrix source')
                    self.stats['active_terms'] += 1
                    out ^= field.mul(coefficient, block[wire])
                    del block
                self.stats['row_values'] += 1
                yield out
            previous = current


class CycleLincheckStreams(LincheckStreams):
    def __init__(self, basis, source, output_log, buffer_log, output_shift, alpha, beta):
        self.source = source
        index = source.index
        source_log = index.size.bit_length() - 1
        require(basis.field.modulus == index.field.modulus
                and basis.vectors[:source_log] == tuple(1 << j for j in range(source_log)),
                'canonical index basis')
        super().__init__(basis, source_log, output_log, buffer_log, output_shift,
                         index.entries, source.wires, source.products, alpha, beta)

    def t_native(self):
        self.stats['column_passes'] = self.stats.get('column_passes', 0) + 1
        for column in range(self.size):
            out = 0
            for row, coefficient in self.source.index.column_entries(column):
                weight = self.field.mul(self.sa, self.field.inv(self.alpha ^ self.basis.point(row)))
                out ^= self.field.mul(weight, coefficient)
            yield out
