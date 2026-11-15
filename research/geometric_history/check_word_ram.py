"""Check CPU constraints, integer arithmetic and shared memory bindings."""

from dataclasses import replace
from itertools import product
import json

from .binary_field import BinaryField
from .check_recomputed_lde import rejected
from .phased_permutation import ProductCircuit
from .word_ram import WordRAM


def main():
    field = BinaryField()
    coins = (((7,), 19), ((1, 2, 3, 4, 5), 23))
    counts = dict(layouts=0, exact_count_checks=0, arithmetic_executions=0,
                  shift_executions=0, branch_executions=0, memory_executions=0,
                  terminal_rejections=0, cpu_mutations_rejected=0,
                  integer_xor_rejections=0, omitted_store_binding_attacks=0,
                  full_store_binding_rejections=0, empty_executions=0,
                  public_pin_rejections=0, malformed_rejections=0,
                  load_b_executions=0, load_b_rejections=0, native_mode_checks=0)

    def check_layout(cpu):
        t, w, d, p, i = cpu.steps, cpu.width, cpu.pc_width, len(cpu.program), cpu.inputs
        j = sum(op == 'JZ' for op, _ in cpu.program)
        k = p * d + 4 * w + 2 * p * w + j
        assert len(cpu.auxiliary) == t * k
        assert cpu.early_size - cpu.memory.early_size == (t + 1) * (2 * w + d) + i * w + t * w + 1 + t * k
        expected = (t + 1) * (2 * w + d) + i * w + t * w + 2 * w + 2 * d + 3 * i + t * (k + 2 * w + d + 5) + 1
        assert len(cpu.deterministic) - len(cpu.memory.deterministic) == expected
        # A deliberately loose explicit bound counts every matrix entry,
        # including P-wide muxes and W-wide packed-word forms.
        extra = sum(map(len, cpu.circuit.matrices)) - sum(map(len, cpu.memory.circuit.matrices))
        assert extra <= 32 * ((t + 1) * p * (w + d) + i * w + i + 1)
        counts['layouts'] += 1; counts['exact_count_checks'] += 4

    def check(cpu, inputs, expected):
        execution = cpu.execute(inputs)
        pins = tuple(enumerate(inputs))
        values = cpu.witness(2, execution, coins, pins)
        assert execution.states[-1][1] == expected
        assert cpu.accepts(2, expected, values, coins, pins)
        return execution, values

    for width in (2, 3, 4):
        limit = 1 << width
        for op in ('XOR', 'AND', 'ADD'):
            if width == 4 and op != 'ADD':
                continue
            for a, b in product(range(limit), repeat=2):
                cpu = WordRAM(field, width, 1, 0, 4,
                              (('SET_A', a), ('SET_B', b), (op, 0), ('HALT', 0)))
                if a == b == 0:
                    check_layout(cpu)
                expected = (a ^ b) if op == 'XOR' else (a & b) if op == 'AND' else (a + b) % limit
                execution, _ = check(cpu, (), expected)
                counts['arithmetic_executions'] += 1
                if op == 'ADD' and a == b == 1:
                    states = list(execution.states)
                    states[-2] = (states[-2][0], a ^ b, states[-2][2])
                    states[-1] = (states[-1][0], a ^ b, states[-1][2])
                    fake = replace(execution, states=tuple(states))
                    values = cpu.witness(2, fake, coins)
                    assert not cpu.accepts(2, a ^ b, values, coins)
                    counts['integer_xor_rejections'] += 1
    for width in (7, 16):
        mask = (1 << width) - 1
        for a, b in ((mask, 1), (mask, mask), (1 << (width - 1), 1 << (width - 1)), (0, mask)):
            cpu = WordRAM(field, width, 1, 0, 3,
                          (('SET_A', a), ('SET_B', b), ('ADD', 0), ('HALT', 0)))
            check_layout(cpu); check(cpu, (), (a + b) & mask)
            counts['arithmetic_executions'] += 1
    for op in ('ROR', 'SHR'):
        for width in (2, 4, 7):
            for shift in range(width):
                value = ((1 << width) - 1) ^ 1
                cpu = WordRAM(field, width, 1, 0, 2,
                              (('SET_A', value), (op, shift), ('HALT', 0)))
                bits = [(value >> bit) & 1 for bit in range(width)]
                expected_bits = (bits[shift:] + bits[:shift] if op == 'ROR'
                                 else bits[shift:] + [0] * shift)
                expected = sum(bit << at for at, bit in enumerate(expected_bits))
                check_layout(cpu); check(cpu, (), expected)
                counts['shift_executions'] += 1
    # The loop visits different PCs and data-dependent branches. ADD(-1)
    # implements a word counter; inputs are loaded from actual checked RAM.
    program = (('LOAD', 0), ('JZ', 5), ('SET_B', 15), ('ADD', 0), ('JMP', 1), ('HALT', 0))
    for word in range(5):
        cpu = WordRAM(field, 4, 2, 1, 4 * word + 4, program)
        check_layout(cpu); execution, values = check(cpu, (word,), 0)
        counts['branch_executions'] += 1
        for slot in (cpu.state_slots[1][0][0], cpu.state_slots[1][1][0],
                     cpu.selector_slots[0][0], cpu.memory_bits[0][0], cpu.output):
            changed = list(values); changed[slot] ^= 2
            assert not cpu.accepts(2, 0, tuple(changed), coins, ((0, word),))
            counts['cpu_mutations_rejected'] += 1
        assert not cpu.accepts(2, 0, values, coins, ((0, word ^ 1),))
        counts['public_pin_rejections'] += 1
    # STORE, LOAD and SWAP with real input words and arbitrary unused cells.
    program = (('LOAD', 0), ('SET_B', 2), ('STORE', 0), ('SET_A', 0),
               ('LOAD', 0), ('SET_B', 3), ('SWAP', 0), ('SWAP', 0), ('HALT', 0))
    for word in (0, 1, 15, 127, 255):
        cpu = WordRAM(field, 8, 5, 2, 10, program)
        check_layout(cpu); check(cpu, (word, 23), word)
        counts['memory_executions'] += 1
    program = (('LOAD', 0), ('SET_B', 1), ('LOAD_B', 0), ('ADD', 0), ('HALT', 0))
    for first, second in ((0, 0), (1, 1), (5, 7), (15, 15), (14, 3)):
        cpu = WordRAM(field, 4, 2, 2, 6, program)
        check_layout(cpu)
        execution, _ = check(cpu, (first, second), (first + second) & 15)
        assert execution.states[3][1:] == (first, second)
        counts['load_b_executions'] += 1
        states = list(execution.states)
        states[3] = (states[3][0], first, second ^ 1)
        fake = replace(execution, states=tuple(states))
        values = cpu.witness(2, fake, coins)
        assert not cpu.accepts(2, execution.states[-1][1], values, coins)
        counts['load_b_rejections'] += 1
        stopped = cpu.native.run((first, second), 6)
        captured = cpu.native.run((first, second), 6, capture=True)
        fixed = cpu.native.run((first, second), 6, capture=True, stop_at_halt=False)
        short = cpu.native.run((first, second), 2)
        assert stopped.state == captured.state == fixed.state
        assert stopped.memory == captured.memory == fixed.memory
        assert stopped.steps == captured.steps == 4 and fixed.steps == 6
        assert stopped.execution is None and fixed.execution == execution
        assert sum(dict(stopped.opcodes).values()) == stopped.steps
        assert not short.halted and short.steps == 2
        counts['native_mode_checks'] += 1
    # Memory alone admits this false execution: STORE puts 7 in RAM although
    # the CPU register is 5. A later LOAD returns 7. Exactly the store-to-CPU
    # wire equation blocks it; a host interpreter is not the verifier.
    cpu = WordRAM(field, 4, 1, 0, 4,
                  (('SET_A', 5), ('STORE', 0), ('SET_A', 0), ('LOAD', 0), ('HALT', 0)))
    execution = cpu.execute(())
    accesses = list(execution.accesses)
    accesses[1] = (0, 1, (7,))
    accesses[2] = accesses[3] = (0, 0, (7,))
    states = execution.states[:-1] + ((4, 7, 0),)
    fake = replace(execution, states=states, accesses=tuple(accesses))
    early = cpu.advice(2, fake)
    removed = cpu.store_binding_rows[1]
    weak = ProductCircuit(field, cpu.early_size, cpu.memory.obligations,
                          tuple(c for i, c in enumerate(cpu.deterministic) if i != removed))
    for gamma in (0, 1, 7, 19, 23, 100, 1000, 65535):
        challenge = (((7,), gamma), ((1, 2, 3, 4, 5), gamma))
        public = cpu.public_inputs(2, 7)
        values = weak.witness(early, challenge, public)
        assert weak.accepts(values, challenge, public)
        counts['omitted_store_binding_attacks'] += 1
        values = cpu.circuit.witness(early, challenge, public)
        assert not cpu.accepts(2, 7, values, challenge)
        counts['full_store_binding_rejections'] += 1
    cpu = WordRAM(field, 3, 1, 0, 2, (('SET_A', 3), ('JMP', 1), ('HALT', 0)))
    execution = cpu.execute(())
    values = cpu.witness(2, execution, coins)
    assert not cpu.accepts(2, 3, values, coins)
    counts['terminal_rejections'] += 1
    for width, inputs in ((1, ()), (3, (1, 2))):
        cpu = WordRAM(field, width, max(1, len(inputs)), len(inputs), 0, (('HALT', 0),))
        check_layout(cpu); check(cpu, inputs, 0)
        counts['empty_executions'] += 1
    good = (('SET_A', 0), ('HALT', 0))
    for action in (
        lambda: WordRAM(field, True, 1, 0, 1, good),
        lambda: WordRAM(field, field.bits + 1, 1, 0, 1, good),
        lambda: WordRAM(field, 2, 5, 0, 1, good),
        lambda: WordRAM(field, 2, 1, 2, 1, good),
        lambda: WordRAM(field, 2, 1, 0, -1, good),
        lambda: WordRAM(field, 2, 1, 0, 1, ()),
        lambda: WordRAM(field, 2, 1, 0, 1, (('SET_A', 0),)),
        lambda: WordRAM(field, 2, 1, 0, 1, (('HALT', 0), ('HALT', 0))),
        lambda: WordRAM(field, 2, 1, 0, 1, (('SET_A', 4), ('HALT', 0))),
        lambda: WordRAM(field, 2, 1, 0, 1, (('JMP', 2), ('HALT', 0))),
        lambda: WordRAM(field, 2, 1, 0, 1, (('SHR', 2), ('HALT', 0))),
        lambda: WordRAM(field, 2, 1, 0, 1, (('LOAD', 1), ('HALT', 0))),
        lambda: WordRAM(field, 2, 1, 0, 1, (('unknown', 0), ('HALT', 0))),
        lambda: cpu.execute((True, 2)),
        lambda: cpu.execute((8, 2)),
        lambda: cpu.public_inputs(2, 8),
        lambda: cpu.public_inputs(2, 0, ((1, 2), (0, 1))),
        lambda: cpu.public_inputs(2, 0, ((0, 1), (0, 1))),
        lambda: cpu.public_inputs(2, 0, ((2, 1),)),
    ):
        counts['malformed_rejections'] += rejected(action)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
