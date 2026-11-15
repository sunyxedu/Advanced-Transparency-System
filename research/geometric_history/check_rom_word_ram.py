"""Check joint ROM/CPU/RAM constraints, counts and false executions."""

from dataclasses import replace
from itertools import product
import json

from .binary_field import BinaryField
from .check_recomputed_lde import LagrangeReference, rejected
from .phased_assignment import SplitAssignment, encode_half
from .phased_permutation import ProductCircuit
from .rom_word_ram import ROMWordRAM, layout_counts


def recompute_auxiliary(cpu, early):
    values = list(early)

    def linear(form):
        out = 0
        for i, coefficient in form:
            out ^= cpu.field.mul(values[i], coefficient)
        return out

    for slot, left, right in cpu.auxiliary:
        values[slot] = cpu.field.mul(linear(left), linear(right))
    return tuple(values)


def failed_rows(cpu, early):
    def linear(form):
        out = 0
        for i, coefficient in form:
            out ^= cpu.field.mul(early[i], coefficient)
        return out
    return tuple(i for i, c in enumerate(cpu.deterministic)
                 if cpu.field.mul(linear(c.left), linear(c.right)) != linear(c.output))


def main():
    field = BinaryField()
    coins = (((7,), 19), ((1, 2, 3, 4, 5), 23), ((1, 2, 3, 4), 29))
    counts = dict(layouts=0, layout_checks=0, arithmetic_executions=0, shift_executions=0,
                  branch_executions=0, memory_executions=0, empty_executions=0,
                  linear_program_size_checks=0, pc_carry_executions=0,
                  missing_pc_attacks=0, missing_immediate_attacks=0,
                  missing_opcode_attacks=0, full_binding_rejections=0,
                  rom_forgery_challenges=0, rom_forgery_acceptances=0,
                  mutations_rejected=0, terminal_rejections=0,
                  phase_evaluations=0, malformed_rejections=0)

    def layout(cpu):
        size = layout_counts(cpu.native, cpu.steps)
        assert size['early_wires'] == cpu.early_size
        assert size['constraints'] == len(cpu.circuit.constraints)
        assert size['assignment_wires'] == cpu.circuit.size
        assert size['cpu_auxiliary'] == len(cpu.auxiliary)
        assert size['cpu_constraints'] == len(cpu.deterministic) - cpu.cpu_start
        assert size['late_auxiliary'] == cpu.circuit.auxiliary_count
        assert sum(map(len, cpu.circuit.matrices)) <= size['sparse_entries_upper']
        assert cpu.circuit.public_late == 16
        counts['layouts'] += 1; counts['layout_checks'] += 8
        return size

    def check(cpu, inputs, expected):
        execution = cpu.execute(inputs)
        pins = tuple(enumerate(inputs))
        values = cpu.witness(2, execution, coins, pins)
        assert execution.states[-1][1] == expected
        assert cpu.accepts(2, expected, values, coins, pins)
        return execution, values

    for width in (2, 3):
        limit = 1 << width
        for op in ('XOR', 'AND', 'ADD'):
            for a, b in product(range(limit), repeat=2):
                cpu = ROMWordRAM(field, width, 1, 0, 4,
                                 (('SET_A', a), ('SET_B', b), (op, 0), ('HALT', 0)))
                if a == b == 0:
                    layout(cpu)
                expected = a ^ b if op == 'XOR' else a & b if op == 'AND' else (a + b) % limit
                check(cpu, (), expected)
                counts['arithmetic_executions'] += 1
    for width in (4, 7, 16):
        mask = (1 << width) - 1
        for a, b in ((mask, 1), (mask, mask), (1 << (width - 1), 1 << (width - 1)), (0, mask)):
            cpu = ROMWordRAM(field, width, 1, 0, 3,
                             (('SET_A', a), ('SET_B', b), ('ADD', 0), ('HALT', 0)))
            layout(cpu); check(cpu, (), (a + b) & mask)
            counts['arithmetic_executions'] += 1
    for width in (2, 4, 7):
        for shift in range(width):
            for op in ('ROR', 'SHR'):
                value = ((1 << width) - 1) ^ 1
                cpu = ROMWordRAM(field, width, 1, 0, 2,
                                 (('SET_A', value), (op, shift), ('HALT', 0)))
                bits = [value >> bit & 1 for bit in range(width)]
                result = bits[shift:] + bits[:shift] if op == 'ROR' else bits[shift:] + [0] * shift
                expected = sum(bit << i for i, bit in enumerate(result))
                layout(cpu); check(cpu, (), expected)
                counts['shift_executions'] += 1
    loop = (('LOAD', 0), ('JZ', 5), ('SET_B', 15), ('ADD', 0), ('JMP', 1), ('HALT', 0))
    for word in range(5):
        cpu = ROMWordRAM(field, 4, 2, 1, 4 * word + 4, loop)
        layout(cpu); execution, values = check(cpu, (word,), 0)
        counts['branch_executions'] += 1
        for slot in (cpu.fetch_slots[0][0], cpu.fetch_slots[0][1], cpu.fetch_slots[0][2],
                     cpu.immediate_bits[0][0], cpu.selector_slots[0][0], cpu.output):
            changed = list(values); changed[slot] ^= 2
            assert not cpu.accepts(2, 0, tuple(changed), coins, ((0, word),))
            counts['mutations_rejected'] += 1
    program = (('LOAD', 0), ('SET_B', 1), ('LOAD_B', 0), ('ADD', 0),
               ('SET_B', 2), ('STORE', 0), ('SET_A', 0), ('LOAD', 0),
               ('SWAP', 0), ('SWAP', 0), ('HALT', 0))
    for a, b in ((0, 0), (1, 1), (5, 7), (255, 255)):
        cpu = ROMWordRAM(field, 8, 5, 2, 12, program)
        layout(cpu); check(cpu, (a, b), (a + b) & 255)
        counts['memory_executions'] += 1
    previous = None
    for length in (4, 8, 16, 32, 64):
        program = (('JMP', length - 1),) + (('SET_A', 0),) * (length - 2) + (('HALT', 0),)
        cpu = ROMWordRAM(field, 6, 1, 0, 3, program)
        size = layout(cpu); check(cpu, (), 0)
        if previous is not None:
            difference = length - previous['program_instructions']
            assert size['constraints'] - previous['constraints'] == 17 * difference
            assert size['early_wires'] - previous['early_wires'] == 7 * difference
            counts['linear_program_size_checks'] += 1
        previous = size
    cpu = ROMWordRAM(field, 3, 1, 0, 3,
                     (('JMP', 3), ('SET_A', 1), ('SET_A', 2), ('SET_A', 7), ('HALT', 0)))
    execution, _ = check(cpu, (), 7)
    assert tuple(state[0] for state in execution.states) == (0, 3, 4, 4)
    counts['pc_carry_executions'] += 1
    for width, inputs in ((1, ()), (3, (1, 2))):
        cpu = ROMWordRAM(field, width, max(1, len(inputs)), len(inputs), 0, (('HALT', 0),))
        layout(cpu); check(cpu, inputs, 0)
        counts['empty_executions'] += 1

    def missing_binding(cpu, early, missing, output, counter):
        # Exactly this one deterministic equation fails; all other CPU,
        # data-RAM and ROM conditions are satisfied before any challenge.
        assert failed_rows(cpu, early) == (missing,)
        weak = ProductCircuit(field, cpu.early_size, cpu.obligations,
                              tuple(c for i, c in enumerate(cpu.deterministic) if i != missing))
        for gamma in (0, 1, 7, 19, 29, 100, 1000, 65535):
            challenge = (coins[0], coins[1], ((1, 2, 3, 4), gamma))
            public = cpu.public_inputs(2, output)
            values = weak.witness(early, challenge, public)
            assert weak.accepts(values, challenge, public)
            counts[counter] += 1
            values = cpu.circuit.witness(early, challenge, public)
            assert not cpu.accepts(2, output, values, challenge)
            counts['full_binding_rejections'] += 1

    # The first fetch returns an instruction from the wrong valid PC. The
    # fake CPU stores and returns 7; the real execution stores/returns 1.
    cpu = ROMWordRAM(field, 3, 1, 0, 3,
                     (('SET_A', 1), ('STORE', 0), ('JMP', 4), ('SET_A', 7), ('HALT', 0)))
    real = cpu.execute(())
    accesses = (real.accesses[0], (0, 1, (7,)), (0, 0, (7,)))
    fake = replace(real, states=((0, 0, 0), (1, 7, 0), (2, 7, 0), (4, 7, 0)), accesses=accesses)
    fetches = ((3,) + cpu.program_rows[3], (1,) + cpu.program_rows[1], (2,) + cpu.program_rows[2])
    early = cpu.advice(2, fake, fetches)
    missing_binding(cpu, early, cpu.pc_binding_rows[0], 7, 'missing_pc_attacks')

    # ROM itself returns the authentic immediate 1, but an unrelated copy
    # feeds immediate 7 to the CPU. Recompute all auxiliary products.
    cpu = ROMWordRAM(field, 3, 1, 0, 2, (('SET_A', 1), ('STORE', 0), ('HALT', 0)))
    real = cpu.execute(())
    fake = replace(real, states=((0, 0, 0), (1, 7, 0), (2, 7, 0)),
                   accesses=(real.accesses[0], (0, 1, (7,))))
    early = list(cpu.advice(2, fake))
    for bit, slot in enumerate(cpu.immediate_bits[0]):
        early[slot] = 7 >> bit & 1
    early = recompute_auxiliary(cpu, early)
    missing_binding(cpu, early, cpu.immediate_binding_rows[0], 7, 'missing_immediate_attacks')

    # Correct ROM says AND; a fabricated selector chooses an existing XOR
    # class, giving public output 6 rather than the real output 1.
    cpu = ROMWordRAM(field, 3, 1, 0, 4,
                     (('SET_A', 5), ('SET_B', 3), ('AND', 0), ('JMP', 5), ('XOR', 0), ('HALT', 0)))
    real = cpu.execute(())
    fake = replace(real, states=real.states[:3] + ((3, 6, 3), (5, 6, 3)))
    early = list(cpu.advice(2, fake))
    xor_index = cpu.classes.index(('XOR', 0))
    for j, slot in enumerate(cpu.selector_slots[2]):
        early[slot] = int(j == xor_index)
    early = recompute_auxiliary(cpu, early)
    missing_binding(cpu, early, cpu.selector_match_rows[2][xor_index], 6, 'missing_opcode_attacks')

    # A complete false execution whose deterministic checks ALL pass; its
    # forged grouped ROM initializer is caught only by the late product,
    # with the expected toy-field statistical error.
    small = BinaryField(0b10011)
    cpu = ROMWordRAM(small, 3, 1, 0, 2, (('SET_A', 1), ('STORE', 0), ('HALT', 0)))
    real = cpu.execute(())
    fake = replace(real, states=((0, 0, 0), (1, 7, 0), (2, 7, 0)),
                   accesses=(real.accesses[0], (0, 1, (7,))))
    fetches = ((0, cpu.program_rows[0][0], 7), (1,) + cpu.program_rows[1])
    early = list(cpu.advice(2, fake, fetches))
    early[cpu.rom_wire(cpu.rom.group_slots[0][2])] = 7
    early = tuple(early)
    assert failed_rows(cpu, early) == ()
    for gamma in range(small.size):
        challenge = (((7,), 6), ((1, 2, 3, 4, 5), 7), ((1, 2, 3, 4), gamma))
        values = cpu.circuit.witness(early, challenge, cpu.public_inputs(2, 7))
        counts['rom_forgery_acceptances'] += int(cpu.accepts(2, 7, values, challenge))
        counts['rom_forgery_challenges'] += 1
    assert 0 < counts['rom_forgery_acceptances'] <= cpu.rom.length
    cpu = ROMWordRAM(field, 3, 1, 0, 2, (('SET_A', 3), ('JMP', 1), ('HALT', 0)))
    execution = cpu.execute(())
    assert not cpu.accepts(2, 3, cpu.witness(2, execution, coins), coins)
    counts['terminal_rejections'] += 1

    # All three obligations share one early/late assignment, including the
    # actual public output of a nonempty CPU execution.
    cpu = ROMWordRAM(field, 2, 1, 0, 1, (('SET_A', 1), ('HALT', 0)))
    execution, values = check(cpu, (), 1)
    public = cpu.circuit.public_inputs(coins, cpu.public_inputs(2, 1))
    h = cpu.circuit.half
    p0 = tuple((i, v) for i, v in sorted(public.items()) if i < h)
    p1 = tuple((i - h, v) for i, v in sorted(public.items()) if i >= h)
    combined = SplitAssignment(field, encode_half(field, h, 0, p0, values[:h]),
                                encode_half(field, h, h, p1, values[h:]))
    reference = LagrangeReference(field, tuple(range(len(values))), values)
    for x in tuple(range(len(values))) + (1024, 1111, 2048, 50000):
        assert combined.evaluate(x) == reference.evaluate(x)
        counts['phase_evaluations'] += 1
    for action in (
        lambda: ROMWordRAM(field, True, 1, 0, 1, (('HALT', 0),)),
        lambda: ROMWordRAM(field, field.bits + 1, 1, 0, 1, (('HALT', 0),)),
        lambda: ROMWordRAM(field, 2, 1, 0, -1, (('HALT', 0),)),
        lambda: ROMWordRAM(field, 2, 1, 0, 1, (('HALT', 0), ('HALT', 0))),
        lambda: cpu.advice(2, execution, ()),
        lambda: cpu.advice(2, execution, ((0, True, 1),)),
        lambda: cpu.advice(2, execution, ((2, 0, 1),)),
        lambda: layout_counts(cpu.native, -1),
    ):
        counts['malformed_rejections'] += rejected(action)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
