"""Check real read-only lookup constraints and missing-column attacks."""

from itertools import permutations, product
import json

from .binary_field import BinaryField
from .check_recomputed_lde import rejected
from .phased_permutation import Obligation, ProductCircuit
from .program_rom import ProgramROM


def main():
    field = BinaryField(0x11B)
    coins = (((1, 2, 3, 4), 19),)
    counts = dict(layouts=0, exact_count_checks=0, valid_queries=0, false_queries_rejected=0,
                  grouped_permutations=0, admitted_groupings=0, zero_product_cases=0,
                  omitted_column_attacks=0, full_column_acceptances=0,
                  omitted_inheritance_attacks=0, full_inheritance_rejections=0,
                  omitted_first_marker_attacks=0, full_first_marker_rejections=0,
                  out_of_range_acceptances=0, out_of_range_challenges=0,
                  malformed_rejections=0)

    def layout(rom):
        p, n = len(rom.program), rom.length
        z = sum(v == 0 for address, row in enumerate(rom.program) for v in (address,) + row)
        assert rom.early_size == 2 + 7 * n
        assert len(rom.deterministic) == 3 * p + 4 * n - 1
        assert len(rom.circuit.constraints) == 3 * p + 14 * n
        assert sum(map(len, rom.circuit.matrices)) == 9 * p + 53 * n - 4 - z
        counts['layouts'] += 1; counts['exact_count_checks'] += 4

    for size in (1, 2, 3):
        program = tuple((i % 3, (i + 1) % 4) for i in range(size))
        rom = ProgramROM(field, program, 1); layout(rom)
        for address, opcode, argument in product(range(size), range(4), range(4)):
            queries = ((address, opcode, argument),)
            values = rom.witness(queries, coins)
            expected = (opcode, argument) == program[address]
            assert rom.accepts(values, coins) == expected
            counts['valid_queries' if expected else 'false_queries_rejected'] += 1
    for size, number in ((1, 0), (3, 0), (3, 8), (6, 17)):
        program = tuple((i, 7 * i) for i in range(size))
        rom = ProgramROM(field, program, number); layout(rom)
        queries = tuple((i % size,) + program[i % size] for i in range(number))
        # Source row zero is (0,0,0,1); gamma=4 deliberately makes a zero factor.
        zero_coins = (((1, 2, 3, 4), 4),)
        values = rom.witness(queries, zero_coins)
        assert rom.accepts(values, zero_coins)
        counts['zero_product_cases'] += 1
    rom = ProgramROM(field, ((1, 5), (2, 7)), 3)
    queries = ((0, 1, 5), (1, 2, 7), (0, 1, 5))
    expected = {(0, 2, 4, 1, 3), (0, 4, 2, 1, 3), (1, 3, 0, 2, 4), (1, 3, 0, 4, 2)}
    for order in permutations(range(5)):
        values = rom.witness(queries, coins, order)
        accepted = rom.accepts(values, coins)
        assert accepted == (order in expected)
        counts['grouped_permutations'] += 1
        counts['admitted_groupings'] += int(accepted)
    for column, fake in ((1, (0, 3, 5)), (2, (0, 2, 6))):
        rom = ProgramROM(field, ((2, 5),), 1)
        early = list(rom.advice((fake,)))
        early[rom.group_slots[0][column]] = fake[column]
        early = tuple(early)
        keep = tuple(i for i in range(4) if i != column)
        obligation = Obligation(3, tuple(tuple(row[i] for i in keep) for row in rom.source_rows),
                                tuple(tuple(row[i] for i in keep) for row in rom.group_slots))
        weak = ProductCircuit(field, rom.early_size, (obligation,), rom.deterministic)
        full_accepts = 0
        for gamma in range(field.size):
            weak_coins = (((1, 2, 3), gamma),)
            values = weak.witness(early, weak_coins)
            assert weak.accepts(values, weak_coins)
            counts['omitted_column_attacks'] += 1
            full_coins = (((1, 2, 3, 4), gamma),)
            values = rom.circuit.witness(early, full_coins)
            full_accepts += int(rom.accepts(values, full_coins))
        assert 0 < full_accepts <= rom.length
        counts['full_column_acceptances'] += full_accepts
        # Leaving the full product intact is insufficient if a payload field
        # does not propagate from the initializer to the query in the group.
        early = rom.advice((fake,))
        missing = rom.inheritance_rows[0][column]
        weak = ProductCircuit(field, rom.early_size, (rom.obligation,),
                              tuple(c for i, c in enumerate(rom.deterministic) if i != missing))
        for gamma in (0, 1, 2, 19, 255):
            challenge = (((1, 2, 3, 4), gamma),)
            values = weak.witness(early, challenge)
            assert weak.accepts(values, challenge)
            counts['omitted_inheritance_attacks'] += 1
            values = rom.circuit.witness(early, challenge)
            assert not rom.accepts(values, challenge)
            counts['full_inheritance_rejections'] += 1
    rom = ProgramROM(field, ((2, 5),), 1)
    early = rom.advice(((0, 3, 6),), (1, 0))
    weak = ProductCircuit(field, rom.early_size, (rom.obligation,),
                          tuple(c for i, c in enumerate(rom.deterministic) if i != rom.first_marker_row))
    for gamma in (0, 1, 2, 19, 255):
        challenge = (((1, 2, 3, 4), gamma),)
        assert weak.accepts(weak.witness(early, challenge), challenge)
        assert not rom.accepts(rom.circuit.witness(early, challenge), challenge)
        counts['omitted_first_marker_attacks'] += 1
        counts['full_first_marker_rejections'] += 1
    early = list(rom.advice(((2, 2, 5),), (0, 1)))
    early[rom.group_slots[0][0]] = 2
    for gamma in range(field.size):
        challenge = (((1, 2, 3, 4), gamma),)
        values = rom.circuit.witness(tuple(early), challenge)
        counts['out_of_range_acceptances'] += int(rom.accepts(values, challenge))
        counts['out_of_range_challenges'] += 1
    assert 0 < counts['out_of_range_acceptances'] <= rom.length
    for action in (
        lambda: ProgramROM(field, (), 0),
        lambda: ProgramROM(field, ((True, 0),), 0),
        lambda: ProgramROM(field, ((0, field.size),), 0),
        lambda: ProgramROM(field, ((0, 0),), -1),
        lambda: rom.advice(()),
        lambda: rom.advice(((1, 2, 5),)),
        lambda: rom.advice(((0, True, 5),)),
        lambda: rom.advice(((0, 2, 5),), (0, 2)),
    ):
        counts['malformed_rejections'] += rejected(action)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
