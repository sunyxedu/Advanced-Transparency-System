"""Check the whole initialized-memory relation, bindings and false traces."""

from itertools import permutations, product
import json
from random import Random

from .binary_field import BinaryField
from .check_recomputed_lde import LagrangeReference, rejected
from .initialized_memory import InitializedMemory, grouped_order
from .phased_assignment import SplitAssignment, encode_half
from .phased_permutation import Constraint, Obligation, ProductCircuit


def valid_trace(cells, limbs, trace):
    memory = [(0,) * limbs for _ in range(cells)]
    for address, write, value in trace:
        if not 0 <= address < cells or write not in (0, 1):
            return False
        if write:
            memory[address] = value
        elif value != memory[address]:
            return False
    return True


def deterministic_holds(field, constraints, values):
    def linear(form):
        out = 0
        for wire, coefficient in form:
            out ^= field.mul(values[wire], coefficient)
        return out
    return all(field.mul(linear(c.left), linear(c.right)) == linear(c.output)
               for c in constraints)


def main():
    field, rng = BinaryField(0x11B), Random(2026111501)
    counts = dict(layouts=0, exact_count_checks=0, valid_traces=0, invalid_reads=0,
                  grouped_permutations=0, admitted_grouped_permutations=0,
                  vector_traces=0, zero_product_cases=0, native_group_rows=0,
                  binding_mutations_rejected=0, duplicate_initial_challenges=0,
                  duplicate_initial_acceptances=0, omitted_clock_link_attacks=0,
                  full_clock_link_rejections=0, omitted_value_column_attacks=0,
                  full_value_column_acceptances=0, out_of_range_challenges=0,
                  out_of_range_acceptances=0, parent_integrations=0,
                  parent_false_outputs_rejected=0, phase_evaluations=0,
                  malformed_rejections=0)

    def challenges(limbs, gamma=19):
        return (((7,), 19), (tuple(range(1, limbs + 5)), gamma))

    def check_layout(memory):
        s, a, v, n = memory.cells, memory.accesses, memory.limbs, memory.length
        r, length, bound = n - 1, memory.clock.length, memory.clock.bound
        assert memory.early_size == 2 * bound + 6 * r + 3 * length + 2 + 1 + s + a * (v + 2) + n * (v + 4)
        assert len(memory.circuit.constraints) == 2 * bound + (v + 9) * r + 7 * length + s + a + (3 * v + 14) * n + 5
        assert sum(map(len, memory.circuit.matrices)) == 7 * bound + (4 * v + 31) * r + 25 * length + 3 * s + 3 * a + (10 * v + 50) * n + 11
        assert len(memory.deterministic) - len(memory.clock.deterministic) == s + a + (v + 4) * (n + r) + 2
        counts['layouts'] += 1; counts['exact_count_checks'] += 4

    for cells in (1, 2):
        for accesses in range(4):
            memory = InitializedMemory(field, cells, accesses)
            check_layout(memory)
            options = tuple((address, write, (value,))
                            for address, write, value in product(range(cells), (0, 1), (0, 1)))
            for trace in product(options, repeat=accesses):
                order = grouped_order(cells, tuple(row[0] for row in trace))
                # Independent stable address sort used only by this check.
                source_addresses = tuple(range(cells)) + tuple(row[0] for row in trace)
                assert order == tuple(sorted(range(memory.length), key=source_addresses.__getitem__))
                counts['native_group_rows'] += len(order)
                values = memory.witness(3, trace, challenges(1))
                expected = valid_trace(cells, 1, trace)
                assert memory.accepts(3, values, challenges(1)) == expected
                counts['valid_traces' if expected else 'invalid_reads'] += 1

    # All permutations contain exactly the source multiset. Only contiguous,
    # correctly timed groups satisfy the deterministic constraints.
    memory = InitializedMemory(field, 2, 3)
    trace = ((0, 1, (5,)), (1, 0, (0,)), (0, 0, (5,)))
    for order in permutations(range(memory.length)):
        values = memory.witness(3, trace, challenges(1), order)
        accepted = memory.accepts(3, values, challenges(1))
        assert accepted == (order in ((0, 2, 4, 1, 3), (1, 3, 0, 2, 4)))
        counts['grouped_permutations'] += 1
        counts['admitted_grouped_permutations'] += int(accepted)

    for cells, accesses, limbs in ((3, 0, 4), (5, 1, 3), (4, 12, 2), (7, 23, 4)):
        memory = InitializedMemory(field, cells, accesses, limbs)
        check_layout(memory)
        state = [(0,) * limbs for _ in range(cells)]
        for _ in range(5):
            state[:] = [(0,) * limbs for _ in range(cells)]
            trace = []
            for _ in range(accesses):
                address, write = rng.randrange(cells), rng.randrange(2)
                if write:
                    state[address] = tuple(rng.randrange(field.size) for _ in range(limbs))
                trace.append((address, write, state[address]))
            trace = tuple(trace)
            early = memory.advice(3, trace)
            # Select a factor present on both exact-multiset sides, including
            # an actual zero product in BOTH independent product obligations.
            alpha = tuple(range(1, limbs + 5)); gamma = 0
            for a, slot in zip(alpha, memory.source_rows[0]):
                gamma ^= field.mul(a, early[slot])
            coins = (((7,), 7), (alpha, gamma))
            values = memory.circuit.witness(early, coins, memory.public_inputs(3))
            assert valid_trace(cells, limbs, trace) and memory.accepts(3, values, coins)
            counts['vector_traces'] += 1; counts['zero_product_cases'] += 1
            mutation_slots = [memory.zero, memory.address_slots[0], memory.group_slots[0][3],
                              memory.group_slots[0][4]]
            if accesses:
                mutation_slots.extend((memory.input_slots[0][1], memory.clock.powers[1]))
            if memory.clock.query_slots:
                mutation_slots.extend(memory.clock.query_slots[0][:3])
            for slot in mutation_slots:
                changed = list(early); changed[slot] ^= 2
                values = memory.circuit.witness(tuple(changed), coins, memory.public_inputs(3))
                assert not memory.accepts(3, values, coins)
                counts['binding_mutations_rejected'] += 1

    # A duplicated initialization lets a false read reset its value if the
    # whole-row permutation check is not enforced. Deterministic checks hold.
    memory = InitializedMemory(field, 2, 2)
    false_trace = ((0, 1, (7,)), (0, 0, (0,)))
    early = memory.advice(3, false_trace, (0, 2, 0, 3))
    assert not valid_trace(2, 1, false_trace)
    assert deterministic_holds(field, memory.deterministic, early)
    for gamma in range(field.size):
        coins = challenges(1, gamma)
        values = memory.circuit.witness(early, coins, memory.public_inputs(3))
        counts['duplicate_initial_challenges'] += 1
        counts['duplicate_initial_acceptances'] += int(memory.accepts(3, values, coins))
    assert 0 < counts['duplicate_initial_acceptances'] <= memory.length

    # An out-of-range real address can be given a forged initial marker, but
    # the exact source multiset contains no such marker. No host range check
    # is used in this assertion about the supplied R1CS assignment.
    memory = InitializedMemory(field, 1, 1)
    early = list(memory.advice(3, ((2, 0, (0,)),), (0, 1)))
    early[memory.group_slots[0][0]] = 2
    early = tuple(early)
    assert deterministic_holds(field, memory.deterministic, early)
    for gamma in range(field.size):
        coins = challenges(1, gamma)
        values = memory.circuit.witness(early, coins, memory.public_inputs(3))
        counts['out_of_range_challenges'] += 1
        counts['out_of_range_acceptances'] += int(memory.accepts(3, values, coins))
    assert 0 < counts['out_of_range_acceptances'] <= memory.length

    # Both exact multisets and independent clock constraints are satisfied,
    # yet the read precedes its real write in the grouped table. Only the
    # explicit clock-to-table connections make the full relation reject it.
    memory = InitializedMemory(field, 1, 2)
    trace = ((0, 1, (5,)), (0, 0, (0,)))
    early = list(memory.advice(3, trace, (0, 2, 1)))
    fake_clock = memory.clock.advice(3, ((0, 1, 1), (1, 2, 1)))
    early[:memory.clock.early_size] = fake_clock
    early = tuple(early)
    weak = ProductCircuit(field, memory.early_size, memory.obligations,
                          tuple(c for i, c in enumerate(memory.deterministic)
                                if i not in memory.clock_link_rows))
    for gamma in range(field.size):
        coins = challenges(1, gamma)
        values = weak.witness(early, coins, memory.public_inputs(3))
        assert weak.accepts(values, coins, memory.public_inputs(3))
        counts['omitted_clock_link_attacks'] += 1
        values = memory.circuit.witness(early, coins, memory.public_inputs(3))
        assert not memory.accepts(3, values, coins)
        counts['full_clock_link_rejections'] += 1

    # Omitting the value column from the product authenticates a false read.
    memory = InitializedMemory(field, 1, 1)
    early = list(memory.advice(3, ((0, 0, (7,)),)))
    early[memory.group_slots[1][4]] = 0
    early = tuple(early)
    assert deterministic_holds(field, memory.deterministic, early)
    weak_obligation = Obligation(4, tuple(row[:4] for row in memory.source_rows),
                                tuple(row[:4] for row in memory.group_slots))
    weak = ProductCircuit(field, memory.early_size,
                          (memory.clock.obligation, weak_obligation), memory.deterministic)
    for gamma in range(field.size):
        coins = (((7,), 19), ((1, 2, 3, 4), gamma))
        values = weak.witness(early, coins, memory.public_inputs(3))
        assert weak.accepts(values, coins, memory.public_inputs(3))
        counts['omitted_value_column_attacks'] += 1
        coins = challenges(1, gamma)
        values = memory.circuit.witness(early, coins, memory.public_inputs(3))
        counts['full_value_column_acceptances'] += int(memory.accepts(3, values, coins))
    assert counts['full_value_column_acceptances'] <= memory.length

    # A parent computation actually uses the source read wire to compute its
    # public output. This small integration is not a general CPU compiler.
    field = BinaryField()
    memory = InitializedMemory(field, 1, 2)
    first, second = memory.input_slots
    result = memory.early_size
    one = ((0, 1),)
    parent_rows = (
        Constraint(((first[0], 1),), one, ()),
        Constraint(((second[0], 1),), one, ()),
        Constraint(((first[1], 1),), one, one),
        Constraint(((second[1], 1),), one, ()),
        Constraint(((second[2], 1),), ((second[2], 1),), ((result, 1),)),
    )
    parent = ProductCircuit(field, result + 1, memory.obligations,
                            memory.deterministic + parent_rows)
    trace = ((0, 1, (17,)), (0, 0, (17,)))
    early = memory.advice(2, trace) + (field.mul(17, 17),)
    public_early = tuple(sorted(memory.public_inputs(2) + ((first[2], 17), (result, early[-1]))))
    coins = challenges(1)
    values = parent.witness(early, coins, public_early)
    assert parent.accepts(values, coins, public_early)
    counts['parent_integrations'] += 1
    changed = early[:-1] + (early[-1] ^ 1,)
    changed_public = public_early[:-1] + ((result, changed[-1]),)
    bad = parent.witness(changed, coins, changed_public)
    assert not parent.accepts(bad, coins, changed_public)
    counts['parent_false_outputs_rejected'] += 1
    public = parent.public_inputs(coins, public_early)
    h = parent.half
    p0 = tuple((i, v) for i, v in sorted(public.items()) if i < h)
    p1 = tuple((i - h, v) for i, v in sorted(public.items()) if i >= h)
    combined = SplitAssignment(field, encode_half(field, h, 0, p0, values[:h]),
                                encode_half(field, h, h, p1, values[h:]))
    reference = LagrangeReference(field, tuple(range(len(values))), values)
    for x in tuple(range(len(values))) + (1024, 1111, 2048, 50000):
        assert combined.evaluate(x) == reference.evaluate(x)
        counts['phase_evaluations'] += 1
    for action in (
        lambda: InitializedMemory(field, 0, 0),
        lambda: InitializedMemory(field, True, 1),
        lambda: InitializedMemory(field, field.size + 1, 0),
        lambda: InitializedMemory(field, 1, -1),
        lambda: InitializedMemory(field, 1, 0, 0),
        lambda: grouped_order(2, (0, 2)),
        lambda: grouped_order(2, (True,)),
        lambda: memory.advice(2, trace[:1]),
        lambda: memory.advice(2, ((0, True, (17,)), trace[1])),
        lambda: memory.advice(2, ((1, 1, (17,)), trace[1])),
        lambda: memory.advice(2, ((0, 1, (field.size,)), trace[1])),
        lambda: memory.advice(2, ((0, 1, (17, 19)), trace[1])),
        lambda: memory.advice(2, trace, (0, 1)),
        lambda: memory.advice(2, trace, (0, 1, 3)),
    ):
        counts['malformed_rejections'] += rejected(action)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
