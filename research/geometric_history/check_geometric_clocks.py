"""Check full sparse clock constraints and explicit low-order wrap attacks."""

from itertools import product
import json
from random import Random

from .binary_field import BinaryField
from .check_recomputed_lde import LagrangeReference, rejected
from .geometric_clocks import ClockCircuit
from .phased_assignment import SplitAssignment, encode_half
from .phased_permutation import ProductCircuit


def main():
    field, rng = BinaryField(0x11B), Random(2026111413)
    counts = dict(layouts=0, exact_count_checks=0, ordered_pair_assignments=0,
                  unordered_pair_rejections=0, disabled_assignments=0,
                  invalid_gap_rejections=0, multiple_query_assignments=0,
                  order_bound_rejections=0, zero_generator_rejections=0,
                  omitted_order_attacks=0, table_mutations_rejected=0,
                  boolean_mutations_rejected=0, zero_product_cases=0,
                  out_of_range_challenges=0, out_of_range_acceptances=0,
                  phase_integrations=0, phase_evaluations=0,
                  malformed_rejections=0, batched_inverse_cases=0,
                  batched_inverse_targets=0)
    for limit in range(1, 7):
        clock = ClockCircuit(field, limit, 1)
        q, r, length, bound = limit, 1, clock.length, clock.bound
        assert clock.early_size == 2 * bound + 6 * r + 3 * length + 2
        assert len(clock.deterministic) == 2 * bound + 5 * r + 3 * length + 1
        assert len(clock.circuit.constraints) == 2 * bound + 5 * r + 7 * length + 2
        assert sum(map(len, clock.circuit.matrices)) == 7 * bound + 17 * r + 25 * length + 4
        counts['layouts'] += 1; counts['exact_count_checks'] += 4
        # g=3 has order 255 in this diagnostic field; verify the relevant
        # powers independently, rather than inferring it from a name.
        value, seen = 1, set()
        for _ in range(255):
            assert value not in seen
            seen.add(value); value = field.mul(value, 3)
        assert value == 1
        matrices = clock.circuit.matrices
        for old, new, enabled in product(range(q + 1), range(q + 1), (0, 1)):
            comparisons = ((old, new, enabled),)
            for gap in range(q + 1):
                challenges = (((7,), 19),)
                values = clock.witness(3, comparisons, challenges, (gap,))
                expected = (gap > 0 and (new == old + gap if enabled else gap == 1))
                assert clock.accepts(3, values, challenges) == expected
                if expected:
                    counts['ordered_pair_assignments' if enabled else 'disabled_assignments'] += 1
                elif enabled and new <= old:
                    counts['unordered_pair_rejections'] += 1
                else:
                    counts['invalid_gap_rejections'] += 1
                assert clock.circuit.matrices == matrices
    for limit, number in ((1, 0), (3, 0), (3, 4), (8, 12), (16, 20)):
        clock = ClockCircuit(field, limit, number)
        r, length, bound = number, clock.length, clock.bound
        assert clock.early_size == 2 * bound + 6 * r + 3 * length + 2
        assert len(clock.circuit.constraints) == 2 * bound + 5 * r + 7 * length + 2
        assert sum(map(len, clock.circuit.matrices)) == 7 * bound + 17 * r + 25 * length + 4
        counts['layouts'] += 1; counts['exact_count_checks'] += 3
        for _ in range(7):
            comparisons = []
            for _ in range(number):
                enabled = rng.randrange(2)
                old = rng.randrange(limit) if enabled else rng.randrange(limit + 1)
                new = rng.randrange(old + 1, limit + 1) if enabled else rng.randrange(limit + 1)
                comparisons.append((old, new, enabled))
            comparisons = tuple(comparisons)
            # Both product sides contain 1, so gamma=alpha gives zero factors.
            challenges = (((11,), 11),)
            values = clock.witness(3, comparisons, challenges)
            assert clock.accepts(3, values, challenges)
            counts['multiple_query_assignments'] += 1; counts['zero_product_cases'] += 1
            for slot in (clock.sorted_slots[0], clock.sorted_slots[-1]):
                changed = list(values); changed[slot] ^= 1
                assert not clock.accepts(3, tuple(changed), challenges)
                counts['table_mutations_rejected'] += 1
            if number:
                for slot in (clock.query_slots[0][2], clock.advance_slots[0]):
                    changed = list(values); changed[slot] = 2
                    assert not clock.accepts(3, tuple(changed), challenges)
                    counts['boolean_mutations_rejected'] += 1
            zero = clock.witness(0, comparisons, challenges)
            assert not clock.accepts(0, zero, challenges)
            counts['zero_generator_rejections'] += 1
    # Independent attack: order(g)=3, old=2, new=0, gap=1. All supplied
    # powers, list values and the multiset are honest, but time runs backwards.
    small = BinaryField(0b111)
    clock = ClockCircuit(small, 2, 1)
    early = clock.advice(2, ((2, 0, 1),), (1,))
    weak = ProductCircuit(small, clock.early_size, (clock.obligation,),
                          clock.deterministic[clock.order_rows:])
    for alpha, gamma in product(range(small.size), repeat=2):
        challenges = (((alpha,), gamma),)
        values = weak.witness(early, challenges, ((clock.generator, 2),))
        assert weak.accepts(values, challenges, ((clock.generator, 2),))
        counts['omitted_order_attacks'] += 1
        full = clock.circuit.witness(early, challenges, ((clock.generator, 2),))
        assert not clock.accepts(2, full, challenges)
        counts['order_bound_rejections'] += 1
    # All deterministic checks pass here, but one disabled comparison has
    # an out-of-range old clock. Only the exact multiset obligation detects
    # it, with the stated fingerprint error at a random challenge.
    medium = BinaryField(0b10011)
    clock = ClockCircuit(medium, 2, 1)
    early = list(clock.advice(2, ((0, 0, 0),)))
    old, _, _, gap, _, multiplied = clock.query_slots[0]
    early[old] = 8  # g^3, outside {g^0,g^1,g^2}
    early[multiplied] = medium.mul(early[old], early[gap])
    for alpha, gamma in product(range(medium.size), repeat=2):
        challenges = (((alpha,), gamma),)
        values = clock.circuit.witness(tuple(early), challenges, ((clock.generator, 2),))
        counts['out_of_range_acceptances'] += int(clock.accepts(2, values, challenges))
        counts['out_of_range_challenges'] += 1
    assert 0 < counts['out_of_range_acceptances'] <= clock.length * medium.size
    # The actual component is still compatible with the prior two-phase
    # assignment, including its small public prefix and late challenges.
    field = BinaryField()
    clock = ClockCircuit(field, 2, 1)
    challenges = (((7,), 17),)
    values = clock.witness(2, ((0, 2, 1),), challenges)
    assert clock.accepts(2, values, challenges)
    public = clock.circuit.public_inputs(challenges, ((clock.generator, 2),))
    h = clock.circuit.half
    p0 = tuple((i, v) for i, v in sorted(public.items()) if i < h)
    p1 = tuple((i - h, v) for i, v in sorted(public.items()) if i >= h)
    combined = SplitAssignment(field, encode_half(field, h, 0, p0, values[:h]),
                                encode_half(field, h, h, p1, values[h:]))
    reference = LagrangeReference(field, tuple(range(len(values))), values)
    for x in tuple(range(len(values))) + (1024, 1111, 2048, 50000):
        assert combined.evaluate(x) == reference.evaluate(x)
        counts['phase_evaluations'] += 1
    counts['phase_integrations'] += 1
    class CountInversions(BinaryField):
        def inv(self, value):
            self.inversion_calls += 1
            return super().inv(value)

    counted = CountInversions()
    reference_field = BinaryField()
    for generator in (0, 1, 2):
        for number in (0, 1, 7, 31):
            component = ClockCircuit(counted, 4, number)
            comparisons = tuple((0, 4, 1) for _ in range(number))
            for gap in (0, 4):
                counted.inversion_calls = 0
                early = component.advice(generator, comparisons, (gap,) * number)
                targets = [(component.generator_inverse, generator),
                           (component.accumulator_inverse, early[component.accumulators[-1]])]
                targets.extend((inverse, early[g] ^ 1)
                               for _, _, _, g, inverse, _ in component.query_slots)
                assert counted.inversion_calls == int(any(value for _, value in targets))
                for slot, value in targets:
                    assert early[slot] == (reference_field.inv(value) if value else 0)
                    counts['batched_inverse_targets'] += 1
                counts['batched_inverse_cases'] += 1
    for action in (
        lambda: ClockCircuit(field, 0, 1),
        lambda: ClockCircuit(field, True, 1),
        lambda: ClockCircuit(field, 2, -1),
        lambda: clock.advice(True, ((0, 2, 1),)),
        lambda: clock.advice(field.size, ((0, 2, 1),)),
        lambda: clock.advice(2, ((0, 3, 1),)),
        lambda: clock.advice(2, ((0, 2, True),)),
        lambda: clock.advice(2, ((0, 2, 2),)),
        lambda: clock.advice(2, (), (1,)),
        lambda: clock.advice(2, ((0, 2, 1),), (3,)),
    ):
        counts['malformed_rejections'] += rejected(action)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
