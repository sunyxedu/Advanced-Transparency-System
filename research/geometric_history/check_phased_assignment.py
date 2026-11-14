"""Independent interpolation and binding checks; no security or speed claim."""

from dataclasses import replace
import json
from random import Random

from .binary_field import BinaryField
from .check_recomputed_lde import LagrangeReference, rejected
from .phased_assignment import HalfOracle, SplitAssignment, encode_half, poly_value


def main():
    field, rng = BinaryField(0x11B), Random(2026111411)
    counts = dict(layouts=0, domain_values=0, off_domain_values=0,
                  public_slots=0, late_changes=0, unchanged_early_values=0,
                  non_boolean_off_domain_selectors=0, malformed_rejections=0)
    for half in (1, 2, 4, 8, 16, 32):
        for kind in range(5):
            early_values = tuple(rng.randrange(field.size) for _ in range(half))
            late_values = tuple(rng.randrange(field.size) for _ in range(half))
            if kind == 0:
                slots0 = slots1 = ()
            elif kind == 1:
                slots0 = slots1 = tuple(range(half))
            elif kind == 2:
                slots0, slots1 = (0,), (half - 1,)
            elif kind == 3:
                slots0, slots1 = tuple(range(0, half, 2)), tuple(range(1, half, 2))
            else:
                slots0 = tuple(i for i in range(half) if rng.randrange(2))
                slots1 = tuple(i for i in range(half) if rng.randrange(2))
            public0 = tuple((i, early_values[i]) for i in slots0)
            public1 = tuple((i, late_values[i]) for i in slots1)
            early = encode_half(field, half, 0, public0, early_values)
            late = encode_half(field, half, half, public1, late_values)
            combined = SplitAssignment(field, early, late)
            reference = LagrangeReference(field, tuple(range(2 * half)), early_values + late_values)
            coefficients = combined.coefficients()
            assert len(coefficients) <= 2 * half
            assert len(early.witness) <= half - len(public0)
            assert len(late.witness) <= half - len(public1)
            counts['layouts'] += 1
            counts['public_slots'] += len(public0) + len(public1)
            for x in range(field.size):
                actual = combined.evaluate(x)
                assert actual == reference.evaluate(x) == poly_value(field, coefficients, x)
                if x < 2 * half:
                    assert combined.selector(x) == int(x >= half)
                    counts['domain_values'] += 1
                else:
                    counts['off_domain_values'] += 1
                    counts['non_boolean_off_domain_selectors'] += int(combined.selector(x) not in (0, 1))
            private = [i for i in range(half) if i not in slots1]
            if private:
                changed = list(late_values)
                changed[private[0]] ^= 1
                other = SplitAssignment(field, early, encode_half(field, half, half, public1, tuple(changed)))
                for x in range(half):
                    assert other.evaluate(x) == early_values[x]
                    counts['unchanged_early_values'] += 1
                assert other.evaluate(half ^ private[0]) != combined.evaluate(half ^ private[0])
                counts['late_changes'] += 1
            for public, values, shift in ((public0, early_values, 0), (public1, late_values, half)):
                if public:
                    changed = list(values); changed[public[0][0]] ^= 1
                    counts['malformed_rejections'] += rejected(
                        lambda: encode_half(field, half, shift, public, tuple(changed)))
            counts['malformed_rejections'] += rejected(lambda: SplitAssignment(
                field, replace(early, witness=(0,) * (half - len(public0)) + (1,)), late))
    zero = encode_half(field, 2, 0, (), (0, 0))
    one = encode_half(field, 2, 2, (), (0, 0))
    for action in (
        lambda: SplitAssignment(field, zero, zero),
        lambda: SplitAssignment(field, replace(zero, witness=(True,)), one),
        lambda: SplitAssignment(field, replace(zero, public=((0, 0), (0, 0))), one),
        lambda: SplitAssignment(field, replace(zero, public=((1, 0), (0, 0))), one),
        lambda: encode_half(field, 3, 0, (), (0, 0, 0)),
        lambda: encode_half(field, 2, 1, (), (0, 0)),
        lambda: encode_half(field, 2, 0, (), (0, field.size)),
        lambda: encode_half(field, 2, 0, ((True, 0),), (0, 0)),
        lambda: encode_half(field, 2, 0, ((0, True),), (0, 0)),
        lambda: SplitAssignment(field, zero, one).evaluate(field.size),
        lambda: SplitAssignment(field, zero, one).evaluate(True),
    ):
        counts['malformed_rejections'] += rejected(action)
    assert counts['non_boolean_off_domain_selectors'] > 0
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
