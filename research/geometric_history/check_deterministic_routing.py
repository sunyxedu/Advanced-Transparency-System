"""Permutation realizability and the exact whole-record switch constraints."""

from itertools import permutations
from random import Random
import json

from .deterministic_routing import configure, route, switch_count, switch_residuals


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('invalid routing accepted')


def main():
    counts = dict(permutations=0, routed_switches=0, field_constraints=0, framing_rejections=0)
    for n in (1, 2, 4, 8):
        for p in permutations(range(n)):
            controls = configure(p)
            out = route(tuple(range(n)), controls)
            assert all(out[destination] == i for i, destination in enumerate(p))
            assert len(controls) == switch_count(n)
            counts['permutations'] += 1
            counts['routed_switches'] += len(controls)
    rng = Random(1162026)
    for n in (2, 4, 8, 16, 32, 64, 128):
        for trial in range(32):
            p = list(range(n))
            rng.shuffle(p)
            controls = configure(p)
            items = tuple(tuple(rng.randrange(65537) for _ in range(5)) for _ in range(n))
            seen = []

            def inspect(x, y, b, u, v):
                residuals = switch_residuals(x, y, b, u, v, 65537)
                assert len(residuals) == 11 and not any(residuals)
                forged = ((u[0] + 1) % 65537,) + u[1:]
                assert any(switch_residuals(x, y, b, forged, v, 65537))
                seen.append(residuals)

            out = route(items, controls, inspect)
            assert all(out[destination] == items[i] for i, destination in enumerate(p))
            assert len(seen) == switch_count(n)
            counts['field_constraints'] += 11 * len(seen)
            counts['permutations'] += 1
            counts['routed_switches'] += len(seen)
        reject(lambda: route(tuple(range(n)), controls[:-1]))
        reject(lambda: route(tuple(range(n)), controls + (0,)))
        reject(lambda: route(tuple(range(n)), (2,) + controls[1:]))
        reject(lambda: route(tuple(range(n)), (True,) + controls[1:]))
        reject(lambda: configure((0,) * n))
        counts['framing_rejections'] += 5
    # Boolean constraints matter even when both payloads are identical.
    assert any(switch_residuals((3,), (3,), 2, (3,), (3,), 257))
    # Each component must use the same control, rather than independent swaps.
    assert any(switch_residuals((1, 2), (3, 4), 0, (1, 4), (3, 2), 257))
    # Merely preserving the sum of the two outputs is insufficient.
    assert any(switch_residuals((10,), (20,), 0, (11,), (19,), 257))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
