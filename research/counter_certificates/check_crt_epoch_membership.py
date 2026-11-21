"""Check the CRT intersection identity, native witnesses and detached parameter validation."""

import argparse
from hashlib import sha256
import json
from math import prod
from pathlib import Path

from check_historical_point_vector import reject
from check_static_rsa_vector import read
from crt_epoch_membership import Window, verify
from crt_epoch_registry import PublicSchedule, Reader, Registry


def direct(pairs):
    modulus = prod(p for _, p in pairs)
    return sum(v * (modulus // p) * pow(modulus // p, -1, p) for v, p in pairs) % modulus


def check(group):
    scope = sha256(b'original point page').digest()
    registry = Registry(PublicSchedule(group, 4, 64))
    # No full grid, prefix products, CRT integers or stored membership witnesses in the reader.
    reader = Reader(PublicSchedule(group, 4, 64), registry.reader.root)
    columns = [[0, 17, (1 << 256)-1, 91], [4, 17, (1 << 256)-1, 91],
               [4, 17, (1 << 256)-1, 0], [0, 17, (1 << 256)-1, 0]]
    cases = 0
    for count in range(1, 5):
        active = columns[:count]
        exponents = [direct([(m, registry.primes[i][t]) for i, m in enumerate(col)]) for t, col in enumerate(active)]
        roots = [group.wire(pow(group.base, e, group.modulus)) for e in exponents]
        store = Window(registry, scope, active, roots)
        a = direct([(m, registry.primes[i][t]) for t, col in enumerate(active) for i, m in enumerate(col)])
        assert store.root == group.wire(pow(group.base, a, group.modulus))
        for t, col in enumerate(active):
            for i, m in enumerate(col):
                found, packet = store.opening(t, i)
                assert found == m
                verify(reader, scope, t, i, m, roots[t], packet)
                x = group.unit(packet[2][0])
                lo, hi, wire_y = packet[3][:3]
                y = group.unit(wire_y)
                p, column = registry.primes[i][t], registry.columns[t]
                length = prod(registry.primes[i][lo:hi])
                actual = pow(y, length // p, group.modulus) * pow(x, -(column // p), group.modulus)
                assert group.wire(actual) == group.wire(pow(group.base, (exponents[t]-m)//p, group.modulus))
                cases += 1
    m, proof = store.opening(2, 2)
    reject(lambda: verify(reader, scope, 2, 2, m-1, roots[2], proof))
    reject(lambda: verify(reader, scope, 2, 1, m, roots[2], proof))
    reject(lambda: verify(reader, scope, 2, 2, m, roots[0], proof))
    reject(lambda: verify(Reader(reader.schedule, group.wire(group.base)), scope, 2, 2, m, roots[2], proof))
    proof[3][1] = 2
    reject(lambda: verify(reader, scope, 2, 2, m, roots[2], proof))
    _, proof = store.opening(2, 2)
    proof[2][2][2] = bytes([255]) * 8
    reject(lambda: verify(reader, scope, 2, 2, m, roots[2], proof))
    reject(lambda: Window(registry, scope, columns, [*roots[:-1], group.wire(1)]))
    return dict(verified_coordinates=cases, public_entries=len(registry.values),
                full_window_columns=len(store.columns), full_window_lifetimes=len(store.intervals),
                table_digest=registry.reader.identity.hex(), setup=group.identity.hex())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(read(args.parameters))))
