"""Check simultaneous slot openings, exact column carries and negative historical quotient exponents."""

import argparse
from hashlib import sha256
import json
from math import prod
from pathlib import Path

from check_crt_epoch_membership import direct
from check_historical_point_vector import reject
from check_static_rsa_vector import read
from crt_epoch_membership import Window, verify
from crt_epoch_registry import PublicSchedule, Registry
from crt_fixed_basis import Table


def check(group):
    products = Registry(PublicSchedule(group, 4, 64))
    table = Table(products)
    reader = table.reader.detached()
    row_moduli = list(map(prod, products.primes))
    bases = [direct([(int(i == j), p) for j, p in enumerate(row_moduli)]) for i in range(4)]
    columns = [[5, 3, (1 << 256) - 1, 47], [5, 3, 0, 47], [5, 99, 0, 47], [5, 99, 0, 1]]
    exponents = [sum(a*b for a, b in zip(bases, c, strict=True)) for c in columns]
    roots = [table.root(col) for col in columns]
    scope = sha256(b'fixed-page-source').digest()
    for i, l in enumerate(bases):
        assert reader.basis(i, table.evidence(i)) == group.normalize(pow(group.base, l, group.modulus))
    negative = checked = 0
    for count in range(1, 5):
        a = direct([(m, products.primes[i][t]) for t, col in enumerate(columns[:count]) for i, m in enumerate(col)])
        window = Window(products, scope, columns[:count], roots[:count], fixed_basis=table)
        for t, (col, e) in enumerate(zip(columns[:count], exponents[:count], strict=True)):
            assert roots[t] == group.wire(pow(group.base, e, group.modulus))
            assert table.column_quotient(t, col) == group.wire(pow(group.base, e // products.columns[t], group.modulus))
            negative += int(a < e)
            for i, m in enumerate(col):
                q = products.primes[i][0]
                assert table.member(i, col) == group.wire(pow(group.base, (e-m)//q, group.modulus))
                found, packet = window.opening(t, i)
                assert found == m and packet[2][0] == group.wire(pow(group.base, (a-e)//products.columns[t], group.modulus))
                verify(reader.products, scope, t, i, m, roots[t], packet)
                checked += 1
    for t in range(1, 4):
        i = next(i for i in range(4) if columns[t][i] != columns[t-1][i])
        di = columns[t][i] - columns[t-1][i]
        assert roots[t] == group.wire(group.unit(roots[t-1]) * pow(reader.basis(i, table.evidence(i)), di, group.modulus))
    assert negative > 0
    reject(lambda: reader.basis(2, table.evidence(1)))
    return dict(verified_coordinates=checked, negative_columns=negative, direct_root_transfers=3,
                issuer_group_bases=4+2*4*4, public_table_entries=len(products.values)+len(table.bases),
                parameter_pin=reader.identity.hex())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(read(args.parameters))))
