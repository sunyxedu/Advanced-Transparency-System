"""Check XOR advice against independent label fibres and original VIndex proof bytes."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from linear_native_advice import Span, bits, cheapest_schedule, combine, execute, short_basis


def require(test, detail):
    if not test:
        raise ValueError(detail)


def exhaustive():
    # Four independent proper labels; genuine operands form a small shared DAG.
    parents = (0, 0, 3, 5)
    spaces = {frozenset({0}): ()}
    for row in range(1, 16):
        for old, basis in tuple(spaces.items()):
            closure = old | {word ^ row for word in old}
            spaces.setdefault(closure, (*basis, row))
    fibres = traces = 0
    for code, rows in spaces.items():
        # A full distribution over assignments conditional on linear observations.
        for known in range(16):
            cols = (*rows, *(1 << k for k in bits(known)))
            classes = {}
            for x in range(16):
                view = tuple((x & row).bit_count() % 2 for row in cols)
                classes.setdefault(view, []).append(x)
            for x in range(4):
                fixed = all(len({(v >> x) & 1 for v in group}) == 1 for group in classes.values())
                require(fixed == (Span(cols).recipe(1 << x) is not None), 'incorrect affine fibre')
                fibres += 1
        for budget in range(3):
            thin = short_basis(rows, budget + 1)
            for word in code:
                if word.bit_count() <= budget + 1:
                    require(Span(thin).recipe(word) is not None, 'lost a short combining word')
            for need in range(16):
                full = cheapest_schedule(parents, need, rows, budget)
                short = cheapest_schedule(parents, need, thin, budget)
                require((full is None) == (short is None), 'shortening changed reachability')
                if full is not None:
                    require(len(full) == len(short), 'shortening changed minimum work')
                traces += 1
    return dict(spaces=len(spaces), independent_fibre_checks=fibres, exact_schedule_comparisons=traces)


def native_case(case):
    from bench_vindex_dated_storage import Original
    from check_version_page_service import load
    from ct_semantic_index import varint
    from vindex_external_audit import U64, bit, mpt_join, verify_lookup

    loc, dates, _, _, posts, signed_size, pins = load(case)
    db = Original(loc, True)
    try:
        positive = min(posts, key=lambda k: (-len(posts[k]), k))
        absent = b'!!absent-linear-advice!!'
        require(absent not in posts, 'negative fixture is present')
        views = []
        root_ids = set()
        for epoch in range(db.epochs + 1):
            root_ids.add(U64.unpack(db.files['roots'].take(8 * (db.epochs - epoch), 8))[0])
        for epoch in (max(1, 2 * len(dates) // 3), len(dates)):
            root = U64.unpack(db.files['roots'].take(8 * (db.epochs - epoch), 8))[0]
            require(db.node(root)[-1] == pins[epoch], 'unrelated original root')
            for key in (positive, absent):
                value, wire, _ = db.lookup(epoch, key)
                verify_lookup(pins[epoch], key, value, wire)
                require((value is not None) == (key == positive), 'unexpected original membership')
                trail, here = [], root
                while True:
                    _, _, test, a, b, _ = db.node(here)
                    if not test:
                        break
                    left = not bit(key, test - 1)
                    here, other = (a, b) if left else (b, a)
                    trail.append((test - 1, other))
                views.append((epoch, key, value, wire, trail))

        # Private coordinates are original, nonpublic native incarnations only.
        # Other labels are deliberately granted side information in this small audit.
        private = []
        for _, _, _, _, trail in views:
            peers = [v for _, v in trail if v not in root_ids and db.node(v)[2]]
            private.extend(v for v in peers[:2] if v not in private)
        for v in tuple(private):
            for child in db.node(v)[3:5]:
                if db.node(child)[2] and child not in root_ids and child not in private and len(private) < 10:
                    private.append(child)
        require(5 <= len(private) <= 10, 'insufficient distinct native scope for the dense control')
        index = {v: i for i, v in enumerate(private)}
        parents = [sum(1 << index[c] for c in db.node(v)[3:5] if c in index) for v in private]
        values = [int.from_bytes(db.node(v)[-1], 'big') for v in private]
        full = (1 << len(values)) - 1
        # Pair in opposite rank order to mix old and new scopes. The transformed
        # basis has long physical rows whose XOR recovers each short pair.
        pairs = tuple((1 << i) | (1 << (len(values) - 1 - i)) for i in range(len(values) // 2))
        covered = combine((1 << len(pairs)) - 1, pairs)
        arms = {'all-literal': tuple(1 << i for i in range(len(values))), 'empty': (),
                'single-dense': (full,), 'pairs': pairs,
                'dense-cancellation': (covered, *(covered ^ p for p in pairs[:-1]))}

        def native(i, get):
            _, _, test, left, right, _ = db.node(private[i])
            def operand(v):
                return get(index[v]).to_bytes(32, 'big') if v in index else db.node(v)[-1]
            return int.from_bytes(mpt_join(test - 1, operand(left), operand(right)), 'big')

        profiles, checked, negatives = {}, 0, 0
        for arm, rows in arms.items():
            costs = []
            for epoch, key, value, wire, trail in views:
                need = sum(1 << index[v] for _, v in trail if v in index)
                require(need != 0, 'probe did not require private words')
                schedule = cheapest_schedule(parents, need, rows, len(values))
                expense = len(schedule)
                costs.append(expense)
                thin = short_basis(rows, expense + 1)
                trimmed = cheapest_schedule(parents, need, thin, expense)
                require(trimmed is not None and len(trimmed) == expense, 'incorrect native shortening')
                for code, trace in ((rows, schedule), (thin, trimmed)):
                    supplied = [combine(row, values) for row in code]
                    found = execute(code, supplied, trace, need, native)
                    require(all(values[i] == x for i, x in found.items()), 'wrong restored original sibling')
                    suffix = b''.join(varint(test) + (found[index[v]].to_bytes(32, 'big') if v in index else db.node(v)[-1])
                                      for test, v in reversed(trail))
                    packet = wire[:len(wire) - len(suffix)] + suffix
                    require(packet == wire, 'different original proof bytes')
                    verify_lookup(pins[epoch], key, value, packet)
                    damaged = packet[:-1] + bytes([packet[-1] ^ 1])
                    try:
                        verify_lookup(pins[epoch], key, value, damaged)
                    except (ValueError, AssertionError):
                        negatives += 1
                    else:
                        raise ValueError('corrupt native proof passed')
                    checked += 1
            profiles[arm] = dict(rows=len(rows), rank=len(Span(rows).basis), stored_word_bytes=32*len(rows),
                                 native_hashes=costs, declared_row_weights=[r.bit_count() for r in rows])
        require(profiles['single-dense']['native_hashes'] == profiles['empty']['native_hashes'],
                'unexpected dense parity benefit in the chosen scope and budgets')
        require(profiles['pairs']['native_hashes'] == profiles['dense-cancellation']['native_hashes']
                and profiles['pairs']['stored_word_bytes'] == profiles['dense-cancellation']['stored_word_bytes'],
                'invertible reencoding changed storage or minimum work')
        fingerprint = sha256(b''.join(pins[e] + sha256(w).digest() for e, _, _, w, _ in views)).hexdigest()
        return dict(size=dates[-1], external_signed_size=signed_size,
                    cuts=[dates[e-1] for e, _, _, _, _ in views], private_versions=len(private),
                    profiles=profiles, exact_old_point_proofs=checked, corrupt_packets_rejected=negatives,
                    original_pins_and_proofs_sha256=fingerprint)
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases', nargs='*', metavar='CASE', help='go, go49152, sabre or argon')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if any(s not in ('go', 'go49152', 'sabre', 'argon') for s in args.cases):
        parser.error('unknown native source case')
    report = dict(finite=exhaustive(), cases={s: native_case(s) for s in args.cases})
    encoded = json.dumps(report, indent=2) + '\n'
    if args.output:
        args.output.write_text(encoded)
    else:
        print(encoded, end='')


if __name__ == '__main__':
    main()
