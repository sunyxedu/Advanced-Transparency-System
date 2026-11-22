"""Validate whole-source subtree normalization, including unchanged signed inputs and complete old results."""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

from check_ct_certified_service import policy
from ct_cold_disclosure import TreeHash
from ct_semantic_index import MAPPER
from rank_page_cover import Directory, split_size
from source_public_sample import load
from verified_merkle_grammar import MAGIC, encodings, verify


class Meter(TreeHash):
    leaves = joins = 0

    @classmethod
    def leaf(cls, raw):
        cls.leaves += 1
        return TreeHash.leaf(raw)

    @classmethod
    def join(cls, left, right):
        cls.joins += 1
        return TreeHash.join(left, right)


def literal_root(rows):
    tree = Directory(TreeHash, True)
    for row in rows:
        tree.append_leaf(TreeHash.leaf(row))
    return tree.at(len(rows)).root


def batches(project):
    def run(rows):
        for at in range(0, len(rows), 128):
            yield from project(rows[at:at+128])
    return run


def actual(case, prefix):
    temp = Path("tmp")
    home = Path(__file__).resolve().parent
    corpus = temp/"checkpoint-boundaries-2026-11-19"
    runtime = temp/"ct-semantic-vm-2026-11-18"
    if case == "go":
        path, driver = corpus/"go49152.json", temp/"monotone-graph-2026-11-21/go-note/check"
        module = runtime/"sumdb.wasm"
        identity = bytes.fromhex("2c76dc5b91c0abd769bca876d224aaf7eb8d675873246787819bdba47bae2423")
    else:
        path, driver = corpus/"sabre128.json", home/"ct_public_prefix.py"
        module = temp/"typed-belt-argument-2026-11-18/ct-golden.wasm"
        identity = MAPPER
    encoded = path.read_bytes()
    source = load(encoded, driver, None if case == "go" else "sabre")
    n = source.end if prefix is None else prefix
    assert source.base == 0 and 0 < n <= source.end and sha256(module.read_bytes()).digest() == identity
    rows, root = source.rows[:n], source.tree.at(n).root
    raw, graph = encodings(rows)
    Meter.leaves = Meter.joins = 0
    with policy(runtime/"reader-policy", module, identity) as pinned:
        data = verify(n, root, min((raw, graph), key=len), batches(pinned), domain=Meter)
    leaf_calls, branch_calls = Meter.leaves, Meter.joins
    assert leaf_calls + branch_calls == len(data.nodes)
    with policy(runtime/"reader-policy", module, identity) as pinned:
        labels = [frozenset(ks) for ks in batches(pinned)(rows)]
    assert len(labels) == n and all(data.labels[r] == keys for r, keys in zip(rows, labels, strict=True))
    old = sorted({1, n, n//2, n-1, *(1 << h for h in range(n.bit_length()))})
    for size in old:
        assert data.original_root(size) == source.tree.at(size).root
    frequencies = Counter(k for ks in labels for k in ks)
    rng = Random(822765)
    chosen = {b"invalid.invalid/__unused_grammar_key__"}
    if frequencies:
        chosen.update(k for k, _ in frequencies.most_common(4))
        chosen.update(rng.sample(sorted(frequencies), min(8, len(frequencies))))
    requests = 0
    postings = {k: [(i, r) for i, (r, keys) in enumerate(zip(rows, labels, strict=True)) if k in keys]
                for k in chosen}
    for key in sorted(chosen):
        path = data.column(key)
        for upto in old:
            for lo in {0, upto//3, max(0,upto-32), upto}:
                want = [(p, r) for p, r in postings[key] if lo <= p < upto]
                assert list(path.history(lo,upto)) == want
                assert path.latest(lo,upto) == (want[-1] if want else None)
                assert path.rank(upto)-path.rank(lo) == len(want)
                requests += 1
    return dict(case=case, native_size=n, signed_original_size=source.signed_size,
                fixture_sha256=sha256(encoded).hexdigest(), raw_root=root.hex(), pinned_wasm=identity.hex(),
                source_bytes=sum(map(len,rows)), distinct_raw_bodies=leaf_calls,
                distinct_native_branches=branch_calls, g=leaf_calls+branch_calls,
                expanded_nodes=2*n-1, raw_wire=len(raw), dag_wire=len(graph),
                old_original_roots_checked=len(old), independent_historical_key_windows=requests)


def term(rows):
    if len(rows) == 1:
        return rows[0]
    split = split_size(len(rows))
    return term(rows[:split]), term(rows[split:])


def address(t, oracle):
    if type(t) is bytes:
        return b"\0" + t
    return b"\1" + oracle(address(t[0],oracle)) + oracle(address(t[1],oracle))


def replace(t, wanted, new):
    if t == wanted:
        return new
    if type(t) is bytes:
        return t
    return tuple(replace(c,wanted,new) for c in t)


def last_tag(t, body):
    if type(t) is bytes:
        return body
    return t[0], last_tag(t[1], body)


def occurrence_ends(t, wanted, base, ends):
    if type(t) is bytes:
        stop = base + 1
    else:
        middle = occurrence_ends(t[0], wanted, base, ends)
        stop = occurrence_ends(t[1], wanted, middle, ends)
    if t == wanted:
        ends.append(stop)
    return stop


def permutation_check(rows):
    original = term(rows)
    stack, types = [original], {}
    while stack:
        t = stack.pop()
        if t not in types:
            types[t] = len(types)
            if type(t) is tuple:
                stack.extend(t)
    oracle = lambda x: sha256(x).digest()
    expected = oracle(address(original,oracle))
    touched, prefix_checks = set(), 0
    prior = [oracle(address(term(rows[:stop]), oracle)) for stop in range(1, len(rows)+1)]
    for t, ordinal in types.items():
        body = b"+" + ordinal.to_bytes(4,"big")
        alt = last_tag(t, body)
        x, y = address(t,oracle), address(alt,oracle)
        assert x != y and not {x,y} & touched
        touched.update((x,y))
        def permuted(a):
            return oracle(y if a == x else x if a == y else a)
        assert (address(t,permuted),address(alt,permuted)) == (x,y)
        modified = replace(original,t,alt)
        assert modified != original and permuted(address(modified,permuted)) == expected
        ends_of_term = []
        count = occurrence_ends(t, t, 0, ends_of_term)
        assert ends_of_term == [count]
        if (count & (count-1)) == 0:
            changed, ends = list(rows), []
            occurrence_ends(original, t, 0, ends)
            assert ends
            for end in ends:
                changed[end-1] = body
            for stop, pin in enumerate(prior, 1):
                assert permuted(address(term(changed[:stop]),permuted)) == pin
                prefix_checks += 1
    return len(types), prefix_checks


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("invalid source grammar accepted")


def finite_table_involution():
    """Check the adaptive, guard-on-descriptor-query definition on every five-entry function."""
    def change(table):
        pivot = table[0]
        a, b = table[1], table[pivot]
        if a == b or {a, b} & {0, 1, pivot}:
            return table
        out = list(table)
        out[a], out[b] = out[b], out[a]
        return tuple(out)

    images, moved = set(), 0
    for table in product(range(5), repeat=5):
        other = change(table)
        assert change(other) == table
        moved += other != table
        images.add(other)
    assert len(images) == 5**5 and moved
    return len(images), moved


def symbolic():
    mapped = lambda rows: [(x, b"*",x) for x in rows]
    swaps = prefix_swaps = windows = roots = 0
    for n in range(8):
        for rows in product((b"a",b"b"),repeat=n):
            if rows:
                full, prior = permutation_check(rows)
                swaps += full
                prefix_swaps += prior
            raw_root = literal_root(rows)
            for packet in encodings(rows):
                data = verify(n, raw_root, packet, mapped)
                for stop in range(n+1):
                    assert data.original_root(stop) == literal_root(rows[:stop])
                    roots += 1
                for key in (b"a",b"b",b"*",b"absent"):
                    column = data.column(key)
                    hits = [(i,r) for i,r in enumerate(rows) if key in (r,b"*")]
                    assert [column.select(i) for i in range(len(hits))] == hits
                    for end in range(n+1):
                        for start in range(end+1):
                            expected = [(i,r) for i,r in hits if start <= i < end]
                            assert list(column.history(start,end)) == expected
                            assert column.latest(start,end) == (expected[-1] if expected else None)
                            windows += 1
    grammar = MAGIC + b"G"
    invalid = [(3,TreeHash.join(TreeHash.leaf(b"a"),TreeHash.join(TreeHash.leaf(b"b"),TreeHash.leaf(b"c"))),
                grammar+b"\5L\1aL\1bL\1cB\1\2B\0\3"),
               (3,literal_root((b"a",b"b",b"c")),grammar+b"\2L\1aB\0\1"),
               (2,literal_root((b"a",b"b")),grammar+b"\2L\1aL\1b"),
               (2,literal_root((b"a",b"a")),grammar+b"\3L\1aL\1aB\0\1")]
    for size, root, packet in invalid:
        reject(lambda:verify(size,root,packet,mapped))
    for packet in encodings((b"",b"a",b"b")):
        for broken in (packet[:-1],packet+b"x"):
            reject(lambda:verify(3,literal_root((b"",b"a",b"b")),broken,mapped))
        reject(lambda:verify(3,TreeHash.empty,packet,mapped))
    rng = Random(165742)
    blocks = tuple(bytes([i >> j & 1]) for i in range(256) for j in range(8))
    examples = {"same":(b"a",)*4096,"all_8bit_blocks":blocks,
                "binary_random":tuple(bytes([rng.randrange(2)]) for _ in range(32768))}
    profiles = {}
    for name, rows in examples.items():
        raw, graph = encodings(rows)
        data = verify(len(rows),literal_root(rows),graph,mapped)
        profiles[name] = dict(size=len(rows), unique_bodies=len(data.labels), g=len(data.nodes),
                              raw_wire=len(raw), dag_wire=len(graph))
    finite, moved = finite_table_involution()
    return dict(full_root_swaps=swaps, preserved_prior_prefix_roots=prefix_swaps,
                finite_oracle_tables=finite, nontrivial_table_exchanges=moved,
                historical_windows=windows,original_roots=roots,
                malformed_grammar_tests=len(invalid)+6,profiles=profiles)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("case", choices=("theory","sabre","go"))
    cli.add_argument("--prefix", type=int)
    args = cli.parse_args()
    print(json.dumps(symbolic() if args.case == "theory" else actual(args.case,args.prefix),sort_keys=True))
