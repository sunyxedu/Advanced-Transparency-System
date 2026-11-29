"""Replay a burst calendar with native VIndex, RFC raw paths and retained-hash accounting."""

import argparse
from base64 import b64encode
from bisect import bisect_left
from dataclasses import dataclass
from fractions import Fraction
from functools import lru_cache
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from rank_page_cover import Directory, split_size
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion
from vindex_external_audit import U64, indexed_window, mpt_join, mpt_leaf, split, verify_lookup
from vindex_history import HEADER, Page, fold, verify_positions


NAMES = (b'A', b'B')
BRANCH = split(*NAMES)
ORIGIN = b'local.example/burst-calendar-input'


def checksum_root(data):
    tree = Directory(TreeHash, True)
    for item in data:
        tree.append_leaf(TreeHash.leaf(item))
    return tree


def perfect(end, grain):
    cells = set()
    while grain <= end:
        cells.update((start, grain) for start in range(0, end-grain+1, grain))
        grain *= 2
    return cells


def tree_addresses(start, size):
    yield start, size
    if size > 1:
        k = split_size(size)
        yield from tree_addresses(start, k)
        yield from tree_addresses(start+k, size-k)


def retained_values(tree, addresses):
    return {(a, w): tree.at(a+w).subroot(a, w) for a, w in addresses}


def native_page(rows, count, held, latest, read):
    hi = held if latest else 2
    return indexed_window(count, 0, hi, latest, lambda x: bisect_left(rows, x, 0, count),
                          rows.__getitem__, lambda a, b: tuple(rows[a:b]), read)


def hidden_addresses(count, latest):
    cells = []
    def capture(a, w):
        cells.append((a, w))
        return bytes(32)
    # Exactly one occurrence per complete pair, independent of the order within the pair.
    native_page(range(0, 2*count, 2), count, 2*count, latest, capture)
    return tuple(cells)


@dataclass
class ColdTree:
    leaves: list
    public: dict
    saved: dict
    hashes: int = 0

    def root(self, a, w):
        key = (a, w)
        if key in self.public:
            return self.public[key]
        if key in self.saved:
            return self.saved[key]
        self.hashes += 1
        if w == 1:
            return TreeHash.leaf(self.leaves[a])
        k = split_size(w)
        return TreeHash.join(self.root(a, k), self.root(a+k, w-k))


def count_work(held):
    @lru_cache(None)
    def cost(a, w):
        if (a, w) in held:
            return 0
        if w == 1:
            return 1
        k = split_size(w)
        return 1 + cost(a, k) + cost(a+k, w-k)
    return cost


def raw_point_totals(held):
    cost = count_work(held)
    @lru_cache(None)
    def all_points(a, w):
        if w == 1:
            return 0, 0
        k = split_size(w)
        left, left_words = all_points(a, k)
        right, right_words = all_points(a+k, w-k)
        return (left + right + k*cost(a+k, w-k) + (w-k)*cost(a, k),
                left_words + right_words + w)
    return all_points


def fixed_options(m, post_public, all_hidden, limit):
    options = []
    end = m*m
    g = 1
    while g <= 2*end:
        if end//g-1 <= limit:
            saved = perfect(end, g) - post_public
            if len(saved) <= limit:
                cost = count_work(saved | post_public)
                hashes = sum(cost(*cell) for fields in all_hidden.values() for cell in fields)
                options.append((g, saved, hashes))
        g *= 2
    return options


def checkpoint(origin, size, root):
    return origin+b'\n'+str(size).encode()+b'\n'+b64encode(root)+b'\n'


def state_entry(size, raw, directory):
    return (b'c2sp.org/tlog-vindex-state@v1\ninput-origin '+ORIGIN+b'\nfrom 0\ninput-size '+
            str(size).encode()+b'\ninput-root '+b64encode(raw)+b'\nmpt-root '+b64encode(directory)+b'\n')


def project(records):
    postings = [[], []]
    for i in range(0, len(records), 2):
        key = sha256(records[i]).digest()[0] & 1
        postings[key].append(i)
        postings[1-key].append(i+1)
    return postings


def audit_releases(records, counts, states):
    raw = Directory(TreeHash, False)
    posts = [Directory(TreeHash, False) for _ in NAMES]
    history = Directory(TreeHash, False)
    end = 0
    for count, state in zip(counts, states, strict=True):
        for p in range(end, 2*count):
            if p % 2 == 0:
                first = sha256(records[p]).digest()[0] & 1
            key = first ^ (p % 2)
            raw.append_leaf(sha256(bytes(1)+records[p]).digest())
            posts[key].append_leaf(sha256(bytes(1)+U64.pack(p)).digest())
        values = [tree.root() for tree in posts]
        directory = mpt_join(BRANCH, *(mpt_leaf(key, value) for key, value in zip(NAMES, values, strict=True)))
        statement = state_entry(2*count, raw.root(), directory)
        assert state[:4] == (raw.root(), values, directory, statement)
        history.append_leaf(TreeHash.leaf(statement))
        end = 2*count
    return history.root()


def sources(size, folder):
    if folder is None:
        return [b'calendar fixture row\x00'+U64.pack(i)+sha256(U64.pack(i)).digest() for i in range(size)]
    from backward_radix_store import Common
    with Common(folder) as source:
        if size > source.raw_count:
            raise ValueError(f'{folder} contains {source.raw_count} original records, need {size}')
        records = [source.raw(i) for i in range(size)]
        assert checksum_root(records).root() == source.raw_root(0, size)
        return records


def release(m, records):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    signer = Ed25519PrivateKey.from_private_bytes(sha256(b'local burst calendar fixture issuer').digest())
    verifier = signer.public_key()
    counts = [*range(1, m+1), m*m]
    positions = project(records)
    raw = checksum_root(records)
    posts = [checksum_root(map(U64.pack, seq)) for seq in positions]
    states = []
    public = set()
    output_notes = []
    history = Directory(TreeHash, True)
    for count in counts:
        end = 2*count
        r = raw.at(end).root
        v = [tree.at(count).root for tree in posts]
        map_leaves = [mpt_leaf(key, word) for key, word in zip(NAMES, v, strict=True)]
        directory = mpt_join(BRANCH, *map_leaves)
        entry = state_entry(end, r, directory)
        note = checkpoint(ORIGIN, end, r)
        signature = signer.sign(note)
        verifier.verify(signature, note)
        public.update([r, directory, *v, *map_leaves])
        states.append((r, v, directory, entry, note, signature))
        history.append_leaf(TreeHash.leaf(entry))
        old_output = checkpoint(b'local.example/burst-calendar-index', len(states), history.root())
        output_signature = signer.sign(old_output)
        verifier.verify(output_signature, old_output)
        output_notes.append((old_output, output_signature))
        public.add(history.root())
    assert audit_releases(records, counts, states) == history.root()
    return counts, raw, posts, positions, states, history, public, output_notes


def check_native_page_lengths(m, tree, rows):
    choices = 0
    for n in range(1, m+1):
        for length in range(1, n+1):
            q = n-length
            peaks = []
            a = 0
            for h in range(q.bit_length()-1, -1, -1):
                w = 1 << h
                if q & w:
                    peaks.append(tree.at(q).subroot(a, w))
                    a += w
            header = [HEADER, b'preceding '+str(q).encode(), *map(b64encode, peaks)]
            wire = b'\n'.join(header)+b'\n\n'+b'\n'.join(str(i).encode() for i in rows[q:n])+b'\n'
            page = Page.parse(wire, 0, 2*n)
            assert fold(page.frontier(n)[0]) == tree.at(n).root
            w = 2
            while 2*w <= m:
                a = (n-1)//(2*w)*(2*w)
                if a and 2*n >= 2*a+3*w and 2*length < w:
                    assert tree.at(a+w).subroot(a, w) in page.peaks
                w *= 2
            choices += 1
    return choices


def check_phases(m, old_roots, all_hidden):
    tested = 0
    g = 2
    while g <= m:
        for phase in range(g):
            cells = set(old_roots)
            width = g
            while width <= m:
                cells.update((a, width) for a in range(phase, m-width+1, width))
                width *= 2
            cost = count_work(cells)
            for n in range(1, m+1):
                for a, w in all_hidden[n, True]:
                    if a and w < g:
                        assert cost(a, w) == 2*w-1
            tested += 1
        g *= 2
    return tested


def show(value):
    return {'exact': str(value), 'mean': round(float(value), 6)}


def check(m, records):
    counts, raw, posts, positions, states, history, public_values, output_notes = release(m, records)
    e = len(counts)
    n = len(records)
    raw_public = {(0, 2*t): state[0] for t, state in zip(counts, states, strict=True)}
    post_public = {(0, t) for t in counts}
    hiddens = {(t, latest): hidden_addresses(t, latest) for t in counts for latest in (True, False)}
    raw_saved = (perfect(2*m, 1) | perfect(n, m)) - raw_public.keys()
    selected = (perfect(m, 1) | set(hiddens[m*m, True]) | set(hiddens[m*m, False])) - post_public
    limit = 2*len(selected)
    options = fixed_options(m, post_public, hiddens, limit)
    suitable = [(a, b) for a, b in product(options, repeat=2) if len(a[1])+len(b[1]) <= limit]
    best = min(suitable, key=lambda ab: (ab[0][2]+ab[1][2], len(ab[0][1])+len(ab[1][1]), ab[0][0], ab[1][0]))
    raw_reader = ColdTree(records, raw_public, retained_values(raw, raw_saved))
    raw_total = raw_point_totals(raw_saved | raw_public.keys())
    post_readers = [[], []]
    for k, tree in enumerate(posts):
        free = {(0, t): state[1][k] for t, state in zip(counts, states, strict=True)}
        leaves = [U64.pack(p) for p in positions[k]]
        for layout, addresses in enumerate((selected, best[k][1])):
            post_readers[layout].append(ColdTree(leaves, free, retained_values(tree, addresses)))
    issue_addrs = set(tree_addresses(0, e))
    issue_saved = retained_values(history, issue_addrs)
    public_values.update(issue_saved.values())
    online = [0, 0]
    post_words = raw_window_hashes = raw_window_words = issue_words = issue_consistency_words = checked = forced = 0
    window_body_bytes = window_ordinal_fields = window_op_bytes = cold_subtrees = 0
    raw_point = raw_point_words = Fraction(0)
    point_body_bytes = Fraction(0)
    body_prefix = [0]
    for row in records:
        body_prefix.append(body_prefix[-1]+len(row))
    con_hashes = con_words = 0
    ref_final = history.at(e)
    for epoch, (t, state) in enumerate(zip(counts, states, strict=True)):
        end = 2*t
        raw_root, value_roots, directory, entry, _, _ = state
        # Stock VIndex keys attest to the terminal entry of the selected historical output checkpoint.
        old_issue = history.at(epoch+1)
        read_issue = lambda a, w: issue_saved[a, w]
        issue_proof = inclusion_path(SimpleNamespace(n=epoch+1, subroot=read_issue), epoch)
        assert issue_proof == inclusion_path(old_issue, epoch)
        verify_inclusion(epoch+1, epoch, TreeHash.leaf(entry), old_issue.root, issue_proof)
        issue_link = consistency_path(SimpleNamespace(n=e, subroot=read_issue), epoch+1)
        verify_consistency(epoch+1, e, old_issue.root, ref_final.root, issue_link)
        issue_words += len(issue_proof)
        issue_consistency_words += len(issue_link)
        if t != m*m:
            path = consistency_path(SimpleNamespace(n=n, subroot=raw_reader.root), end)
            assert path == consistency_path(raw.at(n), end)
            verify_consistency(end, n, raw_root, states[-1][0], path)
            con_hashes += raw_reader.hashes
            con_words += len(path)
            raw_reader.hashes = 0
        hashes, words = raw_total(0, end)
        raw_point += Fraction(hashes, end)
        raw_point_words += Fraction(words, end)
        point_body_bytes += Fraction(body_prefix[end], end)
        sampled = (range(end) if m <= 16 else sorted({0, end//3, end//2, end-1}))
        measured_hashes = measured_words = 0
        for p in sampled:
            path = inclusion_path(SimpleNamespace(n=end, subroot=raw_reader.root), p)
            verify_inclusion(end, p, TreeHash.leaf(records[p]), raw_root, path)
            assert path == inclusion_path(raw.at(end), p)
            measured_hashes += raw_reader.hashes
            measured_words += len(path)
            raw_reader.hashes = 0
        if m <= 16:
            assert (measured_hashes, measured_words) == (hashes, words)
        for key in range(2):
            other = 1-key
            map_path = varint(BRANCH) + mpt_leaf(NAMES[other], value_roots[other])
            verify_lookup(directory, NAMES[key], value_roots[key], map_path)
            for latest in (True, False):
                hi = end if latest else 2
                truth = native_page(positions[key], t, end, latest, posts[key].at(t).subroot)
                for layout in range(2):
                    reader = post_readers[layout][key]
                    page = native_page(positions[key], t, end, latest, reader.root)
                    assert truth == page
                    online[layout] += reader.hashes
                    reader.hashes = 0
                actual = verify_positions(value_roots[key], 0, end, 0, hi, latest, truth)
                p = positions[key][t-1 if latest else 0]
                assert actual == (p,)
                window_body_bytes += len(records[p])
                window_ordinal_fields += int(truth.before is not None) + len(truth.hits) + int(truth.after is not None)
                window_op_bytes += len(truth.ops)
                raw_path = inclusion_path(SimpleNamespace(n=end, subroot=raw_reader.root), p)
                assert raw_path == inclusion_path(raw.at(end), p)
                verify_inclusion(end, p, TreeHash.leaf(records[p]), raw_root, raw_path)
                raw_window_hashes += raw_reader.hashes
                raw_reader.hashes = 0
                raw_window_words += len(raw_path)
                post_words += len(truth.hidden)
                checked += 1
                if latest and t <= m:
                    field_map = dict(zip(hiddens[t, True], truth.hidden, strict=True))
                    w = 1
                    while 2*w <= m:
                        a = (t-1)//(2*w)*(2*w)
                        if a and a+w<t:
                            assert field_map[a, w] == posts[key].at(a+w).subroot(a, w)
                            assert field_map[a, w] not in public_values
                            if w < best[key][0]:
                                reader = post_readers[1][key]
                                assert reader.root(a, w) == field_map[a, w] and reader.hashes == 2*w-1
                                reader.hashes = 0
                                cold_subtrees += 1
                            forced += 1
                        w *= 2
    assert online[1] == sum(b[2] for b in best)
    common = dict(input_bytes=sum(map(len, records)), raw_offsets_u64=n+1, posting_ordinals_u64=n,
                  historical_posting_roots=2*e, issued_statement_bytes=sum(len(s[3]) for s in states),
                  local_signed_raw_head_bytes=sum(len(s[4])+len(s[5]) for s in states),
                  local_signed_output_head_bytes=sum(len(body)+len(sig) for body, sig in output_notes),
                  issuance_nonroot_hash_words=len(issue_addrs)-1)
    output_siblings = (2*(Fraction(post_words+raw_window_words, checked)+1+Fraction(issue_words+issue_consistency_words,e)) +
                       raw_point_words/e + Fraction(con_words,m))/4
    cost = {}
    for name, post, addresses in zip(('selectable','per_key_grain'), online,
                                    ((selected, selected), (best[0][1], best[1][1])), strict=True):
        windows = Fraction(post, checked)
        # Four equally weighted operation types, two windows, one point and one consistency.
        fresh = (2*(windows + Fraction(raw_window_hashes, checked)+1) + raw_point/e + Fraction(con_hashes,m))/4
        cost[name] = dict(extra_raw_hash_words=len(raw_saved), extra_post_hash_words=list(map(len, addresses)),
                          raw_plus_post_hash_words=len(raw_saved)+sum(map(len, addresses)),
                          window_new_post_hashes=show(windows), mixed_new_producer_hashes=show(fresh),
                          mixed_fresh_hashes_plus_emitted_siblings=show(fresh+output_siblings))
    return dict(M=m, records=n, releases=e, verified_native_windows=checked, checked_forced_fields=forced,
                exact_undercache_subtrees=cold_subtrees,
                enumerated_regular_offsets=check_phases(m,post_public,hiddens) if m<=16 else None,
                official_page_length_choices=(sum(check_native_page_lengths(m,tree,rows)
                                                  for tree,rows in zip(posts,positions,strict=True)) if m<=32 else None),
                fixed_grains=[v[0] for v in best], shared=common, costs=cost,
                mixed_emitted_sibling_words=show(output_siblings), window_original_bytes=show(Fraction(window_body_bytes,checked)),
                window_exposed_ordinals=show(Fraction(window_ordinal_fields,checked)),
                window_opcode_bytes=show(Fraction(window_op_bytes,checked)), raw_point_original_bytes=show(point_body_bytes/e),
                window_hidden_post_words=show(Fraction(post_words, checked)),
                window_raw_hashes=show(Fraction(raw_window_hashes, checked)),
                window_raw_sibling_words=show(Fraction(raw_window_words, checked)),
                raw_uniform_point_hashes=show(raw_point/e), raw_uniform_point_words=show(raw_point_words/e),
                issued_to_final_consistency_hashes=show(Fraction(con_hashes,m)),
                issued_to_final_consistency_words=show(Fraction(con_words,m)),
                old_output_terminal_words=show(Fraction(issue_words,e)),
                old_output_to_final_words=show(Fraction(issue_consistency_words,e)), commitment=ref_final.root.hex())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sizes', nargs='+', type=int, default=[8,16,32,64,128])
    parser.add_argument('--source-folder', type=Path, help='existing backward archive providing original raw bytes')
    args = parser.parse_args()
    if any(m<4 or m & (m-1) for m in args.sizes):
        parser.error('each size must be a power of two of at least four')
    records = sources(2*max(args.sizes)**2, args.source_folder)
    for m in args.sizes:
        print(json.dumps(check(m, records[:2*m*m]), sort_keys=True))


if __name__ == '__main__':
    main()
