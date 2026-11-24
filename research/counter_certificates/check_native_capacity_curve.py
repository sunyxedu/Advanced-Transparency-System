"""Measure append budgets for a real VIndex name from eight verified Go-log output heads."""

from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from posting_capacity_curve import Curve
from rank_page_cover import Directory
import universal_posting_append as upa
from vindex_history import Page, fold, leaf
from vindex_signed_extension import AREA, BASE, CUTS, GO, ORIGINAL, STEP, piece


KEY = 'github.com/kubernetes/kubernetes'
OUTPUT = Path('tmp/native-posting-capacity-2026-11-24')


def verified_roots():
    original = json.loads(ORIGINAL.read_bytes())
    note = b64decode(original['SignedHead'], validate=True)
    signed = json.loads(subprocess.check_output([config('go')[-1], 'verify-head'], input=note))
    with ORIGINAL.open('rb') as src:
        subprocess.run([GO, 'verify-prefix'], stdin=src, check=True)
    tree = Directory(TreeHash, False)
    for record in original['Texts']:
        tree.append_leaf(TreeHash.leaf(b64decode(record, validate=True)))
    assert tree.count == BASE
    roots = {BASE: tree.root().hex()}
    for n in CUTS[1:]:
        path = piece(n - STEP)
        data = json.loads(path.read_bytes())
        assert data['Base'] == n - STEP and len(data['Texts']) == STEP
        assert b64decode(data['SignedHead'], validate=True) == note
        with path.open('rb') as src:
            results = json.loads(subprocess.check_output([GO, 'verify-interval'], stdin=src))
        roots[n] = results['New']
    return roots, signed['N'], sha256(note).hexdigest()


def check():
    raw, signed_size, note_hash = verified_roots()
    histories = json.loads((AREA / 'all-multi-independent.json').read_bytes())
    responses = json.loads((AREA / 'all-multi-responses.json').read_bytes())
    for row in responses:
        row['Windows'] = {KEY: row['Windows'][KEY]}
    pins = [dict(Size=n, Raw=raw[n], Map=state['map']) for n, state in zip(CUTS, histories, strict=True)]
    key = (AREA / 'all-multi-operator.pub').resolve()
    binary = (AREA / 'offline-native').resolve()
    with TemporaryDirectory() as td:
        pin = Path(td) / 'scopes'
        pin.write_text(json.dumps(pins))
        counters = json.loads(subprocess.check_output([binary, key, pin], input=json.dumps(responses).encode(), cwd=td))
    posts = []
    values = []
    for epoch, frame, independent in zip(CUTS, responses, histories, strict=True):
        claimed = bytes.fromhex(independent['lookups'][KEY][0])
        cursor = epoch
        expected = claimed
        pages = []
        for encoded in frame['Windows'][KEY]['Pages']:
            p = Page.parse(b64decode(encoded, validate=True), 0, cursor)
            assert fold(p.frontier(p.end)[0]) == expected
            expected = fold(p.peaks) if p.peaks else None
            cursor = p.positions[0]
            pages.append(p)
        assert pages and pages[-1].preceding == 0
        ps = tuple(x for p in reversed(pages) for x in p.positions)
        assert not posts or ps[:len(posts[-1])] == posts[-1]
        posts.append(ps)
        values.append(claimed)
    tree = Directory(TreeHash, True)
    for v in posts[-1]:
        tree.append_leaf(leaf(v))
    report = []
    for i, (stop, ps, root) in enumerate(zip(CUTS, posts, values, strict=True)):
        cut = tree.at(len(ps))
        assert cut.root == root
        curve = Curve(len(ps), ps, start=0)
        bands = []
        for t in curve.tiers:
            packet = curve.packet(cut, t.first)
            opened = upa.open_old(root, 0, stop, packet)
            assert len(upa.make(cut, ps, t.first, start=0)) == len(packet) == t.price
            assert opened.max_appends == t.last
            bands.append([t.first, t.last, t.price])
        remaining = posts[-1][len(ps):]
        if remaining:
            proof = curve.packet(cut, len(remaining))
            read = upa.open_old(root, 0, stop, proof)
            wanted = [len(post) - len(ps) for post in posts[i:]]
            assert read.roots(CUTS[-1], remaining, wanted) == values[i:]
        report.append(dict(input_size=stop, old_occurrences=len(ps), value_root=root.hex(), bands=bands,
                           observed_future=len(remaining), fee_for_observed_future=curve.fee(len(remaining)) if remaining else 0))
    result = dict(original_origin='sum.golang.org', signed_size=signed_size, signed_head_sha256=note_hash,
                  experimental_output_operator_sha256=sha256(key.read_bytes()).hexdigest(), key=KEY,
                  separately_verified_stock_counts=counters, heads=report)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / 'checked.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(report, separators=(',', ':')))


if __name__ == '__main__':
    check()
