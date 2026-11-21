"""Match every reconstructed historical native hash against the publication-by-publication source."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import causal_graph_log as graph
from causal_graph_receipt import source_segment
from check_causal_graph_log import fixture, original, reject
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
import graph_block_timelines as blocks
import graph_issuances as issuances
from rank_page_cover import Directory


def run(p, tree, records, labels, frames, cuts, trust, path=None):
    a = graph.Archive(p, tree, [])
    states = [issuances.start(p)]
    peaks, joins = [], []
    history = Directory(TreeHash, True)
    checked = 0
    for stop, (frame, end) in enumerate(zip(frames, cuts, strict=True), 1):
        start = len(a.records)
        a.records.extend(records[start:end])
        a.append(frame, labels[start:end])
        root, cut = a.graph.root, a.cuts[-1]
        peaks.append([v for v in reversed(history.peaks) if v is not None])
        history.append_leaf(issuances.record(p, stop, root, cut))
        states.append(issuances.State(stop, root, cut, history.root()))
        parents = set()
        for addr in a.deltas[-1]:
            node = p.layout.width+addr
            while node > 1:
                node //= 2
                parents.add(node)
        joins.append(len(parents))
        for first in range(stop):
            patch = a.since(first)
            data, claim, times, stats = blocks.job(p, trust, states[first], stop, root, peaks[first], patch)
            assert times.entering == a.roots[first] and times.changes == [
                (state.cut.size, state.root) for state in states[first+1:stop+1]]
            assert claim.endswith(states[stop].wire()) and stats['temporal_joins'] == sum(joins[first:stop])
            assert stats['leaf_clocks'] == sum(len(delta) for delta in a.deltas[first:stop])
            checked += 1
            if path is not None:
                name = f'{first}-{stop}'
                (path/(name+'.input')).write_bytes(data)
                (path/(name+'.expected')).write_bytes(claim)
                parts = [(frames[i].journal,a.sources[i],a.cuts[i+1]) for i in range(first,stop)]
                raw, result = source_segment(p, trust.origin.encode(), trust.raw_image, trust.parts[2], first,
                                             states[first].cut, parts)
                (path/(name+'.raw-input')).write_bytes(raw)
                (path/(name+'.raw-expected')).write_bytes(result)
                inline, signed, _, _ = blocks.job(p, trust, states[first], stop, root, peaks[first], patch, raw_source=raw)
                (path/(name+'.direct-input')).write_bytes(inline)
                (path/(name+'.direct-expected')).write_bytes(signed)
            if first == 0 and stop == len(frames):
                whole = dict(stats, flat_patch_bytes=len(patch), separately_issued_patch_bytes=sum(map(len,a.patches)),
                             individual_changed_addresses=sum(map(len,a.deltas)), original_issuances=len(frames))
                reject(lambda: blocks.derive(p, states[0], stop-1, root, [], patch))
                reject(lambda: blocks.derive(p, states[0], stop, sha256(root).digest(), [], patch))
    return dict(checked_intervals=checked, **whole)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    for arg in ('directory','trust','corpus','wasm','reader','verifier','image','receipt-host','pause-host'):
        cli.add_argument('--'+arg, type=Path)
    cli.add_argument('--cuts', type=int, nargs='+')
    cli.add_argument('--receipts', type=Path, nargs='+')
    cli.add_argument('--prefix-receipt',type=Path)
    cli.add_argument('--paused', type=Path, nargs='+')
    cli.add_argument('--ct-log', choices=('sabre','argon'))
    cli.add_argument('--bits', type=int, default=6)
    args = cli.parse_args()
    p, tree, raw, names, frames, ends, _ = original(args) if args.corpus else fixture()
    if args.trust:
        trust = Trust(*caps.decode(args.trust.read_bytes()))
    else:
        trust = Trust('local-fixture', p.policy, p.initial_vm, sha256(b'original program').digest(), p.bits,
                      '00'*32, ('00'*32, '00'*32, 0))
    assert trust.rules().scope == p.scope
    if args.directory:
        args.directory.mkdir(parents=True, exist_ok=True)
    print(json.dumps(run(p, tree, raw, names, frames, ends, trust, args.directory)))
