"""Prepare and independently read exact original signed-log states using one proved source catalogue."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path

from check_causal_graph_log import original, reject
from check_horizon_projection import capture, exact
import causal_graph_log as graph
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
import graph_issuances as issuances
from horizon_projection import Source, View, allocated, legacy_opening
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path


def write(folder, key, value):
    (folder/key).write_bytes(caps.encode(value))


def load(folder, key):
    return caps.decode((folder/key).read_bytes())


def prepare(a):
    p, tree, raw, labels, frames, ends, meta = original(a)
    arc, snapshots, halves, native = capture(p, tree, raw, labels, frames, ends)
    d = a.directory
    origin = a.ct_log or 'sum.golang.org'
    g, s = (x.read_text().strip() for x in a.components)
    cfg = [origin, p.policy, p.initial_vm, bytes.fromhex(meta['source_image']), p.bits,
           a.catalogue_image.read_text().strip(), [g, s, 2 if a.prefix_receipt else int(bool(a.paused))]]
    trust = Trust(*cfg)
    write(d, 'trust', cfg)
    obj = json.loads(a.corpus.read_bytes())
    signed = obj['SignedHead'] if a.ct_log else b64decode(obj['SignedHead'], validate=True)
    sample = tree.at(meta['verified_sample'])
    links = [[b64decode(x, validate=True) for x in obj.get(f, [])] for f in ('ToHead','ToPinned','AfterPinned')]
    write(d, 'signed-head', [signed, meta['verified_sample'], sample.root, consistency_path(sample, ends[-1]), *links])
    history = Directory(TreeHash, True)
    first = issuances.start(p)
    steps, views = [], []
    for i, (cut, root) in enumerate(zip(arc.cuts, arc.roots, strict=True)):
        if i:
            steps.append((root, native[i]))
            history.append_leaf(issuances.record(p, i, root, cut))
    latest = issuances.State(len(steps), arc.roots[-1], arc.cuts[-1], history.root())
    job, expected = issuances.segment(p, trust, first, [], steps, latest, sealed=True)
    (d/'prepared.input').write_bytes(job)
    (d/'prepared.expected').write_bytes(expected)
    for i, (cut, root) in enumerate(zip(arc.cuts, arc.roots, strict=True)):
        path = inclusion_path(history.at(history.count), i-1) if i else ()
        old = legacy_opening(p, arc.graph, i, root, cut, halves[i])
        views.append([i, root, cut.wire(), path, old])
    write(d, 'views', views)

    addresses = list(range(p.layout.width))
    point_controls = []
    for i, (cut, cells) in enumerate(zip(arc.cuts, snapshots, strict=True)):
        needed = [j for j in addresses if allocated(p, i, cut, j)]
        point_controls.append([arc.graph.opening(needed), sha256(caps.encode([cells.get(j) for j in addresses])).digest()])
    write(d, 'point-controls', point_controls)

    if a.previous:
        requests = load(a.previous, 'requests')
    else:
        requests = []
        keys = sorted({k for group in labels for k in group}) + [b'absent-sealed-source']
        for i, cut in enumerate(arc.cuts):
            for high in range(cut.size+1):
                for key in keys:
                    ranges=[(0,high,False),(high//2,high,True)]
                    if a.interior:
                        lo,stop=high//4,(3*high+3)//4
                        ranges.extend((lo,stop,last) for last in (False,True))
                    for lo,stop,last in dict.fromkeys(ranges):
                        requests.append([i,high,tree.at(high).root,key,lo,stop,last,graph.checkpoint(p,i,cut)])
    answers, packets = [], []
    for i, size, raw_root, key, low, high, latest_only, issued in requests:
        cut = arc.cuts[i]
        require(issued == graph.checkpoint(p, i, cut) and tree.at(size).root == raw_root, 'different original case')
        packet = arc.query(i, key, low, high, latest_only, single=True, include_cut=False)
        link = consistency_path(tree.at(cut.size), size)
        packets.append(caps.encode([link,packet]))
        wanted = [(j,raw[j]) for j in range(low, high) if key in labels[j]]
        answers.append(sha256(caps.encode(wanted[-1:] if latest_only else wanted)).digest())
    if a.previous:
        require(answers == load(a.previous, 'answers'), 'different original calendar workload')
    write(d, 'requests', requests)
    write(d, 'packets', packets)
    write(d, 'answers', answers)
    return dict(source_through=ends[-1], source_mode=meta['source_mode'], signed_size=meta['external_signed_size'],
                requests=len(requests), **exact(p,arc,snapshots,halves,native))


def check(a):
    d = a.directory
    trust = Trust(*load(d, 'trust'))
    signed = load(d, 'signed-head')
    if a.block_image:
        source = Source.verify_blocks(trust, a.block_image.read_text().strip(), a.catalogues, a.receipt_host,
                                      signed, a.sumdb, direct=a.direct)
    else:
        source = Source.verify(trust, trust.image, a.catalogues, a.receipt_host, signed, a.sumdb)
    views = [source.at(i, root, cut, path) for i,root,cut,path,_ in load(d, 'views')]
    controls = load(d, 'point-controls')
    for view, (proof, golden) in zip(views, controls, strict=True):
        addresses = list(range(view.rules.layout.width))
        cells = view.cells(addresses, proof)
        require(sha256(caps.encode([cells[i] for i in addresses])).digest() == golden, 'different old native leaves')
    requests, packets, answers = (load(d, f) for f in ('requests','packets','answers'))
    returned = 0
    for req, packet, expected in zip(requests, packets, answers, strict=True):
        result = views[req[0]].read(req, packet)
        require(sha256(caps.encode(result)).digest() == expected, 'different original answer')
        returned += len(result)
    altered = list(requests[0])
    altered[-1] = bytes(32)
    reject(lambda: views[altered[0]].read(altered, packets[0]))
    stats = dict(cases=len(requests), returned=returned, packet_bytes=sum(map(len, packets)),
                 source_receipt_bytes=sum(f.stat().st_size for f in a.catalogues),
                 historic_cells=sum(v.rules.layout.width for v in views), signed_size=source.verified[2],
                 original_issued_sizes=[v.certificate.terminal.size for v in views])
    if a.previous:
        stats['matched_calendar_packet_bytes'] = sum(map(len, load(a.previous, 'responses')))
        stats['matched_calendar_receipt_bytes'] = sum((a.previous/f).stat().st_size
                                                     for f in ('issuances-all.receipt','calendar.receipt'))
        legacy = issuances.checked_source(trust, a.legacy_image.read_text().strip(), [a.previous/'issuances-all.receipt'],
                                           a.receipt_host, signed, a.sumdb)
        reject(lambda: Source.verify(trust, a.legacy_image.read_text().strip(), [a.previous/'issuances-all.receipt'],
                                     a.receipt_host, signed, a.sumdb))
        fallback = [View.from_legacy(legacy, *v) for v in load(d, 'views')]
        for req, packet, expected in zip(requests, packets, answers, strict=True):
            require(sha256(caps.encode(fallback[req[0]].read(req, packet))).digest() == expected,
                    'legacy horizon gives different old bytes')
        stats['legacy_cut_witness_bytes'] = [len(v[4]) for v in load(d, 'views')]
    return stats


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('action', choices=('prepare','check'))
    cli.add_argument('--directory', type=Path, required=True)
    for arg in ('previous','corpus','wasm','reader','verifier','image','receipt-host','sumdb','pause-host',
                'catalogue-image','legacy-image','block-image'):
        cli.add_argument('--'+arg, type=Path)
    cli.add_argument('--components', type=Path, nargs=2)
    cli.add_argument('--receipts', type=Path, nargs='+')
    cli.add_argument('--prefix-receipt',type=Path)
    cli.add_argument('--paused', type=Path, nargs='+')
    cli.add_argument('--catalogues', type=Path, nargs='+')
    cli.add_argument('--cuts', type=int, nargs='+')
    cli.add_argument('--ct-log', choices=('sabre','argon'))
    cli.add_argument('--direct', action='store_true')
    cli.add_argument('--interior',action='store_true')
    cli.add_argument('--bits', type=int, default=6)
    a = cli.parse_args()
    a.directory.mkdir(exist_ok=True, parents=True)
    print(json.dumps((prepare if a.action=='prepare' else check)(a)))
