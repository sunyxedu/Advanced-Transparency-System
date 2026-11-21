"""Certify an original graph root and serve its cells from a table built after the next publication."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

import causal_graph_log as graph
from causal_graph_receipt import cap_input
from check_causal_graph_log import original, reject
from detached_graph_read import Trust, open_source
import external_prefix_caps as caps
import graph_calendar as calendar
import graph_issuances as issuances
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path


def prepare(a):
    p, tree, raw, labels, frames, ends, info = original(a)
    trust = Trust(*caps.decode((a.source/'trust').read_bytes()))
    if a.component_images:
        graph_id, source_id, cap_id = (f.read_text().strip() for f in a.component_images)
        trust = replace(trust, image=cap_id, parts=(graph_id, source_id, int(bool(a.paused))))
    require(trust.rules().scope == p.scope and trust.parts and len(frames) >= 2, 'wrong pinned source setup')
    arc = graph.Archive(p, tree, [])
    window = calendar.Window(p, arc.graph)
    requests, packets, expected = [], [], []
    history = Directory(TreeHash, True)
    states, steps, peaks = [issuances.start(p)], [], []
    for n, (end, frame) in enumerate(zip(ends, frames, strict=True), 1):
        start = arc.cuts[-1].size
        arc.records.extend(raw[start:end])
        cut = arc.append(frame, labels[start:end])
        pin = window.add(arc.graph, sorted(arc.deltas[-1]))
        peaks.append([peak for peak in reversed(history.peaks) if peak is not None])
        history.append_leaf(issuances.record(p, n, pin.root, cut))
        states.append(issuances.State(n, pin.root, cut, history.root()))
        steps.append((pin.root, arc.graph.opening([p.at(2, n)])))
        if n == 1:
            old, old_pin = cut, pin
            g, s, mode = trust.parts
            cap, claim = cap_input(p, trust.origin.encode(), trust.raw_image, mode, bytes.fromhex(g), bytes.fromhex(s),
                                   [pin.root], [(n, cut)], cut, arc.graph.opening([p.at(2, n)]))
            (a.directory/'source.input').write_bytes(cap)
            (a.directory/'source.expected').write_bytes(claim)
            keys = sorted({k for names in labels[:end] for k in names})
            require(keys, 'no original positive control')
            for size in range(end+1):
                for name in [keys[0], b'absent-cold-graph-key']:
                    for latest in (False, True):
                        lo = size//2 if latest else 0
                        wanted = tuple((j, raw[j]) for j in range(lo, size) if name in labels[j])
                        if latest:
                            wanted = wanted[-1:]
                        requests.append([n, size, tree.at(size).root, name, lo, size, latest, graph.checkpoint(p, n, cut)])
                        packet = arc.query(n, name, lo, size, latest, single=True, include_cut=False)
                        packets.append((packet, consistency_path(tree.at(end), size)))
                        expected.append(sha256(caps.encode(wanted)).digest())
    tables, wire, statement = window.prepare()
    require(tables.head.last > old_pin.version and tables.head.after != old_pin.root, 'missing later publication')
    responses = [calendar.response(p, old_pin, tables, packet, link) for packet, link in packets]
    _, signed = caps.decode((a.source/'service').read_bytes())
    (a.directory/'latest-head').write_bytes(caps.encode(signed))
    first_proof = [1, old_pin.root, old.wire(), inclusion_path(history.at(history.count), 0)]
    (a.directory/'original-issuance').write_bytes(caps.encode(first_proof))
    for lo, hi, name in [(0,len(steps),'all'), *((i,i+1,str(i+1)) for i in range(len(steps)))]:
        raw_job, public = issuances.segment(p, trust, states[lo], peaks[lo], steps[lo:hi], states[hi])
        (a.directory/('issuances-'+name+'.input')).write_bytes(raw_job)
        (a.directory/('issuances-'+name+'.expected')).write_bytes(public)
    signed[3] = consistency_path(tree.at(signed[1]), old.size)
    for name, value in (('trust', caps.encode([trust.origin, trust.policy, trust.initial, trust.raw_image,
                                               trust.bits, trust.image, trust.parts])),
                        ('calendar.input', wire), ('calendar.expected', statement), ('head', caps.encode(signed)),
                        ('requests', caps.encode(requests)), ('responses', caps.encode(responses)),
                        ('answers', caps.encode(expected))):
        (a.directory/name).write_bytes(value)
    return dict(authenticated_issued_size=old.size, archive_built_through=ends[-1], signed_size=info['external_signed_size'],
                cases=len(requests), published_graph_roots=tables.head.count, changed_cells=tables.head.edits)


def check(a):
    d = a.directory
    trust = Trust(*caps.decode((d/'trust').read_bytes()))
    if a.issuance_image:
        anchor = issuances.checked_source(trust, a.issuance_image.read_text().strip(), a.issuance_receipts,
                                          a.receipt_host, caps.decode((d/'latest-head').read_bytes()), a.sumdb)
        original = caps.decode((d/'original-issuance').read_bytes())
        source = issuances.at(anchor, *original)
        reject(lambda: issuances.at(anchor, original[0], anchor[1].root, original[2], original[3]))
    else:
        service = caps.encode([(d/'source.receipt').read_bytes(), caps.decode((d/'head').read_bytes())])
        source = open_source(trust, service, a.receipt_host, a.sumdb)
    p, cert, n, _ = source
    head = calendar.verify(p, d/'calendar.receipt', a.receipt_host, a.calendar_image.read_text().strip())
    require(head.after != cert.root, 'reader requires an authentic older original graph')
    requests, responses, expected = (caps.decode((d/f).read_bytes()) for f in ('requests','responses','answers'))
    count = 0
    for req, packet, correct in zip(requests, responses, expected, strict=True):
        answer = calendar.read(source, head, req, packet)
        require(sha256(caps.encode(answer)).digest() == correct, 'original historical results differ')
        count += len(answer)
    altered = caps.decode(responses[0])
    altered[6] = head.last
    reject(lambda: calendar.read(source, head, requests[0], caps.encode(altered)))
    altered = caps.decode(responses[-1])
    altered[5] = sha256(altered[5]).digest()
    reject(lambda: calendar.read(source, head, requests[-1], caps.encode(altered)))
    return dict(cases=len(requests), returned=count, original_issued_size=cert.terminal.size,
                signed_size=n, source_receipt_bytes=sum(f.stat().st_size for f in a.issuance_receipts)
                    if a.issuance_image else (d/'source.receipt').stat().st_size,
                calendar_receipt_bytes=(d/'calendar.receipt').stat().st_size, changed_cells=head.edits,
                authenticated_from_latest_catalogue=bool(a.issuance_image), rejected_later_clock_and_different_row=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('mode', choices=('prepare','check'))
    cli.add_argument('--directory', type=Path, required=True)
    for name in ('source','corpus','wasm','reader','verifier','image','receipt-host','calendar-image','sumdb',
                 'pause-host','issuance-image'):
        cli.add_argument('--'+name, type=Path)
    cli.add_argument('--receipts', type=Path, nargs='+')
    cli.add_argument('--paused', type=Path, nargs='+')
    cli.add_argument('--issuance-receipts', type=Path, nargs='+')
    cli.add_argument('--component-images', type=Path, nargs=3)
    cli.add_argument('--ct-log', choices=('sabre', 'argon'))
    cli.add_argument('--cuts', type=int, nargs='+')
    cli.add_argument('--bits', type=int, default=6)
    a = cli.parse_args()
    a.directory.mkdir(parents=True, exist_ok=True)
    print(json.dumps((prepare if a.mode=='prepare' else check)(a)))
