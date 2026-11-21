"""Certify the real first Go graph root and serve its cells from a table built after the next publication."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import causal_graph_log as graph
from causal_graph_receipt import cap_input
from check_causal_graph_log import original, reject
from detached_graph_read import Trust, open_source
import external_prefix_caps as caps
import graph_calendar as calendar
from packed_digit_runs import require
from rfc_catalog_query import consistency_path


def prepare(a):
    p, tree, raw, labels, frames, ends, info = original(a)
    trust = Trust(*caps.decode((a.source/'trust').read_bytes()))
    require(trust.rules().scope == p.scope and trust.parts and len(frames) >= 2, 'wrong pinned source setup')
    arc = graph.Archive(p, tree, [])
    window = calendar.Window(p, arc.graph)
    requests, packets, expected = [], [], []
    for n, (end, frame) in enumerate(zip(ends, frames, strict=True), 1):
        start = arc.cuts[-1].size
        arc.records.extend(raw[start:end])
        cut = arc.append(frame, labels[start:end])
        pin = window.add(arc.graph, sorted(arc.deltas[-1]))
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
                signed_size=n, source_receipt_bytes=(d/'source.receipt').stat().st_size,
                calendar_receipt_bytes=(d/'calendar.receipt').stat().st_size, changed_cells=head.edits,
                rejected_later_clock_and_different_row=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('mode', choices=('prepare','check'))
    cli.add_argument('--directory', type=Path, required=True)
    for name in ('source','corpus','wasm','reader','verifier','image','receipt-host','calendar-image','sumdb','pause-host'):
        cli.add_argument('--'+name, type=Path)
    cli.add_argument('--receipts', type=Path, nargs='+')
    cli.add_argument('--paused', type=Path, nargs='+')
    cli.add_argument('--ct-log', choices=('sabre', 'argon'))
    cli.add_argument('--cuts', type=int, nargs='+')
    cli.add_argument('--bits', type=int, default=6)
    a = cli.parse_args()
    a.directory.mkdir(parents=True, exist_ok=True)
    print(json.dumps((prepare if a.mode=='prepare' else check)(a)))
