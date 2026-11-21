"""Produce a portable signed-log fixture and consume it without original records, mapper or source traces."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path

import causal_graph_log as graph
from check_causal_graph_log import original, reject
import detached_graph_read as cold
import external_prefix_caps as caps
from packed_digit_runs import require
from rfc_catalog_query import consistency_path


def put(d, key, value):
    (d/key).write_bytes(caps.encode(value))


def prepare(a):
    p, tree, raw, labels, frames, cuts, info = original(a)
    archive = graph.Archive(p, tree, [])
    start = 0
    for frame, end in zip(frames, cuts, strict=True):
        archive.records.extend(raw[start:end])
        archive.append(frame, labels[start:end])
        start = end
    d = a.directory
    origin = a.ct_log or 'sum.golang.org'
    mode = int(bool(a.paused))
    parts = [a.graph_image.read_text().strip(), a.segment_image.read_text().strip(), mode] if a.segment_image else None
    put(d, 'trust', [origin, p.policy, p.initial_vm, bytes.fromhex(info['source_image']), p.bits,
                     a.verifier_image.read_text().strip(), parts])
    obj = json.loads(a.corpus.read_bytes())
    original_head = obj['SignedHead'] if a.ct_log else b64decode(obj['SignedHead'], validate=True)
    sample = tree.at(info['verified_sample'])
    def proof(field):
        return [b64decode(x, validate=True) for x in obj.get(field, [])]
    link = [original_head, info['verified_sample'], sample.root, consistency_path(sample, cuts[-1]),
            proof('ToHead'), proof('ToPinned'), proof('AfterPinned')]
    put(d, 'service', [a.receipt.read_bytes(), link])
    requests, responses, expected = [], [], []
    keys = sorted({k for group in labels for k in group})
    require(keys, 'expected at least one real mapped key')
    for view, cut in enumerate(archive.cuts):
        for size in sorted({0, (cut.size+1)//2, cut.size}):
            for key in (keys[0], keys[-1], b'no-such-signed-log-key'):
                for latest in (False, True):
                    begin = size//2 if latest else 0
                    wanted = tuple((i, raw[i]) for i in range(begin, size) if key in labels[i])
                    if latest:
                        wanted = wanted[-1:]
                    requests.append([view, size, tree.at(size).root, key, begin, size, latest,
                                     graph.checkpoint(p, view, cut)])
                    packet = archive.query(view, key, begin, size, latest, single=True, include_cut=view != len(cuts))
                    responses.append(caps.encode([consistency_path(tree.at(cut.size), size), packet]))
                    expected.append(sha256(caps.encode(wanted)).digest())
    put(d, 'requests', requests)
    put(d, 'responses', responses)
    put(d, 'expected', expected)
    return dict(queries=len(requests), source_through=cuts[-1], signed_size=info['external_signed_size'])


def check(a):
    d = a.directory
    trust = cold.Trust(*caps.decode((d/'trust').read_bytes()))
    service = (d/'service').read_bytes()
    source = cold.open_source(trust, service, a.receipt_host, a.sumdb)
    requests, responses, expected = (caps.decode((d/name).read_bytes()) for name in ('requests','responses','expected'))
    returned = 0
    for req, response, golden in zip(requests, responses, expected, strict=True):
        answer = cold.read(source, req, response)
        require(sha256(caps.encode(answer)).digest() == golden, 'different original records')
        returned += len(answer)
    altered = list(requests[-1])
    altered[0] = source[1].last + 1
    reject(lambda: cold.read(source, altered, responses[-1]))
    altered = list(requests[-1])
    altered[-1] = bytes(32)
    reject(lambda: cold.read(source, altered, responses[-1]))
    _, link = caps.decode(service)
    link[2] = sha256(link[2]).digest()
    reject(lambda: cold.signed_link(trust.origin, link, source[1].terminal, a.sumdb))
    return dict(queries=len(requests), returned=returned, signed_size=source[2],
                certified_original_size=source[1].terminal.size, service_bytes=len(service),
                rejected_wrong_raw_link_issuance_and_horizon=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('mode', choices=('prepare', 'check'))
    cli.add_argument('--directory', type=Path, required=True)
    for name in ('corpus', 'verifier', 'wasm', 'reader', 'image', 'receipt-host', 'receipt', 'verifier-image',
                 'graph-image', 'segment-image', 'pause-host', 'sumdb'):
        cli.add_argument('--'+name, type=Path)
    cli.add_argument('--receipts', nargs='+', type=Path)
    cli.add_argument('--paused', nargs='+', type=Path)
    cli.add_argument('--ct-log', choices=('sabre', 'argon'))
    cli.add_argument('--bits', type=int, default=6)
    cli.add_argument('--cuts', type=int, nargs='+')
    a = cli.parse_args()
    a.directory.mkdir(parents=True, exist_ok=True)
    print(json.dumps((prepare if a.mode == 'prepare' else check)(a)))
