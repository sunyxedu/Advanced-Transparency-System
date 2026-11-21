"""Serve original hash-indexed key queries from a certified archive, with separate reader inputs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from causal_inventory import Cut
from check_causal_graph_log import reject
from check_ct_certified_service import policy
from check_versioned_original_source import verified_source
import external_prefix_caps as caps
import hash_epoch_program as jobs
import hash_epoch_receipts as receipts
from hash_epoch_tables import Descriptor
from hash_window_archive import Archive, ProofSuite
from historical_point_vector import Pin
from packed_digit_runs import require
from rfc_catalog_query import consistency_path
import single_row_history as log


def put(folder, name, obj):
    (folder / name).write_bytes(caps.encode(obj))


def get(folder, name):
    return caps.decode((folder / name).read_bytes())


def prepare(a):
    sample, signed, policy_id, _, boot, _, frames, _, origin, source = verified_source(a)
    args = [origin, policy_id, boot.root, source, max(64, a.cuts[-1]), a.radix, a.depth]
    p = log.Profile(*args)
    writer = log.Archive(p, sample.tree, [])
    replay = jobs.Replay()
    replay.image = a.guest
    archive = Archive(writer.points, ProofSuite(p.points, replay))
    labels = []
    verified = p.initial_cut()
    with policy(a.reader, a.wasm, policy_id) as mapper:
        for frame, end in zip(frames, a.cuts, strict=True):
            start = verified.state.size
            rows = sample.rows[start:end]
            names = [mapper([row])[0] for row in rows]
            labels.extend(names)
            writer.records.extend(rows)
            issued = writer.append(frame, names)
            verified = log.verify_trace(p, verified, frame, writer.packets[-1])
            require(issued == verified and issued.state.raw == sample.tree.at(end).root, 'invalid native source cut')
            archive.advance()
    cut = writer.cuts[a.selected]
    size = cut.state.size
    label = next(name for group in labels[:size] for name in group)
    requests, packets, expected = [], [], []
    for name, low, end, latest in ((label, 0, size, False), (label, size//2, size, True),
                                    (label, size, size, False), (b'absent-historical-key.example', 0, size, False),
                                    (label, 0, size-1, False)):
        root = sample.tree.at(end).root
        bridge = consistency_path(sample.tree.at(size), end)
        packet = writer.query(cut, name, low, end, latest, point_index=archive, single=True)
        results = tuple((pos, sample.rows[pos]) for pos in range(low, end) if name in labels[pos])
        want = results[-1:] if latest else results
        require(log.read(p, cut, end, root, bridge, name, low, end, latest, packet,
                         page_proofs=archive.proofs) == want, 'reference archive gave an incorrect answer')
        requests.append([cut.state.wire(p), end, root, bridge, name, low, end, latest])
        packets.append(packet)
        expected.append(sha256(caps.encode(want)).digest())
    put(a.directory, 'requests', [args, requests])
    put(a.directory, 'reference', packets)
    put(a.directory, 'answer-digests', expected)
    return dict(external_signed_size=signed, sample=sample.end, source_through=verified.state.size,
                query_cut=size, original_point_version=cut.state.pin.version, point_capacity=p.points.capacity)


def certify(a):
    args, requests = get(a.directory, 'requests')
    p = log.Profile(*args)
    backend = receipts.Publisher(a.receipt_host, a.guest, a.guest_program, a.directory / 'jobs')
    certified, published = {}, []
    for request, packet in zip(requests, get(a.directory, 'reference'), strict=True):
        statement = caps.decode(packet)
        require(statement[0] == b'SRone001', 'expected one original row')
        opening = statement[1]
        address = log.Row.read(opening[0], caps.decode(request[0])[4]).ordinal
        path = caps.decode(opening[2])
        require(path[0] == b'MEpath02' and len(path[1]) == p.points.depth, 'wrong native point path')
        for level, part in zip(range(p.points.depth, 0, -1), path[1], strict=True):
            if part[0] == 1:
                d = Descriptor.parse(part[1])
                params = jobs.parameters(p.points, level, address >> (level*p.points.shift), d.start)
                claim = jobs.claim(jobs.CAP, params, d, child=a.guest)
                if claim not in certified:
                    certified[claim] = backend.compile(claim, part[2])
                part[2] = certified[claim]
        opening[2] = caps.encode(path)
        published.append(caps.encode(statement))
    require(certified, 'selected original cut did not use any completed page')
    put(a.directory, 'packets', published)
    return dict(certificates=len(certified), certificate_bytes=[len(x) for x in certified.values()],
                proved_jobs=len(list(backend.folder.glob('*.receipt'))))


def check(request_wire, packet_wire, host, image):
    args, requests = caps.decode(request_wire)
    p = log.Profile(*args)
    reader = ProofSuite(p.points, receipts.Reader(host, image))
    results = []
    for request, packet in zip(requests, caps.decode(packet_wire), strict=True):
        state, size, root, bridge, key, low, high, latest = request
        context, length, raw, continuation, minted, consumed, version, original = caps.decode(state)
        require(context == p.context, 'different native source scope')
        cut = Cut(log.State(length, raw, continuation, minted, consumed, Pin(version, original)), None)
        results.append(log.read(p, cut, size, root, tuple(bridge), key, low, high, latest, packet, page_proofs=reader))
    require('genesis' not in vars(p) and len(p.points._defaults) == 1, 'cold native query rebuilt the initial page')
    return results


def validate(a):
    requests, packets = ((a.directory / name).read_bytes() for name in ('requests', 'packets'))
    results = check(requests, packets, a.receipt_host, a.guest)
    require([sha256(caps.encode(x)).digest() for x in results] == get(a.directory, 'answer-digests'),
            'detached answers differ from the original records')
    args, rs = caps.decode(requests)
    first = rs[0]
    packet = caps.decode(packets)[0]
    state = caps.decode(first[0])
    state[-1] = sha256(state[-1]).digest()
    wrong = [caps.encode(state), *first[1:]]
    reject(lambda: check(caps.encode([args, [wrong]]), caps.encode([packet]), a.receipt_host, a.guest))
    single = caps.encode([args, [first]])
    reject(lambda: check(single, caps.encode([packet]), a.receipt_host, sha256(a.guest).digest()))
    body = caps.decode(packet)
    entries = caps.decode(body[1][2])
    archived = next(entry for entry in entries[1] if entry[0] == 1)
    archived[2] = b'uncertified native archive'
    body[1][2] = caps.encode(entries)
    reject(lambda: check(single, caps.encode([caps.encode(body)]), a.receipt_host, a.guest))
    return dict(queries=len(results), returned=[len(x) for x in results],
                packet_bytes=[len(x) for x in caps.decode(packets)], rejected_altered_root_image_receipt=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('mode', choices=('prepare', 'certify', 'check'))
    for name in ('directory', 'image'):
        cli.add_argument('--'+name, type=Path, required=True)
    for name in ('guest-program','receipt-host','corpus','verifier','wasm','reader','program','host','trace'):
        cli.add_argument('--'+name, type=Path)
    cli.add_argument('--ct-log', choices=('sabre', 'argon'))
    cli.add_argument('--po2', type=int, default=19)
    cli.add_argument('--cuts', type=int, nargs='+')
    cli.add_argument('--selected', type=int, default=2)
    cli.add_argument('--radix', type=int, default=16)
    cli.add_argument('--depth', type=int, default=1)
    a = cli.parse_args()
    a.directory.mkdir(parents=True, exist_ok=True)
    a.output = a.directory / 'source.json'
    a.guest = bytes.fromhex(a.image.read_text().strip())
    result = {'prepare': prepare, 'certify': certify, 'check': validate}[a.mode](a)
    print(json.dumps(result))
