"""Compare the pinned rateless IBLT and a shared moment sheet on the same signed historical inputs."""

import argparse
from base64 import b64decode, b64encode
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess

from check_extended_source_queries import questions
from check_public_repair_service import family, wire
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as caps
import licensed_record_projection as licensed
from licensed_projection_receiver import get_journal
from packed_digit_runs import require
from public_repair_service import authorize_recovered, field_bytes, field_words, sheet_wire, source_projection
from universal_row_repair import RepairStore, decode_names, decoded_raw, encode_names, symbols


def width(n):
    return max(1, ((n - 1).bit_length() + 7) // 8)


def names_records(labels, n, by_row):
    vec = []
    for i, names in enumerate(labels):
        blobs = ([encode_names(names)] if names else []) if by_row else sorted(set(names))
        for v in blobs:
            vec.append(i.to_bytes(width(n), 'big') + varint(len(v)) + v)
    return vec


def identifiers(values, n):
    return [i.to_bytes(width(n), 'big') + h for i, h in enumerate(values) if h is not None]


def partition(items, bucket):
    lanes = defaultdict(list)
    for v in items:
        lane = (len(v) - 1).bit_length() + 1 if bucket else 1
        lanes[lane].append(v)
    return lanes


def make_lanes(n, truth, estimates, original, known, by_row, bucket):
    src = partition(names_records(truth, n, by_row), bucket)
    src[0] = identifiers(original, n)
    local = [partition(names_records(guess, n, by_row), bucket) for guess in estimates]
    for i, hashes in enumerate(known):
        local[i][0] = identifiers(hashes, n)
    result = []
    for lane, values in sorted(src.items()):
        size = max(map(len, values))
        # The sender announces every nonempty class and its maximum width.
        # A local item outside this universe is necessarily decoder-only.
        def padded(items):
            return [b64encode(item.ljust(size, b'\0')).decode() for item in sorted(items) if len(item) <= size]
        result.append(dict(ID=lane, Width=size, Source=padded(values), Local=[padded(v[lane]) for v in local]))
    return result


def decode_item(v, n):
    prefix = width(n)
    p = int.from_bytes(v[:prefix], 'big')
    require(p < n, 'illegal repaired position')
    at, length, shift = prefix, 0, 0
    while at < len(v):
        x = v[at]
        at += 1
        length |= (x & 127) << shift
        if x < 128:
            break
        shift += 7
        require(shift < 64, 'overflowed repaired payload')
    require(v[prefix:at] == varint(length) and at + length <= len(v) and not any(v[at+length:]),
            'wrong repaired name framing')
    return p, v[at:at+length]


def recovered(n, lanes, client, changes, by_row, initial=None):
    names = [set() for _ in range(n)]
    hashes = [None] * n if initial is None else initial
    for lane, diff in zip(lanes, changes, strict=True):
        values = set(map(b64decode, lane['Local'][client]))
        for item in map(b64decode, diff['Removed'] or []):
            values.remove(item)
        for item in map(b64decode, diff['Added'] or []):
            require(item not in values, 'duplicate reported positive correction')
            values.add(item)
        for v in values:
            if lane['ID'] == 0:
                p = int.from_bytes(v[:width(n)], 'big')
                require(p < n and len(v) == width(n) + 32 and hashes[p] is None, 'invalid original raw-hash set')
                hashes[p] = v[width(n):]
            else:
                p, value = decode_item(v, n)
                if by_row:
                    require(not names[p], 'duplicate repaired semantic row')
                    names[p] = set(decode_names(value))
                else:
                    require(value not in names[p], 'duplicate repaired original name')
                    names[p].add(value)
    require(all(h is not None for h in hashes), 'missing repaired original digest')
    return names, hashes


def stats(values):
    return dict(min=min(values), median=median(values), max=max(values))


def run(case, end, binary, folder, seeds):
    kind = 'ordinary'
    s = obtain(case, end)
    requests = questions(s, kind, False)
    base = licensed.Workload(s, requests)
    n = base.size
    expected = wanted(s, requests)
    lost = family(n, base.output)
    truth = [set(ks) for ks in s.labels]
    original = [TreeHash.leaf(b) for b in s.raw]
    bodies = [{p:v for p, v in enumerate(s.raw) if p not in holes} for holes in lost]
    guesses, known = [], []
    for cache in bodies:
        p = licensed.predictions(s.reader, s.wasm, s.trust.policy, sorted(cache), cache, True)
        guesses.append([p.get(i, set()) for i in range(n)])
        hashes = [TreeHash.leaf(cache[i]) if i in cache else None for i in range(n)]
        if 1 in base.pins and hashes[0] is None:
            hashes[0] = base.pins[1]
        known.append(hashes)
    errors = [{p for p in range(n) if p not in holes and g[p] != truth[p]} for holes, g in zip(lost, guesses, strict=True)]
    payload = [sum(len(symbols(encode_names(truth[p]))) for p in h | e) for h, e in zip(lost, errors, strict=True)]
    radius = max(map(len, errors))
    store = RepairStore(max(max(payload), 2 + 2 * radius, 4))
    store.append(original, truth)
    shared_moments = store.publish(n, erasures=2, errors=radius, lanes=1, payload=max(payload), raw=2)
    moment = sheet_wire(n, shared_moments)
    # Hybrid readers know their raw erasure coordinates. A common moment lane
    # restores these using the same native hashed originals as the full sheet.
    raw_control = bytes([len(shared_moments['raw']), 2]) + b''.join(field_bytes(v) for v in shared_moments['raw'])
    assert len(raw_control) == 2 + 16 * raw_control[0]
    per_reader_moment = [len(sheet_wire(n, store.publish(n, erasures=2, errors=len(e), lanes=1,
        payload=v, raw=sum(h is None for h in cache)))) for v,e,cache in zip(payload,errors,known,strict=True)]
    cert = s.receipts[kind].read_bytes()
    journal = get_journal(case, kind, kind, cert)
    context = wire([b'HRctx001', 'semantic', kind, cert, base.evidence, base.ends])
    def transport(sheet):
        return wire([b'HRpull01', 'semantic', kind, cert, base.evidence, base.ends, sheet])
    dest = folder / case
    dest.mkdir(parents=True, exist_ok=True)
    truth_digest = sha256(caps.encode(expected)).hexdigest()
    for h, g, cache in zip(lost, guesses, bodies, strict=True):
        ans, _ = source_projection(kind, s.trust, kind, journal, base.evidence, base.ends, requests,
                                   cache, g, h, radius, moment, s.notes)
        assert list(ans) == list(expected)
    result = {}
    for mode in range(8):
        by_row, bucket, hybrid = bool(mode & 2), bool(mode & 1), bool(mode & 4)
        raw_header = raw_control if hybrid else b''
        method = ('rows' if by_row else 'postings') + ('-buckets' if bucket else '-flat')
        if hybrid: method += '-raw-erasure'
        lanes = make_lanes(n, truth, guesses, original, known, by_row, bucket)
        if hybrid: lanes = [lane for lane in lanes if lane['ID'] != 0]
        conf = dict(N=n, Lanes=lanes, Clients=len(lost), Seeds=seeds, Limit=2048,
                    Mode=mode)
        subprocess_result = subprocess.run([binary], input=json.dumps(conf).encode(), capture_output=True, check=True)
        rounds = json.loads(subprocess_result.stdout)
        assert len(rounds) == seeds
        for trial in rounds:
            require(trial['Successful'] == len(lost) and trial['FalsePositive'] == 0, 'rateless experiment did not recover')
        first = rounds[0]
        tapes = [b64decode(v.pop('Wire'), validate=True) for v in rounds]
        tape = tapes[0]
        assert all(len(t)==v['CommonBytes'] for t,v in zip(tapes,rounds,strict=True))
        full = [len(wire([b'RIsend01','semantic',kind,cert,base.evidence,base.ends,raw_header+t]))
                for t in tapes]
        separate = [len(context) + len(wire(raw_header + t)) for t in tapes]
        sender_loopback = first.pop('Corrections')
        # A separate process sees only the real tape and each recipient's
        # local symbols. It never receives the original source symbols.
        detached = dict(conf, DecodeWire=b64encode(tape).decode(), Lanes=[
            {k:v for k,v in lane.items() if k!='Source'} for lane in lanes])
        check = json.loads(subprocess.run([binary], input=json.dumps(detached).encode(),
                       capture_output=True, check=True).stdout)
        corrections = check['Corrections']
        assert corrections == sender_loopback and check['ReaderBytes'] == first['ReaderBytes']
        assert check['Successful'] == len(lost)
        assert len(tape) == first['CommonBytes']
        (dest / (method + '.riblt')).write_bytes(raw_header + tape)
        accepted = []
        for i, d in enumerate(corrections):
            initial = None
            if hybrid:
                vec = [field_words(raw_header[j:j+16]) for j in range(2,len(raw_header),16)]
                initial = decoded_raw(known[i], vec)
            names, digests = recovered(n, lanes, i, d, by_row, initial)
            answer, _ = authorize_recovered(kind, s.trust, kind, journal, base.evidence, base.ends, requests,
                                             bodies[i], names, digests, s.notes)
            assert list(answer) == list(expected) and names == truth and digests == original
            accepted.append(len(raw_header) + len(tape[:first['ReaderBytes'][i]]))
        result[method] = dict(source_symbols=first['EncoderSourceSymbols'], source_symbol_bytes=first['EncoderInputBytes'],
            go_encoder_backing_slices=first['EncoderSliceBytes'], lanes=[(v['ID'],v['Width'],len(v['Source'])) for v in lanes],
            strict_common=stats([len(raw_header)+v['CommonBytes'] for v in rounds]), strict_personal=stats(
                [len(raw_header)+z for v in rounds for z in v['ReaderBytes']]),
            separate_prefix_common=stats([len(raw_header)+v['LanePrefixCommon'] for v in rounds]), separate_prefix_personal=stats(
                [len(raw_header)+z for v in rounds for z in v['LanePrefixReader']]),
            first_context_plus_compressed_transport_bytes=full[0], compressed_full_transport=stats(full),
            compressed_full_transport_trials=full, separately_compressed_context_and_repair=stats(separate),
            strict_checked_first_prefixes=accepted, raw_erasure_control_bytes=len(raw_header),tape_sha256=sha256(raw_header+tape).hexdigest(), rounds=rounds)
    return dict(case=case, originals=n, signed_size=s.sources[kind][2], queries=len(requests), positions=len(base.output),
                raw_and_semantic_checked=truth_digest, issuer_receipt_sha256=sha256(cert).hexdigest(),
                issuer_receipt_bytes=len(cert), shared_context=len(context), seeds=seeds, clients=len(lost),
                holes=[sorted(v) for v in lost], unknown_semantic_errors=list(map(len,errors)), moment_payload_words=payload,
                moment_public_sheet=len(moment), moment_separately_compressed_context_and_repair=len(context)+len(wire(moment)),
                moment_separate_prefix_personal=per_reader_moment, moment_full_transport_bytes=len(transport(moment)), layouts=result)


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case', choices=('go','sabre'))
    p.add_argument('--bin',type=Path,default=Path('tmp/rateless-original-repair-2026-11-22/codec'))
    p.add_argument('--folder',type=Path,default=Path('tmp/rateless-original-repair-2026-11-22'))
    p.add_argument('--seeds',type=int,default=16)
    args=p.parse_args()
    report=run(args.case,144 if args.case=='go' else 464,args.bin,args.folder,args.seeds)
    (args.folder / args.case / 'verified.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(args.case, report['moment_public_sheet'], {k:v['strict_common'] for k,v in report['layouts'].items()})
