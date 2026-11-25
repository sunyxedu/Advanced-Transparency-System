"""Detached reader. Only the configured original receipt verifier and operator signature verifier run."""

from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

import zstandard

import carry_splice_source as derived
from detached_graph_read import Trust
from external_prefix_caps import decode, encode
from packed_digit_runs import require
from ct_cold_disclosure import TreeHash
from vindex_cold_public import decode_increasing, encode_increasing


CODE = b'CSpSrc01'


def unpack(wire):
    require(wire[:1] in (b'N',b'Z'), 'unrecognized complete CARRY wire')
    return decode(wire[1:] if wire[0] == 78 else zstandard.ZstdDecompressor().decompress(wire[1:],max_output_size=1 << 26))


def child(wire, cfg, request, operation):
    rule,host,note = cfg
    trust = Trust(*rule)
    queries,expected = request
    tag,receipt,body,cuts,openings = unpack(wire)
    require(tag == CODE and type(receipt) is bytes,'wrong source envelope')
    require((cuts is not None) == (operation == 'cuts') and
            (not openings or operation == 'cuts'),'unused/newly needed native cuts')
    before,wall = process_time(),perf_counter()
    with TemporaryDirectory() as tmp:
        file = Path(tmp)/'original.receipt'
        file.write_bytes(receipt)
        src = derived.source(trust,file,host,note,body,queries)
    source_seconds,source_cpu = perf_counter()-wall,process_time()-before
    answers = derived.answer(src,queries)
    proof_joins,roots = 0,None
    if operation != 'filter':
        roots,proof_joins = derived.directories(src,cuts)
        if expected is not None:
            require(roots == expected,'derived catalogue differs from supplied checkpoint claim')
        if openings:
            require(derived.read_enrolled(roots,queries,openings,body[-1]) == answers,
                    'different catalogue and authorized complete relation answers')
    else:
        require(expected is None, 'direct filtering does not issue the proposed catalogue')
    relation = [src.dates,[[k,encode_increasing(ps)] for k,ps in src.names.items()],
                b''.join(src.hashes[p] for p in src.mapped)] if operation == 'filter' else None
    return dict(dates=src.dates, raw_roots=[v.hex() for v in src.raw_roots],
                signed_size=src.signed_size,signed_root=src.signed_root.hex(),source_target=src.receipt_target.hex(),
                roots_sha256=sha256(encode(roots)).hexdigest() if roots is not None else None,
                authenticated_roots=encode(roots).hex() if roots is not None else None,
                retained_relation=encode(relation).hex() if relation is not None else None,
                root_counts=[len(v[3]) for v in roots] if roots is not None else [],
                responses=[[len(ans),sha256(encode(ans)).hexdigest()] for ans in answers],source_cost=src.costs,
                catalogue_joins=proof_joins, opened_existing=len(openings), source_wall=source_seconds,
                source_python_cpu=source_cpu,query_and_directories_cpu=process_time()-before-source_cpu)


if __name__ == '__main__':
    operation = sys.argv[1]
    require(operation in ('filter','compile','cuts','warm','resident'), 'unknown CARRY splice role')
    packet = sys.stdin.buffer.read()
    request = decode(Path('request').read_bytes())
    if operation == 'warm':
        tag,bodies,proof = unpack(packet)
        require(tag == b'CSwarm01', 'wrong authorized query reuse packet')
        answers = derived.read_enrolled(request[1],request[0],proof,bodies)
        print(json.dumps([[len(ans),sha256(encode(ans)).hexdigest()] for ans in answers]))
    elif operation == 'resident':
        tag,records = unpack(packet)
        require(tag == b'CSbody01','wrong enrolled body query')
        dates,columns,words = request[1]
        names = {k:decode_increasing(w) for k,w in columns}
        positions = sorted({p for ps in names.values() for p in ps})
        require(len(words) == 32*len(positions),'truncated locally enrolled position relation')
        refs = {p:words[32*i:32*(i+1)] for i,p in enumerate(positions)}
        requested = derived.requested(names,request[0],dates)
        returned = sorted({p for ps in requested for p in ps})
        require(len(returned) == len(records), 'missing returned original rows')
        bodies = dict(zip(returned,records,strict=True))
        require(all(type(v) is bytes and TreeHash.leaf(v) == refs[p] for p,v in bodies.items()),
                'body differs from original independently enrolled relation')
        print(json.dumps([[len(ps),sha256(encode([(p,bodies[p]) for p in ps])).hexdigest()] for ps in requested]))
    else:
        print(json.dumps(child(packet,decode(Path('trust').read_bytes()),request,operation)))
