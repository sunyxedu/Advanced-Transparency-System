"""Check one true input issuance against a held constant-size state and authenticate the historic directory clock."""

from collections import defaultdict
from dataclasses import astuple
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from carry_splice_source import raw_tiles, read_enrolled
from catalog_splice_epoch import peak_sizes
from checkpoint_manifest import Manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
from detached_graph_read import signed_link
from external_prefix_caps import encode
from fork_checkpoint import EMPTY_CHAIN, append
from issued_catalog_splice import verify
import nested_postings as history
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from rfc_catalog_query import verify_inclusion
from rfc_source_batch import fold, push_aligned
from shared_manifest_source import authenticate
from vindex_cold_public import decode_increasing


UPDATES = {b'CATdelta1':b'published-splice',b'CATpostdelta1':b'posting-block-reuse',b'CATcapdelta1':b'local-cap-one'}
READS = {b'CATreads1':b'published-splice',b'CATpostreads1':b'posting-block-reuse',b'CATcapreads1':b'local-cap-one'}


def framed_entry(scope,t,raw,n,roots):
    return encode([b'CATentry1',scope,t,raw,n,roots])


def context(trust,layout=b'published-splice'):
    return sha256(encode([b'CATroll1',astuple(trust),layout])).digest()


def genesis():
    return [0,0,EMPTY_CHAIN,[],0,[],[]]


def state_digest(scope,state):
    return sha256(encode([b'CATheld1',scope,state])).digest()


def checked_peaks(n,values):
    require(type(values) is list and all(type(h) is bytes and len(h) == 32 for h in values) and
            len(values) == len(peak_sizes(n)), 'invalid previous rolling fringe')
    return list(zip(peak_sizes(n),values,strict=True))


def group_delta(policy,base,end,columns,words,opaque):
    ps_by_key = {}
    for k,tape in columns:
        require(type(tape) is bytes,'expected encoded source ordinals')
        ps = decode_increasing(tape)
        require(key_bytes(k) and k not in ps_by_key and ps and base <= ps[0] <= ps[-1] < end,
                'invalid source-authorized key or new ordinal')
        ps_by_key[k] = ps
    require(list(ps_by_key) == sorted(ps_by_key) and type(words) is bytes,'unordered rolling input groups')
    mapped = sorted({p for ps in ps_by_key.values() for p in ps})
    require(len(words) == 32*len(mapped),'wrong original source leaf population')
    raw = {p:words[32*i:32*i+32] for i,p in enumerate(mapped)}
    units = {p:history.atom(p,d) for p,d in raw.items()}
    by_p = defaultdict(list)
    groups = []
    seen = set()
    for k,ps in ps_by_key.items():
        g = route(k)
        require(g not in seen,'routed source key aliases another')
        seen.add(g)
        path = []
        for i,p in enumerate(ps):
            history.carry(i,path,units[p],history.join)
            by_p[p].append(k)
        groups.append((g,history.fold(path,history.join)))
    tiles,joins = raw_tiles(base,end,mapped,raw,opaque)
    m = Manifest(policy,base,end-base,tuple(h for _,h in tiles),tuple(groups))
    fresh = [leaf(k,p,raw[p]) for p in mapped for k in by_p[p]]
    return m,fresh,tiles,joins


def update(trust,host,go_note,held,packet):
    tag,state,receipt,t,columns,words,opaque,cut,external = packet
    require(tag in UPDATES,'unknown catalogue update')
    scope = context(trust,UPDATES[tag])
    require(state_digest(scope,state) == held,'unrecognized previously held rolling state')
    base,e,chain,old_raw,n,old_heads,old_history = state
    require(type(t) is int and base < t <= base+(1<<20),'invalid original raw advance')
    raw_stack = checked_peaks(base,old_raw)
    hist_stack = checked_peaks(e,old_history)
    checked_peaks(n,old_heads)
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'original.receipt'
        path.write_bytes(receipt)
        carry = authenticate(trust,path,host)
    require(carry.size == t and carry.epochs == e+1,'source receipt does not authorize this immediate next frame')
    m,fresh,tiles,joins = group_delta(trust.policy,base,t,columns,words,opaque)
    after = append(chain,m.statement())
    require(after == carry.target,'current manifest does not extend the authenticated old source chain')
    for w,h in tiles:
        push_aligned(raw_stack,w,h)
    raw = [v for _,v in raw_stack]
    raw_root = fold(tuple(raw))
    signed_size,_ = signed_link(trust.origin,external,SimpleNamespace(size=t,raw=raw_root),go_note)
    if tag == b'CATpostdelta1':
        from posting_block_catalog import from_roots
        heads,parts = from_roots(n,old_heads,fresh,cut)
        work = parts['aligned_joins']+parts['assembly_joins']
    elif tag == b'CATcapdelta1':
        from local_cap_catalog_epoch import verify as verify_bounded
        heads,parts = verify_bounded(n,old_heads,fresh,cut)
        work = parts['new_connectors']
    else:
        heads,work = verify(n,old_heads,fresh,cut,'published-splice')
    entry = framed_entry(scope,t,raw_root,n+len(fresh),heads)
    push_aligned(hist_stack,1,TreeHash.leaf(entry))
    out = [t,e+1,after,raw,n+len(fresh),heads,[v for _,v in hist_stack]]
    return state_digest(scope,out),out,entry,dict(new_occurrences=len(fresh),native_connectors=work,recomputed_tile_joins=joins,
                                                 genuine_raw_signed_size=signed_size,receipt_bytes=len(receipt))


def old_entry(trust,held,state,index,entry,witness,layout=b'published-splice'):
    scope = context(trust,layout)
    require(state_digest(scope,state) == held,'unrecognized history root')
    _,e,_,_,_,_,old_history = state
    checked_peaks(e,old_history)
    t,raw,n,heads = entry
    checked_peaks(n,heads)
    verify_inclusion(e,index,TreeHash.leaf(framed_entry(scope,t,raw,n,heads)),fold(tuple(old_history)),tuple(witness))
    return t,raw,n,heads


def historical_reads(trust,held,state,requests,entries,openings,bodies,layout=b'published-splice'):
    roots = []
    for i,entry,path in entries:
        roots.append(old_entry(trust,held,state,i,entry,path,layout))
    require({r[0] for r in roots} == {q[0] for q in requests if q[0]},'unused or missing historical entries')
    return read_enrolled(roots,requests,openings,bodies)


def receive(cfg,held,packet):
    from detached_graph_read import Trust
    rule,host,note = cfg
    trust = Trust(*rule)
    if packet[0] in READS:
        kind,state,requests,entries,openings,bodies = packet
        answers = historical_reads(trust,held,state,requests,entries,openings,bodies,READS[kind])
        return [[len(v),sha256(encode(v)).digest()] for v in answers]
    return update(trust,host,note,held,packet)


if __name__ == '__main__':
    import sys
    from carry_splice_reader import unpack
    from external_prefix_caps import decode
    cfg = decode(Path(sys.argv[1]).read_bytes())
    sys.stdout.buffer.write(encode(receive(cfg,bytes.fromhex(sys.argv[2]),unpack(sys.stdin.buffer.read()))))
