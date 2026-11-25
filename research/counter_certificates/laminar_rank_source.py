"""Derive marked occurrence roots from the approved original CARRY and signed raw head."""

from dataclasses import astuple
from hashlib import sha256
import sys
from pathlib import Path
from types import SimpleNamespace

from carry_gap_restore import authorization
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust, signed_link
from external_prefix_caps import decode, encode
from fork_checkpoint import EMPTY_CHAIN, append
from laminar_rank_log import Codec, Log, read
from laminar_rank_pages import Pages
from packed_digit_runs import require
from rfc_source_batch import fold, push_aligned
from rolling_carry_catalog import group_delta
from vindex_cold_public import decode_increasing


def routed(name):
    return route(name).to_bytes(32, 'big')


def source_rows(cfg, source):
    cert, signature, frames = source
    trust = Trust(*cfg[0])
    target, _ = authorization(cfg,trust,cert,b'CARRY',signature,(len(frames),frames[-1][0]))
    chain, base, peaks, cuts = EMPTY_CHAIN, 0, [], []
    for end, columns, words, opaque in frames:
        require(type(end) is int and base < end, 'bad original chronological cut')
        manifest, fresh, tiles, _ = group_delta(trust.policy,base,end,columns,words,opaque)
        chain = append(chain,manifest.statement())
        for size,value in tiles:
            push_aligned(peaks,size,value)
        raw = fold(tuple(v for _,v in peaks))
        occurrences = sorted((v.head.lo[1],routed(v.head.lo[0]),v.head.body) for v in fresh)
        cuts.append((end,raw,occurrences))
        base=end
    require(chain == target, 'original CPCARRY1 does not authorize these per-record mappings')
    external,_ = signed_link(trust.origin,signature,SimpleNamespace(size=base,raw=raw),cfg[2])
    return cuts,external


def build(cuts, scheme):
    owner, pins = Log(Pages() if scheme=='pages' else Codec(scheme)), []
    for n, raw, events in cuts:
        for p, key, leaf in events:
            owner.append(key,p,leaf)
        pins.append(owner.pin(n,raw))
    return owner,pins


def source_digest(trust, pins, scheme):
    return sha256(encode([b'LMRheads1',astuple(trust),scheme,256,64,[astuple(pin) for pin in pins]])).digest()


def trimmed_source(frames,found):
    """Use the same raw leaf hashes already transmitted in a requested answer."""
    from check_incidence_source import trim_frames
    return trim_frames(frames,(p for p,_ in found))


def restored_source(frames,found):
    paid = {p:TreeHash.leaf(body) for p,body in found}
    result = []
    for t,columns,words,opaque in frames:
        ps = sorted({p for _,encoded in columns for p in decode_increasing(encoded)})
        require(type(words) is bytes and len(words)==32*sum(p not in paid for p in ps),'invalid mapped-hash budget')
        blocks=iter(words[i:i+32] for i in range(0,len(words),32))
        hashes=b''.join(paid[p] if p in paid else next(blocks) for p in ps)
        result.append([t,columns,hashes,opaque])
    return result


def receive(cfg, question, packet):
    tag,scheme,receipt,signature,frames,evidence = packet
    require(tag == b'LMRcold1' and scheme in ('direct','none','absolute','sample','mixed','pages'), 'bad marked source profile')
    epoch,n,raw,k,lo,hi,latest,strict,*requested = question
    require(type(epoch) is int and 1 <= epoch <= len(frames) and type(n) is int and
            0 <= lo <= hi <= n and type(latest) is bool and type(strict) is bool,'invalid historical request')
    if requested:
        require(len(requested)==1 and len(requested[0])==3 and requested[0][0] in ('none','absolute','sample','mixed','pages') and
                (scheme=='direct' or scheme==requested[0][0]),'wrong held auxiliary index profile')
    if scheme == 'direct':
        bodies = evidence[0]
        positions = []
        for _,columns,_,_ in frames[:epoch]:
            for name,encoded in columns:
                if name==k:
                    positions.extend(p for p in decode_increasing(encoded) if lo <= p < hi)
        if latest:
            positions = positions[-1:]
        require(len(bodies)==len(positions),'different count of original records')
        found = list(zip(positions,bodies,strict=True))
    else:
        found = decode(evidence)[6]
    cuts, external = source_rows(cfg,[receipt,signature,restored_source(frames,found)])
    require(cuts[epoch-1][:2] == (n,raw),'wrong held original head')
    if scheme!='direct' or requested:
        owner,pins = build(cuts,requested[0][0] if requested else scheme)
        if requested:
            require(requested[0][1:]==[pins[epoch-1].count,pins[epoch-1].root],
                    'wrong previously held marked incidence head')
    if scheme == 'direct':
        from laminar_rank_log import hashes
        from vindex_history import verify_raw_records
        if strict:
            verify_raw_records(n,raw,tuple(positions),tuple(bodies),hashes(evidence[1]))
        else:
            require(not evidence[1],'unrequested raw proof')
        return [external,found]
    found = read(pins[epoch-1],routed(k),lo,hi,latest,evidence,owner.codec,strict=strict)
    return [external,found]


if __name__ == '__main__':
    from ordered_catalog_cold_crossover import unpack
    print_result = receive(decode(Path(sys.argv[1]).read_bytes()),decode(Path(sys.argv[2]).read_bytes()),unpack(sys.stdin.buffer.read()))
    sys.stdout.buffer.write(encode(print_result))
