"""Enroll and advance dated bank roots using the existing stock CARRY verifier and original operator signature."""

from collections import defaultdict
from pathlib import Path
import sys
from types import SimpleNamespace
from bisect import bisect_left

from carry_gap_restore import authorization,state_step
from carry_splice_reader import unpack
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust,signed_link
from external_prefix_caps import encode,decode
from incidence_directory import GENESIS,MODES,Pin,Publisher,check_update,key_id
from incidence_query import read
from packed_digit_runs import require
from rfc_catalog_query import verify_inclusion
from rfc_source_batch import fold
import rolling_carry_catalog as roll
from vindex_history import verify_raw_records
from vindex_cold_public import decode_increasing


def scope(trust,mode):
    require(mode in (*MODES,'adaptive-1','adaptive-2','adaptive-4'),'unregistered batch directory')
    return roll.context(trust,b'IncBatch1/'+mode.encode())


def genesis(mode='frequency'):
    state = roll.genesis()
    if mode.startswith('adaptive-'):
        from adaptive_incidence import GENESIS as initial
    else:
        initial = GENESIS
    state[5] = initial.fields()
    return state


def publisher(mode):
    if mode.startswith('adaptive-'):
        from adaptive_incidence import Publisher as Mixed
        return Mixed(int(mode.removeprefix('adaptive-')))
    return Publisher(mode)


def update(pin,groups,mode,cut):
    if mode.startswith('adaptive-'):
        from adaptive_incidence import epoch
        result,_,_,_ = epoch(pin,groups,int(mode.removeprefix('adaptive-')),wire=cut)
        return result
    return check_update(pin,groups,mode,cut)[0]


def groups_for(fresh):
    ps = defaultdict(list)
    for v in fresh:
        k,p = v.head.lo
        ps[k].append((p,v.head.body))
    return sorted(ps.items())


def restore(cfg,held,mode,packet):
    tag,state,cert,external,frames = packet
    trust = Trust(*cfg[0])
    context = scope(trust,mode)
    require(tag in (b'IncDelta',b'IncBuild') and roll.state_digest(context,state) == held and frames,
            'unrecognized old scope or empty recovery')
    compile_all = tag == b'IncBuild'
    require(not compile_all or state == genesis(mode),'full reconstruction must begin at genesis')
    target,_ = authorization(cfg,trust,cert,b'CARRY',external,(state[1]+len(frames),frames[-1][0]))
    owner = publisher(mode) if compile_all else None
    entries = []
    for t,cols,words,opaque,cut in frames:
        base = state[0]
        require(type(t) is int and base < t <= base+(1<<20),'invalid original epoch extent')
        m,fresh,tiles,_ = roll.group_delta(trust.policy,base,t,cols,words,opaque)
        groups = groups_for(fresh)
        if compile_all:
            require(cut is None,'unnecessary directory cut during full enrollment')
            snap,_,_ = owner.append(groups)
            pin = snap.pin
        else:
            pin = update(Pin(*state[5]),groups,mode,cut)
        state,entry = state_step(context,state,t,m,tiles,len(fresh),pin.fields())
        require(pin.occurrences == state[4] and pin.through <= t,'different source and directory extent')
        entries.append(entry)
    require(state[2] == target,'semantic frame chain differs from the original authorized CARRY')
    signed,_ = signed_link(trust.origin,external,SimpleNamespace(size=state[0],raw=entries[-1][1]),cfg[2])
    return [roll.state_digest(context,state),state,entries,signed]


def historical(cfg,held,mode,request,packet):
    e,t,raw,k,lo,hi,last,strict = request
    state,entry,path,proof,bodies,sides = packet
    context = scope(Trust(*cfg[0]),mode)
    require(type(strict) is bool and type(e) is int and 1 <= e <= state[1] and
            roll.state_digest(context,state) == held,'different accepted enrollment')
    end,rawroot,n,fields = entry
    pin = Pin(*fields)
    require((end,rawroot) == (t,raw) and n == pin.occurrences,'different caller-specified original historical cutoff')
    roll.checked_peaks(state[1],state[-1])
    verify_inclusion(state[1],e-1,TreeHash.leaf(roll.framed_entry(context,*entry)),fold(tuple(state[-1])),tuple(path))
    if mode.startswith('adaptive-'):
        from adaptive_incidence import read as mixed_read
        answer = mixed_read(pin,t,k,lo,hi,proof,bodies,latest=last)
    else:
        answer = read(pin,mode,t,k,lo,hi,proof,bodies,latest=last)
    if strict and answer:
        require(type(sides) is bytes and len(sides)%32 == 0,'invalid additional raw membership')
        verify_raw_records(t,raw,tuple(p for p,_ in answer),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:
        require(not sides,'unrequested additional raw membership')
    return answer


def first_read(cfg,mode,request,packet):
    tag,cert,link,frames,bodies,sides = packet
    e,t,raw,k,lo,hi,last,strict = request
    require(tag == b'IncFirst' and type(e) is int and 1 <= e <= len(frames) and
            type(last) is bool and type(strict) is bool and all(type(v) is int for v in (t,lo,hi)) and
            0 <= lo <= hi <= t < 1 << 64 and key_id(k) and
            all(type(b) is bytes for b in bodies),'invalid first signed-source request')
    ranges,hits = [],[]
    for i,(end,columns,words,opaque) in enumerate(frames):
        mapped = set()
        for name,tape in columns:
            ps = decode_increasing(tape)
            mapped.update(ps)
            if name == k and i < e:
                hits.extend(ps[bisect_left(ps,lo):bisect_left(ps,hi)])
        ranges.append(sorted(mapped))
    if last:
        hits = hits[-1:]
    require(len(hits) == len(bodies),'different population of raw answers')
    found = {p:TreeHash.leaf(b) for p,b in zip(hits,bodies,strict=True)}
    opened = []
    for (end,cols,words,tiles),mapped in zip(frames,ranges,strict=True):
        require(type(words) is bytes and len(words) == 32*sum(p not in found for p in mapped),
                'wrong paid mapped-leaf population')
        at = 0
        restored = bytearray()
        for p in mapped:
            if p in found:
                restored.extend(found[p])
            else:
                restored.extend(words[at:at+32])
                at += 32
        opened.append([end,cols,bytes(restored),tiles,None])
    s = genesis(mode)
    start = roll.state_digest(scope(Trust(*cfg[0]),mode),s)
    final,state,entries,signed = restore(cfg,start,mode,[b'IncBuild',s,cert,link,opened])
    require(entries[e-1][:2] == [t,raw],'different authentic historic source pin')
    if strict and hits:
        require(type(sides) is bytes and len(sides)%32 == 0,'malformed original raw path')
        verify_raw_records(t,raw,tuple(hits),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:
        require(not sides,'unnecessary separate original raw proof')
    return [final,state,entries,signed,list(zip(hits,bodies,strict=True))]


if __name__ == '__main__':
    cfg = decode(Path(sys.argv[1]).read_bytes())
    held = bytes.fromhex(sys.argv[2])
    mode = sys.argv[3]
    blob = sys.stdin.buffer.read()
    if blob[:1] in (b'N',b'Z'):
        packet = unpack(blob)
    else:
        from ordered_catalog_cold_crossover import unpack as strong_unpack
        packet = strong_unpack(blob)
    if len(sys.argv) == 5:
        request = decode(Path(sys.argv[4]).read_bytes())
        if packet[0] == b'IncFirst':
            require(held == roll.state_digest(scope(Trust(*cfg[0]),mode),genesis(mode)),'first contact requires enrolled genesis')
            result = first_read(cfg,mode,request,packet)
        else:
            result = historical(cfg,held,mode,request,packet)
    else:
        result = restore(cfg,held,mode,packet)
    sys.stdout.buffer.write(encode(result))
