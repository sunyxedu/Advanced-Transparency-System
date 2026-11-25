"""Enroll and update the single ordered map under the original CARRY proof and external raw signature."""

from bisect import bisect_left
from pathlib import Path
from types import SimpleNamespace
import sys

from carry_gap_restore import authorization,state_step
from carry_splice_reader import unpack
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust,signed_link
from external_prefix_caps import encode,decode
from grouped_incidence_avl import GENESIS,Pin
from grouped_incidence_neighbors import epoch
from grouped_incidence_neighbor_query import read
from incidence_source import groups_for
from incidence_directory import key_id
from packed_digit_runs import require
from rfc_catalog_query import verify_inclusion
from rfc_source_batch import fold
import rolling_carry_catalog as roll
from vindex_cold_public import decode_increasing
from vindex_history import verify_raw_records


def scope(trust):return roll.context(trust,b"IncGroupedAVL/predecessor-v1")


def genesis():
    state=roll.genesis();state[5]=GENESIS.fields()
    return state


def restore(cfg,held,packet):
    tag,state,cert,external,frames=packet
    trust=Trust(*cfg[0]);domain=scope(trust)
    from_start=tag==b"IncBuild"
    require(tag in (b"IncBuild",b"IncDelta") and frames and roll.state_digest(domain,state)==held
            and (not from_start or state==genesis()),"wrong original prior state")
    target,_=authorization(cfg,trust,cert,b"CARRY",external,(state[1]+len(frames),frames[-1][0]))
    old=None;entries=[]
    for t,cols,words,side,proof in frames:
        base=state[0]
        require(type(t) is int and base<t<=base+(1<<20),"wrong raw extent")
        m,fresh,tiles,_=roll.group_delta(trust.policy,base,t,cols,words,side)
        groups=groups_for(fresh)
        require((proof is None)==from_start,"wrong native transition role")
        new,old,_,_=epoch(Pin(*state[5]),groups,old=old,wire=proof,stage=state[1]+1)
        state,entry=state_step(domain,state,t,m,tiles,len(fresh),new.fields())
        require(state[4]==new.occurrences and new.through<=t,"different native occurrence history")
        entries.append(entry)
    require(state[2]==target,"different approved CARRY source")
    origin,_=signed_link(trust.origin,external,SimpleNamespace(size=state[0],raw=entries[-1][1]),cfg[2])
    return [roll.state_digest(domain,state),state,entries,origin]


def historical(cfg,held,request,packet):
    e,t,raw,k,lo,hi,last,strict=request
    state,entry,path,proof,bodies,sides=packet
    domain=scope(Trust(*cfg[0]))
    require(type(strict) is bool and 1<=e<=state[1] and roll.state_digest(domain,state)==held,
            "different held original source enrollment")
    end,rawroot,n,fields=entry
    pin=Pin(*fields)
    require((t,raw)==(end,rawroot) and n==pin.occurrences,"wrong original historic raw pin")
    roll.checked_peaks(state[1],state[-1])
    verify_inclusion(state[1],e-1,TreeHash.leaf(roll.framed_entry(domain,*entry)),fold(tuple(state[-1])),tuple(path))
    hits=read(pin,t,k,lo,hi,proof,bodies,latest=last)
    if hits and strict:
        require(type(sides) is bytes and len(sides)%32==0,"bad original inclusion tape")
        verify_raw_records(t,raw,tuple(p for p,_ in hits),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:require(not sides,"unused original raw path")
    return [list(v) for v in hits]


def initial(cfg,request,packet):
    """The first-read packet is byte-for-byte the existing fixed/frequency CARRY census."""
    tag,cert,link,frames,bodies,sides=packet
    e,t,raw,k,lo,hi,last,strict=request
    require(tag==b"IncFirst" and type(e) is int and 1<=e<=len(frames) and type(last) is bool and type(strict) is bool
            and all(type(v) is int for v in (t,lo,hi)) and key_id(k) and 0<=lo<=hi<=t and all(type(b) is bytes for b in bodies),"malformed first-read query")
    all_ps=[];sets=[]
    for i,(end,cols,words,opaque) in enumerate(frames):
        mapped=set()
        for name,tape in cols:
            ps=decode_increasing(tape);mapped.update(ps)
            if name==k and i<e:all_ps.extend(ps[bisect_left(ps,lo):bisect_left(ps,hi)])
        sets.append(sorted(mapped))
    if last:all_ps=all_ps[-1:]
    require(len(bodies)==len(all_ps),"missing original records")
    known={p:TreeHash.leaf(body) for p,body in zip(all_ps,bodies,strict=True)}
    complete=[]
    for (end,cols,words,opaque),mapped in zip(frames,sets,strict=True):
        miss=[p for p in mapped if p not in known]
        require(len(words)==32*len(miss),"wrong missing original hashes")
        add={p:words[i*32:i*32+32] for i,p in enumerate(miss)}
        full=b"".join(known[p] if p in known else add[p] for p in mapped)
        complete.append([end,cols,full,opaque,None])
    state=genesis();domain=scope(Trust(*cfg[0]))
    held,state,entries,signed=restore(cfg,roll.state_digest(domain,state),[b"IncBuild",state,cert,link,complete])
    require(entries[e-1][:2]==[t,raw],"different requested raw checkpoint")
    if strict and all_ps:
        require(type(sides) is bytes and len(sides)%32==0,"unexpected raw evidence")
        verify_raw_records(t,raw,tuple(all_ps),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:require(not sides,"unused native raw sides")
    return [held,state,entries,signed,[[p,b] for p,b in zip(all_ps,bodies,strict=True)]]


if __name__=="__main__":
    cfg=decode(Path(sys.argv[1]).read_bytes());held=bytes.fromhex(sys.argv[2])
    blob=sys.stdin.buffer.read()
    if blob[:1] in (b"Z",b"N"):packet=unpack(blob)
    else:
        from ordered_catalog_cold_crossover import unpack as unpack_full
        packet=unpack_full(blob)
    if len(sys.argv)==4:
        q=decode(Path(sys.argv[3]).read_bytes())
        result=initial(cfg,q,packet) if packet[0]==b"IncFirst" else historical(cfg,held,q,packet)
    else:result=restore(cfg,held,packet)
    sys.stdout.buffer.write(encode(result))
