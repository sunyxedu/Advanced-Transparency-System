"""Cold old-window and latest queries from the currently ready catalogue roots and original raw head."""

from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from epoch_owner_fences import fence_hash,read_slices
from epoch_owner_groups import prove_window,read_window
from epoch_owner_timing import header,lift,merkle,path,ready_cover,slot_hash,slots,word
from packed_digit_runs import require
from vindex_history import verify_raw_records


def build(arc,clock,cuts,tree,bodies,t,key,lo,hi,last=False):
    require(0<=lo<=hi<=cuts[t-1],'window outside this original source')
    if last:
        candidate=None
        for e,s in reversed(ready_cover(t)):
            group=arc.group(e,s,key)
            if group is not None:
                p=latest_in(group,lo,hi)
                if p is not None:
                    candidate=p
                    break
    else:
        candidate=None
    lower=lo if candidate is None else candidate
    entries,positions=[],[]
    for e,s in ready_cover(t):
        start=0 if e==s else cuts[e-s-1]
        if cuts[e-1]<=lower or hi<=start:
            entries.append(clock.closed[e,s])
            continue
        i,f,g,proof=arc.lookup(e,s,key)
        gproof=prove_window(g,lower,hi) if g is not None else None
        if g is not None:
            positions.extend(p for p,_ in read_window(g.ref,lower,hi,gproof))
        if s==1:
            evidence=(b'',b'',[],b'')
        else:
            evidence=(clock.closed[e-s//2,s//2],clock.closed[e,s//2],path(clock.tables[e,s],i),clock.salt(e,s))
        entries.append((i,f,evidence,proof,gproof))
    raw=raw_sides(tree.at(cuts[t-1]),positions,bodies) if positions else b''
    return (candidate,entries,[bodies[p] for p in positions],raw)


def latest_in(group,lo,hi):
    d=group.ref
    if d[2]<lo or hi<=d[1]:
        return None
    if d[2]<hi:
        return d[2]
    if d[0]==1:
        return None
    right=latest_in(group.right,lo,hi)
    return latest_in(group.left,lo,hi) if right is None else right


def read(tip,cuts,key,lo,hi,last,packet):
    t=tip.epoch
    require(word(key) and t<=len(cuts) and cuts[t-1]==tip.raw_size and 0<=lo<=hi<=tip.raw_size,
            'different approved original cutoff')
    candidate,entries,bodies,raw=packet
    require(candidate is None or last and lo<=candidate<hi,'false latest candidate range')
    lower=lo if candidate is None else candidate
    heads,found=[],[]
    cover=ready_cover(t)
    require(len(cover)==len(entries),'missing ready portion of this historic source')
    for (e,s),item in zip(cover,entries,strict=True):
        base=0 if e==s else cuts[e-s-1]
        if cuts[e-1]<=lower or hi<=base:
            require(word(item),'extra hidden time segment')
            heads.append(item)
            continue
        i,f,evidence,proof,gproof=item
        left,right,siblings,salt=evidence
        require(f is not None and f[0]<=key<f[1],'false positional routing hint')
        local=fence_hash(f)
        if s==1:
            require(i==0 and not left and not right and not siblings and not salt,'noncanonical atomic source')
            table=local
        else:
            require(word(left) and word(right) and word(salt),'invalid sealed chronology')
            table=lift(slots(s),i,slot_hash(tip.scope,e,s,salt,i,local),siblings)
        heads.append(header(tip.scope,e,s,salt,table,left,right))
        group=read_slices(f[2],key,proof)
        positions=read_window(group,lower,hi,gproof)
        require(all(base<=p<cuts[e-1] for p,_ in positions),'returned position outside its original epoch range')
        found.extend(positions)
    require(merkle(heads)==tip.forest,'different closed historical sources')
    require(not last or ([p for p,_ in found]==([] if candidate is None else [candidate])),
            'another later position exists')
    positions=tuple(p for p,_ in found)
    require(len(raw)%32==0,'truncated original raw path')
    if positions:
        rows=tuple(verify_raw_records(tip.raw_size,tip.raw,positions,tuple(bodies),tuple(raw[k:k+32] for k in range(0,len(raw),32))))
    else:
        require(not bodies and not raw,'extra records in an empty original response')
        rows=()
    require(all(h==TreeHash.leaf(row) for (_,h),(_,row) in zip(found,rows,strict=True)),'original value mismatch')
    return rows
