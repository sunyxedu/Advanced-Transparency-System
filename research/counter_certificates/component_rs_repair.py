"""Ordinary Reed–Solomon syndromes at each merged component end, including genuine absent suffix coordinates."""

from array import array
from dataclasses import dataclass
from itertools import chain

from multihead_pascal_service import requirements,union_intervals
from packed_digit_runs import require
from prefix_moment_archive import P,transform
from public_repair_service import field_bytes,field_words
from universal_row_repair import RADIX,Vandermonde,locate,symbols,tags


def layout(plan):
    require(type(plan) is list and plan and all(type(v) in (list,tuple) and len(v)==5 and
            all(type(x) is int and x>=0 for x in v) and 1<=v[2]<=5 and v[4]<=v[1] for v in plan)
            and all(a[0]<b[0] and a[1]<=b[1] for a,b in zip(plan,plan[1:])),'invalid ordinary multicast plan')
    return [union_intervals(requirements(plan,k)) for k in range(6)]


def encode(records,plan):
    blocks=layout(plan);headers=[array('Q') for _ in range(5)];flat=array('Q');offsets=[0]
    for record in records:
        require(type(record) is bytes and len(record)<RADIX-1,'invalid raw record')
        for h,v in zip(headers,tags(record),strict=True):h.append(v)
        flat.extend(symbols(record));offsets.append(len(flat))
    require(all(n<len(offsets) and z==offsets[n] for n,z,*_ in plan),'different flattened original extent')
    encoded=[]
    for raw,parts in zip([*headers,flat],blocks,strict=True):
        encoded.append(b''.join(field_bytes(transform(raw[:b],0,0,b-a)) for a,b in parts))
    return [b'HScomRS1',plan,encoded]


@dataclass(frozen=True,slots=True)
class Component:
    start:int
    end:int
    values:object


def components(bundle,index):
    require(type(bundle) is list and len(bundle)==3 and bundle[0]==b'HScomRS1','incorrect ordinary multicast')
    _,plan,streams=bundle;parts=layout(plan)
    require(type(streams) is list and len(streams)==6 and type(index) is int and 0<=index<len(plan),'incorrect profile or channel list')
    n,z,lanes,r,m=plan[index];selected=[]
    for k,(stream,merged) in enumerate(zip(streams,parts,strict=True)):
        require(type(stream) is bytes and len(stream)==8*sum(b-a for a,b in merged),'truncated or extra RS component')
        count,need=(n,min(n,r)) if k<lanes else (z,m) if k==5 else (0,0)
        found=None;offset=0
        for a,b in merged:
            if need and a<=count-need and count<=b:
                found=Component(a,b,memoryview(stream)[8*offset:8*(offset+b-a)])
            offset+=b-a
        require(found is not None or not need,'requested component missing');selected.append(found)
    return plan[index],selected


def initial(source,count):
    require(source is not None and 0<count<=source.end-source.start,'ordinary component lacks enough parity words')
    # Shorter heads read only the number of moments needed for local faults plus actual absent future words.
    return field_words(bytes(source.values[:8*count]))


def repair(bundle,index,guesses,holes,budget,*,byte_limit=1<<30):
    (n,z,lanes,agreed_r,agreed_m),parts=components(bundle,index);holes=set(holes)
    require(len(guesses)==n and all(type(row) is bytes for row in guesses) and type(budget) is int
            and 0<=budget<=n-len(holes) and all(type(i) is int and 0<=i<n for i in holes)
            and min(n,len(holes)+2*budget)<=min(n,agreed_r),'provisional rows exceed the public RS profile')
    known=[tags(row) for row in guesses];bad=set(holes);decoded=[]
    header_reads=future_headers=0
    if holes or budget:
        for k in range(lanes):
            comp=parts[k];require(comp is not None,'missing locator component')
            b=comp.end;future=range(n,b);erased=holes|set(future);needed=len(erased)+2*budget
            prefix_count=min(b,needed);mom=initial(comp,prefix_count)
            header_reads+=prefix_count;future_headers+=b-n
            if needed>b:
                # When the full terminal syndrome is available it recovers every word without cache help.
                all_values=Vandermonde(range(b)).solve(mom)
                bad.update(i for i in range(n) if all_values[i]!=known[i][k])
                decoded.append((None,all_values))
            else:
                guessed=transform(array('Q',(v[k] for v in known)),0,0,prefix_count)
                diff=[(x-y)%P for x,y in zip(mom,guessed,strict=True)]
                found=locate(diff,erased,budget,b)
                bad.update(found);decoded.append((diff,None))
        require(len(bad)<=len(holes)+budget,'too many inconsistent row tags')
    true_tags={i:list(known[i]) for i in bad}
    for k,(diff,all_values) in enumerate(decoded):
        if all_values is not None:
            for i in bad:true_tags[i][k]=all_values[i]
        else:
            ids=sorted(bad)+list(range(n,parts[k].end));solver=Vandermonde(ids);values=solver.solve(diff)
            for j,i in enumerate(sorted(bad)):true_tags[i][k]=(known[i][k]+values[j])%P
    lengths=[true_tags[i][0]//RADIX if i in bad else len(v) for i,v in enumerate(guesses)]
    require(sum(lengths)<=byte_limit,'repaired input exceeds allowed size')
    widths=[(size+6)//7 for size in lengths];require(sum(widths)==z,'different flattened extent after tag recovery')
    missing=[];offset=0
    for i,w in enumerate(widths):
        if i in bad:missing.extend(range(offset,offset+w))
        offset+=w
    require(len(missing)<=agreed_m,'payload damage exceeds the declared component capacity')
    read=extra=0;fixed=[]
    if missing:
        comp=parts[5];require(comp is not None,'missing ordinary payload component')
        extra=comp.end-z;ids=[*missing,*range(z,comp.end)];read=len(ids)
        mom=initial(comp,read)
        provisional=array('Q',chain.from_iterable(([0]*widths[i] if i in bad else symbols(v)) for i,v in enumerate(guesses)))
        guessed=transform(provisional,0,0,read)
        vals=Vandermonde(ids).solve([(x-y)%P for x,y in zip(mom,guessed,strict=True)])
        fixed=vals[:len(missing)]
    out=[];p=0
    for i,(row,l,w) in enumerate(zip(guesses,lengths,widths,strict=True)):
        if i in bad:
            vals=fixed[p:p+w];p+=w
            require(all(v<1<<56 for v in vals),'incorrect reconstructed payload symbol')
            data=b''.join(v.to_bytes(7,'little') for v in vals)
            require(not any(data[l:]),'noncanonical final source symbol')
            row=data[:l]
            require(tuple(true_tags[i][:lanes])==tags(row)[:lanes],'component RS recovered a different source tag')
        out.append(row)
    return out,dict(suspect=sorted(bad),header_parities_read=header_reads,payload_parities_read=read,
                    absent_future_header_symbols=future_headers,absent_future_payload_symbols=extra,
                    local_payload_erasures=len(missing),total_local_parities=header_reads+read)
