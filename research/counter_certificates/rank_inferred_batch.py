"""Derive full and latest answer positions from authenticated metadata before consuming shared raw bytes."""

from struct import pack

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
import rank_bulk_codec as codec
import rank_envelope_batch as joint
from vindex_history import uint


def encode(cut,forests,requests,claimed,pins,records,tariff=joint.Tariff(),*,strategy="best",derive_roots=False,extra_cuts=(),bulk=False,rounded=False,alternate_heads=(),closure=joint.Closure,known_raw=None,external_bodies=False,wanted_out=None):
    alternate_heads=tuple(alternate_heads)
    extra_hashes=joint.layout_hashes(pins,alternate_heads)
    extra_cuts=(*extra_cuts,*joint.layout_splits(cut.n,alternate_heads))
    cuts,keys,_,wanted=joint._prepare(forests,requests,claimed,pins,cut.n,extra_cuts)
    modes=("mixed","raw","posting") if strategy=="best" else (strategy,)
    best=None
    solves=0
    bounds=[]
    for mode in modes:
        selected,opened,stats=joint.plan(forests,requests,claimed,pins,cut.n,tariff,payload_source=mode,
                                         derive_roots=derive_roots,extra_cuts=extra_cuts,bulk=bulk,rounded=rounded,closure=closure,known_raw=known_raw)
        uniform=not selected or len(selected)==len(wanted)
        cost=stats["score"] + (1-((len(wanted)+7)//8 if uniform else 0))*tariff.byte
        solves+=stats["cuts"]
        if best is None or cost<best[0]:
            best=cost,selected,opened
        if rounded:
            discount=((len(wanted)+7)//8 if mode!="mixed" or strategy!="best" else 0)
            bounds.append(stats["certified_lower"]+(1-discount)*tariff.byte)
        if mode=="mixed" and uniform and not rounded:
            break
    cost,selected,opened=best
    out=bytearray((b"RBroots2" if derive_roots else b"RBinfer2") if bulk else
                  (b"RBroots1" if derive_roots else b"RBinfer1"))
    joint._post_packet(forests,keys,opened,out,derive_roots=derive_roots,bulk_width=codec.size(cut.n) if bulk else 0)
    start=len(out)
    if external_bodies:
        out[:8]=b"RBext"+bytes([ord('D') if derive_roots else ord('F')])+out[6:8]
    else:
        for p in wanted:
            data=records[p]
            out.extend(pack(">I",len(data))+data)
    if wanted_out is not None:
        wanted_out.update(wanted)
    table_bytes=len(out)-start
    if not selected:
        out.append(0)
    elif len(selected)==len(wanted):
        out.append(1)
    else:
        out.append(2)
        included=set(selected)
        bitmap=bytearray((len(wanted)+7)//8)
        for j,p in enumerate(wanted):
            if p in included:
                bitmap[j//8] |= 1 << (j%8)
        out.extend(bitmap)
    joint._raw_packet(cut,cuts,selected,pins,out,known_raw)
    stats=dict(cost=cost+extra_hashes*tariff.hash,cuts=solves,bytes=len(out),table_bytes=table_bytes,raw_openings=len(selected))
    if rounded:
        stats["certified_lower"]=min(bounds)+extra_hashes*tariff.hash
    if alternate_heads:
        stats["layout_hashes"]=extra_hashes
    return bytes(out),stats


def _sketch(reader,expected,n,certain,ambiguous,bulk_width,payload_limit=None):
    # Record a postfix reconstruction; digest comparisons are deferred until the payload pool is known.
    postfix = []
    geometry = []
    todo=[expected is not None]
    while todo:
        top=todo.pop()
        if top is None:
            b=geometry.pop()
            a=geometry.pop()
            require(a[1]<b[0],"overlapping history fragments")
            geometry.append((a[0],b[1],a[2]+b[2]))
            postfix.append(None)
            continue
        tag=reader.number(1)
        if tag==3:
            todo.extend((None,False,False))
            continue
        if bulk_width and tag in (4,5,6):
            positions=codec.full_positions(reader,tag,bulk_width,expected if top else None,n,payload_limit=payload_limit)
            if tag==4:
                certain.append((positions[0],positions[-1]+1))
            else:
                certain.extend((p,p+1) for p in positions)
            geometry.append((positions[0],positions[-1],len(positions)))
            postfix.append(positions)
            continue
        if tag==2:
            p=expected.first if top else reader.number(bulk_width or 8)
            item=p
            first=last=p
            count=1
        elif top:
            require(tag==0,"invalid certified root marker")
            item=expected
        elif tag==0:
            p=reader.number(bulk_width or 8)
            item=hist.Ref(p,p,1,reader.take(32))
        elif bulk_width:
            require(tag in (1,7,8),"unknown compact history descriptor")
            a,b,c=codec.numbers(reader,bulk_width,tag)
            item=hist.Ref(a,b,c,reader.take(32))
            require(tag=={4:7,5:8,6:1}[codec.layout(item)],"noncanonical opaque history class")
        else:
            require(tag==1,"invalid fragment marker")
            item=hist.Ref(reader.number(8),reader.number(8),reader.number(8),reader.take(32))
            require(item.count>1,"noncanonical opaque singleton")
        if type(item) is hist.Ref:
            item.encode()
            first,last,count=item.first,item.last,item.count
        require(last<n,"history exceeds the original cover")
        geometry.append((first,last,count))
        postfix.append(item)
        if count==last-first+1:
            certain.append((first,last+1))
        else:
            certain.extend(((first,first+1),(last,last+1)))
            if count>2:
                ambiguous.append((first+1,last))
    require(len(geometry)==1 and (expected is None or geometry[0]==(expected.first,expected.last,expected.count)),
            "incorrect history shape or extent")
    return postfix,geometry[0]


def _requirements(qs,pins,certain,ambiguous):
    all_windows=[]
    latest=[]
    for size,lo,hi,last in qs:
        require(uint(size) and size in pins and uint(lo) and uint(hi) and lo<=hi<=size and type(last) is bool,
                "invalid historical request or pin")
        if last:
            p=certain.latest(lo,hi)
            unknown=ambiguous.latest(lo,hi)
            require(unknown is None or p is not None and unknown<p,"latest still depends on hidden positions")
            if p is not None:
                latest.append((p,p+1))
        else:
            all_windows.append((lo,hi))
    full=joint.Windows(all_windows)
    for lo,hi in zip(full.starts,full.ends):
        require(not ambiguous.count(lo,hi),"incomplete range inside opaque history")
        latest.extend(certain.overlap(lo,hi))
    return joint.Windows(latest)


def read(n,forests,requests,pins,packet,*,bind_roots=None,extra_cuts=(),observe_raw=None,alternate_heads=(),known_raw=None,supplied_rows=None):
    alternate_heads=tuple(alternate_heads)
    extra_cuts=(*extra_cuts,*joint.layout_splits(n,alternate_heads))
    cuts=joint._params(n,pins)
    require(all(uint(t) and 0<t<=n for t in extra_cuts),"invalid original tile boundary")
    cuts=tuple(sorted(set(cuts).union(t for t in extra_cuts if t<n)))
    keys=sorted(requests)
    require(set(keys)==set(forests) and all(type(k) is bytes for k in keys),"different authenticated keys")
    r=Reader(packet)
    tag=r.take(8)
    allowed=(b"RBroots1",b"RBroots2") if bind_roots is not None else (b"RBinfer1",b"RBinfer2")
    if supplied_rows is not None:
        kind=b"D" if bind_roots is not None else b"F"
        allowed=tuple(b"RBext"+kind+v[6:8] for v in allowed)
    require(tag in allowed,"wrong inferred historical batch")
    width=codec.size(n) if tag[-1:]==b"2" else 0
    all_spans=[]
    programs=[]
    by_key={}
    for key in keys:
        certain,ambiguous=[],[]
        previous=-1
        for root in forests[key]:
            if bind_roots is None:
                root.encode()
            else:
                require(root is None,"unexpected fixed posting root in derived-root packet")
            prog,(first,last,_)=_sketch(r,root,n,certain,ambiguous,width,len(supplied_rows) if supplied_rows is not None else None)
            require(previous<first and last<n,"overlapping or unissued posting roots")
            previous=last
            programs.append((key,root,prog))
        spans=_requirements(requests[key],pins,joint.Windows(certain),joint.Windows(ambiguous))
        all_spans.extend(zip(spans.starts,spans.ends))
        by_key[key]=spans
    merged=joint.Windows(all_spans)
    limit=(len(packet)-r.at)//4 if supplied_rows is None else len(supplied_rows)
    require(merged.prefix[-1]<=limit,"missing inferred payloads")
    wanted=tuple(p for a,b in zip(merged.starts,merged.ends) for p in range(a,b))
    start=r.at
    if supplied_rows is None:
        raw={p:r.take(r.number(4)) for p in wanted}
    else:
        require(all(p in supplied_rows and type(supplied_rows[p]) is bytes for p in wanted),
                "external raw catalogue omits an inferred position")
        raw={p:supplied_rows[p] for p in wanted}
    table_bytes=r.at-start
    leaves={p:TreeHash.leaf(data) for p,data in raw.items()}
    kind=r.number(1)
    if kind<2:
        selected=wanted if kind else ()
        require(not kind or wanted,"noncanonical empty raw selection")
    else:
        require(kind==2,"unknown raw selection")
        bits=r.take((len(wanted)+7)//8)
        require(not len(wanted)%8 or bits[-1] < 1 << (len(wanted)%8),"noncanonical raw selection padding")
        selected=tuple(p for j,p in enumerate(wanted) if bits[j//8]>>(j%8)&1)
        require(0<len(selected)<len(wanted),"redundant explicit raw mask")
    hashes=len(wanted)+joint._read_raw(n,cuts,selected,pins,leaves,r,observe_raw,alternate_heads,known_raw)
    r.done()
    certified=set(selected)
    actual_roots={k:[] for k in keys}
    for key,root,prog in programs:
        stack=[]
        for step in prog:
            if step is None:
                b=stack.pop()
                stack[-1]=hist.join(stack[-1],b)
                hashes+=1
            elif type(step) is int:
                require(step in leaves,"posting opens an unreturned raw record")
                stack.append(hist.atom(step,leaves[step]))
                hashes+=1
                certified.add(step)
            elif type(step) is hist.Ref:
                stack.append(step)
            else:
                peaks=[]
                for i,p in enumerate(step):
                    require(p in leaves,"bulk group contains an unreturned raw payload")
                    hist.carry(i,peaks,hist.atom(p,leaves[p]),hist.join)
                    certified.add(p)
                stack.append(hist.fold(peaks,hist.join))
                hashes+=2*len(step)-1
        require(len(stack)==1 and (root is None or stack[0]==root),"posting does not match original certified key")
        actual_roots[key].append(stack[0])
    if bind_roots is not None:
        bind_roots(actual_roots)
    require(len(certified)==len(wanted),"an inferred payload lacks original authentication")
    result={}
    for key in keys:
        spans=by_key[key]
        for size,lo,hi,last in requests[key]:
            if last:
                p=spans.latest(lo,hi)
                values=() if p is None else ((p,raw[p]),)
            else:
                values=tuple((p,raw[p]) for a,b in spans.overlap(lo,hi) for p in range(a,b))
            result[key,size,lo,hi,last]=values
    return result,dict(bytes=len(packet),table_bytes=table_bytes,hashes=hashes,raw_openings=len(selected))
