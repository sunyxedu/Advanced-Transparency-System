"""Cold original CARRY filter; arbitrary SHA continuation is an explicit separate verification profile."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

import carry_sha_group_cut as cuts
from catalog_returned_runs import positions,unpositions
from checkpoint_buffer import compact_ref
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
from detached_graph_read import Trust
from external_prefix_caps import encode,decode
from fork_checkpoint import EMPTY_CHAIN,append
from nested_postings import Ref,atom,carry,fold,join
from ordered_catalog_cold_crossover import unpack
from packed_digit_runs import require
from rfc_source_batch import aligned_widths,push_aligned,fold as raw_fold
from shared_manifest_source import authenticate
from shared_window_genesis_head import read_digest


# These original enrolled program/policy pairs group events after stable radix order
# on their literal names (guest/src/index.rs and source_frame.rs).
LEXICAL_PROFILES={
    ("27d4e061bbe4920495b049ddb10d88eeb57de6d5d6da8248d9473e536af22749",
     "2c76dc5b91c0abd769bca876d224aaf7eb8d675873246787819bdba47bae2423"),
    ("82be2018aaf1d2bd60d64828f40db316c468faa4387a16873c0fd46d03ba4656",
     "e773dff5876963a255a19c4023e7fa396a24aaf5a237a6f014943f03ac877c36"),
}


def raw_tiles(dates,claimed,rows,*,native=None,witness=None):
    make=native is not None;shown=dict(zip(claimed,rows,strict=True))
    known={p:TreeHash.leaf(b) for p,b in shown.items()}
    if not make:
        require(type(witness)is bytes and len(witness)%32==0,"invalid original raw Merkle cover")
        words=iter(witness[i:i+32] for i in range(0,len(witness),32))
    opaque=[];tiles=[];pins=[];stack=[];start=0
    def visit(a,w,i,j):
        if i==j:
            if make:
                h=native(a,w);opaque.append(h)
            else:
                h=next(words,None);require(h is not None,"short original raw cover")
            if w==1:known[a]=h
            return h
        if w==1:
            require(j==i+1 and claimed[i]==a,"different original leaf")
            return known[a]
        b=a+w//2;m=bisect_left(claimed,b,i,j)
        return TreeHash.join(visit(a,w//2,i,m),visit(b,w//2,m,j))
    for end in dates:
        require(type(end)is int and start<end<=start+(1<<20),"wrong source release length")
        values=[]
        for width in aligned_widths(start,end):
            i=bisect_left(claimed,start);j=bisect_left(claimed,start+width)
            value=visit(start,width,i,j);values.append(value)
            push_aligned(stack,width,value);start+=width
        tiles.append(values);pins.append(raw_fold(tuple(v for _,v in stack)))
    require(make or next(words,None) is None,"unused original raw Merkle words")
    return known,tiles,pins,b"".join(opaque)


def deterministic(ref,lo,hi,latest):
    if lo==hi or ref is None or ref.last<lo or ref.first>=hi: return []
    if latest and lo<=ref.last<hi:return [ref.last]
    if ref.count<=2:ps=[ref.first] if ref.count==1 else [ref.first,ref.last]
    elif ref.count==ref.last-ref.first+1:
        if latest:return [min(ref.last,hi-1)]
        return list(range(max(ref.first,lo),min(ref.last+1,hi)))
    elif hi==ref.first+1:return [ref.first]
    elif lo==ref.last:return [ref.last]
    else:return None
    found=[p for p in ps if lo<=p<hi]
    return found[-1:] if latest else found


class Known:
    def __init__(self,raw,hints):
        self.raw=raw;self.positions=sorted(raw);self.claims=hints;self.memo={}

    def reference(self,ps):
        key=tuple(ps)
        if key not in self.memo:
            frontier=[]
            for i,p in enumerate(key):carry(i,frontier,atom(p,self.raw[p]),join)
            self.memo[key]=fold(frontier,join)
        return self.memo[key]

    def options(self,k,first,last,count):
        if count>len(self.positions):return []
        left=bisect_left(self.positions,first);right=bisect_left(self.positions,last+1,left)
        choices=[]
        if count<=2:choices.append([first] if count==1 else [first,last])
        elif count==last-first+1 and right-left==count:choices.append(self.positions[left:right])
        elif right-left==count:choices.append(self.positions[left:right])
        for ps in self.claims.get(k,()):
            a=bisect_left(ps,first);b=bisect_left(ps,last+1,a)
            if b-a==count:choices.append(ps[a:b])
        out=[];seen=set()
        for ps in choices:
            v=tuple(ps)
            if len(v)==count and v and v[0]==first and v[-1]==last and v not in seen and all(p in self.raw for p in v):
                seen.add(v);out.append(self.reference(v).root)
        return out

    def encode(self,k,ref,base):
        candidate=self.options(k,ref.first,ref.last,ref.count)
        value=candidate.index(ref.root) if ref.root in candidate else ref.root
        return ([ref.first-base,value] if ref.count==1 else
                [ref.first-base,ref.last-ref.first,ref.count-2,value])

    def decode(self,k,row,base,end):
        require(type(row)is list and len(row) in (2,4),"malformed original compact Ref")
        if len(row)==2:
            x,word=row;span=0;n=1
        else:
            x,span,m,word=row;require(type(m)is int and m>=0,"wrong original count");n=m+2
        require(type(x)is int and type(span)is int and 0<=x<=x+span<end-base and
                (n==1)==(span==0) and 1<=n<=span+1,"invalid original group geometry")
        first,last=base+x,base+x+span
        if type(word)is int:
            opts=self.options(k,first,last,n);require(0<=word<len(opts),"unavailable original group root")
            word=opts[word]
        require(type(word)is bytes and len(word)==32,"wrong original group digest")
        return Ref(first,last,n,word)


def names_table(queries,items):
    names=sorted({q[3] for q in queries})
    material=[(route(k),k) for k in names]
    for mode,v in items:
        if mode==0:
            require(type(v)is bytes and len(v)==32,"wrong original route")
            material.append((int.from_bytes(v,"big"),None))
        else:
            require(mode==1 and key_bytes(v),"invalid original name")
            material.append((route(v),v))
    require(len({k for k,_ in material})==len(material),"duplicate source route entry")
    return material


def decode_part(payload,keys,base,end,groups,known,table,allowed):
    block,cv,fragment,tape,guard_ref=payload
    require(type(fragment)is bytes and (allowed or block==0),"unapproved SHA compression continuation")
    suffix=bytearray(fragment if block else cuts.TAG+pack(">I",groups))
    require(block or not fragment,"superfluous original first bytes")
    for slot,row in tape:
        require(type(slot)is int and 0<=slot<len(table),"unavailable routed group")
        k=table[slot][0];ref=known.decode(k,row,base,end)
        suffix.extend(cuts.encode_row((k,ref)))
    if guard_ref is None:guard=None
    else:
        require(type(guard_ref)is int and 0<=guard_ref<len(table) and table[guard_ref][1] is not None,
                "unlicensed literal guard name")
        guard=table[guard_ref][1]
    return cuts.open_tape(base,end,groups,block,cv,bytes(suffix),keys,guard)


def partial_group(ref,jobs,k,base,end,known,*,node=None,evidence=None):
    make=evidence is None
    code=[] if make else iter(evidence)
    def visit(r,actual,asks):
        answers={q:value for q in asks if (value:=deterministic(r,*q)) is not None}
        uncertain=[q for q in asks if q not in answers]
        if not uncertain:return answers
        if make:
            a,b=actual.children
            left,right=a.ref,b.ref
            code.append([known.encode(k,left,base),known.encode(k,right,base)])
        else:
            item=next(code,None)
            require(type(item)is list and len(item)==2,"missing genuine NP children")
            left,right=(known.decode(k,fields,base,end) for fields in item)
            require(join(left,right)==r,"wrong native NP branching")
            a=b=None
        lq=[];rq=[]
        for q in uncertain:
            lo,hi,last=q
            if not last or right.first>=hi:lq.append(q)
            if not last or right.first<hi:rq.append(q)
        first=visit(left,a,lq);second=visit(right,b,rq)
        for q in uncertain: answers[q]=first.get(q,[])+second.get(q,[])
        return answers
    out=visit(ref,node,list(dict.fromkeys(jobs)))
    require(make or next(code,None) is None,"unused native group frontier")
    return out,code if make else None


def supplemental(ref,qs,k,base,end,known,packet):
    need=[q for q in qs if deterministic(ref,*q) is None]
    if not need:
        require(packet is None,"unneeded group opening");return {}
    require(ref is not None and type(packet)is list,"could not establish complete group positions")
    if len(packet)==2 and packet[0]==b"NPcut001":
        return partial_group(ref,need,k,base,end,known,evidence=packet[1])[0]
    # Full chronological control authenticated under the original NP tree, with only
    # unknown raw leaf hashes transmitted. A genuine intervening point cannot disappear.
    mode,count,ptape,words=packet
    ps=unpositions(mode,ptape,ref.first,ref.last+1,count)
    require(count==ref.count and ps[0]==ref.first and ps[-1]==ref.last,"different original record group")
    missing=[p for p in ps if p not in known.raw]
    require(type(words)is bytes and len(words)==32*len(missing),"incomplete raw leaf witnesses")
    hs=dict(known.raw)
    hs.update((p,words[i*32:i*32+32]) for i,p in enumerate(missing))
    require(Known(hs,{}).reference(ps)==ref,"wrong true NP group")
    answer={}
    for q in need:
        lo,hi,last=q
        hit=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
        answer[q]=hit[-1:] if last else hit
    return answer


def receive(cfg,queries,wire,*,allow_midstates):
    from carry_splice_reader import unpack as simple
    packet=simple(wire) if wire[:1] in (b"N",b"Z") else unpack(wire)
    tag,cert,link,claims,bodies,extra,fields,raw_sides=packet
    require(tag==b"CGSha001" and len(queries)==len(claims),"unrelated source packet")
    rule,host,note,library=cfg
    trust=Trust(*rule)
    cuts.sha.LIB=Path(library)
    with TemporaryDirectory() as tmp:
        receipt=Path(tmp)/"source"
        receipt.write_bytes(cert)
        anchor=authenticate(trust,receipt,host)
    dates=[];base=0
    for delta,g,content,extra_refs in fields:
        require(type(delta)is int and 0<delta<=1<<20 and type(g)is int and 0<=g<1<<32,"wrong original frame header")
        base+=delta;dates.append(base)
    require(len(dates)==anchor.epochs and dates[-1]==anchor.size,"different original CARRY endpoint")
    requested=[];hint=defaultdict(list)
    for q,(mode,n,data) in zip(queries,claims,strict=True):
        e,size,pin,k,lo,hi,last=q
        require(type(e)is int and 1<=e<=len(dates) and dates[e-1]==size and type(pin)is bytes and len(pin)==32
                and key_bytes(k) and type(last)is bool and type(lo)is int and type(hi)is int and 0<=lo<=hi<=size,
                "different original request")
        ps=unpositions(mode,data,lo,hi,n)
        require((not last or len(ps)<=1) and all(lo<=p<hi for p in ps),"bad claimed range")
        requested.append(ps);hint[route(k)].append(ps)
    used=sorted({p for xs in requested for p in xs})
    require(len(used)==len(bodies) and all(type(v)is bytes for v in bodies),"unmatched original payloads")
    rows=dict(zip(used,bodies,strict=True))
    raw,tiles,pins,_=raw_tiles(dates,used,bodies,witness=raw_sides)
    require(all(q[2]==pins[q[0]-1] for q in queries),"unregistered historical raw pin")
    external,_=read_digest(trust.origin,anchor.size,pins[-1],link,note)
    known=Known(raw,hint);dictionary=names_table(queries,extra)
    answers=[[] for _ in queries];digests=[None]*len(fields);stats=[]
    for i in reversed(range(len(fields))):
        base=dates[i-1] if i else 0;end=dates[i]
        _,g,part,supp=fields[i]
        jobs=defaultdict(list)
        for ix,(_,_,_,k,a,b,last) in enumerate(queries):
            lo,hi=max(a,base),min(b,end)
            if lo<hi and not (last and answers[ix]):jobs[k].append((ix,(lo,hi,last)))
        if not jobs or not g:
            require(type(part)is bytes and len(part)==(32 if g else 0) and not supp,
                    "wrong complete opaque grouping")
            digests[i]=part if g else sha256(cuts.TAG+bytes(4)).digest()
            stats.append([i+1,0,0,0]);continue
        keys=sorted(jobs)
        h,matched,words=decode_part(part,keys,base,end,g,known,dictionary,allow_midstates)
        digests[i]=h
        if words<g and any(ref is None for ref in matched.values()):
            require((trust.raw_image.hex(),trust.policy.hex()) in LEXICAL_PROFILES,
                    "the installed source does not license literal ordering")
        require(len(supp)==len(keys),"missing native subqueries")
        for k,evidence in zip(keys,supp,strict=True):
            sub=supplemental(matched[k],[q for _,q in jobs[k]],k,base,end,known,evidence)
            for ix,q in jobs[k]:
                determined=deterministic(matched[k],*q)
                found=sub[q] if determined is None else determined
                answers[ix]=found+answers[ix]
        stats.append([i+1,g,words,part[0]])
    chain=EMPTY_CHAIN;base=0
    for i,((delta,g,part,_),timed) in enumerate(zip(fields,tiles,strict=True)):
        forest=sha256(b"CPRAWS01"+pack(">I",len(timed))+b"".join(timed)).digest()
        statement=b"CPSRC001"+trust.policy+pack(">QQI",base,delta,g)+forest+digests[i]
        chain=append(chain,statement);base+=delta
    require(chain==anchor.target and answers==requested,"different true cumulative chain or incomplete results")
    return [external,[[[p,rows[p]] for p in v] for v in answers],list(reversed(stats))]


if __name__=="__main__":
    import sys
    config,q,approved=decode(Path(sys.argv[1]).read_bytes())
    result=receive(config,q,sys.stdin.buffer.read(),allow_midstates=approved)
    sys.stdout.buffer.write(encode(result))
