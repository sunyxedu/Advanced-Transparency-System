"""History windows from authenticated extrema in a composite-key projection of the official NMT hash suite."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from hashlib import sha256
from struct import pack

from check_deployed_nmt import box,run_tool
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
import rank_envelope_batch as ranks
import shared_issuance_cover as issued
from shared_window_service import release
import snapshot_window_service as windows


def cutkey(k,p):return k+pack('>Q',p)


def tree(rows):
    def visit(a,n):
        if n==1:
            raw=rows[a];k=raw[:40]
            return (k+k+sha256(b'\x00'+raw).digest(),raw,None)
        w=split_size(n);left,right=visit(a,w),visit(a+w,n-w)
        x,y=left[0],right[0]
        require(x[40:80]<y[:40],'duplicate or disordered original composite key')
        return (x[:40]+y[40:80]+sha256(b'\x01'+x+y).digest(),left,right)
    return visit(0,len(rows)) if rows else (bytes(80)+sha256(b'').digest(),None,None)


def targets(qs,positions):
    intervals=[];answers=[]
    for k,lo,hi,last in qs:
        key=k.to_bytes(32,'big');group=positions.get(key,());a=bisect_left(group,lo);b=bisect_left(group,hi)
        selected=group[max(a,b-1) if last else a:b];answers.append(selected)
        if lo<hi:intervals.append((cutkey(key,selected[-1] if last and selected else lo),cutkey(key,hi)))
    merged=[]
    for l,r in sorted(set(intervals)):
        if merged and l<=merged[-1][1]:merged[-1]=(merged[-1][0],max(merged[-1][1],r))
        else:merged.append((l,r))
    starts=[a for a,_ in merged]
    def needed(digest):
        j=bisect_right(starts,digest[40:80])-1
        return j>=0 and merged[j][1]>digest[:40]
    return needed,answers


def prepare(s,m,kind,qs,tr,positions):
    last=m.cuts[-1];ids=sorted({last.epoch}|{q[0] for q in qs})
    q,pins=windows.parameters(kind,s.sources[kind],{i:s.views[kind][i] for i in ids},qs,last.size,last.raw)
    paths=bytearray();ranks._raw_packet(s.tree.at(last.size),ranks._params(last.size,pins),(),pins,paths)
    need,answers=targets(q,positions);raw=[];routes=set();visible=set()
    def visit(node):
        val,a,b=node
        if not need(val):
            raw.append((0,val));routes.add(val[:32]);routes.add(val[40:72])
        elif b is None:
            k,p=a[:32],int.from_bytes(a[32:40],'big');raw.append((1,k,p));routes.add(k);visible.add(p)
        else:raw.append((2,));visit(a);visit(b)
    if last.count and need(tr[0]):visit(tr)
    wanted={p for hit in answers for p in hit};require(visible==wanted,'unnecessary or missed original data')
    public=sorted({k.to_bytes(32,'big') for k,*_ in q});extra=sorted(routes-set(public));lookup={k:i for i,k in enumerate(public+extra)}
    op=[]
    for token in raw:
        if token[0]==2:op.append(-1)
        elif token[0]==1:op.append([3,lookup[token[1]],token[2]])
        else:
            d=token[1];a,p,b,h=d[:32],int.from_bytes(d[32:40],'big'),d[40:72],int.from_bytes(d[72:80],'big')
            if a==b and p==h:op.append([0,lookup[a],p,d[80:]])
            elif a==b:op.append([1,lookup[a],p,h-p,d[80:]])
            else:op.append([2,lookup[a],p,lookup[b],h,d[80:]])
    return [b'NMranges',s.catalogues[kind].prove(ids),bytes(paths),extra,op,[s.raw[p] for p in sorted(wanted)]]


def read(tool,auth,root,qs,proof):
    require(type(proof) is list and len(proof)==6 and proof[0]==b'NMranges' and type(root) is bytes and len(root)==112,'incorrect interval proof')
    _,historical,links,extra,ops,raw=proof;last=auth.anchor.last
    views,clocks=issued.verify_with_clocks(auth.native,sorted({last.epoch}|{q[0] for q in qs}),historical)
    n,h,_=release(auth.kind,views[last.epoch]);require((n,h,clocks[last.epoch])==(last.size,last.raw,last.chain),'changed native cutoff')
    q,pins=windows.parameters(auth.kind,auth.native,views,qs,n,h);r=Reader(links);ranks._read_raw(n,ranks._params(n,pins),(),pins,{},r);r.done()
    public=sorted({k.to_bytes(32,'big') for k,*_ in q})
    require(type(extra) is list and extra==sorted(set(extra)) and not set(extra)&set(public) and all(type(v) is bytes and len(v)==32 for v in extra),'invalid namespace dictionary')
    dictionary=public+extra;tokens=[];hidden=[];opened=[];positions=defaultdict(list)
    def key(i,p):
        require(type(i) is int and 0<=i<len(dictionary) and type(p) is int and 0<=p<n,'unbound original namespace field')
        return cutkey(dictionary[i],p)
    for op in ops:
        if op==-1:tokens.append(b'');continue
        require(type(op) is list and op,'wrong namespace proof opcode');tag=op[0]
        if tag==3:
            require(len(op)==3,'bad original entry');leaf=key(op[1],op[2]);require(not opened or opened[-1]<leaf,'disordered composite leaves')
            opened.append(leaf);positions[leaf[:32]].append(op[2]);tokens.append(leaf)
        else:
            require(tag in (0,1,2) and len(op)==4+tag and type(op[-1]) is bytes and len(op[-1])==32,'bad opaque namespace node')
            minimum=key(op[1],op[2]);maximum=minimum if tag==0 else key(op[1],op[2]+op[3]) if tag==1 else key(op[3],op[4])
            require(minimum<=maximum,'reversed namespace bounds');value=minimum+maximum+op[-1];hidden.append(value);tokens.append(value)
    if not tokens and last.count:tokens=[root];hidden=[root]
    need,answers=targets(q,positions);require(not any(need(v) for v in hidden) and all(need(v+v) for v in opened),
                                            'opaque native subtree may conceal a required value or an unrelated leaf was opened')
    ordered=sorted({p for group in answers for p in group})
    require(len(ordered)==len(raw) and {int.from_bytes(leaf[32:],'big') for leaf in opened}==set(ordered),'unclaimed or omitted original record')
    bodies=dict(zip(ordered,raw,strict=True));hashes={p:TreeHash.leaf(v) for p,v in bodies.items()}
    for i,v in enumerate(tokens):
        if len(v)==40:tokens[i]=v+hashes[int.from_bytes(v[32:],'big')]
    require(run_tool(tool,dict(Mode='verify-wide',Root=box(root),Count=last.count,Tokens=list(map(box,tokens)))) is True,'incorrect native hash frontier')
    return tuple(tuple((p,bodies[p]) for p in group) for group in answers)
