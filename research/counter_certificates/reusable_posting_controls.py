"""One-time old-root opening controls for a series of future native VIndex value roots."""

from dataclasses import dataclass

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from length_hidden_append import check_suffix
from monotone_graph import Reader
from optimal_posting_guards import entails,read_peaks
from ordinal_posting_guards import entails as ordinal_entails
from ordered_positions import decode as ef_decode
from packed_digit_runs import require
from vindex_cardinality import measured,spine
from vindex_history import fold,leaf


def insert(stack,position):
    d=0;node=leaf(position)
    while stack and stack[-1][0]==d:
        node=TreeHash.join(stack.pop()[1],node);d+=1
    stack.append((d,node))


def heights(n):return tuple(i for i in reversed(range(n.bit_length())) if n>>i&1)


def full_runs(positions,n):
    """Independent literal control for chronological runs in the public ordinal domain [0,e)."""
    proof=bytearray(b'RUN1');i=0;prev=-1
    while i<n:
        first=i;i+=1
        while i<n and positions[i]==positions[i-1]+1:i+=1
        proof.extend(varint(positions[first]-prev-1));proof.extend(varint(i-first-1));prev=positions[i-1]
    return bytes(proof)


@dataclass(frozen=True)
class Seed:
    n:int
    stack:tuple
    root:bytes
    digest_words:int
    typed_positions:int

    def roots(self,old_end,new_end,suffix,cuts):
        records=check_suffix(self.root,0,old_end,new_end,suffix,b'')
        require(all(0<=k<=len(records) for k in cuts) and all(a<=b for a,b in zip(cuts,cuts[1:])),
                'invalid cumulative suffix sizes')
        stack=list(self.stack);i=0;answer=self.root;out=[]
        for k in cuts:
            if i<k:
                for p in records[i:k]:insert(stack,p)
                answer=fold([h for _,h in stack]);i=k
            out.append(answer)
        return out


def known_frontier(old_root,n,packet):
    hs=heights(n);require(n>0,'known-count control needs an occupied old key')
    if len(hs)==1:
        require(not packet,'unneeded old perfect frontier');roots=[old_root]
    else:
        require(len(packet)==32*len(hs),'incorrect known-count compact frontier')
        roots=[packet[i:i+32] for i in range(0,len(packet),32)]
        require(fold(roots)==old_root,'old compact roots not bound to the supplied digest')
    return Seed(n,tuple(zip(hs,roots)),old_root,len(packet)//32,0)


def typed_control(root,old_end,packet):
    src=Reader(packet);form=src.take(4);stack=[];digests=typed=0
    if form in (b'CNT1',b'GCT1',b'NCT1'):
        n=natural(src);last=natural(src);require(0<n<=last+1 and last<old_end,'invalid stored old count')
        hs=spine(n);chosen=measured(hs);typed=1
        if form==b'CNT1':
            peaks=[];previous=-1
            for h in hs:
                if h not in chosen:peaks.append(src.take(32));digests+=1;continue
                p=natural(src);require(previous<p<last,'wrong old count endpoint order');previous=p;node=leaf(p);typed+=1
                for _ in range(h):node=TreeHash.join(src.take(32),node);digests+=1
                peaks.append(node)
        else:
            peaks,guards,ends=read_peaks(src,len(hs),0,last);needs=[('equal',h) for h in hs]
            require(ordinal_entails(guards,needs,0,last,ends) if form==b'NCT1' else entails(guards,needs),'unproven full old count')
            typed+=sum(kind=='equal' for kind,d in guards);digests=sum(d+(kind!='equal') for kind,d in guards)
        src.done();require(fold([*peaks,leaf(last)])==root,'old count witness root mismatch')
        stack=list(zip(hs,peaks,strict=True));insert(stack,last)
    else:
        old=[];prev=-1
        if form==b'EFA1':
            n=natural(src);require(0<n<=old_end,'full EF prefix outside original range');old=ef_decode(0,old_end,n,src.take(len(packet)-src.at))
        else:
            require(form in (b'GAP1',b'RUN1'),'unknown complete reconstruction control')
            while src.at<len(packet):
                first=prev+natural(src)+1;length=natural(src)+1 if form==b'RUN1' else 1
                require(first+length<=old_end,'literal postings outside the true source');old.extend(range(first,first+length));prev=first+length-1
        src.done();n=typed=len(old);require(n and 0<=old[0] and old[-1]<old_end and all(a<b for a,b in zip(old,old[1:])), 'incorrect full old records')
        for p in old:insert(stack,p)
    require(tuple(h for h,_ in stack)==heights(n) and fold([h for _,h in stack])==root,'incorrect one-time reusable old frontier')
    return Seed(n,tuple(stack),root,digests,typed)


def universal_words(packet):
    """Old opaque digests and explicit old ordinal leaf preimages, as separately charged operands."""
    src=Reader(packet);require(src.take(4)==b'UPA1','unrecognized universal wire')
    natural(src);m=src.number(1);digests=0;typed=1
    for _ in range(m):
        c=src.number(1);d=c>>1
        if c&1:natural(src);typed+=1
        else:src.take(32);digests+=1
        src.take(32*d);digests+=d
    src.done();return digests,typed


def fixed_horizon_shape(old_root,old_end,k,packet):
    """Reuse a previous maximum-k proof at every prefix. Its synthetic heights never assert an old count."""
    from length_hidden_append import constraints
    from universal_posting_append import Opening
    src=Reader(packet);form=src.take(4);require(form in (b'LHA2',b'GSH1',b'NSH1') and k>0,'invalid maximum-k proof')
    last=natural(src);m=src.number(1);r=natural(src);H=k.bit_length()
    require(last<old_end and m<=last.bit_length(),'unavailable old right spine')
    carry=src.number(1) if r+k+1>1<<H else None
    _,_,needs=constraints(m,r,H,carry)
    if form==b'LHA2':
        peaks=[];prior=-1
        for kind,d in needs:
            if kind=='min' and d==0:peaks.append(src.take(32));continue
            actual_leaf=True
            if kind=='min':
                flag=src.number(1);require(flag<=1,'invalid constrained depth');actual_leaf=bool(flag)
            if actual_leaf:
                p=natural(src);require(prior<p<last,'incorrect authenticated endpoint');prior=p;node=leaf(p)
            else:node=src.take(32)
            for _ in range(d):node=TreeHash.join(src.take(32),node)
            peaks.append(node)
    else:
        peaks,guards,endpoints=read_peaks(src,m,0,last)
        require(ordinal_entails(guards,needs,0,last,endpoints) if form==b'NSH1' else entails(guards,needs),
                'fixed-horizon shape obligations were not established')
    src.done();require(fold([*peaks,leaf(last)])==old_root,'maximum-k proof anchored at another old state')
    virtual=[0]*m;previous=-1
    for i in reversed(range(m)):
        kind,depth=needs[i];previous=max(previous+1,depth);virtual[i]=previous
        require(kind!='equal' or previous==depth,'inconsistent maximum-k shape')
    # The predicate entails one symbolic tree for old plus k fresh values.
    # Pruning any right suffix of new leaves yields the canonical earlier tree.
    return Opening(0,old_end,old_root,last,tuple(virtual),tuple(peaks),k)
