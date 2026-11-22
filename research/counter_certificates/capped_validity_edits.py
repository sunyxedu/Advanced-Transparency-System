"""Root-only joint updates of original Age and capped (3,1) chronology with an explicitly moving seam."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from struct import pack

from age_biased_catalogue import geometry
from capped_age_catalogue import absolute_split,boundary,capped_geometry
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from omega_age_catalogue import omega_geometry
from packed_digit_runs import require
from vindex_history import digest,uint
from weighted_group_dictionary import branch


TAG=b'AVcapE01'
EMPTY=(0,TreeHash.empty)


@dataclass(frozen=True)
class Roots:
    count:int
    original:bytes
    capped:bytes

    def check(self):
        require(uint(self.count) and digest(self.original) and digest(self.capped)
                and (self.count or self.original==self.capped==TreeHash.empty),'incorrect earlier dual authority')


def _run(before,n,edits,fresh,moved,opaque):
    old=before.count;s=boundary(old);t=boundary(n);ids=sorted(edits);counts=Counter()
    require(0<=s<=t<=s+len(fresh) and t<=n,'invalid public chronology seam')
    def combine(a,b,role):
        if not a[0]:return b
        if not b[0]:return a
        counts[role+'_joins']+=1
        return a[0]+b[0],branch(a[0],a[1],b[0],b[1])
    def range_roots(start,stop,left,right,split,role):
        # Traverse the shared absolute-coordinate trie. Each output drops branches outside its own interval.
        def visit(i,j,lo,hi):
            was=i<left[1] and left[0]<j;now=i<right[1] and right[0]<j
            if not(was or now):return EMPTY,EMPTY
            if lo==hi and left[0]<=i and j<=left[1] and right[0]<=i and j<=right[1]:
                if (i,j)==(0,old):
                    h=before.original if role=='age' else before.capped;counts[role+'_root_references']+=1
                else:
                    h=opaque(role,i,j);counts[role+'_frontier']+=1
                return (j-i,h),(j-i,h)
            if j==i+1:
                if i>=old:
                    require(not was and now,'fresh ID confuses the earlier tree');return EMPTY,(1,fresh[i-old])
                if i in edits:a,b=edits[i]
                else:
                    require(i in moved,'non-exposed old ID outside its certified region');a=b=moved[i]
                return ((1,a) if was else EMPTY),((1,b) if now else EMPTY)
            pivot=split(i,j);require(i<pivot<j,'unrecognized chronological cell');p=bisect_left(ids,pivot,lo,hi)
            a,c=visit(i,pivot,lo,p);b,d=visit(pivot,j,p,hi)
            earlier=combine(a,b,role);later=earlier if a==c and b==d else combine(c,d,role)
            return earlier,later
        if start==stop:return EMPTY,EMPTY
        return visit(start,stop,bisect_left(ids,start),bisect_left(ids,stop))
    native_old,native_new=range_roots(0,n,(0,old),(0,n),geometry(n).split,'age') if n else (EMPTY,EMPTY)
    require(native_old==(old,before.original),'old original Age commitment does not match')
    po,pn=range_roots(0,t,(0,s),(0,t),omega_geometry(t).split,'prefix') if t else (EMPTY,EMPTY)
    so,sn=range_roots(s,n,(s,old),(t,n),absolute_split,'suffix')
    oc=combine(po,so,'cap');nc=oc if po==pn and so==sn else combine(pn,sn,'cap')
    require(oc==(old,before.capped) and native_new[0]==nc[0]==n,'different prior capped chronology or length')
    counts.update(old=old,new=n,old_middle=s,new_middle=t,rewrites=len(edits),append=len(fresh),moved_old=min(t,old)-s,
                  moved_old_already_rewritten=min(t,old)-s-len(moved),moved_old_separately=len(moved))
    counts['all_disclosed_old_hashes']=len(edits)+len(moved)+sum(counts[x+'_frontier'] for x in ('age','prefix','suffix'))
    counts['all_disclosed_new_hashes']=len(edits)+len(fresh)
    return Roots(n,native_new[1],nc[1]),dict(counts)


def make_sparse(before,edits,fresh,old_age_at,old_cap_at,*,old_leaf=None):
    """Producer callbacks return existing immutable old subtree digests. `edits` maps birth ID to (old,new)."""
    before.check();fresh=tuple(fresh);n=before.count+len(fresh)
    require(uint(n) and len(edits)<1<<32 and all(uint(i) and i<before.count and digest(a) and digest(b) and a!=b for i,(a,b) in edits.items())
            and all(map(digest,fresh)),'invalid proposed chronological changes')
    if not edits and not fresh:return b'',before,dict(old=n,new=n,all_disclosed_old_hashes=0,all_disclosed_new_hashes=0,wire_bytes=0)
    start,stop=boundary(before.count),boundary(n)
    getter=old_leaf if old_leaf is not None else lambda i:old_cap_at(i,i+1)
    moved={i:getter(i) for i in range(start,min(stop,before.count)) if i not in edits}
    require(all(map(digest,moved.values())),'missing transferred original birth')
    out=bytearray(TAG+pack('>QQI',before.count,n,len(edits)))
    for i in sorted(edits):a,b=edits[i];out.extend(pack('>Q',i)+a+b)
    out.extend(b''.join(fresh));out.extend(b''.join(moved.values()))
    def pull(role,i,j):
        v=(old_age_at if role=='age' else old_cap_at)(i,j);require(digest(v),'missing earlier native subtree')
        out.extend(v);return v
    after,work=_run(before,n,edits,fresh,moved,pull);work['wire_bytes']=len(out)
    require(len(out)==28+8*len(edits)+32*(work['all_disclosed_old_hashes']+work['all_disclosed_new_hashes']),'unpriced old or new birth hash')
    return bytes(out),after,work


def verify(before,new_count,authenticated_new_age,packet,*,stats=False):
    """Needs a certified (old original,old capped) pair and an independently trusted *new* original Age root."""
    before.check();require(uint(new_count) and new_count>=before.count and digest(authenticated_new_age) and type(packet) is bytes,'invalid new issuer scope')
    if not packet:
        require(before.count==new_count and before.original==authenticated_new_age,'empty edit changes its authenticated source')
        return (before,dict(old=new_count,new=new_count,all_disclosed_old_hashes=0,all_disclosed_new_hashes=0,wire_bytes=0)) if stats else before
    r=Reader(packet);require(r.take(8)==TAG and r.number(8)==before.count and r.number(8)==new_count,'different chronology endpoints')
    k=r.number(4);require(k<=before.count and 72*k<=len(r.data)-r.at,'impossible old rewrite count');edits={};last=-1
    for _ in range(k):
        i=r.number(8);a,b=r.take(32),r.take(32);require(last<i<before.count and a!=b,'repeated, unchanged or invalid rewrite');last=i;edits[i]=(a,b)
    count=new_count-before.count;require((k or count) and 32*count<=len(r.data)-r.at,'missing fresh values or redundant transition')
    fresh=[r.take(32) for _ in range(count)]
    moved={i:r.take(32) for i in range(boundary(before.count),min(boundary(new_count),before.count)) if i not in edits}
    after,w=_run(before,new_count,edits,fresh,moved,lambda role,i,j:r.take(32));r.done()
    require(after.original==authenticated_new_age,'different independently certified new original Age state');w['wire_bytes']=len(packet)
    return (after,w) if stats else after


def dense(leaves,geometry_):
    leaves=tuple(leaves);n=len(leaves);nodes={}
    if not n:return nodes,TreeHash.empty
    shape=geometry_(n)
    def build(a,b):
        if b==a+1:h=leaves[a]
        else:
            pivot=shape.split(a,b);h=branch(pivot-a,build(a,pivot),b-pivot,build(pivot,b))
        nodes[a,b]=h;return h
    return nodes,build(0,n)


def make(old,new):
    """Full minting reference for tests; the accepting `verify` interface receives only roots and the packet."""
    old,new=tuple(old),tuple(new);require(len(old)<=len(new),'birth IDs cannot be removed')
    a,ar=dense(old,geometry);b,br=dense(old,capped_geometry);previous=Roots(len(old),ar,br)
    edits={i:(x,y) for i,(x,y) in enumerate(zip(old,new)) if x!=y}
    wire,after,stats=make_sparse(previous,edits,new[len(old):],lambda i,j:a[i,j],lambda i,j:b[i,j],old_leaf=lambda i:old[i])
    return previous,wire,after,stats


def bootstrap(count,authenticated_original,ordered_leaves):
    """One-time transparent recoding when the receiver has an authentic original Age root but no certified capped root."""
    require(uint(count) and digest(authenticated_original) and type(ordered_leaves) is bytes and len(ordered_leaves)==32*count,'wrong initial native birth vector')
    leaves=[ordered_leaves[i:i+32] for i in range(0,len(ordered_leaves),32)]
    _,original=dense(leaves,geometry);require(original==authenticated_original,'different original Age root during bootstrap')
    return Roots(count,original,dense(leaves,capped_geometry)[1])
