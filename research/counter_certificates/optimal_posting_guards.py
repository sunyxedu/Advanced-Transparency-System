"""Choose minimum-byte native depth openings for a specified right-spine height predicate."""

from collections import deque
from itertools import chain

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from length_hidden_append import constraints,suffix_root
from monotone_graph import Reader
import ordinal_posting_guards as ordinal
from packed_digit_runs import require
from vindex_cardinality import spine
from vindex_history import fold,leaf


OPAQUE=('min',0)


def entails(guards,needs):
    """Propagate all upper bounds from the left, all lower bounds from the right."""
    m=len(guards)
    upper=None
    for i,((kind,d),(wanted,h)) in enumerate(zip(guards,needs,strict=True)):
        if kind=='equal':
            upper=d+i if upper is None else min(upper,d+i)
        if wanted=='equal' and (upper is None or upper>h+i):
            return False
    lower=m-1
    for i in reversed(range(m)):
        lower=max(lower,guards[i][1]+i)
        if lower<needs[i][1]+i:
            return False
    return True


def plan(heights,ends,needs):
    """Linear word work for fixed 32-byte digests and at most ten-byte ordinals."""
    m=len(heights)
    require(len(ends)==len(needs)==m,'incomplete old peak metadata')
    level=[h+i for i,h in enumerate(heights)]
    fixed=[OPAQUE]*m
    previous=None
    for i,(kind,d) in enumerate(needs):
        h=heights[i]
        require(0<=d<=h and (kind!='equal' or d==h),'false old-height predicate')
        if (kind=='equal' and previous!=level[i]) or h==0:
            fixed[i]='equal',h
            previous=level[i]
    demands=[]
    lower=m-1
    for i in reversed(range(m)):
        if fixed[i][0]=='equal':
            lower=max(lower,level[i])
        wanted=needs[i][1]+i
        if wanted>lower:
            demands.append((i,wanted))
            lower=wanted
    demands.reverse()
    if not demands:
        return fixed
    offers=[]
    site=-1
    last=-1
    for left,(_,q) in enumerate(demands):
        while site+1<m and level[site+1]>=q:
            site+=1
        while last+1<len(demands) and demands[last+1][0]<=site:
            last+=1
        depth=q-site
        assert site>=demands[left][0] and depth>0 and fixed[site]==OPAQUE
        if level[site]==q:
            guard='equal',depth
            extra=32*(depth-1)+len(varint(ends[site]))
        else:
            guard='min',depth
            extra=32*depth
        offers.append((last,extra,site,guard))
    # Offered intervals [i,last_i] have two ordered endpoints. Each is inserted and removed once.
    d=len(demands)
    cost=[0]*(d+1)
    choice=[0]*d
    live=deque()
    i=d-1
    for x in reversed(range(d)):
        while i>=0 and offers[i][0]==x:
            total=offers[i][1]+cost[x+1]
            while live and live[-1][0]>=total:
                live.pop()
            live.append((total,i))
            i-=1
        while live and live[0][1]>x:
            live.popleft()
        cost[x],choice[x]=live[0]
    x=0
    while x<d:
        last,_,site,guard=offers[choice[x]]
        fixed[site]=guard
        x=last+1
    assert entails(fixed,needs)
    return fixed


def layout(heights,k):
    H=k.bit_length()
    r=sum(1<<h for h in heights if h<H)
    carry=None
    if r+k+1>1<<H:
        carry=0
        for h in reversed([v for v in heights if v>=H]):
            if h!=H+carry:
                break
            carry+=1
    return r,carry,constraints(len(heights),r,H,carry)


def make(cut,positions,k,counted=False,*,ordinal_start=None,universal=False):
    n=cut.n
    require(0<=n<=len(positions) and 0<k<1<<64,'invalid native append sizes')
    if not n:
        return b''
    heights=spine(n)
    if counted:
        tag=b'GCT1' if ordinal_start is None else b'NCT1'
        packet=bytearray(tag+varint(n)+varint(positions[n-1]))
        needs=[('equal',h) for h in heights]
        s=bound=0
    else:
        r,carry,(high,_,needs)=layout(heights,k)
        s=high-(carry or 0)
        bound=k.bit_length()+(carry+1 if carry is not None else 0)
        tag=b'GSH1' if ordinal_start is None else b'NSH1'
        packet=bytearray(tag+varint(positions[n-1])+bytes([len(heights)])+varint(r))
        if carry is not None:
            packet.append(carry)
    ranks=[]
    end=0
    for h in heights:
        end+=1<<h
        ranks.append(end)
    endpoints=[positions[p-1] for p in ranks]
    guards=(plan(heights,endpoints,needs) if ordinal_start is None else
            ordinal.plan(heights,endpoints,s,bound,ordinal_start))
    if universal:
        require(ordinal_start is not None,'a reusable opening requires its original raw range')
        packet=bytearray(b'UPA1'+varint(positions[n-1])+bytes([len(heights)]))
    for h,end,(kind,d) in zip(heights,ranks,guards,strict=True):
        equal=kind=='equal'
        packet.append(2*d+1 if equal else 2*d)
        if equal:
            packet.extend(varint(positions[end-1]))
        else:
            packet.extend(cut.subroot(end-(1<<(h-d)),1<<(h-d)))
        for j in range(h-d,h):
            packet.extend(cut.subroot(end-(1<<(j+1)),1<<j))
    return bytes(packet)


def pair(start,old_end,new,packet):
    """Caller must authenticate the returned old digest and validate its nonempty new position list."""
    src=Reader(packet)
    form=src.take(4)
    counted=form in (b'GCT1',b'NCT1')
    numeric=form in (b'NCT1',b'NSH1')
    require(counted or form in (b'GSH1',b'NSH1'),'unknown native depth-guard protocol')
    n=natural(src) if counted else None
    last=natural(src)
    require(start<=last<old_end,'incorrect prior record window')
    H=len(new).bit_length()
    if counted:
        require(0<n<=last-start+1,'impossible old count')
        heights=spine(n)
        m=len(heights)
        high=0
        carry=None
        needs=[('equal',h) for h in heights]
    else:
        m=src.number(1)
        require(m<=(last-start).bit_length(),'impossible old right-spine length')
        r=natural(src)
        carry=src.number(1) if r+len(new)+1>1<<H else None
        high,heights,needs=constraints(m,r,H,carry)
    peaks,guards,endpoints=read_peaks(src,m,start,last)
    sufficient=ordinal.entails(guards,needs,start,last,endpoints) if numeric else entails(guards,needs)
    require(sufficient,'insufficient old peak heights')
    old=fold([*peaks,leaf(last)])
    return old,suffix_root(peaks[:high],peaks[high:],chain((last,),new),heights,H,carry)


def read_peaks(src,m,start,last):
    peaks=[]
    guards=[]
    endpoints=[]
    prior=start-1
    for _ in range(m):
        code=src.number(1)
        d=code>>1
        require(d<64,'oversized old depth')
        equal=code&1
        guards.append(('equal' if equal else 'min',d))
        if equal:
            at=natural(src)
            require(prior<at<last,'old endpoint order differs')
            prior=at
            node=leaf(at)
        else:
            at=None
            node=src.take(32)
        endpoints.append(at)
        for _ in range(d):
            node=TreeHash.join(src.take(32),node)
        peaks.append(node)
    src.done()
    return peaks,guards,endpoints
