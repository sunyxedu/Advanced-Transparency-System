"""One union of immutable Pascal cells and one genuine native consistency cut for multiple old repair subscribers."""

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from public_repair_service import field_bytes,field_words
from rank_page_cover import split_size
from shared_window_inputs import common_cells
import shared_window_genesis_head as signed


def union_intervals(requests):
    intervals=[]
    for item in requests:
        require(type(item) in (list,tuple) and len(item)==2,'bad public repair interval')
        n,r=item
        require(type(n) is int and type(r) is int and n>=0 and r>=0,'invalid public repair interval')
        if n and r:intervals.append((n-min(n,r),n))
    merged=[]
    for a,n in sorted(intervals):
        if merged and a<=merged[-1][1]:merged[-1]=(merged[-1][0],max(n,merged[-1][1]))
        else:merged.append((a,n))
    return merged


def check_plan(plan):
    require(type(plan) is list and plan and all(type(row) in (tuple,list) and len(row)==5 and
            all(type(x) is int and x>=0 for x in row) and row[2]<=5 and row[4]<=row[1]
            for row in plan),'invalid public repair profiles')


def requirements(plan,channel):
    return [(n,r) for n,_,lanes,r,_ in plan if channel<lanes] if channel<5 else [(total,m) for _,total,_,_,m in plan]


def encode_bundle(source,plan):
    # plan uses (original size, true flattened extent, number of tag planes, tag width, payload width).
    check_plan(plan)
    for n,z,lanes,r,m in plan:
        require(0<=n<len(source.offsets) and source.offsets[n]==z and 0<=lanes<=5 and 0<=m<=z,'wrong source extents')
    streams=[]
    for k,archive in enumerate([*source.headers,source.payload]):
        blocks=union_intervals(requirements(plan,k))
        streams.append(b''.join(field_bytes(archive.values[a:b]) for a,b in blocks))
    return [b'HQunion1',plan,streams]


def extract(bundle,idx):
    require(type(bundle) is list and len(bundle)==3,'invalid shared packet')
    tag,plan,streams=bundle
    check_plan(plan)
    require(tag==b'HQunion1' and type(streams) is list and len(streams)==6 and
            all(type(v) is bytes for v in streams) and type(idx) is int and 0<=idx<len(plan),'bad shared original repair')
    n,z,lanes,r,m=plan[idx]
    out=[]
    for k,stream in enumerate(streams):
        blocks=union_intervals(requirements(plan,k));offset=0;values=[]
        stop,depth=(n,r) if k<lanes else (z,m) if k==5 else (0,0)
        start=stop-min(depth,stop)
        for a,b in blocks:
            if depth and a<=start<=stop<=b:
                lo=(offset+start-a)*8
                values=field_words(stream[lo:lo+8*(stop-start)])
                values.reverse()
            offset+=b-a
        require(type(stream) is bytes and len(stream)==offset*8 and len(values)==stop-start,'incomplete historical parity pool')
        out.append(values)
    return n,z,dict(code='qpascal',tags=out[:lanes],payload=out[-1],raw=[])


class JointOrigin:
    def __init__(self,origin,dates,header,pool,go):
        require(type(dates) is list and dates and all(type(n) is int and n>0 for n in dates)
                and dates==sorted(set(dates)) and type(pool) is bytes and len(pool)%32==0,'invalid native checkpoints')
        high,external=signed.public_roots(origin,header,go)
        require(dates[-1]<=high,'old size exceeds the original signed source')
        self.header=header;self.external=external;self.n=high;self.nodes={}
        constraints=sorted(set(dates)|set(external));at=0
        for a,w in common_cells(constraints):
            if a==0 and w in external:h=external[w]
            else:
                h=pool[at:at+32];at+=32;require(len(h)==32,'missing public native subtree')
            self.nodes[a,w]=h
        require(at==len(pool) and all(self.node(0,j)==h for j,h in external.items()),'unverified external original native root')
        self.dates=set(dates)

    def node(self,a,w):
        if w==0:return TreeHash.empty
        if (a,w) not in self.nodes:
            require(w>1,'missing original proof input')
            k=split_size(w);self.nodes[a,w]=TreeHash.join(self.node(a,k),self.node(a+k,w-k))
        return self.nodes[a,w]

    def at(self,n):
        require(n in self.dates,'unstated historical checkpoint')
        pieces=[self.node(a,w) for a,w in common_cells(sorted({n,*self.external})) if a+w>n and (a!=0 or w not in self.external)]
        return [self.header,b''.join(pieces)]


def origin_pool(s,dates):
    end=max(dates);head,opaque=signed.prove(s.trust.origin,s.signature,s.tree,end,s.notes)
    _,pins=signed.public_roots(s.trust.origin,head,s.notes);foreign={};at=0
    for a,w in common_cells(sorted({end,*pins})):
        if a+w>end and (a!=0 or w not in pins):foreign[a,w]=opaque[at:at+32];at+=32
    require(at==len(opaque),'wrong native upper attachment')
    source=s.tree.at(end);data=[]
    for a,w in common_cells(sorted(set(dates)|set(pins))):
        if a==0 and w in pins:continue
        data.append(source.subroot(a,w) if a+w<=end else foreign[a,w])
    packet=[head,b''.join(data)];checked=JointOrigin(s.trust.origin,dates,*packet,s.notes)
    for n in dates:
        require(checked.at(n)==signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes),'shared cut changed the original proof')
    return packet
