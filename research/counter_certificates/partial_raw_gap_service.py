"""Compose native SHA gap reachability proofs with observed raw bytes and the unmodified stateful mapping."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
from itertools import groupby
from struct import pack,unpack
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint,verified_journal
import checkpoint_manifest as manifest
import external_prefix_caps as caps
from native_reorder_tape import natural,take
from packed_digit_runs import require
from partial_wasm_guard import evaluate,sparse_evaluate
from rank_page_cover import Directory,split_size
from raw_sha_opening import IV,segment
import shared_window_genesis as genesis
import shared_window_genesis_head as signed


def statement(start,count,before,after):
    return b'RGedge01'+pack('>II',start,count)+before+after


def ranges(n,needed):
    require(len(needed)==(n+64)//64 and all(v in (0,1) for v in needed),'incorrect observed block mask')
    out=[]
    for flag,items in groupby(enumerate(needed[:(n+1)//64]),key=lambda v:v[1]):
        group=list(items)
        if not flag:out.append((group[0][0],len(group)))
    return out


def plan(runs,budget,*,minimum=1):
    """Minimize the number of hidden runs for the chosen attainable number of hidden full blocks."""
    require(type(budget) is int and budget>=0 and minimum>=1,'invalid SHA proving budget')
    choices=sorted(((-length,i,start) for i,row in enumerate(runs) for start,length in row if length>=minimum))
    chosen=[[] for _ in runs]
    for neg,i,start in choices:
        length=min(budget,-neg)
        if not length:break
        chosen[i].append((start,length));budget-=length
    return [sorted(r) for r in chosen]


def prepare(rows,schedule):
    require(len(rows)==len(schedule),'missing original gap plan')
    tree=Directory(TreeHash,True);job=BytesIO();packets=[];blocks=0
    for row,runs in zip(rows,schedule,strict=True):
        raw=b'\0'+row;state=IV;pos=0;w=BytesIO();ids=[];shown=[]
        w.write(varint(len(row))+varint(len(runs)))
        for start,count in runs:
            end=start+count
            require(type(start) is int and type(count) is int and pos<=start and count>0 and end<=len(raw)//64,
                    'overlapping or incomplete private SHA data')
            visible=raw[64*pos:64*start];hidden=raw[64*start:64*end]
            before=segment(state,pos,visible,final=False)
            after=segment(before,start,hidden,final=False)
            w.write(varint(start-pos)+varint(count)+after)
            shown.append(visible);ids.append(tree.count)
            tree.append_leaf(TreeHash.leaf(statement(start,count,before,after)))
            job.write(pack('>II',start,count)+before+hidden)
            blocks+=count;pos=end;state=after
        shown.append(raw[64*pos:])
        w.write(b''.join(shown))
        require(segment(state,pos,shown[-1],final=True)==TreeHash.leaf(row),'different original raw leaf')
        packets.append((w.getvalue(),ids))
    journal=b'RGvalid1'+pack('>I',tree.count)+tree.root()
    return packets,b'RGjob001'+pack('>I',tree.count)+job.getvalue(),journal,tree,blocks


@dataclass
class SparseRow:
    n:int
    chunks:list
    missing:list
    digest:bytes
    facts:list
    complete_value:bytes|None=None

    def dense(self):
        out=bytearray(self.n)
        for at,data in self.chunks:out[at:at+len(data)]=data
        return bytes(out)

    def mask(self):
        mask=bytearray(b'\1')*((self.n+64)//64)
        for a,c in self.missing:mask[a:a+c]=bytes(c)
        return bytes(mask)

    def patch(self,data):
        dst=bytearray(self.n)
        for at,v in self.chunks:dst[at:at+len(v)]=v
        p=0
        for a,c in self.missing:
            lo=max(0,64*a-1);hi=min(self.n,64*(a+c)-1)
            require(p+hi-lo<=len(data),'incomplete returned raw bytes')
            dst[lo:hi]=data[p:p+hi-lo];p+=hi-lo
        require(p==len(data) and p and TreeHash.leaf(dst)==self.digest,'returned bytes disagree with source')
        return bytes(dst)


def sparse_opened(packet,*,max_bytes=(4<<20)-12,terms=False):
    f=BytesIO(packet);n=natural(f);ng=natural(f);size=n+1
    require(n<=max_bytes and ng<=size//64,'oversized partial raw frame')
    runs=[];pos=0
    for _ in range(ng):
        start=pos+natural(f);count=natural(f);end=start+count
        require(count and end<=size//64,'incorrect hidden block range')
        runs.append((start,count,take(f,32)));pos=end
    require(len(packet)-f.tell()==size-64*sum(c for _,c,_ in runs),'wrong amount of actual original data')
    chunks=[];facts=[];pos=0;state=IV
    def keep(at,data):
        if at==0 and data:
            require(data[0]==0,'incorrect original leaf domain')
            if len(data)>1:chunks.append((0,data[1:]))
        elif data:chunks.append((at-1,data))
    for start,count,after in runs:
        v=take(f,64*(start-pos));keep(64*pos,v)
        before=segment(state,pos,v,final=False)
        term=statement(start,count,before,after)
        facts.append(term[8:] if terms else TreeHash.leaf(term))
        pos=start+count;state=after
    tail=f.read();keep(64*pos,tail)
    return SparseRow(n,chunks,[(a,c) for a,c,_ in runs],segment(state,pos,tail,final=True),facts)


def opened(packet,*,max_bytes=(4<<20)-12,terms=False):
    row=sparse_opened(packet,max_bytes=max_bytes,terms=terms)
    return row.dense(),row.mask(),row.digest,row.facts


def cover_hash(n,ids,known,opaque):
    ids=list(ids);require(0<=n<1<<32 and all(type(i) is int and 0<=i<n for i in ids)
                           and all(a<b for a,b in zip(ids,ids[1:])), 'bad source fact selectors')
    if n==0:return TreeHash.empty
    def visit(a,w,l,r):
        if l==r:return opaque(a,w)
        if w==1:return known(a)
        k=split_size(w);j=bisect_left(ids,a+k,l,r)
        return TreeHash.join(visit(a,k,l,j),visit(a+k,w-k,j,r))
    return visit(0,n,0,len(ids))


def proof(tree,ids):
    hidden=[];cut=tree.at(tree.count)
    def send(a,w):
        h=cut.subroot(a,w);hidden.append(h);return h
    got=cover_hash(tree.count,ids,lambda a:cut.subroot(a,1),send)
    assert got==cut.root
    return b''.join(hidden)


def accept_facts(journal,ids,facts,side):
    require(len(journal)==44 and journal[:8]==b'RGvalid1' and len(ids)==len(facts) and len(side)%32==0,'bad certified source facts')
    data=dict(zip(ids,facts,strict=True));f=BytesIO(side)
    h=cover_hash(unpack('>I',journal[8:12])[0],ids,data.__getitem__,lambda a,w:take(f,32))
    require(h==journal[12:] and not f.read(1),'source gap transcript is not certified')


def raw_context(trust,calendar,questions,signal,leaves,go):
    pins,issued,needed=genesis.public_request(calendar,questions)
    n=len(leaves)
    require(needed<=n and n==(calendar[-1] if calendar else 0),'different original issuance scope')
    tree=Directory(TreeHash,True)
    for leaf in leaves:tree.append_leaf(leaf)
    high,_,_=signed.read(trust.origin,tree.at(n),signal,go)
    for t,h in pins.items():require(tree.at(t).root==h,'unmatched application raw pin')
    return issued,high


def answer(trust,role,calendar,questions,issued,leaves,labels,full):
    require(role in ('ordinary','grouped'),'unknown original directory')
    native=genesis.BinaryIndex() if role=='ordinary' else genesis.GroupIndex(trust.rules())
    require(0 not in issued or issued[0]==native.root,'wrong starting auxiliary root')
    base=0;posts={}
    for e,end in enumerate(calendar,1):
        if role=='ordinary':
            i=base
            def project(batch):
                nonlocal i
                stop=i+len(batch);out=labels[i:stop];i=stop;return out
            from collections import defaultdict
            native.frame(base,end,labels,leaves,project,set(),defaultdict(list),transport_batch=256)
            require(i==end,'missing observed raw record')
        else:
            _,pairs=manifest.from_leaves(trust.policy,base,leaves[base:end],labels[base:end]);native.append(pairs)
        if e in issued:require(native.root==issued[e],'different actual historical native root')
        for pos in range(base,end):
            for k in labels[pos]:posts.setdefault(k,[]).append(pos)
        base=end
    result=[];used=set()
    for _,_,_,key,lo,hi,last,_ in questions:
        ps=posts.get(key,());a=bisect_left(ps,lo);b=bisect_left(ps,hi)
        chosen=ps[b-1:b] if last and a<b else ps[a:b]
        result.append(tuple((i,full(i)) for i in chosen));used.update(chosen)
    return result,used


def read(trust,role,dates,questions,packet,approved_guest,host,guard,go,*,installed_journal=None,sparse=False):
    require(type(packet) is list and len(packet)==8 and packet[0] in (b'RGlog001',b'RGpage01',b'RSlog001'),'unknown source proof')
    paged=packet[0]==b'RGpage01'
    spans=packet[0]==b'RSlog001'
    _,signal,encoded,receipt,first,side,overlay,scope=packet
    require(scope==dates and type(encoded) is list and len(encoded)==(dates[-1] if dates else 0) and type(receipt) is bytes
            and type(side) is bytes and type(overlay) is list,'wrong original log extent')
    if spans:
        from raw_span_projection import parse_span
        source=[parse_span(v) for v in encoded]
    else:
        source=[sparse_opened(v,terms=paged) for v in encoded]
    leaves=[r.digest for r in source];facts=[v for r in source for v in r.facts]
    issued,high=raw_context(trust,dates,questions,signal,leaves,go)
    if facts:
        if installed_journal is None:
            require(receipt,'missing independent native source proof')
            with TemporaryDirectory() as temp:
                path=Path(temp)/'gap.receipt';path.write_bytes(receipt)
                journal=verified_journal(host,approved_guest,path)
        else:
            require(not receipt,'unexpected repeated installed source proof')
            journal=installed_journal
        if spans:
            from raw_span_projection import accept
            accept(journal,first,facts,side)
        elif paged:
            from raw_gap_pages import accept_pages
            accept_pages(journal,first,facts,side)
        else:
            require(type(first) is int and first>=0,'invalid first certified native gap')
            accept_facts(journal,range(first,first+len(facts)),facts,side)
    else:require(not receipt and not side and first==0,'unused original gap material')
    if sparse:labels=sparse_evaluate(guard,[(r.n,r.chunks) for r in source])
    else:labels,_=evaluate(guard,[r.dense() for r in source],[r.mask() for r in source])
    patch={}
    for item in overlay:
        require(type(item) is list and len(item)==2 and type(item[0]) is int and 0<=item[0]<len(source)
                and type(item[1]) is bytes and item[0] not in patch,'invalid returned data')
        i,data=item
        patch[i]=source[i].patch(data)
    full_rows={i:r.complete_value for i,r in enumerate(source) if r.complete_value is not None}
    require(not full_rows.keys()&patch.keys(),'duplicate original body')
    full_rows.update(patch)
    def full(i):
        if i not in full_rows:
            require(not source[i].missing,'omitted bytes of a requested original record')
            full_rows[i]=source[i].dense()
        return full_rows[i]
    result,used=answer(trust,role,dates,questions,issued,leaves,labels,full)
    require(set(patch)=={i for i in used if source[i].missing and source[i].complete_value is None},
            'unneeded or missing original output patch')
    return result,dict(external_signed_size=high,source_rows=len(source),gaps=len(facts),
        masked_bytes=sum(r.n-sum(len(v) for _,v in r.chunks) for r in source),
        supplied_mapper_bytes=sum(sum(len(v) for _,v in r.chunks) if sparse else r.n for r in source),
        returned_positions=len(used),receipt_bytes=len(receipt))


def delivery(rows,packets,tree,n,positions,dates,signal,receipt):
    data=[e[0] for e in packets[:n]];ids=[j for _,xs in packets[:n] for j in xs]
    overlay=[]
    for i in sorted(positions):
        _,m,h,_=opened(data[i])
        if not all(m):
            payload=b''.join(rows[i][max(0,64*k-1):64*(k+1)-1] for k,v in enumerate(m) if not v)
            overlay.append([i,payload])
    return [b'RGlog001',signal,data,receipt if ids else b'',ids[0] if ids else 0,proof(tree,ids) if ids else b'',overlay,dates]
