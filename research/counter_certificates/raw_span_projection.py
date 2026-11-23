"""Verify a native SHA span by certifying its private runs and binding the intervening bytes actually used by Wasm."""

from bisect import bisect_left
from io import BytesIO
from struct import pack,unpack

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from native_reorder_tape import natural,take
from packed_digit_runs import require
from partial_raw_gap_service import SparseRow,cover_hash,proof
from rank_page_cover import Directory
from raw_sha_opening import IV,segment


def group_runs(schedule,bridge_limit):
    """Every hidden block is unchanged; short visible bridges can share an outgoing state."""
    groups=[];previous=None
    for a,c in schedule:
        require(type(a) is int and type(c) is int and a>=0 and c>0,'invalid hidden original range')
        gap=None if previous is None else a-previous
        require(gap is None or gap>0,'overlapping or non-maximal hidden ranges')
        if gap is not None and gap<=bridge_limit:groups[-1][1].extend((gap,c))
        else:groups.append((a,[c]))
        previous=a+c
    return groups


def term_head(a,spans,before):
    return pack('>III',a,sum(spans),len(spans))+before


def span_packet(row,groups,whole):
    raw=b'\0'+row;size=len(raw);out=BytesIO();shown=[];after_states=[];jobs=[];facts=[]
    out.write(varint(2*len(row)+int(whole and bool(groups)))+varint(len(groups)))
    previous=0;state=IV
    for a,spans in groups:
        require(0<=previous<=a and len(spans)%2 and spans and all(s>0 for s in spans) and
                64*(a+sum(spans))<=size,'invalid private span')
        out.write(varint(a-previous)+varint(len(spans)))
        before=segment(state,previous,raw[64*previous:64*a],final=False)
        shown.append(raw[64*previous:64*a])
        h=term_head(a,spans,before);job=BytesIO();term=BytesIO()
        job.write(h);term.write(h)
        pos=a
        for j,count in enumerate(spans):
            data=raw[64*pos:64*(pos+count)];pos+=count
            out.write(varint(count));job.write(pack('>I',count)+data);term.write(pack('>I',count))
            if j%2:shown.append(data);term.write(data)
        state=segment(before,a,raw[64*a:64*pos],final=False);previous=pos
        term.write(state);after_states.append(state)
        jobs.append(job.getvalue());facts.append(term.getvalue())
    if not whole:out.write(b''.join(after_states))
    shown.append(raw[64*previous:])
    out.write(raw if whole else b''.join(shown))
    return out.getvalue(),jobs,facts


def parse_span(packet):
    f=BytesIO(packet);flags=natural(f);n=flags//2;whole=bool(flags%2);size=n+1
    ng=natural(f);require(n<=(4<<20)-12 and ng<=size//64 and (ng or not whole),'unsupported original span framing')
    groups=[];previous=0;hidden=0
    for _ in range(ng):
        a=previous+natural(f);nr=natural(f)
        require(0<nr<=size//64 and nr%2,'bad original span alternation')
        spans=[natural(f) for _ in range(nr)]
        require(all(s>0 for s in spans) and 64*(a+sum(spans))<=size,'bad original visible bridge')
        hidden+=sum(spans[::2]);previous=a+sum(spans)
        groups.append((a,spans))
    states=[] if whole else [take(f,32) for _ in groups]
    require(len(packet)-f.tell()==size-(0 if whole else 64*hidden),'different original span bytes')
    raw=take(f,size) if whole else None
    chunks=[];missing=[];terms=[];previous=0;state=IV
    def visible(lo,hi):
        v=raw[lo:hi] if whole else take(f,hi-lo)
        if lo==0 and v:
            require(v[0]==0,'different native leaf domain')
            if len(v)>1:chunks.append((0,v[1:]))
        elif v:chunks.append((lo-1,v))
        return v
    for i,(a,spans) in enumerate(groups):
        before=segment(state,previous,visible(64*previous,64*a),final=False)
        term=BytesIO();term.write(term_head(a,spans,before));pos=a
        for j,s in enumerate(spans):
            term.write(pack('>I',s))
            if j%2:term.write(visible(64*pos,64*(pos+s)))
            else:missing.append((pos,s))
            pos+=s
        state=segment(before,a,raw[64*a:64*pos],final=False) if whole else states[i]
        term.write(state);terms.append(term.getvalue());previous=pos
    h=segment(state,previous,visible(previous*64,size),final=True)
    if whole:require(raw[0]==0,'wrong returned native leaf')
    return SparseRow(n,chunks,missing,h,terms,raw[1:] if whole else None)


def page_hash(terms):return TreeHash.leaf(b'RSbatch1'+pack('>I',len(terms))+b''.join(terms))


class SpanBook:
    def __init__(self,rows,schedule,dates,bridge_limit,limit=256):
        require(len(rows)==len(schedule) and dates and dates[-1]==len(rows) and 0<limit<=1<<24,'invalid source scope')
        self.tree=Directory(TreeHash,True)
        self.ends=[];self.terms=[];self.row_ends=[];self.groups=[]
        pending=[];jobs=[];pages=[];stops=set(dates)
        def flush():
            if pending:
                self.tree.append_leaf(page_hash(pending));self.terms.extend(pending)
                self.ends.append(len(self.terms));pages.append(pack('>I',len(jobs))+b''.join(jobs))
                pending.clear();jobs.clear()
        for i,(r,hidden) in enumerate(zip(rows,schedule,strict=True),1):
            groups=group_runs(hidden,bridge_limit);self.groups.append(groups)
            packet,source,observed=span_packet(r,groups,False)
            checked=parse_span(packet)
            require(checked.digest==TreeHash.leaf(r) and observed==checked.facts,'different native span')
            for j,v in zip(source,observed,strict=True):
                jobs.append(j);pending.append(v)
                if len(jobs)==limit:flush()
            if i in stops:flush()
            self.row_ends.append(len(self.terms)+len(pending))
        self.job=b'RSspJob1'+pack('>I',len(pages))+b''.join(pages)
        self.journal=b'RSspan01'+pack('>I',len(pages))+self.tree.root()

    def delivery(self,rows,n,positions,dates,signal,receipt):
        facts=self.row_ends[n-1] if n else 0
        k=bisect_left(self.ends,facts)+1 if facts else 0
        index=0 if not k else [[v-u for u,v in zip([0]+self.ends[:k-1],self.ends[:k],strict=True)],
                               self.terms[facts:self.ends[k-1]]]
        tape=[span_packet(raw,gs,i in positions)[0] for i,(raw,gs) in enumerate(zip(rows[:n],self.groups[:n],strict=True))]
        return [b'RSlog001',signal,tape,receipt if k else b'',index,proof(self.tree,list(range(k))) if k else b'',[],dates]


def accept(journal,plan,terms,side):
    require(type(journal) is bytes and len(journal)==44 and journal[:8]==b'RSspan01' and type(plan) is list and len(plan)==2
            and type(plan[0]) is list and plan[0] and all(type(n) is int and 0<n<=1<<24 for n in plan[0])
            and type(plan[1]) is list and all(type(t) is bytes for t in plan[1]),'wrong span receipt or page plan')
    counts,extra=plan;all_terms=[*terms,*extra];n=unpack('>I',journal[8:12])[0]
    require(len(counts)<=n and sum(counts)-counts[-1]<len(terms) and sum(counts)==len(all_terms),'incomplete span catalogue')
    leaves=[];p=0
    for c in counts:leaves.append(page_hash(all_terms[p:p+c]));p+=c
    f=BytesIO(side);h=cover_hash(n,range(len(leaves)),leaves.__getitem__,lambda a,w:take(f,32))
    require(h==journal[12:] and not f.read(1),'different certified source span')
