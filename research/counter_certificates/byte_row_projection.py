"""Bind true original raw leaves to byte intervals, forbidden values and the remaining literal bytes."""

from io import BytesIO
from struct import pack
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint, verified_journal
from native_reorder_tape import natural,take
from packed_digit_runs import require
from partial_raw_gap_service import answer,cover_hash,proof,raw_context
from partial_wasm_guard import sparse_evaluate
from row_projection_transport import selector,members
import shared_window_genesis as genesis
from rank_page_cover import Directory


def encode_plan(n,plan):
    require(type(n) is int and 0<=n<=(4<<20)-12,'invalid original extent')
    if not plan:return b''
    end=0;old=None;codes=set()
    for a,b,mask in plan:
        require(type(a) is int and type(b) is int and end<=a<b<=n and type(mask) is int and 0<=mask<1<<256
                and (a>end or old!=mask),'invalid hidden byte interval or exclusion class')
        if mask:codes.add(mask.to_bytes(32,'little'))
        end=b;old=mask
    codes=sorted(codes);require(len(codes)<=254,'too many distinct row exclusion classes')
    ids={int.from_bytes(v,'little'):i+1 for i,v in enumerate(codes)};ids[0]=0
    out=bytearray(bytes([len(codes)])+b''.join(codes)+varint(len(plan)));end=0
    for a,b,mask in plan:
        out.extend(varint(a-end)+varint(b-a))
        if codes:out.append(ids[mask])
        end=b
    return bytes(out)


def decode_plan(n,shape):
    require(type(shape) is bytes and len(shape)<=12*n+8200,'oversized byte projection descriptor')
    if not shape:return []
    r=BytesIO(shape);count=take(r,1)[0];require(count<=254,'bad byte exclusion dictionary')
    masks=[0,*[int.from_bytes(take(r,32),'little') for _ in range(count)]]
    runs=natural(r);require(0<runs<=n,'too many hidden byte intervals')
    result=[];end=0
    for _ in range(runs):
        a=end+natural(r);b=a+natural(r);cls=take(r,1)[0] if count else 0
        require(cls<=count,'unbound byte exclusion class');result.append((a,b,masks[cls]));end=b
    require(not r.read(1) and encode_plan(n,result)==shape,'noncanonical original byte layout')
    return result


def pieces(n,plan):
    end=0
    for a,b,excluded in plan:
        if end<a:yield end,a,None
        yield a,b,excluded;end=b
    if end<n:yield end,n,None


def term(n,shape,h,shown):
    return h+pack('>II',n,len(shape))+shape+shown


def page(terms):
    require(0<len(terms)<=256 and sum(map(len,terms))+13<=64<<20,'bad projected original row page')
    return TreeHash.leaf(b'BYbatch1'+pack('>I',len(terms))+b''.join(terms))


class Pages:
    def __init__(self,raw_rows,plans,dates):
        require(len(raw_rows)==len(plans) and dates and dates[-1]==len(raw_rows) and dates==sorted(set(dates)),
                'bad signed prefix/byte plan dimensions')
        self.tree=Directory(TreeHash,True);self.counts=[];self.at={};self.entries=[];bodies=[]
        section=[];inputs=bytearray();extent=13;cuts=set(dates)
        self.work=dict(hidden_bytes=0,visible_bytes=0,runs=0,partial_rows=0,raw_sha_blocks=0,
                       page_sha_blocks=0,branch_sha_blocks=0,excluded_value_tests=0)
        def flush():
            nonlocal extent
            if section:
                self.tree.append_leaf(page(section));self.counts.append(len(section));self.work['page_sha_blocks']+=(extent+72)//64
                bodies.append(pack('>I',len(section))+bytes(inputs));section.clear();inputs.clear();extent=13
        for i,(row,plan) in enumerate(zip(raw_rows,plans,strict=True),1):
            n=len(row);shape=encode_plan(n,plan);h=TreeHash.leaf(row);shown=bytearray()
            for a,b,ex in pieces(n,plan):
                if ex is None:shown.extend(row[a:b])
                else:
                    self.work['hidden_bytes']+=b-a
                    if ex:
                        require(all(not(ex>>v & 1) for v in row[a:b]),'a hidden byte equals an excluded value')
                        self.work['excluded_value_tests']+=b-a
            shown=bytes(shown);self.work['visible_bytes']+=len(shown);self.work['runs']+=len(plan)
            self.entries.append((n,shape,h,shown))
            if shape:
                v=term(n,shape,h,shown)
                if len(section)==256 or extent+len(v)>64<<20:flush()
                section.append(v);extent+=len(v);inputs.extend(pack('>II',n,len(shape))+shape+row)
                self.work['partial_rows']+=1;self.work['raw_sha_blocks']+=(n+1+72)//64
            if i in cuts:flush();self.at[i]=len(self.counts)
        self.work['branch_sha_blocks']=2*max(0,self.tree.count-1)
        count=pack('>I',self.tree.count)
        self.job=b'BYpgJob1'+count+b''.join(bodies)
        self.journal=b'BYpages1'+count+self.tree.root()

    def prefix(self,end):
        count=self.at[end]
        return [self.counts[:count],proof(self.tree,list(range(count))) if count else b'']


def prepare(raw_rows,plans,dates):
    return Pages(raw_rows,plans,dates)


def accept(journal,terms,plan):
    require(type(journal) is bytes and len(journal)==44 and journal[:8]==b'BYpages1' and type(plan) is list
            and len(plan)==2,'unapproved byte projection claim')
    counts,side=plan
    require(type(counts) is list and all(type(x) is int and 0<x<=256 for x in counts) and sum(counts)==len(terms)
            and type(side) is bytes,'incorrect original byte page coverage')
    at=0;leaves=[]
    for n in counts:leaves.append(page(terms[at:at+n]));at+=n
    siblings=BytesIO(side)
    root=cover_hash(int.from_bytes(journal[8:12],'big'),range(len(counts)),leaves.__getitem__,lambda a,w:take(siblings,32))
    require(root==journal[12:] and not siblings.read(1),'visible originals or exclusion assertions disagree with the certified table')


def delivery(pages,raw,end,positions,dates,questions,signal,receipt,*,residual=None):
    pins,_,_=genesis.public_request(dates,questions);headers=bytearray();digests=bytearray();contents=bytearray()
    selected=[]
    for i,(n,shape,leaf,shown) in enumerate(pages.entries[:end]):
        headers.extend(varint(n)+varint(len(shape))+shape)
        if shape and i in positions:
            selected.append(i);contents.extend(raw[i])
        else:
            contents.extend(shown)
            if shape and not (i==0 and 1 in pins):digests.extend(leaf)
    if residual is None:counts,side=pages.prefix(end)
    elif not residual.entries:counts,side=[],b''
    else:counts,side=residual.prefix(len(residual.entries))
    return [b'BYlog001' if residual is None else b'BYres001',signal,receipt if counts else b'',[counts,side],dates,selector(selected,end),
            bytes(headers),bytes(digests),bytes(contents)]


def read(trust,role,dates,qs,wire,approved,host,guard,go,*,installed=None,predicate=None):
    """An optional locally approved predicate checker receives genuine per-byte exclusion licenses."""
    require(type(wire) is list and len(wire)==9 and wire[0] in (b'BYlog001',b'BYres001') and wire[4]==dates,'different byte-projection source')
    residual=wire[0]==b'BYres001'
    _,signal,receipt,page_opening,_,selection,headers,digests,contents=wire
    pins,_,limit=genesis.public_request(dates,qs)
    require(dates and limit==dates[-1] and limit<=len(headers)//2 and type(receipt) is bytes,'malformed original byte scope')
    selected=members(selection,limit);src=BytesIO(headers);hs=BytesIO(digests);data=BytesIO(contents)
    leaves=[];terms=[];complete={};frames=[];guarded=[];missing=set();nvisible=ntotal=0
    interval_guard=False
    if predicate is not None:
        require(len(predicate) in (2,3),'invalid installed predicate checker')
        checker,needles=predicate[:2]
        if len(predicate)==3:
            require(predicate[2]=='intervals','unknown installed predicate checker layout');interval_guard=True
        require(len(needles)<=7 and len(set(needles))==len(needles) and all(type(v)is int and 0<=v<256 for v in needles),
                'invalid verifier-provided observed needles')
    for i in range(limit):
        n=natural(src);size=natural(src);ntotal+=n
        require(n<=(4<<20)-12 and size<=12*n+8200 and ntotal<1<<29,'oversized original byte input')
        shape=take(src,size);plan=decode_plan(n,shape);hidden=sum(b-a for a,b,_ in plan)
        nvisible+=n-hidden
        if i in selected:
            require(plan,'unnecessary complete original in output selector')
            original=take(data,n);complete[i]=original;leaf=TreeHash.leaf(original)
            vis=b''.join(original[a:b] for a,b,ex in pieces(n,plan) if ex is None)
        else:
            vis=take(data,n-hidden)
            if not plan:
                complete[i]=vis;leaf=TreeHash.leaf(vis)
            else:leaf=pins[1] if i==0 and 1 in pins else take(hs,32)
        if plan:
            missing.add(i)
            if residual and i in selected:
                for a,b,ex in plan:
                    if ex:require(all(not(ex>>v&1) for v in original[a:b]),'returned native byte violates an exclusion')
            else:terms.append(term(n,shape,leaf,vis))
        leaves.append(leaf);v=BytesIO(vis);chunks=[];intervals=[]
        if predicate is not None and not interval_guard:placeholder=bytearray(n);classes=bytearray(b'\x80')*n
        for a,b,ex in pieces(n,plan):
            if ex is None:
                part=take(v,b-a)
                if predicate is None:chunks.append((a,part))
                elif interval_guard:intervals.append((128,part))
                else:placeholder[a:b]=part
            elif predicate is not None:
                mask=sum(1<<j for j,needle in enumerate(needles) if ex & (1<<needle))
                if interval_guard:intervals.append((mask,b-a))
                else:classes[a:b]=bytes([mask])*(b-a)
        require(not v.read(1),'unattached visible byte')
        if predicate is None:frames.append((n,chunks))
        elif interval_guard:guarded.append((n,intervals))
        else:guarded.append((bytes(placeholder),bytes(classes)))
    require(not src.read(1) and not hs.read(1) and not data.read(1),'trailing projected data')
    held,high=raw_context(trust,dates,qs,signal,leaves,go)
    if terms:
        if installed is None:
            require(receipt,'missing original byte statement')
            with TemporaryDirectory() as temp:
                path=Path(temp)/'source.receipt';path.write_bytes(receipt);journal=verified_journal(host,approved,path)
        else:
            require(not receipt,'duplicate original byte statement');journal=installed
        accept(journal,terms,page_opening)
    else:require(not receipt and page_opening==[[],b''],'unneeded byte projection statement')
    labels=sparse_evaluate(guard,frames) if predicate is None else checker(guard,guarded,needles)
    def returned(i):
        require(i in complete,'withheld an entire required original');return complete[i]
    answers,used=answer(trust,role,dates,qs,held,leaves,labels,returned)
    require(selected==missing & used,'unneeded or missing fully returned original')
    return answers,dict(source_rows=limit,external_signed_size=high,masked_bytes=ntotal-nvisible,supplied_original_bytes=nvisible,
                        certified_rows=len(terms),returned_positions=len(used),receipt_bytes=len(receipt))
