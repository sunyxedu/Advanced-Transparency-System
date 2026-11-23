"""Authenticate each visible byte projection together with the true RFC leaf in an ordinary Merkle table."""

from hashlib import sha256
from io import BytesIO
from struct import pack
from tempfile import TemporaryDirectory
from pathlib import Path

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint, verified_journal
from native_reorder_tape import natural,take
from packed_digit_runs import require
from partial_raw_gap_service import answer,cover_hash,proof,raw_context
from partial_wasm_guard import evaluate, sparse_evaluate
from rank_page_cover import Directory
import shared_window_genesis as genesis
import raw_row_pages as pages


def bitmap(n,runs):
    full=(n+1)//64
    result=bytearray((full+7)//8)
    prev=-1
    for start,length in runs:
        require(type(start) is int and type(length) is int and start>prev and length>0 and start+length<=full,
                'invalid omitted full native blocks')
        for j in range(start,start+length):result[j//8]|=1<<(j%8)
        prev=start+length-1
    return bytes(result)


def chunks(n,mask):
    blocks=(n+1)//64
    require(len(mask)==(blocks+7)//8 and (not blocks%8 or not mask[-1]>>(blocks%8)),'noncanonical native mask')
    start=0
    for j in range(blocks):
        if mask[j//8] & (1<<(j%8)):
            lo,hi=max(0,64*j-1),64*(j+1)-1
            if start<lo:yield False,start,lo
            yield True,lo,hi
            start=hi
    if start<n:yield False,start,n


def mask_field(n,mask):
    if not any(mask):return b'\0'
    active=[j for j in range((n+1)//64) if mask[j//8]&(1<<(j%8))]
    sparse=bytearray(b'\2'+varint(len(active)));prev=-1
    runs=[]
    for i in active:
        sparse.extend(varint(i-prev-1))
        if runs and prev+1==i:runs[-1][1]+=1
        else:runs.append([i,1])
        prev=i
    intervals=bytearray(b'\3'+varint(len(runs)));end=0
    for a,k in runs:
        intervals.extend(varint(a-end)+varint(k));end=a+k
    return min((b'\1'+mask,bytes(sparse),bytes(intervals)),key=lambda b:(len(b),b))


def get_mask(reader,n):
    kind=take(reader,1)[0];full=(n+1)//64
    if kind==0:return bytes((full+7)//8)
    if kind==1:
        value=take(reader,(full+7)//8)
        require(any(value) and (not full%8 or value[-1]>>(full%8)==0),'not a partial native projection')
        return value
    require(kind in (2,3),'unknown native mask shape')
    count=natural(reader);require(0<count<=full,'too many mask items')
    runs=[];end=0
    for _ in range(count):
        a=end+natural(reader);k=1 if kind==2 else natural(reader);runs.append((a,k));end=a+k
    return bitmap(n,runs)


def fact(n,mask,leaf,visible):
    return TreeHash.leaf(b'RRobsv01'+leaf+pack('>I',n)+mask+visible)


def prepare(rows,schedule):
    require(len(rows)==len(schedule),'different native projection scope')
    tree=Directory(TreeHash,True);body=BytesIO();entries=[]
    work=dict(partial_rows=0,partly_hidden_raw_bytes=0,hidden_native_blocks=0,raw_sha_blocks=0,
              public_fact_sha_blocks=0,merkle_sha_blocks=0)
    for row,runs in zip(rows,schedule,strict=True):
        n=len(row);require(n<=(4<<20)-12,'oversized original WASM input')
        mask=bitmap(n,runs);leaf=TreeHash.leaf(row)
        visible=b''.join(row[a:b] for hidden,a,b in chunks(n,mask) if not hidden)
        entries.append((n,mask,leaf,visible))
        if not any(mask):continue
        tree.append_leaf(fact(n,mask,leaf,visible));body.write(pack('>I',n)+mask+row)
        work['partly_hidden_raw_bytes']+=n;work['hidden_native_blocks']+=sum(b.bit_count() for b in mask)
        work['raw_sha_blocks']+=(n+1+9+63)//64
        work['public_fact_sha_blocks']+=(45+len(mask)+len(visible)+9+63)//64
    work['partial_rows']=tree.count;work['merkle_sha_blocks']=2*max(0,tree.count-1)
    count=pack('>I',tree.count)
    return entries,b'RRjob001'+count+body.getvalue(),b'RRvalid1'+count+tree.root(),tree,work


def build_delivery(entries,rows,tree,n,positions,dates,questions,signal,receipt,*,reuse_outputs):
    pins,_,_=genesis.public_request(dates,questions)
    require(reuse_outputs in (0,1,2),'unknown ordinary table layout')
    records=[];overlay=[];ids=[];partial=0
    for i,((length,mask,leaf,vis),row) in enumerate(zip(entries[:n],rows[:n],strict=True)):
        # A fully returned row authenticates its own projection directly from the original bytes.
        borrowed=reuse_outputs and i in positions and any(mask)
        known=(i==0 and 1 in pins) or i in positions
        records.append(varint(length)+mask_field(length,mask)+(leaf if any(mask) and not known else b'')+vis)
        if any(mask):
            if not borrowed:ids.append(partial)
            if not borrowed or reuse_outputs!=2:partial+=1
            if i in positions:
                extra=b''.join(row[a:b] for hidden,a,b in chunks(length,mask) if hidden)
                overlay.append([i,extra])
    return [b'RRlog001',signal,records,receipt if ids else b'',proof(tree,ids) if ids else b'',overlay,dates,int(reuse_outputs)]


def read(trust,role,dates,questions,packet,image,host,guard,go,*,installed=None,sparse=False):
    require(type(packet) is list and len(packet)==8 and packet[0] in (b'RRlog001',b'RRpgLog1'),'unknown original projection')
    paged=packet[0]==b'RRpgLog1'
    _,signal,records,receipt,side,overlay,scope,reuse=packet
    require(scope==dates and dates and type(records) is list and len(records)==dates[-1]<1<<28
            and type(reuse)is int and reuse in (0,1,2)
            and type(receipt) is bytes and (type(side) is list and reuse==0 if paged else type(side) is bytes)
            and type(overlay) is list,'wrong native projection extent')
    supplied={}
    for item in overlay:
        require(type(item)is list and len(item)==2 and type(item[0])is int and 0<=item[0]<len(records)
                and type(item[1])is bytes and item[0] not in supplied,'invalid returned native bytes')
        supplied[item[0]]=item[1]
    pins,_,_=genesis.public_request(dates,questions)
    rows=[];masks=[];missing=[];frames=[];leaves=[];reconstructed={};ids=[];facts={};partial=ordinal=hidden_bytes=total=0
    for i,encoded in enumerate(records):
        require(type(encoded) is bytes,'missing original native projection')
        r=BytesIO(encoded);n=natural(r);total+=n
        require(n<=(4<<20)-12 and total<1<<29,'oversized original guard input')
        mask=get_mask(r,n);hidden=any(mask);borrowed=bool(reuse and i in supplied and hidden)
        claimed=(pins[1] if i==0 and 1 in pins else None) if hidden else None
        if hidden and i not in supplied and claimed is None:claimed=take(r,32)
        vis=r.read();visible=BytesIO(vis);extra=BytesIO(supplied.get(i,b''));row=None if sparse else bytearray(n)
        complete=bytearray(n) if i in supplied else None;parts=[]
        for omitted,a,b in chunks(n,mask):
            if omitted:
                hidden_bytes+=b-a
                if complete is not None:complete[a:b]=take(extra,b-a)
            else:
                actual=take(visible,b-a)
                if sparse:parts.append((a,actual))
                else:row[a:b]=actual
                if complete is not None:complete[a:b]=actual
        require(not visible.read(1) and not extra.read(1) and (complete is None or hidden),'bad visible or returned native bytes')
        if complete is not None:
            known=TreeHash.leaf(complete)
            require(claimed is None or claimed==known,'returned original conflicts with its leaf')
            claimed=known;reconstructed[i]=bytes(complete)
        if hidden:
            require(type(claimed) is bytes and len(claimed)==32,'missing true original leaf')
            if not borrowed:
                ids.append(ordinal);facts[ordinal]=pages.term(n,mask,claimed,vis) if paged else fact(n,mask,claimed,vis)
            if not borrowed or reuse!=2:ordinal+=1
            partial+=1
        else:claimed=TreeHash.leaf(vis)
        rows.append((None if hidden else vis) if sparse else bytes(row));leaves.append(claimed);missing.append(hidden)
        if sparse:frames.append((n,parts))
        else:masks.append(bytes(0 if j//8<len(mask) and mask[j//8] & (1<<(j%8)) else 1 for j in range((n+64)//64)))
    issued,high=raw_context(trust,dates,questions,signal,leaves,go)
    if ids:
        if installed is None:
            require(receipt,'missing stock native row proof')
            with TemporaryDirectory() as folder:
                p=Path(folder)/'source.receipt';p.write_bytes(receipt);journal=verified_journal(host,image,p)
        else:
            require(not receipt,'unnecessarily repeated installed row proof');journal=installed
        if paged:
            pages.accept(journal,[facts[i] for i in ids],side)
        else:
            require(len(journal)==44 and journal[:8]==b'RRvalid1','wrong original row relation')
            f=BytesIO(side)
            root=cover_hash(int.from_bytes(journal[8:12],'big'),ids,facts.__getitem__,lambda a,w:take(f,32))
            require(root==journal[12:] and not f.read(1),'visible bytes are not a projection of the certified original')
    else:require(not receipt and (side==[[],b''] if paged else not side),'unneeded native row evidence')
    labels=sparse_evaluate(guard,frames) if sparse else evaluate(guard,rows,masks)[0]
    def full(i):
        require(not missing[i] or i in reconstructed,'missing requested original body')
        return reconstructed.get(i,rows[i])
    answers,used=answer(trust,role,dates,questions,issued,leaves,labels,full)
    require(set(supplied)=={i for i in used if missing[i]},'unneeded or missing requested original')
    return answers,dict(source_rows=len(rows),external_signed_size=high,masked_bytes=hidden_bytes,
                        certified_rows=len(ids),partial_rows=partial,returned_positions=len(used),receipt_bytes=len(receipt),
                        supplied_mapper_bytes=total-hidden_bytes if sparse else total)
