"""Joint old-head radix proofs and the same routes under a globally authenticated address-row feed."""

from collections import defaultdict
from struct import pack

import backward_radix_rows as rd
import birth_predecessors
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from external_prefix_caps import encode
from laminar_rank_log import frontier, hashes
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory,split_size
from vindex_history import verify_raw_records
from compact_manifest_projection import natural


def local_split(start,n,domain):
    if domain==b'RdCol001' and (start==0 or start>=8 and not start&(start-1)):
        band=max(8,start)
        if n>band:return band
    return split_size(n)


def local_root(values,domain,start):
    if len(values)==1:return values[0]
    k=local_split(start,len(values),domain)
    return rd.join(domain,local_root(values[:k],domain,start),local_root(values[k:],domain,start+k))


def recover(shape, values, sides, domain):
    """Canonical RFC complement for arbitrary selected slots. Each supplied position is used once."""
    require(shape>0 and values and all(type(i) is int and 0<=i<shape and rd.word(v) for i,v in values.items()),'bad disclosed cell')
    at=iter(sides)
    def walk(a,n,slots):
        if not slots:
            v=next(at,None);require(rd.word(v),'missing local frontier digest');return v
        if n==1:
            return values[a]
        cut=local_split(a,n,domain);mid=a+cut
        return rd.join(domain,walk(a,cut,[s for s in slots if s<mid]),walk(mid,n-cut,[s for s in slots if s>=mid]))
    root=walk(0,shape,sorted(values));require(next(at,None) is None,'unused local frontier digest')
    return root


def hidden(values, exposed, domain):
    sides=[]
    def walk(a,n,slots):
        if not slots:
            sides.append(local_root(values[a:a+n],domain,a));return
        if n>1:
            cut=local_split(a,n,domain);mid=a+cut
            walk(a,cut,[v for v in slots if v<mid]);walk(mid,n-cut,[v for v in slots if v>=mid])
    walk(0,len(values),sorted(exposed))
    return b''.join(sides)


def pointer_field(seq, slot, slots, all_ids, profile):
    flat=[v for (z,b),vs in zip(rd.digit_layout(slots,profile),all_ids,strict=True) for i,v in enumerate(vs) if i!=rd.digit(slot,z,b)]
    dense=bytearray(b'\0');relative=bytearray(b'\1');sparse=bytearray(b'\2')
    previous=-1
    for j,v in enumerate(flat):
        dense.extend(varint(v));relative.extend(varint(seq-v if v else 0))
        if v:
            sparse.extend(varint(j-previous-1));sparse.extend(varint(seq-v));previous=j
    return bytes(min((dense,relative,sparse),key=lambda b:(len(b),b[0])))


def expand_pointers(seq,slot,slots,tape,profile):
    r=Reader(tape);mode=r.take(1)[0];shape=rd.digit_layout(slots,profile)
    n=sum((1<<b)-1 for _,b in shape)
    flat=[0]*n
    if mode in (0,1):
        for j in range(n):
            v=natural(r)
            require(v<seq,'forward/circular pointer')
            flat[j]=seq-v if v and mode else v
    else:
        require(mode==2,'unknown address encoding')
        pos=-1
        while r.at<len(r.data):
            pos+=1+natural(r);dist=natural(r)
            require(pos<n and 0<dist<seq,'invalid sparse backward pointer')
            flat[pos]=seq-dist
    require(r.at==len(r.data),'trailing address column')
    values=[];off=0
    for z,b in shape:
        width=1<<b;d=rd.digit(slot,z,b)
        values.append([*flat[off:off+d],0,*flat[off+d:off+width-1]])
        off+=width-1
    return values


def address_wire(slot,slots,body,pointers):
    return b'HypP0001'+varint(slot)+varint(slots)+body+pointers


class Data:
    def __init__(self,archive,materialized=True):
        require(archive.tables is not None,'capture the original private row identity tables')
        self.a=archive
        self.feed=Directory(TreeHash,True)
        self.tapes=[];self.offsets=[];self.words=bytearray() if materialized else None
        for row,ids in zip(archive.bank,archive.tables,strict=True):
            tape=pointer_field(row.seq,row.slot,row.slots,ids,archive.writer.profile)
            self.tapes.append(tape)
            self.feed.append_leaf(TreeHash.leaf(address_wire(row.slot,row.slots,row.body,tape)))
            if materialized:
                self.offsets.append(len(self.words))
                for table in ids:
                    for i in table:
                        self.words.extend(archive.bank[i-1].root if i else rd.ZERO)

    def paths(self,epoch,names):
        archive=self.a;start=archive.cuts[epoch];latest=archive.bank[start-1]
        targets=[archive.ids[birth_predecessors.at(archive.births,k,latest.slots-1)] for k in names]
        edges=defaultdict(lambda:defaultdict(dict));term=set()
        for target in set(targets):
            seq=start
            while seq:
                row=archive.bank[seq-1]
                need=edges[seq]
                if row.slot==target:
                    term.add(seq);break
                shape=rd.digit_layout(row.slots,archive.writer.profile)
                j=rd.divergence(shape,target,row.slot);child=rd.digit(target,*shape[j])
                nxt=archive.tables[seq-1][j][child]
                require(0<nxt<seq,'missing genuine predecessor route')
                need[j][child]=nxt;seq=nxt
        return targets,edges,term

    def tables(self,row,full):
        if not full:
            return rd.fields(row,self.a.bank,self.a.writer.profile,self.a.tables[row.seq-1])
        require(self.words is not None,'addressed the unmaterialized history')
        pos=self.offsets[row.seq-1];tables=[];cols=[]
        for _,b in rd.digit_layout(row.slots,self.a.writer.profile):
            n=1<<b
            v=[bytes(self.words[p:p+32]) for p in range(pos,pos+32*n,32)]
            pos+=32*n;tables.append(v);cols.append(rd.vector_root(v,b'RdTab001'))
        return tables,cols

    def proof(self,epoch,names,*,mode='native',full=False):
        targets,edges,term=self.paths(epoch,names)
        archive=self.a;entries=[]
        for seq,groups in sorted(edges.items()):
            row=archive.bank[seq-1]
            body=archive.bodies[seq-1].wire() if seq in term else row.body
            record=[seq,row.slot,row.slots,body]
            if mode=='address':
                record.append(self.tapes[seq-1])
            else:
                vals,cols=self.tables(row,full)
                if groups:
                    links=[[j,sorted(digs.items()),hidden(vals[j],digs,b'RdTab001')] for j,digs in sorted(groups.items())]
                    record.extend([links,hidden(cols,groups,b'RdCol001')])
                else:
                    record.extend([[],rd.vector_root(cols,b'RdCol001')])
            entries.append(record)
        if mode=='address':
            f=frontier(self.feed.at(archive.cuts[epoch]),[v[0]-1 for v in entries])
            return [targets,entries,f]
        return [targets,entries]


def actual_body(data):
    if rd.word(data):
        return data
    require(isinstance(data,(list,tuple)) and len(data)==4,'missing routed row body')
    return rd.body_hash(*data)


def batch_read(size,root,names,profile,proof,mode):
    require(type(size) is int and size>0 and rd.word(root) and names and all(isinstance(k,bytes) for k in names),'bad held directory')
    require((mode=='native' and len(proof)==2) or (mode=='address' and len(proof)==3),'incorrect directory arm')
    targets,entries=proof[:2]
    require(len(targets)==len(names) and all(rd.natural(target) for target in targets),'bad demanded numeric slots')
    rows={};digests={};leaves=[];numbers=[];known=set()
    for rec in entries:
        require(len(rec)==(5 if mode=='address' else 6),'incorrect row fields')
        seq,slot,slots,data=rec[:4]
        require(rd.natural(seq) and (not rows or seq>next(reversed(rows))) and 1<=seq<=size and
                rd.natural(slot) and rd.natural(slots) and slot<slots<=seq,'unsorted or unreachable historical row')
        shape=rd.digit_layout(slots,profile);body=actual_body(data)
        if mode=='address':
            tape=rec[4]
            links=expand_pointers(seq,slot,slots,tape,profile)
            leaves.append(address_wire(slot,slots,body,tape));numbers.append(seq-1)
        else:
            links={};seen={}
            groups,last=rec[4:]
            for j,children,sides in groups:
                require(type(j) is int and 0<=j<len(shape) and j not in seen and children,'bad required digit table')
                z,b=shape[j];opened={}
                for c,nxt in children:
                    require(type(c) is int and 0<=c<1<<b and c!=rd.digit(slot,z,b) and c not in opened and nxt in digests,
                            'unknown mandatory earlier row')
                    opened[c]=digests[nxt];links[j,c]=nxt;known.add((seq,j,c))
                seen[j]=recover(1<<b,opened,hashes(sides),b'RdTab001')
            cols=recover(len(shape),seen,hashes(last),b'RdCol001') if groups else last
            require(rd.word(cols),'incomplete radix row')
            digests[seq]=rd.row_hash(seq,slot,slots,body,cols)
        rows[seq]=slot,slots,data,links
    if mode=='native':
        require(digests.get(size)==root,'different authenticated native backward view')
    else:
        verify_raw_records(size,root,tuple(numbers),tuple(leaves),hashes(proof[2]))
    visited=set();used=set();actual={}
    for k,target in zip(names,targets,strict=True):
        seq=size;prev=None
        while True:
            require(seq in rows,'missing chronological pointer target')
            visited.add(seq);slot,slots,payload,links=rows[seq]
            require(target<slots and (prev is None or slots<=prev[0] and slot>>prev[1]==target>>prev[1]),'invalid prefix match')
            if slot==target:break
            shape=rd.digit_layout(slots,profile);j=rd.divergence(shape,target,slot);z,b=shape[j];c=rd.digit(target,z,b)
            nxt=links[j][c] if mode=='address' else links.get((j,c))
            require(type(nxt) is int and 0<nxt<seq,'forged chronological exit')
            used.add((seq,j,c));seq=nxt;prev=slots,z
        require(not rd.word(payload),'hidden predecessor data')
        name,succ,count,post=payload
        require((target==0)==(name is None) and (name is None or name<=k) and (succ is None or k<succ) and
                (name is None or succ is None or name<succ) and rd.natural(count) and rd.word(post) and
                (count>0 if target else count==0 and post==rd.POST_EMPTY),'wrong source predecessor/literal gap')
        actual[k]=post if name==k else None
    require(visited==set(rows) and (mode=='address' or used==known),'unused purported row or child')
    return actual
