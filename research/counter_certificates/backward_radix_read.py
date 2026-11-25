"""Receipt-bound backward slot proofs, exact native posting windows and mandatory signed raw openings."""

from bisect import bisect_left
from dataclasses import astuple
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

import backward_radix_rows as radix
import backward_radix_service as service
import backward_radix_source as source
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
from external_prefix_caps import decode,encode
from laminar_rank_log import frontier,hashes
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import uint,verify_raw_records


class Archive:
    def __init__(self):
        self.native=radix.Writer(1)
        self.rows=[];self.addresses=[];self.payload=[]

    def observe(self,slot,payload,body,expected):
        require(radix.body_hash(*payload)==body,'different independent native row payload')
        row,ids=self.native.append(slot,body,capture=True)
        require(row.root==expected,'backward reference writer differs from chronological prior-row reconstruction')
        self.rows.append(row);self.addresses.append(ids);self.payload.append(payload)

    def lookup(self,seq,k):
        by_name={}
        for row,payload in zip(self.rows[:seq],self.payload[:seq],strict=True):
            if payload[0] is None or payload[0]<=k:
                by_name[payload[0]]=row.seq
        before=max((name for name in by_name if name is not None),default=None)
        latest=by_name[before]
        return self.rows[latest-1].slot,self.payload[latest-1]

    def prove(self,job,question,raw):
        epoch,n,raw_root,k,lo,hi,last,*_=question
        cut=job.cuts[epoch]
        require((n,raw_root)==(cut.end,cut.raw),'wrong original requested head')
        slot,payload=self.lookup(cut.seq,k)
        path=radix.prove(self.rows,cut.seq,slot,1,lambda row:self.addresses[row.seq-1])
        opening=None;positions=[]
        if payload[0]==k:
            ps=job.original.names[k]
            total=bisect_left(ps,n)
            require(total==payload[2],'different authentic old occurrence count')
            upper=bisect_left(ps,hi,0,total)
            lower=upper if last else bisect_left(ps,lo,0,total)
            a=max(0,lower-1); b=min(total,upper+1)
            tree=job.oracle.posts[slot].at(total)
            require(tree.root==payload[3],'different previously issued VIndex posting digest')
            expanded=ps[a:b]
            opening=[a,expanded,frontier(tree,list(range(a,b)))]
            positions=[p for p in expanded if lo<=p<hi]
            if last:positions=positions[-1:]
        return [list(astuple(cut)),b''.join(source.cut_path(job.history,epoch)),slot,path,list(payload),opening,
                [job.records[p] for p in positions],frontier(raw.at(n),positions)],positions


class ServiceArchive:
    def __init__(self,job):
        self.native=service.Archive(1,capture=True)
        base=0
        for cut in job.cuts[1:]:
            groups={}
            for k,ps in job.original.names.items():
                new=ps[bisect_left(ps,base):bisect_left(ps,cut.end)]
                if new: groups[k]=new
            row=self.native.publish(cut.end,groups)
            require((row.seq,row.slots,row.root)==(cut.seq,cut.slots,cut.last),'installed native layout differs from source')
            base=cut.end

    def prove(self,job,question,raw):
        epoch,n,pin,k,lo,hi,last,*_=question
        cut=job.cuts[epoch]
        require((n,pin)==(cut.end,cut.raw),'wrong selected original release')
        window=self.native.window(epoch,k,lo,hi,last)
        ps=list(service.read_window(cut.seq,cut.last,n,k,lo,hi,last,1,window))
        return [list(astuple(cut)),b''.join(source.cut_path(job.history,epoch)),window,
                [job.records[p] for p in ps],frontier(raw.at(n),ps)],ps


def read(journal,question,proof):
    epoch,n,pin,k,lo,hi,last,*held=question
    require(type(k) is bytes and 0<len(k)<=1024 and all(33<=b<=126 for b in k) and
            uint(epoch) and uint(lo) and uint(hi) and uint(n) and lo<=hi<=n and type(last) is bool, 'invalid backward raw query')
    require(isinstance(proof,(list,tuple)) and len(proof) in (5,8),'bad original opening envelope')
    cut_wire,cut_sides=proof[:2]
    cut=source.verify_cut(journal,source.Cut(*cut_wire),hashes(cut_sides))
    require((epoch,n,pin)==(cut.index,cut.end,cut.raw),'different originally held cutoff')
    if held:
        require(len(held)==1 and held[0]==[cut.seq,cut.slots,cut.last],'different held backward directory head')
    if len(proof)==5:
        window,bodies,sides=proof[2:]
        positions=service.read_window(cut.seq,cut.last,n,k,lo,hi,last,1,window)
        require(len(bodies)==len(positions),'incomplete original bodies')
        return list(verify_raw_records(n,pin,tuple(positions),tuple(bodies),hashes(sides)))
    slot,hops,payload,posting,bodies,sides=proof[2:]
    require(uint(slot) and slot<cut.slots,'unallocated numeric slot')
    row=radix.read(cut.seq,cut.last,slot,1,hops)
    name,next_name,count,root=payload
    require(row==radix.body_hash(name,next_name,count,root) and (slot==0)==(name is None) and
            (name is None or name<=k) and (next_name is None or k<next_name),'unauthorized name or predecessor gap')
    positions=[]
    if name==k:
        require(count>0 and posting is not None,'missing authenticated posting list')
        a,shown,post_sides=posting
        require(uint(a) and shown and a+len(shown)<=count and all(uint(p) and p<n for p in shown) and
                all(p<q for p,q in zip(shown,shown[1:])),'invalid disclosed posting ranks')
        lower=hi if last else lo
        require((a==0 or shown[0]<lower) and (a+len(shown)==count or shown[-1]>=hi),'incomplete original posting boundary')
        verify_raw_records(count,root,tuple(range(a,a+len(shown))),tuple(p.to_bytes(8,'big') for p in shown),hashes(post_sides))
        positions=[p for p in shown if lo<=p<hi]
        if last:
            positions=positions[-1:]
    else:
        require(posting is None,'unneeded posting opening for a certified name gap')
    require(len(positions)==len(bodies),'wrong number of returned original bodies')
    return list(verify_raw_records(n,pin,tuple(positions),tuple(bodies),hashes(sides)))


def receive(config,queries,packet):
    tag,receipt,signature,proofs=packet
    require(tag in (b'Rdcold01',b'Rdcold02') and len(queries)==len(proofs),'wrong detached backwards source packet')
    rules,host,notes,image=config
    trust=Trust(*rules)
    with TemporaryDirectory() as tmp:
        cert=Path(tmp)/'receipt';cert.write_bytes(receipt)
        journal=verified_journal(host,image,cert)
    signed=source.bind(journal,trust,signature,notes,compact=tag==b'Rdcold02')
    return [signed,[read(journal,q,p) for q,p in zip(queries,proofs,strict=True)]]


if __name__=='__main__':
    from ordered_catalog_cold_crossover import unpack
    sys.stdout.buffer.write(encode(receive(decode(Path(sys.argv[1]).read_bytes()),
        decode(Path(sys.argv[2]).read_bytes()),unpack(sys.stdin.buffer.read()))))
