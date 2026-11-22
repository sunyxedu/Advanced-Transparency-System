"""Rebuild held original BI/BG2 roots from the signed raw-only stream, selectively folding requested releases."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from hashlib import sha256
from itertools import islice
from pathlib import Path
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy as run_mapper
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
from nested_postings import fold
from packed_digit_runs import require
from rank_page_cover import split_size
from shared_window_genesis import public_request
import shared_window_genesis_head as signed
from shared_window_inputs import common_cells
from shared_window_service import merged
from temporal_native_fold import collect,finish_rows
from temporal_replay_storage import Store
from temporal_replay_tape import inflated,Tape
from output_conditioned_replay import Covered
from temporal_deferred_control import Deferred
from remote_native_residual import Remote


class Raw:
    def __init__(self,n,pins,external):
        self.n=0;self.peaks=[];self.saved={};self.wanted=set();self.pins=pins;self.forks=0
        def need(a,w):
            if w&(w-1):
                m=split_size(w);need(a,m);need(a+m,w-m)
            else:self.wanted.add((a,w))
        for a,w in common_cells(sorted({n,*external})):
            if w and a+w<=n:need(a,w)
        require(0 not in pins or pins[0]==TreeHash.empty,'wrong empty raw checkpoint')

    def add(self,h):
        self.n+=1;w=1
        def save(w,v):
            at=self.n-w,w
            if at in self.wanted:self.saved[at]=v
        save(w,h)
        while self.peaks and self.peaks[-1][0]==w:
            h=TreeHash.join(self.peaks.pop()[1],h);w*=2;self.forks+=1;save(w,h)
        self.peaks.append((w,h))
        if self.n in self.pins:require(self.root==self.pins[self.n],'wrong supplied historical raw root')

    @property
    def root(self):
        return fold([h for _,h in self.peaks],TreeHash.join) if self.peaks else TreeHash.empty

    def subroot(self,a,w):
        if (a,w) in self.saved:return self.saved[a,w]
        require(w>1,'missing signed prefix boundary')
        k=split_size(w)
        return TreeHash.join(self.subroot(a,k),self.subroot(a+k,w-k))


class Queries:
    def __init__(self,requests):
        full=defaultdict(list);latest=defaultdict(dict)
        for _,_,_,k,l,h,last,_ in requests:
            if l==h:continue
            if last:latest[k][h]=min(l,latest[k].get(h,l))
            else:full[k].append((l,h))
        self.full={k:merged(s) for k,s in full.items()};self.starts={k:[a for a,b in vs] for k,vs in self.full.items()}
        self.latest={k:sorted(v.items()) for k,v in latest.items()}
        self.active={k:merged((l,h) for h,l in v) for k,v in self.latest.items()}
        self.active_starts={k:[a for a,b in v] for k,v in self.active.items()}
        self.cursors=defaultdict(int);self.pending={}
        self.posts=defaultdict(list);self.raw={};self.requests=requests

    def remember(self,k,p,v):
        ps=self.posts[k]
        if not ps or ps[-1]!=p:ps.append(p)
        self.raw[p]=v

    @staticmethod
    def contains(spans,starts,p):
        i=bisect_right(starts,p)-1
        return i>=0 and p<spans[i][1]

    def flush(self,k,cut):
        i=self.cursors[k];events=self.latest[k];previous=self.pending.pop(k,None)
        hit=False
        while i<len(events) and events[i][0]<=cut:
            if previous is not None and previous[0]>=events[i][1]:hit=True
            i+=1
        if hit:self.remember(k,*previous)
        self.cursors[k]=i

    def witness(self,k,p,value):
        if k in self.latest:
            self.flush(k,p)
            if self.contains(self.active[k],self.active_starts[k],p):self.pending[k]=(p,value)
        if k in self.full and self.contains(self.full[k],self.starts[k],p):self.remember(k,p,value)

    def finish(self,n):
        for k in self.latest:self.flush(k,n)
        output=[]
        for _,_,_,k,l,h,last,_ in self.requests:
            ps=self.posts[k];i=bisect_left(ps,l);j=bisect_left(ps,h,i)
            found=ps[max(i,j-1):j] if last else ps[i:j]
            output.append(tuple((p,self.raw[p]) for p in found))
        return output


def read(trust,kind,calendar,requests,file,reader,wasm,go,*,transport_batch=256,conditioned=False,residual_limit=4096,chronological=None,remote=None,name_major=True):
    require(kind in ('ordinary','grouped') and transport_batch>=1,'invalid native replay mode')
    pins,issued,n=public_request(calendar,requests)
    epochs=sorted(issued)
    if not epochs:epochs=[0]
    grouped=kind=='grouped'
    require(chronological in (None,'immediate','deferred') and not (conditioned and chronological),'conflicting replay schedules')
    with TemporaryDirectory() as path:
        home=Path(path)
        source=(None if conditioned else Deferred(epochs,trust.rules(),grouped,immediate=chronological=='immediate')
                if chronological else Store(home,epochs[-1],grouped=grouped))
        covered=Covered(requests,home,residual_limit) if conditioned else None
        if remote is not None:
            require(covered is not None,'external normalization requires query-complement mode')
            file_name,mode,cap,build=remote
            covered.residual=Remote(calendar,covered.hashes,grouped,file_name,mode,cap,build=build,cache_limit=residual_limit,name_major=name_major)
        try:
            original_file=Path(file)
            with inflated(original_file) as (layout,stream):
                tape=Tape(stream,layout,n,home)
                verified_head=signed.public_roots(trust.origin,tape.evidence[0],go)
                raw=Raw(n,pins,verified_head[1]);requests_state=None if conditioned else Queries(requests)
                values=iter(tape)
                if wasm is None:
                    from struct import pack,unpack
                    cache=home/'raw'
                    with cache.open('wb') as out:
                        for value in values:out.write(pack('>Q',len(value)));out.write(value)
                    module=tape.finish()
                    require(module is not None and sha256(module).digest()==trust.policy,'unapproved fetched policy')
                    wasm=home/'policy.wasm';wasm.write_bytes(module)
                    def local():
                        with cache.open('rb') as f:
                            for _ in range(n):yield f.read(unpack('>Q',f.read(8))[0])
                    values=iter(local());fetched=True
                else:fetched=False
                require(sha256(Path(wasm).read_bytes()).digest()==trust.policy,'wrong original mapper')
                with run_mapper(reader,wasm,trust.policy) as project:
                    pos=0
                    for epoch,end in enumerate(calendar[:epochs[-1]],1):
                        while pos<end:
                            batch=list(islice(values,min(transport_batch,end-pos)))
                            require(batch,'incomplete raw frame')
                            names=project(batch)
                            require(len(names)==len(batch),'incomplete mapper results')
                            def emitted():
                                for j,(value,labels) in enumerate(zip(batch,names,strict=True)):
                                    digest=TreeHash.leaf(value)
                                    raw.add(digest)
                                    require(all(key_bytes(k) for k in labels),'invalid original key')
                                    for key in sorted(set(labels)):
                                        yield key,pos+j,digest,value
                            if conditioned:
                                for key,position,digest,value in emitted():
                                    covered.record(key,epoch,position,digest,value)
                            else:
                                def to_store():
                                    for key,position,digest,value in emitted():
                                        requests_state.witness(key,position,value)
                                        yield key,position,digest
                                source.add(epoch,to_store())
                            pos+=len(batch)
                        if chronological:source.end(epoch)
                require(next(values,None) is None and pos==n,'extra rows beyond original release')
                if not fetched:
                    module=tape.finish()
                    require(module is None or sha256(module).digest()==trust.policy,'different transmitted policy')
                signed_size,siblings,_=signed.read_verified_prefix(raw,tape.evidence[1],verified_head)
            rules=trust.rules()
            if conditioned:
                covered.closed(n);roots,cost=covered.evaluate(epochs,rules,grouped=grouped,name_major=name_major)
                if remote is not None:cost.update(covered.residual.finish())
            elif chronological:
                roots,cost=source.result(epochs)
            else:
                source.order();counts=[source.counts[e] for e in epochs]
                roots,birth,cost=collect(source.by_key(),epochs,counts,rules,source.row,ordinary=not grouped,grouped=grouped)
                if grouped:roots,extra=finish_rows(source.by_row(),counts,rules,birth);cost.update(extra)
                source.db.commit()
                cost.update(occurrences=source.occurrences,spill_file_bytes=source.file.stat().st_size)
            require(all(roots[j]==issued[e] for j,e in enumerate(epochs) if e in issued),'incorrect original auxiliary pin')
            if conditioned:answers=covered.answers()
            else:
                answers=requests_state.finish(n)
                cost.update(output_records=len(requests_state.raw),output_occurrences=sum(map(len,requests_state.posts.values())))
            return answers,dict(**cost,epochs=epochs,signed_size=signed_size,raw_count=n,
                compressed_bytes=original_file.stat().st_size,layout2_length_spool_bytes=8*n if layout==2 else 0,raw_frontier=len(raw.peaks),signed_native_cells=len(raw.saved))
        finally:
            if source is not None and not chronological:source.close()
            if covered is not None:covered.residual.close()
