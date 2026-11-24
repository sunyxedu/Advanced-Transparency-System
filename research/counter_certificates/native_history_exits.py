"""Share authentic exit digests over changing historical parents and within multiversion disk pages."""

from collections import Counter,defaultdict
from pathlib import Path
from struct import Struct

from historical_native_layout import page_ranges
from native_block_shelves import shelves
from native_version_pages import HEADER,LINKS,NOTHING,OUTSIDE,ROW,Reader,_locator
from packed_digit_runs import require
from vindex_external_audit import U64


EXIT=Struct('>Q32s')
MAGIC=b'VIexit01'
PLACED=b'VIplaced'


class ExitReader(Reader):
    magic=MAGIC
    exits=True


class PlacedReader(ExitReader):
    magic=PLACED
    placed_hashes=True


class Exits:
    def __init__(self,history):
        self.history=history
        rows,site=history.rows,history.sites
        self.until=[len(history.roots)]*len(rows)
        self.parents=[[] for _ in rows]
        per_site=defaultdict(list)
        for i,row in enumerate(rows[1:],1):
            per_site[site[i]].append(i)
            if row[2]:
                for child in row[3:5]:
                    self.parents[child].append(i)
        for versions in per_site.values():
            versions.sort(key=lambda x:rows[x][0])
            for a,b in zip(versions,versions[1:]):
                self.until[a]=rows[b][0]
                require(rows[a][0]<self.until[a],'duplicate simultaneous site versions')
        self.arcs=Counter()
        self.placed_prices=Counter()
        self.root_ids=set(history.roots)
        for child in range(1,len(rows)):
            ancestors=sorted({site[p] for p in self.parents[child]})
            for j,(a,b) in enumerate(zip(ancestors,ancestors[1:]+[site[child]])):
                require(a<b<history.tree.end[a],'nonancestral parent reassignment')
                self.arcs[a,b]+=1
                moving=j==len(ancestors)-1 and child not in self.root_ids
                self.placed_prices[a,b]+=EXIT.size-(32 if moving else 0)

    def pack(self,owner,capacity,path,*,greedy=False,place_hashes=False,block=None,batches=(),fee=0,shelf_greedy=False):
        rows,sites,roots=self.history.rows,self.history.sites,self.history.roots
        counts=len(rows)-1
        groups=defaultdict(lambda:defaultdict(lambda:([],[])))
        extras=[]
        external={}
        own=[not place_hashes]*len(rows)
        def place(cluster,item,start,end):
            groups[cluster][start][0].append(item)
            if end<len(roots):
                groups[cluster][end][1].append(item)
        for i in range(1,len(rows)):
            site=sites[i]
            cluster=owner[site]
            if i in self.root_ids:
                own[i]=True
            place(cluster,i,rows[i][0],self.until[i])
            lifetimes={}
            for p in self.parents[i]:
                c=owner[sites[p]]
                if c==cluster:
                    own[i]=True
                    continue
                start,end=rows[p][0],self.until[p]
                if c in lifetimes:
                    a,b,n=lifetimes[c]
                    lifetimes[c]=min(a,start),max(b,end),n+end-start
                else:
                    lifetimes[c]=start,end,end-start
            for c,(a,b,n) in lifetimes.items():
                require(b-a==n,'exit references have a gap or simultaneous native parents')
                extras.append(i)
                item=counts+len(extras)
                external[c,i]=item
                place(c,item,a,b)
        expected=sum(w for (a,b),w in self.arcs.items() if owner[a]!=owner[b])
        require(len(extras)==expected,'parent-chain tariff and distinct historical exits disagree')
        def weight(v):
            if v>counts:
                return EXIT.size
            return ROW.size if own[v] else LINKS.size
        def change(which):
            born,dead=which
            for v in dead:
                del active[v]
            active.update((v,None) for v in born)
        bits=(capacity-1).bit_length()
        home=[NOTHING]*len(rows)
        pages=[]
        base=0
        greedy_bytes=peak_live=0
        for g,clock in groups.items():
            states=[clock[t] for t in sorted(clock)]
            born=[sum(map(weight,adds)) for adds,_ in states]
            dead=[sum(map(weight,removes)) for _,removes in states]
            windows,bill=page_ranges(born,dead,capacity,0,greedy=greedy)
            greedy_bytes+=page_ranges(born,dead,capacity,0,greedy=True)[1]
            start_byte=base
            active={}
            for first,stop in windows:
                change(states[first])
                items=list(active)
                extent=sum(map(weight,items))
                peak_live=max(peak_live,extent)
                live=extent
                for j in range(first+1,stop):
                    change(states[j])
                    items.extend(states[j][0])
                    extent+=born[j]
                    live+=born[j]-dead[j]
                    peak_live=max(peak_live,live)
                at=0
                for v in items:
                    if v<=counts and home[v]==NOTHING:
                        home[v]=_locator(base,extent,at,bits)
                    at+=weight(v)
                pages.append((g,base,extent,items))
                base+=extent
            require(bill==base-start_byte,'native exit page plan has incorrect size')
        require(all(v!=NOTHING for v in home[1:]),'missing home for a live native version')
        allocation=base
        shelf_stats={}
        if block is not None:
            pages.sort(key=lambda page:(page[0],page[1]))
            numbers={page[1]:j for j,page in enumerate(pages)}
            hits=[[] for _ in pages]
            for q,(epoch,keys) in enumerate(batches):
                terms=set()
                if roots[epoch]:
                    terms.add(roots[epoch])
                for k in keys:
                    trace=self.history.walk(epoch,k)
                    terms.update(b for a,b in zip(trace,trace[1:]) if owner[sites[a]]!=owner[sites[b]])
                for j in {numbers[home[v]>>(2*bits)] for v in terms}:
                    hits[j].append(q)
            spans,score=shelves([p[2] for p in pages],hits,block,fee,greedy=shelf_greedy)
            relocation={}
            for shelf,(left,right) in enumerate(spans):
                at=block*shelf
                for j in range(left,right):
                    g,off,extent,items=pages[j]
                    relocation[off]=at
                    pages[j]=(g,at,extent,items)
                    at+=extent
            mask=(1<<(2*bits))-1
            for i in range(1,len(home)):
                orig=home[i]
                home[i]=(relocation[orig>>(2*bits)]<<(2*bits))|(orig&mask)
                require(home[i]<OUTSIDE-1,'padded native archive outgrew packed addresses')
            allocation=block*len(spans)
            shelf_stats=dict(physical_block=block,blocks=len(spans),training_objective=score,logical_incidence=sum(map(len,hits)))
        path=Path(path)
        path.mkdir(parents=True,exist_ok=True)
        with (path/'pages').open('wb') as out:
            for g,offset,extent,items in pages:
                if block is not None:
                    out.write(bytes(offset-out.tell()))
                index={}
                at=0
                for v in items:
                    index[v]=at
                    at+=weight(v)
                for v in items:
                    if v>counts:
                        child=extras[v-counts-1]
                        out.write(EXIT.pack(home[child],rows[child][-1]))
                    else:
                        _,_,code,a,b,h=rows[v]
                        if code:
                            a=index[a] if owner[sites[a]]==g else OUTSIDE|index[external[g,a]]
                            b=index[b] if owner[sites[b]]==g else OUTSIDE|index[external[g,b]]
                        out.write(ROW.pack(code,a,b,h) if own[v] else LINKS.pack(code|0x8000,a,b))
                require(out.tell()==offset+extent,'wrong physical exit-page extent')
            if block is not None:
                out.write(bytes(allocation-out.tell()))
        with (path/'roots').open('wb') as out:
            out.write(HEADER.pack(PLACED if place_hashes else MAGIC,capacity,len(roots)))
            for i in roots:
                out.write(U64.pack(home[i]))
        compulsory=sum(weight(i) for i in range(1,counts+1))+EXIT.size*len(extras)
        if place_hashes:
            tariff=sum(w for (a,b),w in self.placed_prices.items() if owner[a]!=owner[b])
            require(compulsory==ROW.size*counts+tariff,'compulsory relocated digest tariff differs')
        digest_copies=sum(v>counts or own[v] for _,_,_,items in pages for v in items)
        return dict(bytes=allocation,page_payload_bytes=base,compulsory=compulsory,exit_versions=len(extras),shelf=shelf_stats,
                    compulsory_hash_words=sum(own[1:])+len(extras),stored_hash_words=digest_copies,
                    greedy_bytes=greedy_bytes,peak_live_page=peak_live,pages=len(pages),clusters=len(groups),
                    root_index=(path/'roots').stat().st_size)
