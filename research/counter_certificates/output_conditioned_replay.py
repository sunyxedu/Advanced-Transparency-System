"""Use the returned occurrence union as native replay storage, spilling only omitted incidences."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from heapq import merge
from itertools import groupby
from pathlib import Path
import sqlite3

from ct_balance_log import route
import nested_postings as hist
from packed_digit_runs import require
from shared_window_service import merged
from temporal_native_fold import Row,collect,finish_rows


@dataclass(slots=True)
class Hit:
    epoch:int
    position:int
    offset:int|None=None
    row:Row|None=None


class Residual:
    def __init__(self,home,limit):
        self.file=Path(home)/'missing.sqlite3';self.limit=limit
        self.memory=[];self.db=None;self.n=0
        self.offsets={};self.rows=[];self.births=[]

    def add(self,k,e,p,h):
        self.n+=1
        if self.db is None and len(self.memory)<self.limit:
            self.memory.append((k,e,p,h));return
        if self.db is None:
            self.db=sqlite3.connect(self.file)
            self.db.execute('PRAGMA journal_mode=OFF');self.db.execute('PRAGMA synchronous=OFF')
            self.db.execute('PRAGMA temp_store=FILE');self.db.execute('PRAGMA cache_size=-1024')
            self.db.execute('CREATE TABLE missing(name BLOB,route BLOB,epoch INTEGER,pos INTEGER,leaf BLOB)')
            self.db.execute('CREATE TABLE offsets(name BLOB,epoch INTEGER,offset INTEGER,PRIMARY KEY(name,epoch)) WITHOUT ROWID')
            self.db.execute('CREATE TABLE births(key BLOB PRIMARY KEY,at INTEGER,digest BLOB) WITHOUT ROWID')
            self.db.execute('CREATE TABLE rows(id INTEGER PRIMARY KEY,start INTEGER,live BLOB,stop INTEGER,dead BLOB)')
            self.db.executemany('INSERT INTO missing VALUES(?,?,?,?,?)',
                ((a,route(a).to_bytes(32,'big'),b,c,d) for a,b,c,d in self.memory))
            self.memory.clear()
        self.db.execute('INSERT INTO missing VALUES(?,?,?,?,?)',(k,route(k).to_bytes(32,'big'),e,p,h))

    def events(self,routed):
        if self.db is None:
            data=((route(k) if routed else k,k,e,p,h,None) for k,e,p,h in self.memory)
            yield from sorted(data,key=lambda v:(v[0],v[1],v[3]))
        else:
            col='route' if routed else 'name'
            for tag,k,e,p,h in self.db.execute('SELECT '+col+',name,epoch,pos,leaf FROM missing ORDER BY '+col+',name,pos'):
                yield int.from_bytes(tag,'big') if routed else tag,k,e,p,h,None

    def set_offset(self,k,e,j):
        if self.db is None:self.offsets[k,e]=j
        else:self.db.execute('INSERT INTO offsets VALUES(?,?,?)',(k,e,j))

    def offset(self,k,e):
        if self.db is None:return self.offsets[k,e]
        return self.db.execute('SELECT offset FROM offsets WHERE name=? AND epoch=?',(k,e)).fetchone()[0]

    def row(self,v):
        if self.db is None:self.rows.append(v)
        else:self.db.execute('INSERT INTO rows VALUES(?,?,?,?,?)',(v.ordinal,v.born,v.live,v.retired,v.dead))

    def birth(self,v,name,first):
        if self.db is None:self.births.append(v)
        else:self.db.execute('INSERT INTO births VALUES(?,?,?)',(v[0].to_bytes(32,'big'),*v[1:]))

    def by_birth(self):
        if self.db is None:return iter(sorted(self.births))
        return ((int.from_bytes(k,'big'),t,h) for k,t,h in self.db.execute('SELECT * FROM births ORDER BY key'))

    def by_row(self):
        if self.db is None:return iter(sorted(self.rows,key=lambda v:v.ordinal))
        return (Row(*v) for v in self.db.execute('SELECT * FROM rows ORDER BY id'))

    def close(self):
        if self.db is not None:self.db.close()


class IntervalCursor:
    def __init__(self,intervals):
        self.intervals=merged(intervals);self.i=0
    def contains(self,p):
        while self.i<len(self.intervals) and self.intervals[self.i][1]<=p:self.i+=1
        return self.i<len(self.intervals) and self.intervals[self.i][0]<=p


class Covered:
    def __init__(self,requests,home,limit):
        require(limit>=0,'invalid omitted-incidence buffer')
        self.residual=Residual(home,limit);self.requests=requests
        complete=defaultdict(list);latest=defaultdict(dict)
        for _,_,_,k,l,h,last,_ in requests:
            if l==h:continue
            if last:latest[k][h]=min(l,latest[k].get(h,l))
            else:complete[k].append((l,h))
        self.full={k:IntervalCursor(v) for k,v in complete.items()}
        self.latest={k:sorted(v.items()) for k,v in latest.items()}
        self.active={k:IntervalCursor((l,h) for h,l in v) for k,v in self.latest.items()}
        self.cursor=defaultdict(int);self.pending={}
        self.hits=defaultdict(list);self.raw={};self.hashes={}
        self.p=0;self.holding={}
        self.holds=defaultdict(int);self.wait_bytes=0;self.peak_wait_bytes=0

    def keep(self,k,e,p,h,v):
        if p not in self.raw and p in self.holds:self.wait_bytes-=len(v)
        self.hits[k].append(Hit(e,p));self.raw[p]=v;self.hashes[p]=h

    def flush(self,k,cut):
        i=self.cursor[k];events=self.latest[k];last=self.pending.pop(k,None);winner=False
        while i<len(events) and events[i][0]<=cut:
            winner|=last is not None and events[i][1]<=last[1];i+=1
        self.cursor[k]=i
        if last is not None:
            p=last[1];self.holds[p]-=1
            if not self.holds[p]:
                del self.holds[p]
                if p not in self.raw:self.wait_bytes-=len(last[3])
            if winner:self.keep(k,*last)
            else:self.residual.add(k,*last[:3])

    def record(self,k,e,p,h,v):
        self.p+=1
        if k in self.latest:self.flush(k,p)
        if k in self.full and self.full[k].contains(p):self.keep(k,e,p,h,v)
        elif k in self.active and self.active[k].contains(p):
            if p not in self.raw and p not in self.holds:self.wait_bytes+=len(v)
            self.holds[p]+=1;self.pending[k]=e,p,h,v
            self.peak_wait_bytes=max(self.peak_wait_bytes,self.wait_bytes)
        else:self.residual.add(k,e,p,h)

    def closed(self,n):
        for k in self.latest:self.flush(k,n)
        require(not self.holds and self.wait_bytes==0 and self.p==self.residual.n+sum(map(len,self.hits.values())),'incorrect returned occurrence union')

    def output_events(self,routed):
        keys=sorted(self.hits,key=route) if routed else sorted(self.hits)
        for k in keys:
            tag=route(k) if routed else k
            for hit in self.hits[k]:
                p=hit.position
                yield tag,k,hit.epoch,p,self.hashes[p],hit

    def groups(self,routed):
        events=merge(self.output_events(routed),self.residual.events(routed),key=lambda v:(v[0],v[1],v[3]))
        return groupby(events,lambda v:(v[0],v[1],v[2]))

    def evaluate(self,epochs,policy,*,grouped,name_major=True):
        if grouped and name_major:
            from name_major_native_rows import evaluate
            roots,cost=evaluate(self,epochs,policy)
            return roots,self.account(cost)
        counts=[0]*(epochs[-1]+1) if grouped else None
        if grouped:
            for (_,k,e),entries in self.groups(False):
                # The first returned incidence in a group stores its original within-frame ordinal.
                holder=next((v[-1] for v in entries if v[-1] is not None),None)
                if holder is None:self.residual.set_offset(k,e,counts[e])
                else:holder.offset=counts[e]
                counts[e]+=1
            for i in range(1,len(counts)):counts[i]+=counts[i-1]
        def normalized():
            for (key,k,e),entries in self.groups(True):
                peaks=[];holder=None;count=0
                for _,_,_,p,h,hit in entries:
                    if holder is None and hit is not None:holder=hit
                    hist.carry(count,peaks,hist.atom(p,h),hist.join);count+=1
                j=0
                if grouped:
                    j=counts[e-1]+(holder.offset if holder is not None else self.residual.offset(k,e))
                    if holder is not None:self.holding[j]=holder
                yield key,e,j,hist.fold(peaks,hist.join)
        def save(v):
            hit=self.holding.pop(v.ordinal,None)
            if hit is None:self.residual.row(v)
            else:hit.row=v
        slots=[counts[t] for t in epochs] if grouped else None
        roots,registry,cost=collect(normalized(),epochs,slots,policy,save,ordinary=not grouped,grouped=grouped)
        if grouped:
            def output_rows(hits):
                return (h.row for h in hits if h.row is not None)
            by_key=[output_rows(v) for v in self.hits.values()]
            rows=merge(self.residual.by_row(),*by_key,key=lambda v:v.ordinal)
            roots,extra=finish_rows(rows,slots,policy,registry);cost.update(extra)
            require(not self.holding,'undelivered original row')
        return roots,self.account(cost)

    def account(self,cost):
        stats=dict(**cost,occurrences=self.p,residual_occurrences=self.residual.n,output_occurrences=self.p-self.residual.n,
                   output_records=len(self.raw),pending_extra_bytes_peak=self.peak_wait_bytes,spill_file_bytes=0)
        if self.residual.db is not None:
            self.residual.db.commit();stats['spill_file_bytes']=self.residual.file.stat().st_size
        return stats

    def answers(self):
        result=[]
        for _,_,_,k,l,h,last,_ in self.requests:
            hits=self.hits.get(k,())
            i=bisect_left(hits,l,key=lambda z:z.position);j=bisect_left(hits,h,i,key=lambda z:z.position)
            selected=hits[max(i,j-1):j] if last else hits[i:j]
            result.append(tuple((z.position,self.raw[z.position]) for z in selected))
        return result
