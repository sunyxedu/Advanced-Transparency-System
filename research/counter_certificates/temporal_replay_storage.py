"""Receiver-owned spill space for the original source emissions; every stored value is locally computed."""

from itertools import groupby
import sqlite3
from pathlib import Path

from ct_balance_log import route
import nested_postings as hist
from temporal_native_fold import Row


class Store:
    def __init__(self,home,epochs,*,grouped,cache_kib=1024):
        self.file=Path(home)/'emissions.sqlite3'
        self.db=sqlite3.connect(self.file)
        self.db.execute('PRAGMA journal_mode=OFF');self.db.execute('PRAGMA synchronous=OFF')
        self.db.execute('PRAGMA temp_store=FILE');self.db.execute('PRAGMA cache_size=-%d'%cache_kib)
        self.db.execute('CREATE TABLE emissions(epoch INTEGER,name BLOB,pos INTEGER,leaf BLOB)')
        self.db.execute('CREATE TABLE groups(route BLOB,epoch INTEGER,id INTEGER,first INTEGER,last INTEGER,n INTEGER,root BLOB)')
        if grouped:self.db.execute('CREATE TABLE rows(id INTEGER PRIMARY KEY,start INTEGER,live BLOB,stop INTEGER,dead BLOB)')
        self.epochs=epochs
        self.counts=[0]*(epochs+1);self.occurrences=0

    def add(self,e,rows):
        self.db.executemany('INSERT INTO emissions VALUES(?,?,?,?)',((e,k,p,h) for k,p,h in rows))

    def order(self):
        stream=self.db.execute('SELECT epoch,name,pos,leaf FROM emissions ORDER BY epoch,name,pos')
        ordinal=0
        for (epoch,name),entries in groupby(stream,lambda v:v[:2]):
            peaks=[];count=0
            for _,_,pos,h in entries:
                hist.carry(count,peaks,hist.atom(pos,h),hist.join);count+=1
            ref=hist.fold(peaks,hist.join)
            self.db.execute('INSERT INTO groups VALUES(?,?,?,?,?,?,?)',
                            (route(name).to_bytes(32,'big'),epoch,ordinal,ref.first,ref.last,ref.count,ref.root))
            ordinal+=1;self.counts[epoch]+=1;self.occurrences+=count
        for i in range(1,len(self.counts)):self.counts[i]+=self.counts[i-1]
        self.db.execute('DROP TABLE emissions')

    def by_key(self):
        for k,e,i,lo,hi,c,r in self.db.execute('SELECT * FROM groups ORDER BY route,epoch'):
            yield int.from_bytes(k,'big'),e,i,hist.Ref(lo,hi,c,r)

    def row(self,v):
        self.db.execute('INSERT INTO rows VALUES(?,?,?,?,?)',(v.ordinal,v.born,v.live,v.retired,v.dead))

    def by_row(self):
        return (Row(*v) for v in self.db.execute('SELECT * FROM rows ORDER BY id'))

    def close(self):
        self.db.close()
