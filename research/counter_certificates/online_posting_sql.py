"""Durable chronological posting store with native RFC subroots and genuine old ordinal windows."""

from pathlib import Path
import sqlite3

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_external_audit import U64,VALUE,indexed_window
from vindex_history import fold,leaf,uint


class Store:
    def __init__(self,path,*,build=False):
        self.path=Path(path)
        self.states={}
        self.writable=build
        self.end=0
        if build:
            require(not self.path.exists(),'cannot replace an existing posting store')
            self.db=sqlite3.connect(self.path)
            self.db.executescript('''
                create table names(id integer primary key, name blob unique not null);
                create table posts(id integer not null, rank blob not null, pos blob not null,
                    primary key(id,rank),unique(id,pos)) without rowid;
                create table nodes(id integer not null, height integer not null, slot blob not null, digest blob not null,
                    primary key(id,height,slot)) without rowid;
            ''')
        else:
            self.db=sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True)

    def close(self):
        self.db.close()

    def publish(self,old_end,new_end,groups):
        require(self.writable and uint(new_end) and old_end==self.end and old_end<=new_end,'invalid posting update')
        updates=[]
        pending={}
        with self.db:
            for k,ps in sorted(groups.items()):
                require(ps and all(uint(p) and old_end<=p<new_end for p in ps)
                        and all(a<b for a,b in zip(ps,ps[1:])),'invalid original mapped positions')
                if k not in self.states:
                    kid=self.db.execute('insert into names(name) values(?)',(k,)).lastrowid
                    count,peaks=0,[]
                else:
                    kid,count,current=self.states[k]
                    peaks=list(current)
                positions=[]
                nodes=[]
                for p in ps:
                    positions.append((kid,U64.pack(count),U64.pack(p)))
                    node=leaf(p)
                    i=count
                    h=0
                    while True:
                        nodes.append((kid,h,U64.pack(i),node))
                        if not i&1:
                            break
                        node=TreeHash.join(peaks.pop(),node)
                        h+=1
                        i>>=1
                    peaks.append(node)
                    count+=1
                self.db.executemany('insert into posts values(?,?,?)',positions)
                self.db.executemany('insert into nodes values(?,?,?,?)',nodes)
                pending[k]=(kid,count,peaks)
                updates.append((k,VALUE.pack(kid,0,count,fold(peaks))))
        self.states.update(pending)
        self.end=new_end
        return updates

    def window(self,ticket,lo,hi,latest):
        if ticket is None:
            return None
        kid,_,n,_=ticket
        def at(i):
            row=self.db.execute('select pos from posts where id=? and rank=?',(kid,U64.pack(i))).fetchone()
            require(row is not None,'missing old ordinal')
            return U64.unpack(row[0])[0]
        def lower(t):
            row=self.db.execute('select rank from posts where id=? and pos>=? order by pos limit 1',(kid,U64.pack(t))).fetchone()
            return n if row is None else min(n,U64.unpack(row[0])[0])
        def values(a,z):
            rows=self.db.execute('select pos from posts where id=? and rank>=? and rank<? order by rank',
                                 (kid,U64.pack(a),U64.pack(z)))
            return tuple(U64.unpack(row[0])[0] for row in rows)
        def subroot(s,w):
            if w&(w-1):
                k=split_size(w)
                return TreeHash.join(subroot(s,k),subroot(s+k,w-k))
            h=w.bit_length()-1
            row=self.db.execute('select digest from nodes where id=? and height=? and slot=?',(kid,h,U64.pack(s>>h))).fetchone()
            require(row is not None,'missing archived original perfect subtree')
            return row[0]
        return indexed_window(n,lo,hi,latest,lower,at,values,subroot)
