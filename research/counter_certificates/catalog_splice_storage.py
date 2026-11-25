"""Bit-packed exact historical catalogue rows with common original leaves and old-root addressing."""

from functools import cached_property
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from catalog_splice_epoch import peak_sizes
from native_parent_words import present
from ordered_catalog_splice import Head
from packed_digit_runs import require
from vindex_dated_storage import _Sections, _packed, _rank, _write


COMMON = b'CATsrc01'
LAYOUT = b'CATdag01'


def write_common(path, leaves, raw_hashes, calendar, *, embed_raw=True):
    path = Path(path)
    path.parent.mkdir(exist_ok=True,parents=True)
    names = sorted({v.head.lo[0] for v in leaves})
    by_name = {k:i for i,k in enumerate(names)}
    offsets = [0]
    for k in names:
        offsets.append(offsets[-1]+len(k))
    keys,positions = [],[]
    for v in leaves:
        k,p = v.head.lo
        require(v.head.n == 1 and v.head.body == raw_hashes[p], 'different shared raw source leaf')
        keys.append(by_name[k])
        positions.append(p)
    sections = {
        'names':(b''.join(names),[]), 'offset':_packed(offsets), 'keys':_packed(keys), 'positions':_packed(positions),
        'raw':(b''.join(raw_hashes) if embed_raw else b'',[]), 'raw_dates':_packed(t for t,_ in calendar),
        'occ_dates':_packed(n for _,n in calendar)}
    with NamedTemporaryFile(dir=path.parent,prefix='.'+path.name,delete=False) as stream:
        tmp = Path(stream.name)
    try:
        size = _write(tmp,COMMON,[len(leaves),len(raw_hashes),embed_raw],sections)
        os.replace(tmp,path)
        return size
    finally:
        tmp.unlink(missing_ok=True)


class Writer:
    def __init__(self, leaves):
        self.ids = {v.head.digest:2*i+1 for i,v in enumerate(leaves)}
        require(len(self.ids) == len(leaves), 'duplicate original occurrence leaf')
        self.leaf_no = {v.head.lo:i for i,v in enumerate(leaves)}
        self.a, self.b, self.n, self.height = [],[],[],[]
        self.lo,self.hi,self.bodies = [],[],bytearray()
        self.roots = [[2*i+1 for i in range(len(leaves))]]
        self.explicit = 0

    def intern(self,node):
        stack = [(node,False)]
        while stack:
            v,done = stack.pop()
            h = v.head
            if h.digest in self.ids:
                continue
            require(v.left is not None and v.right is not None, 'new opaque node in the writable history')
            if not done:
                stack.extend(((v,True),(v.right,False),(v.left,False)))
                continue
            handle = 2*len(self.a)
            self.a.append(self.ids[v.left.head.digest])
            self.b.append(self.ids[v.right.head.digest])
            self.n.append(h.n)
            self.height.append(h.height)
            self.lo.append(self.leaf_no[h.lo])
            self.hi.append(self.leaf_no[h.hi])
            self.bodies.extend(h.body)
            self.ids[h.digest] = handle
        return self.ids[node.head.digest]

    def catalogue(self, left,right,node,pieces):
        h = node.head.n.bit_length()-1
        require(node.head.n == 1 << h, 'wrong temporal interval length')
        if h == len(self.roots):
            self.roots.append([])
        self.roots[h].append(self.intern(node))
        self.explicit += node.head.n-1

    def node_sections(self):
        return {'left':_packed(self.a), 'right':_packed(self.b), 'counts':_packed(self.n), 'heights':_packed(self.height),
                'lo':_packed(self.lo), 'hi':_packed(self.hi), 'body':(bytes(self.bodies),[])}

    def write(self,path,identity):
        starts = [0]
        for layer in self.roots:
            starts.append(starts[-1]+len(layer))
        return _write(path,LAYOUT,[identity,len(self.a)],{
            **self.node_sections(),
            'level_starts':_packed(starts), 'roots':_packed(x for row in self.roots for x in row)})


class IssuedWriter(Writer):
    def __init__(self, leaves):
        super().__init__(leaves)
        self.issued = {}
        self.starts = [0]
        for j in range(len(leaves).bit_length()):
            self.starts.append(self.starts[-1]+(len(leaves) >> j))
        self.roots.clear()

    def issue(self,n,peaks):
        a = 0
        for size,node in zip(peak_sizes(n),peaks,strict=True):
            j = size.bit_length()-1
            i = self.starts[j]+(a >> j)
            handle = self.intern(node)
            require(i not in self.issued or self.issued[i] == handle, 'previously issued peak changed')
            if i not in self.issued:
                self.issued[i] = handle
                self.explicit += size-1
            a += size

    def write(self,path,identity):
        mask = bytearray(self.starts[-1])
        for i in self.issued:
            mask[i] = 1
        return _write(path,LAYOUT,[identity,len(self.a)],{**self.node_sections(), 'level_starts':_packed(self.starts),
                      'rootmask':_rank(mask),'roots':_packed(self.issued[i] for i in sorted(self.issued))})


class SingleWriter(Writer):
    def __init__(self, leaves):
        super().__init__(leaves)
        self.roots.clear()
        self.heads = {}

    def issue(self,n,peaks):
        require(len(peaks) == int(n != 0),'wrong issued cumulative layout')
        if n:
            root = self.intern(peaks[0])
            if n not in self.heads:
                self.heads[n] = root
                self.explicit += n-1
            require(self.heads[n] == root,'old cumulative root changed')

    def write(self,path,identity):
        endpoints = sorted(self.heads)
        return _write(path,LAYOUT,[identity,len(self.a)],{**self.node_sections(),'single_ns':_packed(endpoints),
                      'roots':_packed(self.heads[n] for n in endpoints)})


class DiskNode:
    def __init__(self, query, handle):
        self.query,self.handle = query,handle

    @cached_property
    def head(self):
        i = self.handle//2
        db = self.query.db
        if self.handle & 1:
            coord = self.query.coordinate(i)
            return Head(1,0,coord,coord,db.raw_digest(coord[1]))
        tab = db.layout
        return Head(tab.number('counts',i), tab.number('heights',i),self.query.coordinate(tab.number('lo',i)),
                    self.query.coordinate(tab.number('hi',i)),tab.digest('body',i))

    @cached_property
    def left(self):
        return self.query.child(self.handle,'left')

    @cached_property
    def right(self):
        return self.query.child(self.handle,'right')


class Query:
    def __init__(self, db):
        self.db = db
        self.objects,self.coords,self.names = {},{},{}

    def at(self, handle):
        if handle not in self.objects:
            self.objects[handle] = DiskNode(self,handle)
        return self.objects[handle]

    def child(self, handle, side):
        return None if handle & 1 else self.at(self.db.layout.number(side,handle//2))

    def coordinate(self, i):
        if i not in self.coords:
            src = self.db.source
            k = src.number('keys',i)
            if k not in self.names:
                a,b = src.number('offset',k),src.number('offset',k+1)
                self.names[k] = src.take(src.tables['names'][0]+a,b-a)
            self.coords[i] = self.names[k],src.number('positions',i)
        return self.coords[i]

    def peaks(self, n):
        require(0 <= n <= self.db.source.config[0], 'invalid normalized prefix date')
        tbl = self.db.layout
        if 'single_ns' in tbl.tables:
            if not n:
                return []
            size = tbl.tables['single_ns'][2]
            a,b = 0,size
            while a < b:
                m = (a+b)//2
                if tbl.number('single_ns',m) < n:
                    a = m+1
                else:
                    b = m
            require(a < size and tbl.number('single_ns',a) == n,'unissued cumulative endpoint')
            return [self.at(tbl.number('roots',a))]
        a = 0
        roots = []
        for size in peak_sizes(n):
            j = size.bit_length()-1
            index = tbl.number('level_starts',j)+(a >> j)
            if 'rootmask' in tbl.tables:
                known,rank = present(tbl,'rootmask',index)
                require(known,'requested peak never appeared in this issued calendar')
                index = rank-1
            roots.append(self.at(tbl.number('roots',index)))
            a += size
        return roots


class Archive:
    def __init__(self, common, layout, identity, *, raw_digest=None):
        self.source = _Sections(common,(COMMON,),mapped=True,meter=False)
        try:
            self.layout = _Sections(layout,(LAYOUT,),mapped=True,meter=False)
            if self.layout.config[0] != identity or not self.source.config[2] and raw_digest is None:
                self.layout.close()
                raise ValueError('wrong catalogue identity or missing original raw archive')
            self.raw_digest = raw_digest if raw_digest is not None else lambda i:self.source.digest('raw',i)
        except BaseException:
            self.source.close()
            raise

    def query(self):
        return Query(self)

    def close(self):
        self.layout.close()
        self.source.close()
