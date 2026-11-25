"""Reopen the same mixed master/packed checkpoint from one self-contained index plus the original raw store."""

from bisect import bisect_left
from functools import cached_property

import adaptive_incidence as hybrid
import adaptive_incidence_master as master
from incidence_directory import Row,key_id
from incidence_implicit_posting import Posting
from incidence_merkle import hash_bytes
from incidence_storage import Builder,DiskNode,DiskQuery,Reader,verified_file
from packed_digit_runs import require
from vindex_dated_storage import _packed


MAGIC = b'IncMixA1'


class MasterBuilder(Builder):
    def __init__(self,names,policy,row_heads=False):
        super().__init__(names,policy,row_heads)
        self.births = None

    def sections(self,owner,snaps,names,raw):
        self.owner = owner
        return super().sections(owner,snaps,names,raw)

    def intern_master(self,v):
        if v.h == 1:
            kid = key_id(v.name)
            if v.post == master.MARKER:
                return 4*self.key[kid]+2
            k,g,n,h = v.post
            post = self.owner.posting(k,n)
            require(post.digest == h,'inconsistent private archived posting')
            return 4*self.row(Row(k,g,n,post),v.cached)+1
        if v.cached not in self.ids['master']:
            left,right = self.intern_master(v.left),self.intern_master(v.right)
            self.remember('master',v.cached,[('mh',v.h),('ml',left),('mr',right),('mp',self.key[key_id(v.name)])],True)
        return 4*self.ids['master'][v.cached]

    def birth_handle(self,s):
        return self.intern_master(s.birth_tree) if s.birth_tree is not None else 0

    def birth_sections(self):
        return {**{k:_packed(self.cols[k]) for k in ('mh','ml','mr','mp')},'master_hash':(bytes(self.words['master']),[])}


class MasterNode:
    def __init__(self,db,handle):
        self.db = db
        self.i,self.kind = divmod(handle,4)
        require(self.kind < 3,'invalid ordered-master handle')

    @cached_property
    def slot(self):
        require(self.kind == 1,'expected live resident')
        return DiskNode(self.db,'bank',2*self.i+1)

    @cached_property
    def h(self):
        return self.db.table.number('mh',self.i) if self.kind == 0 else 1

    @cached_property
    def name(self):
        index = self.i
        if self.kind == 0:
            index = self.db.table.number('mp',self.i)
        elif self.kind == 1:
            index = self.db.table.number('rk',self.i)
        return self.db.name(index)

    @cached_property
    def post(self):
        if self.kind == 2:
            return master.MARKER
        return tuple(self.slot.value.fields())

    @cached_property
    def cached(self):
        if self.kind == 2:
            return hash_bytes(b'IncMark1',key_id(self.name))
        if self.kind == 1:
            return self.slot.digest
        return self.db.table.digest('master_hash',self.i)

    @cached_property
    def left(self):
        return MasterNode(self.db,self.db.table.number('ml',self.i)) if not self.kind else None

    @cached_property
    def right(self):
        return MasterNode(self.db,self.db.table.number('mr',self.i)) if not self.kind else None


class MixedReader(Reader):
    def birth_state(self,count,b):
        if not count:
            return None,master.EMPTY_MASTER
        v = MasterNode(self,b)
        return v,master._seal(count,v.h,v.cached)

    def request(self,key):
        i = bisect_left(range(self.d),key,key=self.name)
        found = i if i < self.d and self.name(i) == key else None
        return MixedQuery(self,key_id(key),found)


class MixedQuery(DiskQuery):
    def __init__(self,db,k,i):
        super().__init__(db,k,i)
        self.mode = 'frequency'

    def posting(self,k,n):
        require(k == self.k and self.i is not None,'unrelated resident position locator')
        return Posting(self.db,self.i,0,n)


def price(case,owner,snaps,queries,path,policy=8,*,row_heads=True):
    def read(pin,mode,t,k,lo,hi,w,bodies,*,latest):
        return hybrid.read(pin,t,k,lo,hi,w,bodies,latest=latest)
    return verified_file(case,owner,snaps,queries,path,policy,row_heads,MasterBuilder,MixedReader,MAGIC,
                         f'adaptive-{owner.ratio}',hybrid.serve,read)
