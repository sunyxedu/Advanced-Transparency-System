"""Bounded physical size classes for relocatable immutable logical pages in a private Merkle archive."""

from bisect import bisect_left
from collections import Counter
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
from struct import Struct

from external_prefix_caps import encode,decode
from packed_digit_runs import require
from vindex_external_audit import U64
from vindex_prefix_store import write_at


META=Struct('>III')


def classes(block,limit,inverse):
    require(block%8==0 and 1<limit<=block-8 and 1<=inverse<=256,'invalid physical slot budget')
    sizes=[1]
    while sizes[-1]<limit:
        v=sizes[-1]
        sizes.append(min(limit,v+(v+inverse-1)//inverse))
    require(len(sizes)<=256,'too many physical size classes')
    return sizes


def pool_name(c):
    return f'slab-{c}'


def entry(c,slot):
    require(0<=c<256 and 0<=slot<1<<56,'physical slot outgrew locator')
    return U64.pack((c<<56)|slot)


def location(word):
    v=U64.unpack(word)[0]
    return v>>56,v&((1<<56)-1)


@contextmanager
def locked(f,exclusive):
    fcntl.flock(f.fileno(),fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
    try:
        yield
    finally:
        fcntl.flock(f.fileno(),fcntl.LOCK_UN)


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def apply_redo(path,sizes,writes,durable,*,after_file=None):
    """Replay only absolute final writes. The roots file is exposed last under the archive lock."""
    def allowed(name):
        return name in ('pages','roots') or name.startswith('slab-') and name[5:].isascii() and name[5:].isdigit() and len(name)<=8
    require(set(sizes)==set(writes) and 'roots' in sizes and all(allowed(k) for k in sizes),'bad private arena journal')
    names=sorted(k for k in sizes if k not in ('pages','roots'))+[k for k in ('pages','roots') if k in sizes]
    for name in names:
        size=sizes[name]
        require(type(size) is int and 0<=size<1<<63,'invalid private arena file size')
        file=path/name
        with file.open('r+b' if file.exists() else 'w+b',buffering=0) as fd:
            os.ftruncate(fd.fileno(),size)
            for off,data in writes[name]:
                require(type(data) is bytes and 0<=off<=size-len(data),'invalid absolute redo span')
                write_at(fd.fileno(),off,data)
            if durable:
                os.fsync(fd.fileno())
        if after_file is not None:
            after_file(name)


def recover(path,*,durable=True):
    path=Path(path)
    with (path/'arena.lock').open('rb') as guard,locked(guard,True):
        record=path/'pending'
        if not record.exists():
            return False
        sizes,writes=decode(record.read_bytes())
        apply_redo(path,sizes,writes,durable)
        record.unlink()
        if durable:
            sync_dir(path)
        return True


class Arena:
    def __init__(self,path,physical,logical,inverse,durable):
        self.path=Path(path)
        self.block=physical
        self.sizes=classes(physical,logical,inverse)
        self.durable=durable
        self.count=[0]*len(self.sizes)
        self.n_pages=0
        self.stats=Counter()
        (self.path/'arena.meta').write_bytes(META.pack(physical,logical,inverse))
        self.guard=(self.path/'arena.lock').open('xb+')
        self.sources={}

    def close(self):
        self.guard.close()
        for f in self.sources.values():
            f.close()

    def _old(self,name,offset,size):
        if name not in self.sources:
            self.sources[name]=(self.path/name).open('rb',buffering=0)
        out=os.pread(self.sources[name].fileno(),size,offset)
        require(len(out)==size,'missing current class slot')
        return out

    def _offset(self,c,j):
        stride=self.sizes[c]+8
        block,index=divmod(j,self.block//stride)
        return block*self.block+index*stride

    def _file_size(self,c):
        per=self.block//(self.sizes[c]+8)
        return ((self.count[c]+per-1)//per)*self.block

    def append_release(self,chunks,root,root_offset,*,after_file=None):
        with locked(self.guard,True):
            self._install(chunks,root,root_offset,after_file)

    def _install(self,chunks,root,root_offset,after_file):
        count=self.count.copy()
        pages=self.n_pages
        patches={}
        table={}
        touched=set()
        def lookup(pid):
            return table[pid] if pid in table else location(self._old('pages',8*pid,8))
        def read(c,j,size):
            records=patches.get((c,j),())
            if records and records[0][0]==0 and len(records[0][1])>=size:
                out=bytearray(records[0][1][:size])
                records=records[1:]
            else:
                out=bytearray(self._old(pool_name(c),self._offset(c,j),size))
            for off,data in records:
                if off<size:
                    out[off:min(size,off+len(data))]=data[:size-off]
            return bytes(out)
        moves=physical_write=0
        for group,start,data in chunks:
            pid=group.base
            c_new=bisect_left(self.sizes,start+len(data))
            require(c_new<len(self.sizes),'logical page exceeds largest size class')
            old=None if start==0 else lookup(pid)
            if old is not None and c_new==old[0]:
                c,j=old
                patches.setdefault(old,[]).append((8+start,data))
                touched.add(c)
                continue
            prefix=b'' if old is None else read(*old,8+start)[8:]
            if old is None:
                require(pid>=self.n_pages,'live logical page restarted at zero')
                pages=max(pages,pid+1)
            else:
                c,j=old
                require(c_new>c,'logical page shrank')
                touched.add(c)
                count[c]-=1
                last=count[c]
                if last!=j:
                    displaced=read(c,last,8+self.sizes[c])
                    other=U64.unpack_from(displaced)[0]
                    require(other!=pid and lookup(other)==(c,last),'stale reverse address in physical slot')
                    patches[c,j]=[(0,displaced)]
                    table[other]=(c,j)
                    moves+=len(displaced)
                patches.pop((c,last),None)
                moves+=start
            j=count[c_new]
            count[c_new]+=1
            table[pid]=c_new,j
            full=U64.pack(pid)+prefix+data+bytes(self.sizes[c_new]-start-len(data))
            patches[c_new,j]=[(0,full)]
            touched.add(c_new)
        sizes={}
        writes={}
        for c in touched:
            per=self.block//(self.sizes[c]+8)
            name=pool_name(c)
            sizes[name]=((count[c]+per-1)//per)*self.block
            writes[name]=[]
        for (c,j),vals in patches.items():
            require(j<count[c],'obsolete slot in journal')
            base=self._offset(c,j)
            writes[pool_name(c)].extend((base+off,data) for off,data in vals)
            physical_write+=sum(len(data) for _,data in vals)
        if table:
            sizes['pages']=pages*8
            writes['pages']=self._table_runs(table)
        sizes['roots']=root_offset+8
        writes['roots']=[(root_offset,U64.pack(root))]
        require(not (self.path/'pending').exists(),'previous private redo transaction requires recovery')
        blob=encode([sizes,writes])
        tmp=self.path/'pending.tmp'
        with tmp.open('wb') as f:
            f.write(blob)
            if self.durable:
                f.flush()
                os.fsync(f.fileno())
        os.replace(tmp,self.path/'pending')
        if self.durable:
            sync_dir(self.path)
        apply_redo(self.path,sizes,writes,self.durable,after_file=after_file)
        (self.path/'pending').unlink()
        if self.durable:
            sync_dir(self.path)
        self.count=count
        self.n_pages=pages
        self.stats.update(moved_bytes=moves,slot_write_bytes=physical_write,locator_updates=len(table),journal_bytes=len(blob))

    @staticmethod
    def _table_runs(table):
        groups=[]
        first=-1
        buf=bytearray()
        for idx in sorted(table):
            if idx!=first+len(buf)//8:
                if buf:
                    groups.append((first*8,bytes(buf)))
                first=idx
                buf.clear()
            buf.extend(entry(*table[idx]))
        if buf:
            groups.append((first*8,bytes(buf)))
        return groups
