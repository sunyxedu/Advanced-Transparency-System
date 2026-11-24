"""A live native Merkle archive with stable logical addresses and densely packed movable slots."""

import os
from pathlib import Path

from external_prefix_caps import decode
from native_slab_arena import Arena,META,classes,location,locked,pool_name
from native_version_pages import HEADER,LINKS,OUTSIDE
from online_native_pages import LiveReader,OnlinePages
from packed_digit_runs import require
from vindex_external_audit import U64


MAGIC=b'VIslab01'


class SlabPages(OnlinePages):
    magic=MAGIC

    def __init__(self,path,*,growth_denominator=4,**kwargs):
        super().__init__(path,**kwargs)
        try:
            self.arena=Arena(path,self.physical,self.logical,growth_denominator,self.durable)
            self.files.callback(self.arena.close)
        except BaseException:
            self.close()
            raise
        self.next_page=0

    def _reserve(self,pool,live_upper):
        require(live_upper*self.inverse_slack<=self.logical,'address band exceeds its declared live cap')
        pool.base=self.next_page
        self.next_page+=1
        pool.reserved=self.logical

    def _pin(self,pool,pos):
        p=pool.base<<self.bits | pos
        require(p<OUTSIDE-1,'logical address width exhausted')
        return p

    def _commit(self,chunks,home):
        if self.durable:
            for k in ('keys','values'):
                os.fsync(self.f[k].fileno())
        self.arena.append_release(chunks,home,os.fstat(self.f['roots'].fileno()).st_size)
        self.end=self.arena.n_pages*U64.size+sum(self.arena._file_size(i) for i in range(len(self.arena.count)))


class SlabReader(LiveReader):
    magic=MAGIC

    def __init__(self,path,original_fields,*,physical_block=None):
        self.path=Path(path)
        self.pending=None
        block,logical,den=META.unpack((self.path/'arena.meta').read_bytes())
        require(physical_block is None or block==physical_block,'different physical slot granularity')
        super().__init__(path,original_fields,physical_block=block)
        try:
            require(logical==self.budget,'mismatched logical page capacity')
            self.caps=classes(block,logical,den)
            self.guard=self.stack.enter_context((self.path/'arena.lock').open('rb'))
            with locked(self.guard,False):
                self._journal()
                self.epochs=(self._length('roots')-HEADER.size)//8
        except BaseException:
            self.close()
            raise

    def _journal(self):
        journal=self.path/'pending'
        self.pending=decode(journal.read_bytes()) if journal.exists() else None

    def _length(self,k):
        if self.pending is not None and k in self.pending[0]:
            return self.pending[0][k]
        if k in self.f:
            return os.fstat(self.f[k].fileno()).st_size
        return (self.path/k).stat().st_size

    def _read(self,k,off,size):
        file=self.path/k
        if k not in self.f and file.exists():
            self.f[k]=self.stack.enter_context(file.open('rb',buffering=0))
        data=os.pread(self.f[k].fileno(),size,off) if k in self.f else b''
        if self.pending is not None and k in self.pending[1]:
            # A failed physical install can still serve the committed post-image without write access.
            require(0<=off and off+size<=self.pending[0][k],'out-of-range transaction overlay')
            out=bytearray(data+bytes(size-len(data)))
            for a,patch in self.pending[1][k]:
                l,r=max(a,off),min(a+len(patch),off+size)
                if l<r:
                    out[l-off:r-off]=patch[l-a:r-a]
            data=bytes(out)
        require(len(data)==size,'incomplete private slot file')
        return data

    def _take(self,k,offset,size):
        if self.pending is None or k not in self.pending[0]:
            return super()._take(k,offset,size)
        self.stats[k+'_bytes']+=size
        self.stats[k+'_calls']+=1
        return self._read(k,offset,size)

    def _locate(self,ptr,cache,physical):
        pid,off=divmod(ptr,1<<self.bits)
        if pid not in cache:
            block=self.physical_block
            addr=pid*8
            j=addr//block
            require(addr%block<=block-8,'unaligned physical locator table')
            if ('pages',j) not in physical:
                at=j*block
                n=min(block,self._length('pages')-at)
                require(n>0,'unavailable logical slot')
                physical['pages',j]=self._read('pages',at,n)
                self.stats['locator_calls']+=1
                self.stats['locator_bytes']+=n
            table=physical['pages',j]
            c,k=location(table[addr%block:addr%block+8])
            require(c<len(self.caps),'invalid physical slot class')
            stride=self.caps[c]+8
            b,i=divmod(k,block//stride)
            if (c,b) not in physical:
                physical[c,b]=self._read(pool_name(c),b*block,block)
                self.stats['pages_calls']+=1
                self.stats['pages_bytes']+=block
            contents=physical[c,b]
            start=i*stride
            require(U64.unpack_from(contents,start)[0]==pid,'physical reverse locator differs')
            cache[pid]=contents[start+8:start+stride]
        page=cache[pid]
        require(off+LINKS.size<=len(page),'invalid local row reference')
        return page,off

    def batch(self,epoch,keys):
        with locked(self.guard,False):
            self._journal()
            return super().batch(epoch,keys)
