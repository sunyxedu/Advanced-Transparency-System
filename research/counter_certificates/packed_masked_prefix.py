"""Physical storage of exact per-degree anchors, including a locator for irregular issuance calendars."""

from array import array
from mmap import mmap,ACCESS_READ
from os import fstat,replace
from pathlib import Path
from struct import Struct
from sys import byteorder
from tempfile import NamedTemporaryFile

from disk_prefix_moments import little
from masked_prefix_archive import OptimalArchive
from packed_digit_runs import require

META=Struct('>8sQQB')
WORD=Struct('<Q')


def save(opt,path):
    path=Path(path);tmp=None
    try:
        with NamedTemporaryFile(dir=path.parent,delete=False) as f:
            tmp=f.name;f.write(META.pack(b'HRmask01',len(opt.raw),len(opt.budgets),opt.regular))
            little(array('Q',opt.budgets)).tofile(f);little(opt.raw).tofile(f)
            for j,v in enumerate(opt.values):
                if not opt.regular:f.write(WORD.pack(len(v)));little(opt.ends[j]).tofile(f)
                little(v).tofile(f)
        replace(tmp,path);tmp=None
    finally:
        if tmp is not None:Path(tmp).unlink(missing_ok=True)


class Slice:
    def __init__(self,mapping,offset,count):
        self.mm=mapping;self.offset=offset;self.count=count

    def __len__(self):return self.count

    def __getitem__(self,i):
        if isinstance(i,slice):
            lo,hi,step=i.indices(self.count);require(step==1,'invalid interval read')
            v=array('Q');v.frombytes(self.mm[self.offset+8*lo:self.offset+8*hi])
            if byteorder!='little':v.byteswap()
            return v
        require(type(i) is int and 0<=i<self.count,'out-of-bounds archive cell')
        return WORD.unpack_from(self.mm,self.offset+8*i)[0]


class PackedOptimal:
    prefix=OptimalArchive.prefix

    def __init__(self,path):
        self.file=Path(path).open('rb');self.mm=None
        try:
            magic,n,r,reg=META.unpack(self.file.read(META.size))
            size=fstat(self.file.fileno()).st_size
            require(magic==b'HRmask01' and reg in (0,1) and 0<r<=1<<31 and META.size+8*(n+r)<=size,'bad optimal archive')
            self.regular=bool(reg);self.mm=mmap(self.file.fileno(),0,access=ACCESS_READ);at=META.size
            self.budgets=Slice(self.mm,at,r)[:];at+=8*r
            self.raw=Slice(self.mm,at,n);at+=8*n
            self.ends=[];self.values=[]
            for g in self.budgets:
                if reg:count=n//(g+1)
                else:
                    count=WORD.unpack_from(self.mm,at)[0];at+=8
                    require(count<=n,'incorrect number of stored releases')
                    self.ends.append(Slice(self.mm,at,count));at+=8*count
                self.values.append(Slice(self.mm,at,count));at+=8*count
                require(at<=size,'invalid table boundary')
            require(at==size,'trailing historical cells')
        except BaseException:
            if self.mm is not None:self.mm.close()
            self.file.close();raise

    def __enter__(self):return self
    def __exit__(self,*exc):self.mm.close();self.file.close()
