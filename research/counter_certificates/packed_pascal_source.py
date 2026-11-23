"""An immutable releasable archive of consecutive q-Pascal cells; the repair server need not open original data."""

from array import array
from mmap import mmap,ACCESS_READ
from os import fstat,replace
from pathlib import Path
from struct import Struct
from sys import byteorder
from tempfile import NamedTemporaryFile
from disk_prefix_moments import little
from packed_digit_runs import require

HEAD=Struct('>8sQQ')
OFFSET=Struct('<Q')


def save(blobs,file):
    file=Path(file);temp=None;n=len(blobs.offsets)-1;m=blobs.offsets[-1]
    try:
        with NamedTemporaryFile(dir=file.parent,delete=False) as f:
            temp=f.name
            f.write(HEAD.pack(b'HQstore1',n,m))
            little(array('Q',blobs.offsets)).tofile(f)
            for a in [*blobs.headers,blobs.payload]:little(a.values).tofile(f)
        replace(temp,file);temp=None
    finally:
        if temp is not None:Path(temp).unlink(missing_ok=True)


class Tape:
    def __init__(self,mm,start,size):
        self.mm=mm;self.start=start;self.size=size;self.values=self
    def __getitem__(self,i):
        if isinstance(i,slice):
            lo,hi,step=i.indices(self.size);require(step==1,'invalid relative frequency interval')
            v=array('Q');v.frombytes(self.mm[self.start+8*lo:self.start+8*hi])
            if byteorder!='little':v.byteswap()
            return v
        require(0<=i<self.size,'invalid historical repair index')
        return OFFSET.unpack_from(self.mm,self.start+8*i)[0]
    def __len__(self):return self.size
    def prefix(self,n,r):
        require(0<=n<=self.size and r>=0,'unavailable historical check')
        v=self[n-min(n,r):n];v.reverse();return v


class PackedBlobs:
    def __init__(self,file):
        self.f=Path(file).open('rb');self.mm=None
        try:
            magic,n,m=HEAD.unpack(self.f.read(HEAD.size))
            require(magic==b'HQstore1' and fstat(self.f.fileno()).st_size==HEAD.size+8*(n+1+5*n+m),
                    'invalid shared repair archive')
            self.mm=mmap(self.f.fileno(),0,access=ACCESS_READ);self.offsets=Tape(self.mm,HEAD.size,n+1)
            require(self.offsets[0]==0 and self.offsets[n]==m,'unmatched published boundary')
            begin=HEAD.size+8*(n+1)
            self.headers=[Tape(self.mm,begin+8*i*n,n) for i in range(5)]
            self.payload=Tape(self.mm,begin+8*5*n,m)
        except BaseException:
            if self.mm is not None:self.mm.close()
            self.f.close();raise
    def sheet(self,n,*,location,lanes,payload):
        require(0<=lanes<=5 and 0<=payload<=self.offsets[n],'invalid published parity layout')
        return dict(code='qpascal',tags=[list(h.prefix(n,location)) for h in self.headers[:lanes]],
                    payload=list(self.payload.prefix(self.offsets[n],payload)))
    def __enter__(self):return self
    def __exit__(self,*exc):self.mm.close();self.f.close()
