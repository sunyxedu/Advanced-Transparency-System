"""Degree-adaptive immutable prefix sums for publicly reusable error/erasure repair sheets."""

from array import array
from ctypes import CDLL,POINTER,c_int,c_size_t,c_uint64
from functools import lru_cache
from pathlib import Path
import subprocess

from packed_digit_runs import require

P=(1<<64)-(1<<32)+1
G=7
ROOT=Path('tmp/public-repair-sheets-2026-11-22')
LIB=ROOT/'prefix-moments.so'


def build():
    ROOT.mkdir(parents=True,exist_ok=True)
    pending=LIB.with_suffix('.building')
    subprocess.run(['c++','-O3','-std=c++17','-fPIC','-shared',Path(__file__).with_name('prefix_moment_kernel.cpp'),
                    '-o',pending],check=True)
    pending.replace(LIB)


@lru_cache(None)
def library():
    f=CDLL(str(LIB.resolve())).prefix_moments
    f.argtypes=[POINTER(c_uint64),c_size_t,c_uint64,c_uint64,POINTER(c_uint64),c_size_t,c_int]
    f.restype=c_int
    return f


def transform(rows,start,low,count,*,direct=False):
    require(rows.typecode=='Q' and rows.itemsize==8 and start>=0 and low>=0 and count>=0,'invalid moment inputs')
    out=array('Q',[0])*count
    if count:
        src=(c_uint64*len(rows)).from_buffer(rows);dst=(c_uint64*count).from_buffer(out)
        require(library()(src,len(rows),start,low,dst,count,int(direct))>=0,'unsupported transform size')
    return out


@lru_cache(None)
def restore_kernel():
    f=CDLL(str(LIB.resolve())).prefix_restore
    f.argtypes=[POINTER(c_uint64),POINTER(c_uint64),c_size_t,POINTER(c_uint64),c_int]
    f.restype=c_int
    return f


def restore_positions(ids,moments,*,singletons=False):
    n=len(ids);indices=array('Q',ids);values=array('Q',moments[:n]);out=array('Q',[0])*n
    require(len(values)==n,'missing payload syndromes')
    if n:
        buffer=c_uint64*n
        require(restore_kernel()(buffer.from_buffer(indices),buffer.from_buffer(values),n,
                buffer.from_buffer(out),int(singletons))>=0,'invalid original erasure coordinates')
    return out


def stride(k,profile,limit=None):
    width=1<<k
    if profile in ('fixed','finite','envelope'):
        require(limit is not None and limit>0,'this finite-band rate requires the declared width limit')
        fixed=1<<(limit-1).bit_length()
        scaled=width<<(limit.bit_length()-1).bit_length()
        if profile=='fixed':return fixed
        if profile=='finite':return scaled
        return min(fixed,scaled,stride(k,'linear'))
    if profile=='linear':factor=(k+1)**2
    elif profile=='critical':factor=k+1
    elif profile=='dense':factor=1
    else:raise ValueError('unknown historical sampling rule')
    return width<<(factor-1).bit_length()


class Band:
    def __init__(self,k,max_degree,profile):
        self.low=(1<<k)-1
        self.count=min(1<<k,max_degree-self.low)
        self.step=stride(k,profile,max_degree)
        self.prefix=array('Q')

    def extend(self,raw,end):
        i=end-self.step;n=self.count
        if self.low==0 and self.step==1:
            self.prefix.append(((self.prefix[-1] if self.prefix else 0)+raw[i])%P)
            return
        add=transform(raw[i:end],i,self.low,n)
        prior=len(self.prefix)-n
        if prior>=0:add=array('Q',((v+self.prefix[prior+j])%P for j,v in enumerate(add)))
        self.prefix.extend(add)

    def at(self,end,count):
        if not end:return array('Q',[0])*count
        at=(end//self.step-1)*self.count
        return self.prefix[at:at+count]


class MomentArchive:
    def __init__(self,max_degree,profile='linear'):
        require(max_degree is None or type(max_degree) is int and 0<max_degree<=1<<31,'invalid moment capacity')
        require(max_degree is not None or profile in ('linear','critical','dense'),'a finite rate requires a declared degree limit')
        self.limit=max_degree;self.profile=profile
        self.raw=array('Q');self.bands=[] if max_degree is None else [Band(k,max_degree,profile) for k in range(max_degree.bit_length())]

    def mark(self):
        return len(self.raw),[len(b.prefix) for b in self.bands]

    def restore(self,mark):
        old,original=mark;del self.raw[old:];del self.bands[len(original):]
        for b,n in zip(self.bands,original,strict=True):del b.prefix[n:]

    def extend(self,values):
        mark=self.mark();old=mark[0]
        try:
            for v in values:
                require(type(v) is int and 0<=v<P,'noncanonical field word')
                self.raw.append(v)
            if self.limit is None:
                while stride(len(self.bands),self.profile)<=len(self.raw):
                    k=len(self.bands);self.bands.append(Band(k,(2<<k)-1,self.profile))
            for b in self.bands:
                for end in range((old//b.step+1)*b.step,len(self.raw)+1,b.step):b.extend(self.raw,end)
        except BaseException:
            self.restore(mark)
            raise

    def prefix(self,size,count):
        require(type(size) is int and 0<=size<=len(self.raw) and type(count) is int and
                0<=count<=(self.limit or 1<<31),'invalid prefix repair request')
        if not count:return array('Q'),0
        k=count.bit_length()-1;step=stride(k,self.profile,self.limit)
        base=size-size%step;prefix=array('Q')
        if not base:prefix=array('Q',[0])*count
        else:
            for b in self.bands[:k+1]:prefix.extend(b.at(base,min(b.count,count-b.low)))
        if size==base:return prefix,0
        delta=transform(self.raw[base:size],base,0,count)
        return array('Q',((x+y)%P for x,y in zip(prefix,delta,strict=True))),size-base

    @property
    def words(self):return sum(len(b.prefix) for b in self.bands)


if __name__=='__main__':build()
