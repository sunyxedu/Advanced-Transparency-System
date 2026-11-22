"""Randomly address historic frequency bands without loading the source history or the whole parity archive."""

from array import array
from bisect import bisect_right
from os import fstat,pread,replace
from pathlib import Path
from struct import Struct
from sys import byteorder
from tempfile import NamedTemporaryFile

from packed_digit_runs import require
from prefix_moment_archive import P,stride,transform

HEADER=Struct('>8sBQQ')
PROFILES=('dense','critical','linear','fixed','finite','envelope')


def little(v):
    if byteorder=='little':return v
    out=array('Q',v);out.byteswap();return out


def save(archive,path):
    path=Path(path);tmp=None
    try:
        with NamedTemporaryFile(dir=path.parent,delete=False) as f:
            tmp=f.name;f.write(HEADER.pack(b'TLmom001',PROFILES.index(archive.profile),len(archive.raw),archive.limit or 0))
            little(archive.raw).tofile(f)
            for b in archive.bands:little(b.prefix).tofile(f)
        replace(tmp,path);tmp=None
    finally:
        if tmp is not None:Path(tmp).unlink(missing_ok=True)


class Packed:
    def __init__(self,path):
        self.file=Path(path).open('rb')
        try:
            tag,profile,self.n,limit=HEADER.unpack(self.file.read(HEADER.size))
            require(tag==b'TLmom001' and profile<len(PROFILES) and limit<=1<<31,'incorrect historical moment header')
            self.profile=PROFILES[profile];self.limit=limit or None
            offset=self.n;self.bands=[];k=0
            while (k<limit.bit_length() if limit else stride(k,self.profile)<=self.n):
                first=(1<<k)-1;length=min(1<<k,limit-first) if limit else 1<<k
                step=stride(k,self.profile,limit or None)
                self.bands.append((first,length,step,offset));offset+=self.n//step*length;k+=1
            require(HEADER.size+8*offset==fstat(self.file.fileno()).st_size,'invalid stored prefix tables')
        except BaseException:
            self.file.close();raise

    def read(self,word,n):
        v=array('Q');buffer=pread(self.file.fileno(),8*n,HEADER.size+8*word)
        require(len(buffer)==8*n,'incomplete historical archive')
        v.frombytes(buffer)
        if byteorder!='little':v.byteswap()
        require(all(x<P for x in v),'noncanonical archived word')
        return v

    def prefix(self,n,r):
        require(0<=n<=self.n and 0<=r<=(self.limit or 1<<31),'incorrect archived prefix')
        if not r:return array('Q'),dict(cached_words=0,raw_words=0)
        k=r.bit_length()-1;interval=stride(k,self.profile,self.limit);a=n-n%interval
        known=array('Q')
        if a:
            for low,num,step,offset in self.bands[:k+1]:
                known.extend(self.read(offset+(a//step-1)*num,min(num,r-low)))
        else:known=array('Q',[0])*r
        require(len(known)==r,'unavailable historical anchor')
        if a<n:
            vals=transform(self.read(a,n-a),a,0,r)
            known=array('Q',((v+w)%P for v,w in zip(known,vals,strict=True)))
        return known,dict(cached_words=r if a else 0,raw_words=n-a)

    def __enter__(self):return self
    def __exit__(self,*exc):self.file.close()


class CalendarMoments:
    """Uniform tail bound at declared issue times; each band uses the latest feasible irreversible checkpoint."""
    def __init__(self,limit,profile='linear'):
        self.limit=limit;self.profile=profile;self.raw=array('Q')
        self.ends=[[] for _ in range(limit.bit_length())];self.states=[array('Q') for _ in self.ends]

    def extend(self,values):
        values=array('Q',values);require(all(v<P for v in values),'noncanonical field word')
        end=len(self.raw)+len(values);old=len(self.raw);self.raw.extend(values)
        staged=[]
        try:
            for k,(ends,states) in enumerate(zip(self.ends,self.states,strict=True)):
                a=ends[-1] if ends else 0;low=(1<<k)-1;count=min(1<<k,self.limit-low)
                if end-a<=stride(k,self.profile,self.limit):continue
                diff=transform(self.raw[a:end],a,low,count)
                if ends:diff=array('Q',((v+w)%P for v,w in zip(states[-count:],diff,strict=True)))
                staged.append((k,diff))
            checkpoints=[(len(es),len(s)) for es,s in zip(self.ends,self.states,strict=True)]
            for k,diff in staged:self.ends[k].append(end);self.states[k].extend(diff)
        except BaseException:
            del self.raw[old:]
            if 'checkpoints' in locals():
                for k,(e,s) in enumerate(checkpoints):del self.ends[k][e:];del self.states[k][s:]
            raise

    def prefix(self,n,r):
        require(0<=n<=len(self.raw) and 0<=r<=self.limit,'invalid historical release')
        out=array('Q');oldest=n;work=0
        for k in range(r.bit_length()):
            low=(1<<k)-1;width=min(1<<k,self.limit-low);need=min(r-low,width)
            j=bisect_right(self.ends[k],n)-1;a=self.ends[k][j] if j>=0 else 0
            oldest=min(a,oldest);work+=n-a
            v=transform(self.raw[a:n],a,low,need)
            for i in range(need):out.append((v[i]+(self.states[k][j*width+i] if j>=0 else 0))%P)
        return out,dict(distinct_raw_words=n-oldest,band_raw_words=work)
