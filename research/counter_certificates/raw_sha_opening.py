"""Block-addressed openings against actual SHA-256 leaf hashes and optional authenticated chaining states."""

from ctypes import CDLL,c_int,c_size_t,c_uint64,c_void_p,create_string_buffer
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess

from packed_digit_runs import require

ROOT=Path('tmp/partial-raw-source-2026-11-23')
LIB=ROOT/'raw-sha.so'
IV=bytes.fromhex('6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19')


def build():
    ROOT.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=ROOT) as d:
        dest=Path(d)/'sha.so'
        subprocess.run(['cc','-O3','-shared','-fPIC','-Wno-deprecated-declarations',Path(__file__).with_name('raw_sha_blocks.c'),
                        '-lcrypto','-o',dest],check=True)
        dest.replace(LIB)


@lru_cache(None)
def lib():
    fn=CDLL(str(LIB.resolve())).raw_sha_segment
    fn.argtypes=[c_void_p,c_uint64,c_void_p,c_size_t,c_int,c_void_p]
    fn.restype=c_int
    return fn


def segment(state,start,data,*,final):
    require(type(start) is int and 0<=start<1<<55 and type(data) is bytes and
            (state is None or type(state) is bytes and len(state)==32),'invalid SHA chain arguments')
    result=create_string_buffer(32)
    require(lib()(state,64*start,data,len(data),final,result)==0,'invalid SHA-256 length or split')
    return result.raw


def states(row,depths):
    raw=b'\0'+row;prev=0;value=IV
    result={}
    for d in sorted(set(depths)):
        require(type(d) is int and 0<=d<=len(raw)//64,'anchor beyond data block')
        value=segment(value,prev,raw[64*prev:64*d],final=False)
        result[d]=value;prev=d
    return result


def cuts(n,required,anchors):
    """One continuation per used authenticated endpoint. A terminal continuation always binds the length."""
    require(type(n) is int and 0<=n<(1<<61)-1,'unsupported raw leaf length')
    size=n+1
    points=sorted(anchors)
    require(all(type(j) is int and 0<j<=size//64 for j in points),'bad original SHA anchor')
    needs=sorted(set(required))
    require(all(type(i) is int and 0<=i<(size+63)//64 for i in needs),'demand outside original leaf')
    at=0;parts=[]
    for end in points:
        if at<len(needs) and needs[at]<end:
            parts.append((needs[at],end))
            while at<len(needs) and needs[at]<end:at+=1
    # Even for an empty demand, process the true final padding. A partial last block is sent as well.
    parts.append((needs[at] if at<len(needs) else size//64,None))
    return parts


def prove(row,required,anchors=()):
    n=len(row);parts=cuts(n,required,anchors);raw=b'\0'+row
    st=states(row,[a for a,_ in parts])
    return [n,[[a,b,st[a] if a and a not in anchors else b'',raw[a*64:len(raw) if b is None else b*64]]
               for a,b in parts]]


def verify(opening,anchors,*,expected=None,max_bytes=1<<24):
    require(type(opening) is list and len(opening)==2,'bad original partial leaf')
    n,parts=opening
    require(type(n) is int and 0<=n<=max_bytes and type(parts) is list and parts and
            all(type(i) is int and 0<i<=(n+1)//64 and type(v) is bytes and len(v)==32 for i,v in anchors.items()),
            'invalid original extent or authenticated states')
    partial=bytearray(n);present=bytearray((n+64)//64)
    previous=-1;terminal=None;work=0;supplied=0
    for j,part in enumerate(parts):
        require(type(part) is list and len(part)==4,'malformed original SHA segment')
        a,b,advice,data=part
        require(type(a) is int and 0<=a<=(n+1)//64 and a>=previous and type(advice) is bytes and type(data) is bytes,
                'incorrect original block or state')
        final=b is None
        require(final==(j==len(parts)-1) and (final or type(b) is int and b in anchors and b>a),'unapproved SHA endpoint')
        start=64*a;stop=n+1 if final else 64*b
        require(len(data)==stop-start,'incorrect revealed interval length')
        if not a or a in anchors:
            require(not advice,'duplicate SHA start state')
            cv=IV if not a else anchors[a]
        else:
            require(len(advice)==32,'missing prefix chaining state')
            cv=advice
        value=segment(cv,a,data,final=final)
        if final:
            terminal=value
            if expected is not None:require(terminal==expected,'different original leaf')
        else:require(value==anchors[b],'different sealed original midpoint')
        if start==0:require(data[:1]==b'\0','wrong original leaf domain')
        left=max(1,start)
        if left<stop:partial[left-1:stop-1]=data[left-start:]
        for t in range(a,(stop+63)//64):present[t]=1
        previous=b if not final else (stop+63)//64
        work+=(len(data)+9+63)//64 if final else len(data)//64
        supplied+=len(data)
    return bytes(partial),bytes(present),terminal,dict(compressions=work,opened_bytes=supplied,segments=len(parts))
