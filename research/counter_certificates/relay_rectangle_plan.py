"""Find a verifiable chain of nonoverlapping rank rectangles for bounded streaming of original records."""

from array import array
from ctypes import CDLL, POINTER, byref, c_int, c_uint64
from functools import lru_cache
from pathlib import Path
from tempfile import NamedTemporaryFile
import subprocess

from packed_digit_runs import require


PLACE=Path('tmp/interleaved-native-2026-11-23/rectangle.so')


def build():
    PLACE.parent.mkdir(exist_ok=True,parents=True)
    with NamedTemporaryFile(dir=PLACE.parent,delete=False) as f:
        temp=Path(f.name)
    try:
        subprocess.run(['c++','-O3','-std=c++17','-fPIC','-shared',Path(__file__).with_name('relay_rectangle_kernel.cpp'),
                        '-o',temp],check=True)
        temp.replace(PLACE)
    finally:
        temp.unlink(missing_ok=True)


@lru_cache(None)
def lib():
    fn=CDLL(str(PLACE.resolve())).relay_boxes
    ptr=POINTER(c_int)
    fn.argtypes=[ptr,c_int,c_int,c_int,ptr,ptr,POINTER(c_uint64),POINTER(c_uint64)]
    fn.restype=c_int
    return fn


def chain(ranks,width,step=1):
    n=len(ranks)
    require(0<width<=n<1<<29 and 1<=step<=width,'invalid relay rectangle budget')
    source=array('i',ranks);require(source.itemsize==4,'unsupported rank encoding')
    output=array('i',[0])*(4*(n//width))
    buf=lambda v:(c_int*len(v)).from_buffer(v)
    direction=c_int();raw=c_uint64();boxes=c_uint64()
    depth=lib()(buf(source),n,width,step,buf(output),byref(direction),byref(raw),byref(boxes))
    require(1<=depth<=len(output)//4,'failed to construct a relay rectangle certificate')
    selected=[];previous=None;witness=[]
    for j in range(depth):
        x,z,y,h=output[4*j:4*j+4]
        require(0<=x<=z<n and 0<=y<=h<n and (previous is None or
                (previous[1]<x and (h<previous[2] if direction.value else previous[3]<y))),
                'overlapping rectangle certificate')
        picks=[]
        for t in range(x,z+1):
            if y<=ranks[t]<=h:
                picks.append(t)
                if len(picks)==width:break
        require(len(picks)==width,'insufficient certified original rows')
        selected.extend(picks);previous=(x,z,y,h);witness.append(previous)
    return bool(direction.value),selected,witness,dict(candidates=raw.value,distinct=boxes.value,depth=depth)


def at_depth(ranks,k):
    n=len(ranks);require(1<=k<=n,'invalid required block depth')
    lo,hi=1,n//k
    answer=None
    while lo<=hi:
        w=(lo+hi)//2
        result=chain(ranks,w)
        if len(result[2])>=k:
            answer=w,result;lo=w+1
        else:hi=w-1
    return answer
