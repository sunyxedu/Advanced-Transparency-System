"""Deterministic one-sided y-bucket witnesses for every rich rectangle in a permutation."""

from array import array
from contextlib import contextmanager
from ctypes import CDLL, POINTER, byref, c_int, c_uint64, c_void_p
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess

from packed_digit_runs import require

OUTPUT=Path('tmp/relay-buckets-2026-11-23')
LIB=OUTPUT/'kernel.so'


def build():
    OUTPUT.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=OUTPUT) as tmp:
        dest=Path(tmp)/'buckets.so'
        subprocess.run(['c++','-std=c++17','-O3','-fPIC','-shared',Path(__file__).with_name('relay_bucket_kernel.cpp'),
                        '-o',dest],check=True)
        dest.replace(LIB)


@lru_cache(maxsize=1)
def kernel():
    lib=CDLL(str(LIB.resolve()))
    ints,u64=POINTER(c_int),POINTER(c_uint64)
    lib.rb_candidates.argtypes=[ints,c_int,c_int,u64,u64]
    lib.rb_candidates.restype=c_void_p
    lib.rb_near_half.argtypes=[ints,c_int,c_int,c_int,u64,u64]
    lib.rb_near_half.restype=c_void_p
    lib.rb_destroy.argtypes=[c_void_p]
    lib.rb_destroy.restype=None
    lib.rb_copy.argtypes=[c_void_p,ints,c_uint64]
    lib.rb_copy.restype=c_int
    lib.rb_chain.argtypes=[c_void_p,ints,c_uint64,ints]
    lib.rb_chain.restype=c_int
    return lib


def _ptr(data):
    return (c_int*len(data)).from_buffer(data)


@contextmanager
def _candidate_set(ranks,width,precision=0):
    require(type(width) is int and 0<width<=len(ranks)<1<<29,'invalid bucket width or source size')
    values=array('i',ranks)
    require(values.itemsize==4,'need native 32-bit rank coordinates')
    raw,total=c_uint64(),c_uint64()
    lib=kernel()
    if precision:
        require(type(precision) is int and 2<=precision<=1000000,'invalid bucket precision')
        handle=lib.rb_near_half(_ptr(values),len(values),width,precision,byref(raw),byref(total))
    else:
        handle=lib.rb_candidates(_ptr(values),len(values),width,byref(raw),byref(total))
    require(handle,'invalid rank permutation or allocation failure')
    try:
        yield lib,handle,raw.value,total.value
    finally:
        lib.rb_destroy(handle)


def boxes(ranks,width,*,precision=0):
    with _candidate_set(ranks,width,precision) as (lib,handle,_,count):
        data=array('i',[0])*(4*count)
        require(lib.rb_copy(handle,_ptr(data),count)==count,'invalid native bucket result')
    return tuple(tuple(data[j:j+4]) for j in range(0,len(data),4))


def chain(ranks,width,*,precision=0):
    """Find a longest up/down dominance chain in the candidate family."""
    capacity=len(ranks)//width if type(width) is int and width>0 else 0
    with _candidate_set(ranks,width,precision) as (lib,handle,raw,total):
        data=array('i',[0])*(4*capacity)
        direction=c_int()
        count=lib.rb_chain(handle,_ptr(data),capacity,byref(direction))
        require(1<=count<=capacity,'invalid native chain')
    path=[]
    selected=[]
    for j in range(count):
        a,b,c,d=data[4*j:4*j+4]
        require(0<=a<=b<len(ranks) and 0<=c<=d<len(ranks),'invalid native rectangle')
        if path:
            require(path[-1][1]<a and (d<path[-1][2] if direction.value else path[-1][3]<c),
                    'overlapping monotone blocks')
        used=0
        for x in range(a,b+1):
            if c<=ranks[x]<=d:
                selected.append(x)
                used+=1
                if used==width:
                    break
        require(used==width,'candidate has too few actual source points')
        path.append((a,b,c,d))
    return bool(direction.value),selected,path,dict(candidates=raw,distinct=total,depth=count)


def at_depth(ranks,depth):
    """Return width >= ceil(optimum/8) for feasible depth; intermediate widths may be nonmonotone."""
    require(type(depth) is int and 1<=depth<=len(ranks),'invalid target depth')
    low,high=1,len(ranks)//depth
    best=None
    while low<=high:
        width=(low+high)//2
        result=chain(ranks,width)
        if len(result[2])>=depth:
            best=width,result
            low=width+1
        else:
            high=width-1
    return best
