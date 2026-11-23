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
    lib.rb_destroy.argtypes=[c_void_p]
    lib.rb_destroy.restype=None
    lib.rb_copy.argtypes=[c_void_p,ints,c_uint64]
    lib.rb_copy.restype=c_int
    return lib


def _ptr(data):
    return (c_int*len(data)).from_buffer(data)


@contextmanager
def _candidate_set(ranks,width):
    require(type(width) is int and 0<width<=len(ranks)<1<<29,'invalid bucket width or source size')
    values=array('i',ranks)
    require(values.itemsize==4,'need native 32-bit rank coordinates')
    raw,total=c_uint64(),c_uint64()
    lib=kernel()
    handle=lib.rb_candidates(_ptr(values),len(values),width,byref(raw),byref(total))
    require(handle,'invalid rank permutation or allocation failure')
    try:
        yield lib,handle,raw.value,total.value
    finally:
        lib.rb_destroy(handle)


def boxes(ranks,width):
    with _candidate_set(ranks,width) as (lib,handle,_,count):
        data=array('i',[0])*(4*count)
        require(lib.rb_copy(handle,_ptr(data),count)==count,'invalid native bucket result')
    return tuple(tuple(data[j:j+4]) for j in range(0,len(data),4))
