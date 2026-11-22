"""Causal geometric evaluation at head-relative frequencies, with two archived words per row."""

from array import array
from contextlib import ExitStack
import ctypes as C
from functools import lru_cache
import os
from pathlib import Path
import struct
import subprocess
import sys

from packed_digit_runs import require
from prefix_moment_archive import P

ROOT=Path('tmp/diagonal-moments-2026-11-22')
LIB=ROOT/'core.so'
WORD=struct.Struct('<Q')
PROFILE=b'TLdiag01'
MODES=('chirp','qpascal','pascal')


def build():
    ROOT.mkdir(parents=True,exist_ok=True)
    out=LIB.with_name(f'{LIB.name}.{os.getpid()}.new')
    try:
        subprocess.run(['c++','-std=c++17','-O3','-fPIC','-shared',Path(__file__).with_name('diagonal_moment_core.cpp'),
                        '-o',out],check=True)
        out.replace(LIB)
    finally:
        out.unlink(missing_ok=True)


@lru_cache(None)
def library():
    api=C.CDLL(str(LIB.resolve()))
    w=C.c_uint64;p=C.POINTER(w)
    api.diagonal_new.argtypes=[C.c_int];api.diagonal_new.restype=C.c_void_p
    api.diagonal_free.argtypes=[C.c_void_p];api.diagonal_free.restype=None
    api.diagonal_append.argtypes=[C.c_void_p,w,w,p];api.diagonal_append.restype=C.c_int
    api.diagonal_metrics.argtypes=[C.c_void_p,p];api.diagonal_metrics.restype=None
    api.diagonal_offline.argtypes=[p,w,p,C.c_int];api.diagonal_offline.restype=C.c_int
    api.diagonal_naive.argtypes=[p,w,p,C.c_int];api.diagonal_naive.restype=C.c_int
    api.diagonal_read.argtypes=[w,w,p,p,p];api.diagonal_read.restype=C.c_int
    return api


def pointer(values):
    return (C.c_uint64*len(values)).from_buffer(values)


def offline(values,mode='chirp',*,naive=False):
    require(mode in MODES,'unknown diagonal transform')
    raw=array('Q',values)
    require(all(v<P for v in raw),'non-field offline input')
    output=array('Q',[0])*len(raw)
    compute=library().diagonal_naive if naive else library().diagonal_offline
    require(compute(pointer(raw),len(raw),pointer(output),MODES.index(mode))==0,
            'unsupported offline transform')
    return output


def read_words(fd,i,n):
    values=array('Q')
    while len(values)<n:
        data=os.pread(fd,8*min(n-len(values),1<<17),8*(i+len(values)))
        require(data and len(data)%8==0,'incomplete diagonal history')
        values.frombytes(data)
    if sys.byteorder!='little':values.byteswap()
    require(all(v<P for v in values),'noncanonical persisted field value')
    return values


class Reader:
    def __init__(self,directory):
        p=Path(directory)
        profile=(p/'format').read_bytes()
        code=profile[len(PROFILE):]
        require(profile.startswith(PROFILE) and (not code or (len(code) in (1,2) and code[0]<len(MODES)
                and (len(code)==1 or code in (b'\x01\x00',b'\x02\x00')))), 'wrong diagonal archive profile')
        self.mode=MODES[code[0] if code else 0]
        self.has_raw=len(code)<2
        with ExitStack() as opened:
            self.raw=opened.enter_context((p/'raw').open('rb',buffering=0)).fileno() if self.has_raw else None
            self.diagonal=opened.enter_context((p/'diagonal').open('rb',buffering=0)).fileno()
            self.files=opened.pop_all()

    @property
    def size(self):
        return os.fstat(self.raw if self.has_raw else self.diagonal).st_size//8

    def prefix(self,n,r,*,ascending=False):
        """Return the newest-first chirp frequencies or actual Pascal transform coefficients."""
        require(type(n) is int and type(r) is int and 0<=r<=n<=self.size and type(ascending) is bool,
                'invalid diagonal cutoff or degree')
        if not r:return array('Q'),dict(diagonal_words=0,raw_words=0)
        ds=read_words(self.diagonal,n-r,r)
        if self.mode!='chirp':
            if not ascending:ds.reverse()
            return ds,dict(diagonal_words=r,raw_words=0)
        tail=read_words(self.raw,n-r+1,r-1)
        ds.reverse();tail.reverse()
        result=array('Q',[0])*r
        require(library().diagonal_read(n,r,pointer(ds),pointer(tail),pointer(result))==0,
                'unsupported triangular correction')
        if ascending:result.reverse()
        return result,dict(diagonal_words=r,raw_words=r-1)

    def close(self):
        self.files.close()

    def __enter__(self):return self
    def __exit__(self,*_):self.close()


class Writer:
    """Publish one chronological original word and one native diagonal at every commit."""
    def __init__(self,directory,mode='chirp',*,retain_raw=None):
        require(mode in MODES,'unknown diagonal transform')
        if retain_raw is None:retain_raw=mode=='chirp'
        require(type(retain_raw) is bool and (retain_raw or mode!='chirp'),'chirp corrections require original words')
        root=Path(directory)
        root.mkdir(parents=True,exist_ok=True)
        self.size=0;self.failed=False
        self.api=library()
        with ExitStack() as cleanup, ExitStack() as opened:
            def create(name):
                path=root/name;f=opened.enter_context(path.open('xb',buffering=0))
                cleanup.callback(path.unlink,missing_ok=True);return f
            self.diagonal=create('diagonal').fileno()
            self.raw=create('raw').fileno() if retain_raw else None
            self.handle=self.api.diagonal_new(MODES.index(mode))
            require(self.handle,'cannot initialize diagonal writer')
            opened.callback(self.api.diagonal_free,self.handle)
            flags=b'' if retain_raw else b'\x00'
            create('format').write(PROFILE+bytes([MODES.index(mode)])+flags)
            self.reader=opened.enter_context(Reader(root))
            self.files=opened.pop_all();cleanup.pop_all()

    def append(self,x):
        require(not self.failed and type(x) is int and 0<=x<P,'invalid writer or field word')
        try:
            out=C.c_uint64()
            require(self.api.diagonal_append(self.handle,self.size,x,C.byref(out))==0,
                    'native diagonal plan failed')
            require(os.pwrite(self.diagonal,WORD.pack(out.value),8*self.size)==8,'short published diagonal')
            if self.raw is not None:
                require(os.pwrite(self.raw,WORD.pack(x),8*self.size)==8,'short published original word')
            self.size+=1
            return out.value
        except BaseException:
            self.failed=True
            raise

    def prefix(self,n,r,*,ascending=False):
        return self.reader.prefix(n,r,ascending=ascending)

    def metrics(self):
        require(not self.failed,'closed or failed writer')
        fields=('size','bands','last_slots','quota','total_slots','max_slots','reserved_words','completed_jobs',
                'band_slots','factor_lookahead_slots','factor_lookahead_words')
        row=(C.c_uint64*len(fields))()
        self.api.diagonal_metrics(self.handle,row)
        return dict(zip(fields,row,strict=True))

    def close(self):
        self.failed=True;self.files.close()

    def __enter__(self):return self
    def __exit__(self,*_):self.close()
