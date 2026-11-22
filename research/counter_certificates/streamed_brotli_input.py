"""Bounded in-process reader for a single original Brotli frame, using the platform decoder."""

from ctypes import CDLL,POINTER,addressof,byref,c_char,c_int,c_size_t,c_void_p,create_string_buffer
from ctypes.util import find_library
from functools import lru_cache
from io import RawIOBase


@lru_cache(maxsize=1)
def decoder():
    name=find_library('brotlidec')
    if not name:raise OSError('no installed Brotli decoder')
    lib=CDLL(name)
    lib.BrotliDecoderCreateInstance.argtypes=[c_void_p,c_void_p,c_void_p]
    lib.BrotliDecoderCreateInstance.restype=c_void_p
    lib.BrotliDecoderDestroyInstance.argtypes=[c_void_p]
    lib.BrotliDecoderDestroyInstance.restype=None
    lib.BrotliDecoderDecompressStream.argtypes=[c_void_p,POINTER(c_size_t),POINTER(c_void_p),
                                                POINTER(c_size_t),POINTER(c_void_p),POINTER(c_size_t)]
    lib.BrotliDecoderDecompressStream.restype=c_int
    return lib


class BrotliInput(RawIOBase):
    def __init__(self,stream):
        self.stream=stream;self.state=None;self.lib=decoder()
        self.state=self.lib.BrotliDecoderCreateInstance(None,None,None)
        if not self.state:raise MemoryError('failed to allocate Brotli state')
        self.remaining=c_size_t(0);self.cursor=c_void_p();self.storage=None
        self.eof=False;self.need_input=True;self.finished=False

    def readable(self):return True

    def readinto(self,dst):
        if not dst or self.finished:return 0
        out=(c_char*len(dst)).from_buffer(dst)
        cursor=c_void_p(addressof(out));room=c_size_t(len(dst))
        while room.value:
            if self.need_input and self.remaining.value==0 and not self.eof:
                block=self.stream.read(65536)
                self.eof=not block
                if block:
                    self.storage=create_string_buffer(block);self.cursor=c_void_p(addressof(self.storage))
                    self.remaining=c_size_t(len(block))
            status=self.lib.BrotliDecoderDecompressStream(self.state,byref(self.remaining),byref(self.cursor),
                                                         byref(room),byref(cursor),None)
            self.need_input=status==2
            if status==1:
                if self.remaining.value or self.stream.read(1):raise ValueError('extra bytes following original Brotli stream')
                self.finished=True;break
            if status==0 or (self.need_input and self.eof):raise ValueError('invalid or truncated original Brotli stream')
            if room.value<len(dst):break
        return len(dst)-room.value

    def close(self):
        if self.state:self.lib.BrotliDecoderDestroyInstance(self.state);self.state=None
        super().close()
