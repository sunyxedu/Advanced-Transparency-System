"""Apply a common, reversible transport using only bytes reproducible from the previously delivered request."""

from ctypes import CDLL,POINTER,addressof,byref,c_int,c_size_t,c_uint,c_void_p,create_string_buffer
from ctypes.util import find_library
from functools import lru_cache
import lzma
from struct import pack,unpack_from

import zstandard

from packed_digit_runs import require


TAG=b'PX2'
NAMED=('names','fields','request')
METHODS=('brotli-dict','zstd22-dict','lzma9')
COUNT=POINTER(c_size_t);ADDR=POINTER(c_void_p)


def dictionary(sel,qwire,q):
    if sel==2:return qwire
    names=b'\x00'.join(sorted({r[3] for r in q}))
    if sel==0:return names
    require(sel==1,'unknown public dictionary')
    fields=sorted({(r[0],r[1],r[2],r[-1]) for r in q})
    return b''.join(pack('>QQ',i,n)+h+m for i,n,h,m in fields)+names


@lru_cache(maxsize=1)
def libs():
    enc=CDLL(find_library('brotlienc'));dec=CDLL(find_library('brotlidec'))
    def abi(lib,name,args,result):
        fn=getattr(lib,name);fn.argtypes=args;fn.restype=result
    for which,label in [(enc,'Encoder'),(dec,'Decoder')]:
        abi(which,'Brotli'+label+'CreateInstance',[c_void_p]*3,c_void_p)
        abi(which,'Brotli'+label+'DestroyInstance',[c_void_p],None)
    abi(enc,'BrotliEncoderPrepareDictionary',[c_int,c_size_t,c_void_p,c_int,c_void_p,c_void_p,c_void_p],c_void_p)
    abi(enc,'BrotliEncoderAttachPreparedDictionary',[c_void_p,c_void_p],c_int)
    abi(enc,'BrotliEncoderDestroyPreparedDictionary',[c_void_p],None)
    abi(enc,'BrotliEncoderSetParameter',[c_void_p,c_int,c_uint],c_int)
    abi(enc,'BrotliEncoderCompressStream',[c_void_p,c_int,COUNT,ADDR,COUNT,ADDR,COUNT],c_int)
    abi(enc,'BrotliEncoderIsFinished',[c_void_p],c_int)
    abi(dec,'BrotliDecoderAttachDictionary',[c_void_p,c_int,c_size_t,c_void_p],c_int)
    abi(dec,'BrotliDecoderDecompressStream',[c_void_p,COUNT,ADDR,COUNT,ADDR,COUNT],c_int)
    return enc,dec


def brotli(data,table,expand=None):
    enc,dec=libs();buf=create_string_buffer(data);dictionary_buf=create_string_buffer(table)
    source=c_void_p(addressof(buf));ni=c_size_t(len(data))
    cap=len(data)+len(data)//8+4096 if expand is None else max(1,expand)
    output=create_string_buffer(cap);dest=c_void_p(addressof(output));avail=c_size_t(cap);total=c_size_t()
    if expand is None:
        state=enc.BrotliEncoderCreateInstance(None,None,None);require(state,'Brotli encoder allocation failed')
        prepared=None
        try:
            prepared=enc.BrotliEncoderPrepareDictionary(0,len(table),dictionary_buf,11,None,None,None)
            require(prepared and enc.BrotliEncoderSetParameter(state,1,11) and enc.BrotliEncoderAttachPreparedDictionary(state,prepared),
                    'unavailable public Brotli dictionary')
            rc=enc.BrotliEncoderCompressStream(state,2,byref(ni),byref(source),byref(avail),byref(dest),byref(total))
            require(rc and enc.BrotliEncoderIsFinished(state) and ni.value==0,'incomplete Brotli output')
        finally:
            enc.BrotliEncoderDestroyInstance(state)
            if prepared:enc.BrotliEncoderDestroyPreparedDictionary(prepared)
    else:
        state=dec.BrotliDecoderCreateInstance(None,None,None);require(state,'Brotli decoder allocation failed')
        try:
            require(dec.BrotliDecoderAttachDictionary(state,0,len(table),dictionary_buf),'wrong public Brotli dictionary')
            rc=dec.BrotliDecoderDecompressStream(state,byref(ni),byref(source),byref(avail),byref(dest),byref(total))
            require(rc==1 and ni.value==0 and total.value==expand,'wrong original Brotli length or trailing bytes')
        finally:dec.BrotliDecoderDestroyInstance(state)
    return output.raw[:total.value]


def encode(data,table,selector,method,layout):
    require(layout in (0,1,2,3) and method in (0,1,2) and selector in (0,1,2),'bad conditional transport')
    if method==0:compressed=brotli(data,table)
    elif method==1:compressed=zstandard.ZstdCompressor(level=22,dict_data=zstandard.ZstdCompressionDict(table,dict_type=zstandard.DICT_TYPE_RAWCONTENT)).compress(data)
    else:compressed=lzma.compress(data,preset=9)
    return TAG+bytes([layout,method,selector])+pack('>I',len(data))+compressed


def decode(wire,qwire,q,raw):
    require(len(wire)>=10 and wire[:3]==TAG,'invalid conditional data')
    layout,method,selector=wire[3:6];require(method<=2 and selector<=2 and (layout<3 if raw else layout==3),'invalid public-dictionary selector')
    n=unpack_from('>I',wire,6)[0];require(n<=1<<28,'excessive conditional transport')
    table=dictionary(selector,qwire,q);src=wire[10:]
    if method==0:data=brotli(src,table,n)
    elif method==1:
        require(zstandard.frame_content_size(src)==n,'different Zstandard output length')
        data=zstandard.ZstdDecompressor(dict_data=zstandard.ZstdCompressionDict(table,dict_type=zstandard.DICT_TYPE_RAWCONTENT)).decompress(src,allow_extra_data=False)
    else:
        reader=lzma.LZMADecompressor(memlimit=1<<29);data=reader.decompress(src,max_length=n+1)
        require(reader.eof and not reader.unused_data,'truncated or trailing LZMA data')
    require(len(data)==n,'different decompressed message size')
    return b'GR1'+bytes([layout])+data if raw else b'CU0'+data
