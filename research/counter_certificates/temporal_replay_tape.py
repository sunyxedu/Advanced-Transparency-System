"""Incrementally parse the existing canonical GR1/GRB record transport with bounded disk-backed length handling."""

from contextlib import contextmanager
from io import BufferedReader
from pathlib import Path
from struct import pack,unpack
from tempfile import TemporaryFile
import subprocess

import zstandard
from packed_digit_runs import require


class Limited:
    def __init__(self,stream,limit):
        self.stream=stream;self.left=limit

    def read(self,size):
        require(0<=size<=self.left,'truncated or oversized replay component')
        out=self.stream.read(size)
        if len(out)<size:
            parts=[out];left=size-len(out)
            while left:
                part=self.stream.read(left);require(part,'incomplete replay transport')
                parts.append(part);left-=len(part)
            out=b''.join(parts)
        self.left-=size
        return out

    def byte(self):return self.read(1)[0]


def number(stream,first,major):
    require(first>>5==major and first&31<=27,'invalid definite CBOR item')
    code=first&31
    if code<24:return code
    size=1<<(code-24)
    n=int.from_bytes(stream.read(size),'big')
    require(n>=(24,256,1<<16,1<<32)[code-24],'overlong CBOR item')
    return n


def nat(stream):
    out=0
    for shift in range(0,64,7):
        b=stream.byte();out|=(b&127)<<shift
        if b<128:
            require(out<1<<64 and (not shift or b),'noncanonical record length')
            return out
    raise ValueError('oversized record length')


def cbor_value(stream,depth=0):
    require(depth<=2,'unexpected original signed nesting')
    first=stream.byte();major=first>>5
    if major==0:return number(stream,first,0)
    if major==2:return stream.read(number(stream,first,2))
    if major==4:
        count=number(stream,first,4)
        require(count in (2,4),'invalid original signed evidence')
        return [cbor_value(stream,depth+1) for _ in range(count)]
    raise ValueError('unsupported signed evidence')


@contextmanager
def inflated(path):
    with Path(path).open('rb',buffering=0) as f:
        tag=f.read(4)
        require(len(tag)==4 and tag[:3] in (b'GR1',b'GRB'),'unknown original packet')
        flags=tag[3]
        if tag[:3]==b'GRB':
            require(flags<3,'invalid original Brotli layout')
            from streamed_brotli_input import BrotliInput
            try:native=BrotliInput(f)
            except OSError:native=None
            if native is not None:
                with BufferedReader(native) as stream:yield flags,stream
                return
            js=("const {pipeline}=require('node:stream');"
                "pipeline(process.stdin,require('node:zlib').createBrotliDecompress(),process.stdout,"
                "e=>{if(e)process.exitCode=1})")
            with subprocess.Popen(['node','-e',js],stdin=f,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as proc:
                try:yield flags,proc.stdout
                finally:proc.stdout.close()
                require(proc.wait()==0,'invalid original Brotli stream')
        elif flags in (4,5,6):
            with zstandard.ZstdDecompressor().stream_reader(f,read_across_frames=True) as rd:yield flags-4,rd
        else:
            require(flags<3,'invalid original layout')
            yield flags,f


class Tape:
    def __init__(self,stream,layout,count,scratch,limit=1<<30):
        self.envelope=Limited(stream,limit);self.layout=layout;self.count=count;self.scratch=scratch
        require(self.envelope.byte()==0x83,'unexpected genesis packet')
        self.evidence=cbor_value(self.envelope)
        require(type(self.evidence) is list and len(self.evidence)==2 and type(self.evidence[1]) is bytes
                and len(self.evidence[1])%32==0,'incorrect signed raw prefix evidence')
        size=number(self.envelope,self.envelope.byte(),2)
        require(size<=self.envelope.left,'oversized original framing')
        self.tape=Limited(self.envelope,size)

    def __iter__(self):
        t=self.tape
        if self.layout==0:
            require(number(t,t.byte(),4)==self.count,'incorrect original record count')
        if self.layout==2:
            with TemporaryFile(dir=self.scratch) as sizes:
                for _ in range(self.count):sizes.write(pack('>Q',nat(t)))
                sizes.seek(0)
                for _ in range(self.count):yield t.read(unpack('>Q',sizes.read(8))[0])
        else:
            for _ in range(self.count):
                size=nat(t) if self.layout else number(t,t.byte(),2)
                yield t.read(size)
        require(t.left==0,'trailing bytes in record tape')

    def finish(self):
        require(self.tape.left==0,'unconsumed raw input')
        first=self.envelope.byte()
        wasm=None if first==0xf6 else self.envelope.read(number(self.envelope,first,2))
        require(self.envelope.stream.read(1)==b'','trailing original replay item')
        return wasm
