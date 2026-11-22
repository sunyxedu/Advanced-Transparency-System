"""Optional LtHash16_1024 set-comparison control over uniquely identified and strictly sorted source rows."""

from ctypes import CDLL,POINTER,c_int,c_size_t,c_uint16,c_void_p
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from struct import pack
import subprocess
from urllib.request import urlopen

ROOT=Path('tmp/temporal-native-source-2026-11-22/lthash')
LIB=ROOT/'libreorder_lthash.so'
REVISION='ed1974ea83433eba7b2d95c5dcd9ac33cb847913'
SOURCES={'blake2.h':'389bc87a83cdd9e25569a294d01a3347970d117237a66eee9df8edd6058736a4',
         'blake2-impl.h':'bc0ead7f3259a415325fa40ddebb1876f903d5062d888fc5994e8b2d9e616ec4',
         'blake2b-ref.c':'e2bf9872a8f0a51711b765936d420a7f8c34797db4d938948c24f2ddbc1dc588',
         'blake2xb-ref.c':'d19e46c7ac6da855c76a29e1b20d45fd0f091432365cab8c015bdf1a63d78d71'}
# SHA-256 of Folly crypto/test/LtHashTest.cpp addObjectWithKnownValue's full published 2,048-byte test vector.
KAT='818efcd3cea53047141f7e70379e397f4374a6e6d28804439c69de9d60220d91'


@lru_cache(maxsize=1)
def library():
    lib=CDLL(str(LIB.resolve()))
    lib.reorder_lthash_add.argtypes=[POINTER(c_uint16),c_void_p,c_size_t];lib.reorder_lthash_add.restype=c_int
    return lib


class LtSet:
    def __init__(self):
        self.state=(c_uint16*1024)();self.count=0
    def object(self,v):
        if library().reorder_lthash_add(self.state,v,len(v))!=0:raise ValueError('BLAKE2Xb expansion failed')
        self.count+=1
    def add(self,v):self.object(b'TLift001'+v)
    def seal(self):return self.count,pack('<1024H',*self.state)


def build():
    ROOT.mkdir(parents=True,exist_ok=True)
    for name,expected in SOURCES.items():
        f=ROOT/name
        data=f.read_bytes() if f.exists() else urlopen(
            'https://raw.githubusercontent.com/BLAKE2/BLAKE2/'+REVISION+'/ref/'+name,timeout=20).read()
        if sha256(data).hexdigest()!=expected:raise ValueError('different BLAKE2 reference input')
        if not f.exists():f.write_bytes(data)
    tmp=LIB.with_suffix('.building')
    subprocess.run(['cc','-std=c99','-O3','-fPIC','-shared','-I',ROOT,Path(__file__).with_name('lthash_reorder.c'),
                    ROOT/'blake2b-ref.c',ROOT/'blake2xb-ref.c','-o',tmp],check=True)
    tmp.replace(LIB)
    h=LtSet();h.object(b'a');h.object(b'hello')
    if sha256(h.seal()[1]).hexdigest()!=KAT:raise ValueError('different published Folly LtHash16 checksum')
    return sha256(LIB.read_bytes()).hexdigest()


if __name__=='__main__':print(build())
