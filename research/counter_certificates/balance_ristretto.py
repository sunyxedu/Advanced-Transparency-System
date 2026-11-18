"""Pairing-free prime-order group option for native balance directory checks."""

from ctypes import CDLL, c_int, c_void_p, create_string_buffer
from ctypes.util import find_library
from hashlib import sha512

from packed_digit_runs import require


class Ristretto:
    zero = bytes(32)

    def __init__(self):
        path = find_library("sodium")
        if path is None:
            raise RuntimeError("the native Ristretto profile requires libsodium")
        so = CDLL(path)
        so.sodium_init.argtypes = []
        so.sodium_init.restype = c_int
        require(so.sodium_init() >= 0, "libsodium initialization failed")
        self.valid = so.crypto_core_ristretto255_is_valid_point
        self.from_hash = so.crypto_core_ristretto255_from_hash
        self.plus = so.crypto_core_ristretto255_add
        self.minus = so.crypto_core_ristretto255_sub
        for fn, count in ((self.valid,1),(self.from_hash,2),(self.plus,3),(self.minus,3)):
            fn.argtypes = [c_void_p]*count
            fn.restype = c_int

    def check(self,value):
        require(type(value) is bytes and len(value) == 32 and self.valid(value) == 1,
                "invalid Ristretto element")

    def token(self,message):
        output = create_string_buffer(32)
        uniform = sha512(b"BRRIST01"+message).digest()
        require(self.from_hash(output,uniform) == 0,"Ristretto encoding failed")
        return output.raw

    def _combine(self,fn,a,b):
        require(type(a) is bytes and len(a) == 32 and type(b) is bytes and len(b) == 32,
                "invalid Ristretto input width")
        output = create_string_buffer(32)
        require(fn(output,a,b) == 0,"invalid Ristretto point")
        return output.raw

    def add(self,a,b):
        return self._combine(self.plus,a,b)

    def subtract(self,a,b):
        return self._combine(self.minus,a,b)
