"""Batch the installed consecutive checks at each interval using the shared native Goldilocks NTT."""

from array import array
from ctypes import CDLL, POINTER, c_int, c_size_t, c_uint64
from functools import lru_cache
from itertools import groupby
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from laminar_power_repair import PrimePowers

P = 0xffffffff00000001
OUTPUT = Path('tmp/laminar-window-repair-2026-11-23')
LIB = OUTPUT / 'power.so'


def build():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=OUTPUT) as tmp:
        lib = Path(tmp) / 'power.so'
        subprocess.run(['c++', '-std=c++17', '-O3', '-shared', '-fPIC',
                        Path(__file__).with_name('laminar_power_kernel.cpp'), '-o', lib], check=True)
        lib.replace(LIB)


@lru_cache(maxsize=1)
def _kernel():
    lib = CDLL(str(LIB.resolve()))
    word = POINTER(c_uint64)
    lib.laminar_power_groups.argtypes = [word, c_size_t, word, c_size_t, c_uint64, word, c_size_t, c_int]
    lib.laminar_power_groups.restype = c_int
    return lib


def _ptr(vector):
    return (c_uint64 * len(vector)).from_buffer(vector)


def encode(code, source, *, direct=False):
    if not isinstance(code, PrimePowers) or code.prime != P:
        raise ValueError('this native transform requires a Goldilocks power code')
    values = array('Q', source)
    if len(values) != code.plan.size or values.itemsize != 8:
        raise ValueError('wrong original field vector')
    groups = array('Q')
    for (lo, hi), group in groupby(code.layout.rows, key=lambda row: (row.lo, row.hi)):
        first = next(group)
        groups.extend((lo, hi, first.weight, code.plan.installed[lo, hi]))
    out = array('Q', [0]) * code.plan.total
    used = _kernel().laminar_power_groups(_ptr(values), len(values), _ptr(groups), len(groups)//4,
                                           code.point, _ptr(out), len(out), int(direct))
    if used < 0:
        raise ValueError('invalid native coefficient or geometric transform extent')
    return b''.join(v.to_bytes(8, 'big') for v in out), used
