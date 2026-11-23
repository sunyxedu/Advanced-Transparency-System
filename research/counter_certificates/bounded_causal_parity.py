"""A bounded systematic archive. The last r parity words repair any r erasures of that prefix."""

from array import array
from ctypes import CDLL, POINTER, c_int, c_size_t, c_uint64, c_void_p
from functools import lru_cache
import os
from pathlib import Path
from struct import pack, unpack
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory

from packed_digit_runs import require
from prefix_moment_archive import G, P


ROOT = Path('tmp/bounded-causal-parity-2026-11-22')
LIB = ROOT / 'native.so'
TAG = b'BCpar001'
WORD = POINTER(c_uint64)


def build():
    ROOT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=ROOT) as tmp:
        candidate = Path(tmp) / LIB.name
        subprocess.run(
            ['c++', '-O3', '-std=c++17', '-fPIC', '-shared',
             Path(__file__).with_name('bounded_causal_parity.cpp'), '-o', candidate], check=True,
        )
        candidate.replace(LIB)


@lru_cache(maxsize=1)
def kernel():
    lib = CDLL(str(LIB.resolve()))
    signatures = [
        ('causal_new', [c_size_t, c_int], c_void_p),
        ('causal_destroy', [c_void_p], None),
        ('causal_append', [c_void_p, WORD, c_size_t, WORD], c_int),
        ('causal_recover', [WORD, c_size_t, c_size_t, WORD, c_size_t, WORD, WORD], c_int),
    ]
    for name, arguments, result in signatures:
        f = getattr(lib, name)
        f.argtypes = arguments
        f.restype = result
    return lib


def native(a):
    return (c_uint64 * len(a)).from_buffer(a)


def words(values):
    a = array('Q', values)
    require(a.itemsize == 8, 'eight-byte field width needed')
    return a


def check_capacity(capacity):
    require(type(capacity) is int and 0 < capacity <= 1 << 30, 'invalid fixed erasure capacity')


class Publisher:
    def __init__(self, capacity, *, blocked=True):
        check_capacity(capacity)
        self.capacity = capacity
        self.count = 0
        self.handle = kernel().causal_new(capacity, int(blocked))
        require(self.handle, 'unsupported native capacity')

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        if self.handle:
            kernel().causal_destroy(self.handle)
            self.handle = None

    def extend(self, source):
        require(self.handle, 'closed native publisher')
        values = words(source)
        out = words([0]) * len(values)
        status = kernel().causal_append(self.handle, native(values), len(values), native(out))
        if status == -2:
            # Native allocation failed after a partial transition. No reply is returned.
            self.close()
            raise MemoryError('native append failed during a state transition')
        require(status == 0, 'invalid field word or extent')
        self.count += len(values)
        return out


def restore(source, positions, repair, capacity):
    """Recover sorted erased coordinates. All other supplied source symbols must be correct."""
    check_capacity(capacity)
    values, ids, data = map(words, (source, positions, repair))
    count = len(ids)
    require(count == len(data) and count <= min(len(values), capacity),
            'wrong number of original repair coordinates')
    out = words([0]) * count
    used = kernel().causal_recover(native(values), len(values), capacity,
                                   native(ids), count, native(data), native(out))
    require(used >= 0, 'invalid original erasure order, extent or field word')
    return out


def write_archive(path, capacity, parities):
    """Create an immutable local parity copy. Each field word occupies eight little-endian bytes."""
    check_capacity(capacity)
    data = words(parities)
    require(len(data) <= P - capacity and all(v < P for v in data), 'invalid archive field or extent')
    if sys.byteorder != 'little':
        data.byteswap()
    # Publish the fully written file once; an existing archive is never overwritten.
    with NamedTemporaryFile(dir=path.parent, suffix='.parity') as tmp:
        tmp.write(TAG + pack('>Q', capacity))
        tmp.write(data)
        tmp.flush()
        os.link(tmp.name, path)


class Historical:
    def __init__(self, path):
        self.file = path.open('rb')
        try:
            header = self.file.read(16)
            require(len(header) == 16 and header[:8] == TAG, 'wrong causal archive')
            self.capacity = unpack('>Q', header[8:])[0]
            check_capacity(self.capacity)
            length = os.fstat(self.file.fileno()).st_size - 16
            require(length % 8 == 0, 'invalid causal archive alignment')
            self.count = length // 8
            require(self.count <= P - self.capacity, 'invalid causal archive extent')
        except BaseException:
            self.file.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.file.close()

    def prefix(self, n, r):
        require(type(n) is int and type(r) is int and 0 <= n <= self.count and
                0 <= r <= min(n, self.capacity), 'outside retained repair range')
        data = os.pread(self.file.fileno(), 8 * r, 16 + 8 * (n - r)) if r else b''
        require(len(data) == 8 * r, 'incomplete retained repair archive')
        values = array('Q')
        values.frombytes(data)
        if sys.byteorder != 'little':
            values.byteswap()
        values.reverse()
        return values
