"""Delayed historical moment checkpoints with a bounded native work quota on each append."""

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
from prefix_moment_archive import LIB as READER_LIB, P, ROOT, build as build_reader, stride, transform

LIB = ROOT / 'paced-prefix-moments.so'
HEADER = struct.Struct('>8sIBB')
WORD = struct.Struct('<Q')
PROFILES = ('dense', 'critical', 'linear')


def build():
    ROOT.mkdir(parents=True, exist_ok=True)
    if not READER_LIB.is_file():
        build_reader()
    tmp = LIB.with_name(f'{LIB.name}.{os.getpid()}.building')
    try:
        subprocess.run(['c++', '-std=c++17', '-O3', '-fPIC', '-shared',
                        Path(__file__).with_suffix('.cpp'), '-o', tmp], check=True)
        tmp.replace(LIB)
    finally:
        tmp.unlink(missing_ok=True)


@lru_cache(None)
def native():
    lib = C.CDLL(str(LIB.resolve()))
    lib.paced_moment_new.argtypes = [C.c_uint64, C.c_uint64, C.c_uint64, C.c_int, C.c_int]
    lib.paced_moment_new.restype = C.c_void_p
    lib.paced_moment_free.argtypes = [C.c_void_p]
    lib.paced_moment_free.restype = None
    lib.paced_moment_add.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64]
    lib.paced_moment_add.restype = C.c_int
    lib.paced_moment_metrics.argtypes = [C.c_void_p, C.POINTER(C.c_uint64)]
    lib.paced_moment_metrics.restype = None
    return lib


def read_words(fd, start, count):
    words = array('Q')
    while len(words) < count:
        length = min(count - len(words), 1 << 17)
        data = os.pread(fd, 8 * length, 8 * (start + len(words)))
        require(data and len(data) % 8 == 0, 'short published moment prefix')
        words.frombytes(data)
    if sys.byteorder != 'little':
        words.byteswap()
    require(all(v < P for v in words), 'invalid persisted Goldilocks word')
    return words


def geometry(capacity, profile, matched_tail=False):
    require(type(capacity) is int and 0 < capacity <= 1 << 31 and profile in PROFILES,
            'invalid fixed moment capacity or stride')
    specs = [((1 << k) - 1, min(1 << k, capacity + 1 - (1 << k)),
              max(1, stride(k, profile) >> int(matched_tail)))
             for k in range(capacity.bit_length())]
    require(all(w + d - 1 <= 1 << 32 for _, d, w in specs), 'required transform exceeds field roots')
    return specs


class Reader:
    """Read any committed prefix, including old pins while a newer job is incomplete."""

    def __init__(self, directory):
        root = Path(directory)
        magic, self.limit, profile, self.mode = HEADER.unpack((root / 'format').read_bytes())
        require(magic == b'TLpace01' and profile < len(PROFILES) and self.mode in (0, 1, 2),
                'incorrect paced moment file')
        self.specs = geometry(self.limit, PROFILES[profile], self.mode == 2)
        with ExitStack() as opened:
            self.raw = opened.enter_context((root / 'raw').open('rb', buffering=0)).fileno()
            self.bands = [opened.enter_context((root / f'band{k}').open('rb', buffering=0)).fileno()
                          for k in range(len(self.specs))]
            self._files = opened.pop_all()

    @property
    def size(self):
        # A short final raw word cannot commit that row.
        return os.fstat(self.raw).st_size // 8

    def prefix(self, n, r):
        require(type(n) is int and 0 <= n <= self.size and type(r) is int and 0 <= r <= self.limit,
                'prefix exceeds committed source or configured degree')
        if not r:
            return array('Q'), dict(anchor=n, raw_words=0, cached_words=0)
        k = r.bit_length() - 1
        w = self.specs[k][2]
        lag = self.mode != 0 and (self.mode != 2 or k != 0)
        anchor = max(0, n // w - int(lag)) * w
        stored = array('Q')
        if anchor:
            for fd, (low, count, width) in zip(self.bands[:k+1], self.specs[:k+1], strict=True):
                assert anchor % width == 0
                stored.extend(read_words(fd, (anchor // width - 1) * count, min(count, r - low)))
        else:
            stored = array('Q', [0]) * r
        start = anchor
        while start < n:
            count = min(n - start, (1 << 32) - r + 1)
            delta = transform(read_words(self.raw, start, count), start, 0, r)
            stored = array('Q', ((x+y) % P for x, y in zip(stored, delta, strict=True)))
            start += count
        return stored, dict(anchor=anchor, raw_words=n-anchor, cached_words=r if anchor else 0)

    def close(self):
        self._files.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Writer:
    """A single writer; committed old prefixes remain visible after an interrupted append."""

    def __init__(self, directory, max_degree, profile='linear', *, eager=False, matched_tail=False):
        self.root = Path(directory)
        require(type(eager) is bool and type(matched_tail) is bool and not (eager and matched_tail),
                'unknown moment publication mode')
        self.specs = geometry(max_degree, profile, matched_tail)
        self.root.mkdir(parents=True, exist_ok=True)
        self.size = 0
        self.failed = False
        self.handles = []
        lib = native()
        self._add = lib.paced_moment_add
        with ExitStack() as cleanup, ExitStack() as opened:
            def create(name):
                path = self.root / name
                handle = opened.enter_context(path.open('xb', buffering=0))
                cleanup.callback(path.unlink, missing_ok=True)
                return handle

            self.raw = create('raw').fileno()
            for k, (low, count, width) in enumerate(self.specs):
                fd = create(f'band{k}').fileno()
                handle = lib.paced_moment_new(width, low, count, fd, eager or (matched_tail and k == 0))
                if not handle:
                    raise ValueError('unsupported or unallocatable native NTT plan')
                opened.callback(lib.paced_moment_free, handle)
                self.handles.append(handle)
            config = create('format')
            mode = 2 if matched_tail else int(not eager)
            config.write(HEADER.pack(b'TLpace01', max_degree, PROFILES.index(profile), mode))
            self.reader = opened.enter_context(Reader(self.root))
            self._files = opened.pop_all()
            cleanup.pop_all()

    def append(self, value):
        require(not self.failed and type(value) is int and 0 <= value < P and self.size < P - 2,
                'invalid paced writer or source field element')
        try:
            for handle in self.handles:
                require(self._add(handle, self.size, value) == 0, 'native moment job failed')
            # Every promised prefix in every band is available before increasing
            # raw length, the single-writer publication marker.
            require(os.pwrite(self.raw, WORD.pack(value), self.size * 8) == 8, 'short original word write')
            self.size += 1
        except BaseException:
            self.failed = True
            raise

    def prefix(self, n, r):
        return self.reader.prefix(n, r)

    def metrics(self):
        names = ('ntt', 'job_slots', 'quota', 'completed', 'last_slots', 'last_writes',
                 'total_slots', 'setup_butterflies', 'native_buffer_words')
        result = []
        for handle in self.handles:
            out = (C.c_uint64 * len(names))()
            native().paced_moment_metrics(handle, out)
            result.append(dict(zip(names, out, strict=True)))
        return result

    def close(self):
        self.failed = True
        self._files.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
