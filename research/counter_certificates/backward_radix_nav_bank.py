"""Read only two historical digest planes; derive all row coordinates from navigation."""

from functools import lru_cache
import os
from pathlib import Path
from struct import Struct
from tempfile import NamedTemporaryFile

from backward_radix_nav_wire import Source


HEADER = Struct(">8sQ")
MAGIC = b"BRBANK01"


def write(path, bank):
    path = Path(path)
    with NamedTemporaryFile(dir=path.parent,delete=False) as file:
        try:
            file.write(HEADER.pack(MAGIC,len(bank)))
            for row in bank:
                file.write(row.root)
            for row in bank:
                file.write(row.body)
            file.flush()
            os.replace(file.name,path)
        finally:
            if os.path.exists(file.name):
                os.unlink(file.name)


class Entry:
    __slots__ = ("bank","seq","_slot","_slots")
    columns = None

    def __init__(self, bank, seq):
        self.bank = bank
        self.seq = seq
        self._slot = self._slots = None

    @property
    def slot(self):
        if self._slot is None:
            self._slot = self.bank.nav.slot_at(self.seq)
        return self._slot

    @property
    def slots(self):
        if self._slots is None:
            self._slots = self.bank.nav.slots_at(self.seq)
        return self._slots

    @property
    def body(self):
        return self.bank._word(self.seq-1+self.bank.count)

    @property
    def root(self):
        return self.bank._word(self.seq-1)

    def meta(self):
        return [self.seq,self.slot,self.slots,self.body]


class RowBank:
    def __init__(self, path, navigation, *, access="mmap", cache_rows=256):
        self.source = Source(path, access)
        self.nav = navigation
        try:
            magic, self.count = HEADER.unpack(self.source.read(0,HEADER.size))
            if magic != MAGIC or self.count != self.nav.count or self.source.size != HEADER.size + 64*self.count:
                raise ValueError("invalid historical digest planes")
        except BaseException:
            self.source.close()
            raise
        self._word = lru_cache(maxsize=2*cache_rows)(self._read)
        self._row = lru_cache(maxsize=cache_rows)(lambda i: Entry(self,i+1))

    def _read(self, i):
        return self.source.read(HEADER.size+32*i,32)

    def __len__(self):
        return self.count

    def __getitem__(self, i):
        if not 0 <= i < self.count:
            raise IndexError("unaddressable historical row")
        return self._row(i)

    def stats(self):
        return dict(file_bytes=self.source.size, coordinate_words_on_disk=0, words_read=self.source.calls-1,
                    read_bytes=self.source.bytes-HEADER.size, resident_words=self._word.cache_info().currsize,
                    memoized_headers=self._row.cache_info().currsize)

    def close(self):
        self._row.cache_clear()
        self._word.cache_clear()
        self.source.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
