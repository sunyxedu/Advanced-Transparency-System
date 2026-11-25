"""Direct per-row control with zero masks and either absolute or backward ordinals."""

from pathlib import Path
from struct import Struct

from backward_radix_nav_wire import Source, bytes_for, integer, packed_values
from backward_radix_rows import digit, digit_layout

HEADER = Struct(">8sBQB")
MAGIC = b"BRLIT001"


def positions(row, profile):
    for j, (z, bits) in enumerate(digit_layout(row.slots, profile)):
        base = (row.slot >> (z + bits)) << bits
        valid = min(1 << bits, ((row.slots - 1) >> z) + 1 - base)
        own = digit(row.slot, z, bits)
        for c in range(valid):
            if c != own:
                yield j, c


def record(row, profile, ids):
    fields = [ids[j][c] for j, c in positions(row, profile)]
    if not any(fields):
        return b"\x00"
    mask = sum(1 << i for i, v in enumerate(fields) if v)
    bitmap = integer(mask, (len(fields) + 7) // 8)
    candidates = []
    for relative in (False, True):
        values = [(row.seq - v if relative and v else v) for v in fields]
        bits = max(values).bit_length()
        flags = 1 + 2 * int(relative)
        candidates.append(bytes((flags, bits)) + packed_values(values, bits))
        candidates.append(bytes((flags + 1, bits)) + bitmap + packed_values((v for v in values if v), bits))
    return min(candidates, key=len)


def write(path, bank, profile, capture):
    records = [record(row, profile, capture(row)) for row in bank]
    size = sum(map(len, records))
    width = bytes_for(size)
    cursor = 0
    with open(path, "wb") as file:
        file.write(HEADER.pack(MAGIC, profile, len(bank), width))
        file.write(integer(0, width))
        for r in records:
            cursor += len(r)
            file.write(integer(cursor, width))
        file.writelines(records)
    return dict(file_bytes=Path(path).stat().st_size, offset_bytes=(len(bank) + 1) * width,
                payload_bytes=size, header_bytes=HEADER.size)


class Literal:
    def __init__(self, path, access="mmap"):
        self.source = Source(path, access)
        magic, self.profile, self.count, self.width = HEADER.unpack(self.source.read(0, HEADER.size))
        if magic != MAGIC or not 1 <= self.width <= 8:
            self.close()
            raise ValueError("invalid direct historical table")
        self.base = HEADER.size + (self.count + 1) * self.width
        if self.base + self.source.number(HEADER.size + self.count * self.width, self.width) != self.source.size:
            self.close()
            raise ValueError("truncated direct historical table")
        self.initial_reads = self.source.calls
        self.initial_bytes = self.source.bytes

    def lookup(self, row):
        if not 1 <= row.seq <= self.count:
            raise ValueError("unknown direct historical row")
        bounds = self.source.read(HEADER.size + (row.seq - 1) * self.width, 2 * self.width)
        begin = self.base + int.from_bytes(bounds[:self.width], "little")
        end = self.base + int.from_bytes(bounds[self.width:], "little")
        blob = self.source.read(begin, end - begin)
        result = [[0] * (1 << bits) for _, bits in digit_layout(row.slots, self.profile)]
        if blob == b"\x00":
            return result
        mode, bits = blob[:2]
        if not 1 <= mode <= 4 or not 1 <= bits <= 64:
            raise ValueError("invalid direct historical coding")
        cells = list(positions(row, self.profile))
        bitmap_size = (len(cells) + 7) // 8 if mode in (2, 4) else 0
        mask = int.from_bytes(blob[2:2 + bitmap_size], "little") if bitmap_size else -1
        data = int.from_bytes(blob[2 + bitmap_size:], "little")
        residual = (1 << bits) - 1
        for i, (level, child) in enumerate(cells):
            if (mask >> i) & 1:
                v = data & residual
                result[level][child] = row.seq - v if v and mode >= 3 else v
                data >>= bits
        return result

    def stats(self):
        return dict(file_bytes=self.source.size, startup_reads=self.initial_reads,
                    startup_bytes=self.initial_bytes, query_reads=self.source.calls - self.initial_reads,
                    query_bytes=self.source.bytes - self.initial_bytes)

    def close(self):
        self.source.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
