"""Reopen compact aligned runs and the selected genuine non-perfect historical CT hashes."""

import os
from pathlib import Path
from struct import Struct
from tempfile import NamedTemporaryFile

from packed_digit_runs import require
import raw_priced_runs as aligned


HEADER = Struct(">8s32sQ")
COORDINATE = Struct(">QQ")
MAGIC = b"RCFrng01"


def write(folder, plan, words):
    folder = Path(folder)
    complete = {v for v in words if v < plan.perfect_count}
    runs = aligned.write(folder / "raw-runs", plan, complete)
    fringe = sorted(set(words) - complete)
    require(all(0 <= i < len(plan.values) and i not in plan.pin_ids for i in fringe),
            "invalid extra native right-fringe word")
    with NamedTemporaryFile(dir=folder, delete=False) as stream:
        temp = Path(stream.name)
        stream.write(HEADER.pack(MAGIC, aligned.identity(plan.dates, plan.roots), len(fringe)))
        for v in fringe:
            stream.write(COORDINATE.pack(plan._first[v], plan.span_size(v)))
        stream.writelines(plan.values[v] for v in fringe)
    try:
        os.replace(temp, folder / "raw-suffix")
    finally:
        temp.unlink(missing_ok=True)
    return dict(complete=runs, fringe_words=len(fringe), suffix_bytes=(folder / "raw-suffix").stat().st_size)


class Store(aligned.Store):
    def __init__(self, source, folder, dates, roots, **kwargs):
        super().__init__(source, Path(folder) / "raw-runs", dates, roots, **kwargs)
        self.suffix = None
        try:
            self.suffix = (Path(folder) / "raw-suffix").open("rb")
            tag, ident, count = HEADER.unpack(self.suffix.read(HEADER.size))
            require(tag == MAGIC and ident == aligned.identity(dates, roots), "unrelated raw successor history")
            require(os.fstat(self.suffix.fileno()).st_size == HEADER.size + count * (COORDINATE.size + 32),
                    "incorrect raw fringe file extent")
            self.offsets = {}
            date_set = set(dates)
            first = HEADER.size + count * COORDINATE.size
            for index in range(count):
                start, width = COORDINATE.unpack(self.suffix.read(COORDINATE.size))
                end = start + width
                require(width > 0 and width & (width - 1) and end in date_set and start > 0
                        and (start, width) not in self.offsets, "invalid duplicate or nonhistorical raw fringe")
                # Proper right-spine nodes begin just after a nonempty prefix of the native binary peaks.
                require(start % (1 << width.bit_length()) == 0, "misaligned historical right fringe")
                self.offsets[start, width] = first + 32 * index
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.suffix is not None:
            self.suffix.close()
        super().close()

    def value(self, start, width):
        if not width & (width - 1) or not self.offsets:
            return super().value(start, width)
        key = start, width
        if key not in self.offsets:
            return super().value(start, width)
        if key not in self.memo:
            position = self.offsets[key]
            word = os.pread(self.suffix.fileno(), 32, position)
            require(len(word) == 32, "truncated raw historical hash")
            self.memo[key] = word
            self.work["word_reads"] += 1
            self.pages.add(("fringe", position // 4096))
            self.pages.add(("fringe", (position + 31) // 4096))
        return self.memo[key]
