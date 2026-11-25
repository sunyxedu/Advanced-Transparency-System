"""Compare seeks to a single reverse pass over the already shared chronological slot tape."""

import argparse
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import Struct
from time import process_time
from types import SimpleNamespace

from backward_radix_nav import FrozenNavigation
from backward_radix_nav_literal import Literal
from backward_radix_nav_wire import Source, packed_values
from backward_radix_rows import digit, digit_layout
from external_prefix_caps import encode


HEADER = Struct(">8sBBQ")


@lru_cache(maxsize=128)
def by_bit(slots, profile):
    layout = digit_layout(slots, profile)
    levels = []
    for j, (low, bits) in enumerate(layout):
        levels.extend([(j,low,(1<<bits)-1)] * bits)
    return layout, levels


class Scan:
    def __init__(self, path):
        self.source = Source(path,"pread")
        magic, self.profile, self.bits, self.count = HEADER.unpack(self.source.read(0,HEADER.size))
        if magic != b"RDSLOT01" or self.source.size != HEADER.size + (self.count*self.bits+7)//8:
            raise ValueError("invalid scalar slot tape")
        self.events = 0

    def lookup(self, row):
        layout, levels = by_bit(row.slots,self.profile)
        result = []
        required = 0
        for z, bits in layout:
            group = (row.slot >> (z+bits)) << bits
            result.append([0] * (1 << bits))
            required += min(1<<bits, ((row.slots-1)>>z)+1-group) - 1
        end = row.seq - 1
        mask = (1 << self.bits) - 1
        while required and end:
            begin = max(0,end-256)
            first_byte, offset = divmod(begin*self.bits,8)
            length = ((end*self.bits+7)//8) - first_byte
            words = self.source.number(HEADER.size+first_byte,length) >> offset
            for i in range(end-1,begin-1,-1):
                self.events += 1
                slot = (words >> ((i-begin)*self.bits)) & mask
                mismatch = row.slot ^ slot
                if mismatch:
                    j, z, bits = levels[mismatch.bit_length()-1]
                    child = (slot >> z) & bits
                    if result[j][child] == 0:
                        result[j][child] = i+1
                        required -= 1
                        if not required:
                            break
            end = begin
        if required:
            raise ValueError("dense registry has an unfilled earlier sibling prefix")
        return result

    def stats(self):
        return dict(file_bytes=self.source.size, events_examined=self.events, reads=self.source.calls-1,
                    read_bytes=self.source.bytes-HEADER.size, added_bytes_if_slots_preexisting=0)

    def close(self):
        self.source.close()


def compare(directory, sample):
    rng = Random(20261125)
    with FrozenNavigation.open(directory/"wavelet.nav",indexed=False) as view:
        n, h, profile = view.count, view.height, view.profile
        stream = [view.slot_at(i+1) for i in range(n)]
    rows = []
    slots = 0
    for i, key in enumerate(stream,1):
        if key > slots:
            raise ValueError("nonsequential original birth")
        slots = max(slots,key+1)
        rows.append(SimpleNamespace(seq=i,slot=key,slots=slots))
    tape = directory / "chronological-slots"
    tape.write_bytes(HEADER.pack(b"RDSLOT01",profile,h,n) + packed_values(stream,h))
    requested = sorted({0,n-1,*rng.sample(range(n),min(sample,n))})
    gold = None
    result = dict(rows=len(requested),state_rows=n,controls={})
    for name in ("scan","literal","absolute","relative","wavelet"):
        if name == "scan":
            view = Scan(tape)
        elif name == "literal":
            view = Literal(directory/(name+".nav"),"pread")
        else:
            view = FrozenNavigation.open(directory/(name+".nav"),indexed=False,access="pread")
        try:
            start = process_time()
            values = [view.lookup(rows[i]) for i in requested]
            cpu = process_time() - start
            digest = sha256(encode(values)).hexdigest()
            if gold is None:
                gold = digest
            assert digest == gold
            result["controls"][name] = dict(cpu=cpu,**view.stats())
        finally:
            view.close()
    result["all_tables_sha256"] = gold
    (directory/"scan.json").write_text(json.dumps(result,indent=2)+"\n")
    print(directory.name,result["rows"],result["controls"]["scan"],flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--sample",type=int,default=128)
    args = p.parse_args()
    compare(args.directory,args.sample)
