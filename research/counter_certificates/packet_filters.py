"""Authenticated one-sided occupancy summaries for partial queues and frozen packets."""

from dataclasses import dataclass
from hashlib import sha256,shake_256
from struct import pack

from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Filter:
    coefficients: tuple

    def encode(self):
        require(len(self.coefficients)==33 and all(type(v) is int and 0<=v<=256 for v in self.coefficients),
                "invalid filter coefficient")
        return pack(">33H",*self.coefficients)

    def bit(self,key):
        # The full routed key is 32 bytes. A shared bit can only increase query work.
        raw = key.to_bytes(32,"big")
        v = self.coefficients[-1] + sum(a*b for a,b in zip(self.coefficients,raw))
        return 1 << ((v%257)%64)

    def mask(self,rows):
        out = 0
        for row in rows:
            out |= self.bit(row.key)
        return out


def from_seed(seed):
    require(type(seed) is bytes and len(seed)==32,"invalid filter seed")
    data=shake_256(b"PDFSEED1"+seed)
    length=80
    while True:
        raw=data.digest(length)
        words=[int.from_bytes(raw[i:i+2],"big") for i in range(0,length,2)]
        coeffs=tuple(v%257 for v in words if v<65535)
        if len(coeffs)>=33:
            return Filter(coeffs[:33])
        length*=2


def reference():
    return from_seed(sha256(b"ATS packet filter field elements revision 1").digest())


def check(cell):
    require(type(cell.filters) is tuple and len(cell.filters)==len(cell.ready)+1 and
            all(type(v) is int and 0<=v<1<<64 for v in cell.filters) and all(cell.filters[:-1])
            and bool(cell.filters[-1])==bool(cell.queue.size),"invalid authenticated occupancy summaries")


def updated(spec,limit,entries,fragments,selected):
    """Only newly received rows are classified. A consumed temporary packet needs no new summary."""
    result={s:c.filters for s,c in entries.items()}
    affected=dict(fragments)
    if selected is not None and selected not in affected:
        affected[selected]=()
    for s,rows in affected.items():
        old=entries.get(s)
        size=old.queue.size if old else 0
        old_masks=old.filters if old else (0,)
        ready,active = old_masks[:-1],old_masks[-1]
        if size+len(rows)>=limit:
            n=limit-size
            if selected==s and not ready:
                result[s]=(spec.mask(rows[n:]),)
                continue
            ready=(*ready,active|spec.mask(rows[:n]))
            active=spec.mask(rows[n:])
        else:
            active |= spec.mask(rows)
        result[s]=(*(ready[1:] if selected==s else ready),active)
    return result
