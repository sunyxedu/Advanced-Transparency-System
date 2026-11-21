"""Prepare CRT crossings at publication and verify original roots with detached public endpoints."""

from struct import pack

from clocked_crt_vector import Suite
import crt_epoch_membership as crt
import external_prefix_caps as caps
from historical_point_vector import Pin
from historic_key_catalog import SampledRanks
from packed_digit_runs import require
from vindex_history import digest, uint


class ProofSuite:
    path_tag = b'CRT-crosspath1'

    def __init__(self, suite):
        require(isinstance(suite, Suite), "rotating CRT pages required")
        self.suite = suite

    def scope(self, level, page_id, epoch):
        return caps.hashed(b'CRT-local-clock1', self.suite.context, pack('>BQQ', level, page_id, epoch))

    def build(self, level, page_id, page, start, stop):
        return Epoch(self, level, page_id, page, start, stop)

    def verify(self, pin, index, value, packet):
        s = self.suite
        require(isinstance(pin, Pin) and uint(pin.version) and uint(index) and index < s.capacity and digest(value),
                "invalid original CRT point request")
        body = caps.decode(packet)
        require(type(body) is list and len(body) == 2 and body[0] == self.path_tag and type(body[1]) is list
                and len(body[1]) == s.depth, "invalid CRT crossing path")
        for level, item in zip(range(s.depth, 0, -1), body[1], strict=True):
            if pin.version == 0:
                require(item is None and pin == s.defaults[level], "incorrect original empty CRT page")
                pin = s.defaults[level-1]
                continue
            require(type(item) is list and len(item) == 3, "missing historic CRT child")
            child = s.child(level-1, item[:2])
            digit = (index >> (s.shift*(level-1))) % s.radix
            page_id = index >> (s.shift*level)
            epoch, clock = divmod(pin.version-1, s.radix)
            crt.verify(s.reader, self.scope(level, page_id, epoch), clock, digit,
                       s.message(level, digit, child), pin.root, item[2])
            pin = child
        require(pin == Pin(0, value), "different original retained CRT row")


class Epoch:
    def __init__(self, proofs, level, page_id, page, start, stop):
        s = proofs.suite
        require(s.registry is not None and start % s.radix == 0 and start < stop <= min(start+s.radix, len(page.changes)),
                "invalid CRT compiler inputs")
        self.start, self.stop = start, stop
        current = list(page.snapshots[start // s.radix])
        self.times = [[start] for _ in current]
        self.values = [[value] for value in current]
        columns = []
        for v in range(start+1, stop+1):
            digit, child = page.changes[v-1]
            current[digit] = child
            self.times[digit].append(v)
            self.values[digit].append(child)
            columns.append([s.message(level, i, value) for i, value in enumerate(current)])
        self.heads = tuple(page.heads[start+1:stop+1])
        self.locators = [SampledRanks(s.radix.bit_length(), (t-start for t in times)) for times in self.times]
        self.window = crt.Window(s.registry, proofs.scope(level, page_id, start // s.radix), columns, self.heads,
                                 fixed_basis=getattr(s, 'fixed', None))

    def get(self, pin, digit):
        t = pin.version - self.start - 1
        require(0 <= t < len(self.heads) and self.heads[t] == pin.root, "incorrect original CRT window")
        i = self.locators[digit].floor(pin.version-self.start)
        _, proof = self.window.opening(t, digit)
        return self.values[digit][i], proof
