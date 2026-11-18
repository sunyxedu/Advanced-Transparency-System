"""Build ordinary raw and row roots from arbitrary batches with ordered gap hints."""

import check_selective_raw as raw
from epoch_gap_locator import EpochLocator, radix_order
from live_row_bitmap import require
from live_row_source import Producer, event_row


def normalized(suite, mapper, records, digit_bits):
    keys, owners = [], []
    per_raw = [[] for _ in records]
    for i, blob in enumerate(records):
        require(type(blob) is bytes, "raw bytes")
        for label in mapper(blob):
            keys.append(raw.key_for(suite.config['mapper_id'], label))
            owners.append(i)
    for i in radix_order(keys, 256, digit_bits):
        ordered = per_raw[owners[i]]
        if not ordered or ordered[-1] != keys[i]:
            ordered.append(keys[i])
    return per_raw


class BatchedProducer(Producer):
    def __init__(self, suite, mapper, block_size=None, digit_bits=None, *, archive_bands=None):
        w = suite.w
        locator = EpochLocator(256, w if block_size is None else block_size,
                               max(1, (suite.limit.bit_length()-1)//2) if digit_bits is None else digit_bits)
        super().__init__(suite, mapper, locator, archive_bands=archive_bands)
        self.handles = [None]

    def append(self, blob):
        self.append_epoch((blob,))

    def detach(self):
        super().detach()
        self.handles = None

    def append_epoch(self, records):
        require(not self.poisoned, "source must be rebuilt after an interrupted batch")
        try:
            records = tuple(records)
            labels = normalized(self.suite, self.mapper, records, self.locator.digit_bits)
            planned = self.locator.prepare([key for group in labels for key in (raw.MARKER, *group)])
            cursor = 0
            for blob, group in zip(records, labels):
                digest = self.suite.raw.leaf(blob)
                for j, key in enumerate((raw.MARKER, *group)):
                    hint = planned[cursor]
                    cursor += 1
                    require(self.events+1 < self.suite.limit and
                            self.rows.count+1+int(hint.fresh) <= self.suite.limit, "source capacity")
                    if hint.fresh:
                        require(hint.slot == len(self.current), "new slot")
                        previous = self.current[hint.pred or 0]
                        pred = self.handles[hint.pred] if hint.pred is not None else None
                        succ = self.handles[hint.succ] if hint.succ is not None else None
                        require((previous['key'] is None or previous['key'] < key) and
                                previous['next'] == (succ.key if succ else None) and
                                (succ is None or key < succ.key), "unverified gap")
                        self.handles.append(self.keys.advance(key, hint.slot, None, pred, succ))
                        self.postings.append([])
                    else:
                        previous = self.current[hint.slot]
                        require(previous['key'] == key, "wrong existing slot")
                        self.keys.advance(key, hint.slot, self.handles[hint.slot])
                    row = event_row(self.suite, key, previous, not hint.fresh, hint.slot, self.events,
                                    self.raw.count, j-1 if j else len(group), digest.hex())
                    self.postings[hint.slot].append(self.rows.count)
                    self.assign(row)
                    if hint.fresh:
                        self.current.append(row)
                        repair = dict(previous, kind='repair', next=key)
                        self.current[repair['slot']] = repair
                        self.assign(repair)
                    else:
                        self.current[hint.slot] = row
                    self.events += 1
                self.raw.append(blob, prehashed=digest)
        except Exception:
            self.poisoned = True
            raise
