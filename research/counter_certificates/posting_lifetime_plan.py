"""Identify exact native RFC posting expressions shared by any keys and all original VIndex heads."""

from pathlib import Path

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from vindex_external_audit import U64, VALUE


class PostingPlan:
    def __init__(self, plan):
        self.hashes, self.periods = [], []
        self.perfect_ids, self.suffix_starts, self.suffix_ids = [], [], []
        self.roots = []
        self.perfect_unique = self.folds = 0
        ids = {}
        ends = []
        source = Path(plan.source)
        positions = list(v[0] for v in U64.iter_unpack((source/"positions").read_bytes()))
        original = (source/"perfect").read_bytes()
        values = (source/"values").read_bytes()

        def term(digest, epoch, stop, terminal, perfect):
            i = ids.get(digest)
            if i is None:
                i = ids[digest] = len(self.hashes)
                self.hashes.append(digest)
                self.periods.append((epoch-1, stop-1))
                ends.append((terminal,perfect))
                self.perfect_unique += int(perfect)
            else:
                a,b = self.periods[i]
                require(ends[i]==(terminal,perfect) and a==epoch-1,
                        "same native posting expression has an inconsistent terminal, shape or first original issue")
                self.periods[i] = a,max(b,stop-1)
            return i

        def perfect(digest, epoch, terminal):
            k = len(self.perfect_ids)
            require(original[32*k:32*k+32]==digest,"original perfect posting changed")
            i = term(digest,epoch,plan.epochs,terminal,True)
            self.perfect_ids.append(i)
            return i

        for key, start in enumerate(plan.leaf_starts):
            dates = plan.site_epochs[len(plan.branch_starts)+key]
            require(plan.perfect_starts[key]==len(self.perfect_ids), "wrong original posting stream start")
            peaks = []
            count = 0
            for v,(epoch,next_epoch) in enumerate(zip(dates,[*dates[1:],plan.epochs+1],strict=True),start):
                require(count < plan.counts[v], "posting changed without a new original position")
                while count < plan.counts[v]:
                    p = positions[plan.position_starts[key]+count]
                    d = TreeHash.leaf(U64.pack(p))
                    handle = perfect(d,epoch,p)
                    carry = count
                    while carry&1:
                        d = TreeHash.join(self.hashes[peaks.pop()],d)
                        handle = perfect(d,epoch,p)
                        carry >>= 1
                    peaks.append(handle)
                    count += 1
                self.suffix_starts.append(len(self.suffix_ids))
                root = peaks[-1]
                for left in reversed(peaks[:-1]):
                    d = TreeHash.join(self.hashes[left],self.hashes[root])
                    root = term(d,epoch,next_epoch-1,p,False)
                    self.suffix_ids.append(root)
                    self.folds += 1
                require(VALUE.unpack_from(values,v*VALUE.size)[-1]==self.hashes[root],
                        "different posting root for a real key version")
                self.roots.append(root)
        require(len(self.perfect_ids)*32==len(original) and len(self.roots)==len(plan.counts),
                "native posting source has unaccounted data")
