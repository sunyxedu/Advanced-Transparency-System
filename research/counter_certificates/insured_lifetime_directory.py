"""Admit a temporally rearranged directory only within the canonical prefix publication budget."""

from block_lifetime_directory import Publisher, Row, label
from lifetime_transpose import Native, Ref, atom, join
from packed_digit_runs import require


def depth(slot, size):
    bits = (slot ^ (size - 1)).bit_length()
    return bits + (slot >> bits).bit_count()


def path_union(slots, size):
    """Count distinct branching ancestors of distinct increasing populated slots."""
    total = 0
    previous = None
    for slot in slots:
        require(0 <= slot < size and (previous is None or previous < slot), 'noncanonical edited slots')
        total += depth(slot, size)
        if previous is not None:
            bits = (previous ^ slot).bit_length()
            last_block = (size - 1) >> bits
            total -= 1 + depth(slot >> bits, last_block + 1)
        previous = slot
    return total


class OverBudget(Exception):
    pass


class PlannedNative(Native):
    """Intern ordered operands during a trial. Only an admitted prefix acquires native hashes."""
    def __init__(self):
        super().__init__()
        self.limit = None

    def leaf(self, key, head):
        pair = key, head
        if pair not in self.atoms:
            i = len(self.refs)
            self.atoms[pair] = i
            self.objects[i] = pair
            self.children.append(None)
            self.refs.append(Ref(1, b''))
            self.height.append(0)
        return self.atoms[pair]

    def merge(self, a, b):
        if not a or not b:
            return a or b
        children = a, b
        if children not in self.pairs:
            if self.limit is not None and len(self.pairs) >= self.limit:
                raise OverBudget
            self.pairs[children] = len(self.refs)
            self.children.append(children)
            self.refs.append(Ref(self.refs[a].count + self.refs[b].count, b''))
            self.height.append(1 + max(self.height[a], self.height[b]))
        return self.pairs[children]

    def seal(self, mark):
        for i in range(mark, len(self.refs)):
            children = self.children[i]
            if children:
                left, right = children
                self.refs[i] = join(self.refs[left], self.refs[right])
            else:
                self.refs[i] = atom(*self.objects[i])

    def rollback(self, mark):
        for i in reversed(range(mark, len(self.children))):
            if self.children[i]:
                del self.pairs[self.children[i]]
            else:
                del self.atoms[self.objects.pop(i)]
        del self.children[mark:]
        del self.refs[mark:]
        del self.height[mark:]


class Insured(Publisher):
    def __init__(self, window, *, method="sqrt"):
        require(method in ("sqrt","alon","dyadic"), "the admission budget requires a symbolic native compiler")
        native = PlannedNative()
        native.leaf(label(b''), Row(b'', b'', b'').digest())
        native.seal(1)
        super().__init__(window, native=native, method=method)
        self.decisions = []

    def stable_budget(self):
        current = {}
        size = len(self.sealed)
        total = 0
        for frame in self.pending:
            edits = []
            for key, row in frame.items():
                previous = current.get(key, self.sealed.get(key))
                if previous != row:
                    edits.append(self.slot[key])
                if previous is None:
                    size += 1
                current[key] = row
            total += path_union(sorted(edits), size)
        return total, current

    def flush(self):
        if not self.pending:
            return
        native = self.slots.native
        budget, final = self.stable_budget()
        mark, pairs = len(native.refs), len(native.pairs)
        prior_local, prior_top = self.local_joins, self.top_joins
        proposal = None
        if len(self.pending) > 2 and budget > 0:
            # A tie selects the canonical roots and their shorter stable paths.
            native.limit = pairs + budget - 1
            try:
                interior = self.plan(self.pending[:-1])
                # A single terminal canonical snapshot installs all final edits against the old boundary.
                endpoint = self.plan([final])
                proposal = interior, endpoint
            except OverBudget:
                native.rollback(mark)
                self.local_joins, self.top_joins = prior_local, prior_top
            finally:
                native.limit = None
        if proposal:
            native.seal(mark)
            for plan in proposal:
                local = plan[2]
                if local:
                    local.roots = tuple(native.refs[i] for i in local.current)
                self.install(plan)
            self.sealed.update(final)
        else:
            for frame in self.pending:
                mark = len(native.refs)
                plan = self.plan([frame])
                native.seal(mark)
                self.install(plan)
                self.sealed.update(frame)
        self.decisions.append((len(self.pending), budget, len(native.pairs) - pairs, bool(proposal)))
        self.pending.clear()
