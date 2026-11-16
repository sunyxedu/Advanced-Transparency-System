"""Wide cached index with typed DAG openings and geometric accepted anchors.

The application authenticates an accepted pin before retaining it. This
backend preserves selected physical roots, not every original root. Public
proof bytes are unchanged. Reclamation is amortized, not worst-case latency.
"""

from collections import Counter
from dataclasses import replace

import cached_selective_index as base
import check_selective_retention as objects
import merkle_ordinal_block as block
import wide_cached_index as wide
import wide_retention


Profile, Pin, Proof, Leaf = wide.Profile, wide.Pin, wide.Proof, wide.Leaf
Auditor, verify, checked_pin = wide.Auditor, wide.verify, wide.checked_pin
BLOCK = b'cached-selective-ordinal/v1/'


class Store(wide_retention.Store):
    def children(self, obj, seen_directories=None, stop_frozen=False):
        p, tag, body = self.p, obj.tag, obj.body
        if tag == base.UPPER:
            # Identical header grammar; only the collector's dispatch changes.
            return super().children(replace(obj, tag=b'selective-radix-node-v1'),
                                    seen_directories, stop_frozen)
        if tag == base.LEAF:
            h = base.leaf_header(p, body)
            return () if h.root == p.block.empty[h.height] else (h.root,)
        if tag == BLOCK+b'L':
            assert len(body) == p.word_bytes
            return ()
        if tag == BLOCK+b'N':
            height = body[0]
            assert 1 <= height <= p.cut and len(body) == 1+2*p.digest_bytes
            children = body[1:1+p.digest_bytes], body[1+p.digest_bytes:]
            return tuple(h for h in children if h != p.block.empty[height-1])
        return super().children(obj, seen_directories, stop_frozen)


class RecordingBlock(base.BlockProfile):
    def __init__(self, profile, arena):
        # Share immutable profile defaults without repeating setup hashing.
        self.__dict__.update(vars(profile))
        self.arena = arena

    def hash(self, tag, body, work=None):
        hashed = super().hash(tag, body, work)
        empty = (tag == b'L' and int.from_bytes(body, 'big') == 0)
        if tag == b'N':
            height, d = body[0], self.digest_bytes
            empty = body[1:1+d] == body[1+d:] == self.empty[height-1]
        if not empty:
            self.arena.add(BLOCK+tag, body, hashed)
        return hashed


class Archive(wide.Archive):
    def bottom_witness(self, header, positions, work=None):
        p, frontier, values = self.p.block, [], []
        block.positions_checked(p, header.height, positions)

        def visit(hashed, lo, level, start, end):
            if work is not None:
                work['topology_nodes'] += 1
            if start == end:
                frontier.append(hashed)
                return
            empty = hashed == p.empty[level]
            if level == 0:
                assert end == start+1 and positions[start] == lo
                if empty:
                    values.append(None)
                else:
                    body = self.objects.get(hashed, BLOCK+b'L').body
                    assert len(body) == self.p.word_bytes
                    value = int.from_bytes(body, 'big')
                    assert 0 < value <= p.limit
                    values.append(value-1)
                return
            if empty:
                left = right = p.empty[level-1]
            else:
                body = self.objects.get(hashed, BLOCK+b'N').body
                assert len(body) == 1+2*p.digest_bytes and body[0] == level
                left, right = body[1:1+p.digest_bytes], body[1+p.digest_bytes:]
            middle, split = lo+(1 << (level-1)), start
            while split < end and positions[split] < middle:
                split += 1
                if work is not None:
                    work['partition_steps'] += 1
            visit(left, lo, level-1, start, split)
            visit(right, middle, level-1, split, end)

        visit(header.root, 0, header.height, 0, len(positions))
        return block.Witness(header.height, positions, tuple(values), tuple(frontier))


class Retention:
    def __init__(self, writer):
        self.writer, self.store, self.p = writer, writer.objects, writer.p
        self.anchors, self.anchor_budget = {}, 0
        self.previous_budget = self.last_allocations = 0
        self.retired, self.work, self.last_collection = 0, Counter(), None
        self.final_pin = None

    def image_budget(self, pin):
        return 128*(pin.slots+self.p.block_size+self.p.b*(pin.height+1))

    def install(self, pin):
        assert self.writer is not None and self.writer.pending is None
        assert pin == self.writer.snapshot() and pin.rows > 0
        band = pin.rows.bit_length()-1
        old = self.anchors.get(band)
        if old is not None:
            assert old.rows <= pin.rows and old.slots <= pin.slots and old.height <= pin.height
            self.anchor_budget -= self.image_budget(old)
            self.retired += old != pin
        self.anchors[band] = pin
        self.anchor_budget += self.image_budget(pin)
        self.work['anchor_installs'] += 1
        self.boundary()

    def selected(self, pin):
        chosen = self.anchors[pin.rows.bit_length()-1]
        assert pin.rows <= chosen.rows < 2*pin.rows
        return chosen

    def boundary(self, allocations=0, force=False, live=True):
        assert self.writer is not None and self.writer.pending is None
        assert not self.store.frozen and not self.store.frozen_entries
        bound = self.anchor_budget+(self.image_budget(self.writer.pin) if live else 0)
        if live:
            assert bound >= self.previous_budget
            self.previous_budget = bound
        if len(self.store.young) <= 2*bound and not force:
            return None
        new = self.store.work['allocated_objects']-self.last_allocations
        if not force:
            assert new > bound and len(self.store.young) <= 2*bound+allocations
        roots = [pin.root.root for pin in self.anchors.values()]
        if live:
            roots.append(self.writer.pin.root.root)
        result = self.store.collect(roots, force)
        assert result['after'] <= bound
        assert result['trace_steps'] <= 8*bound
        assert result['object_reads']+result['selected_child_reads'] <= 8*bound
        if not force:
            assert result['peak_objects'] <= 3*bound+allocations
        result.update(envelope=bound, new_allocations=new, rows=self.writer.rows)
        self.last_collection = result
        self.last_allocations = self.store.work['allocated_objects']
        self.work['collections'] += 1
        self.work['reclaimed'] += result['reclaimed']
        return result

    def detach(self):
        self.final_pin = self.writer.pin
        self.boundary(force=True, live=False)
        self.writer = None


class Writer(wide.Writer):
    store_type = Store

    def __init__(self, profile):
        super().__init__(profile)
        self.retention = Retention(self)

    def block_store(self, height):
        return block.Store(RecordingBlock(self.p.block, self.objects), height)

    def record_version(self, value):
        # No historical header handle or bottom-tree pointer is retained here.
        self.work['discarded_version_handles'] += 1

    def commit_leaves(self, leaves):
        for node, *_ in leaves:
            assert node.store.versions[-1] == (node.store.pin, node.store.tree)
            self.work['released_bottom_versions'] += len(node.store.versions)-1
            node.store.versions[:] = [(node.store.pin, node.store.tree)]

    def make_archive(self, arena, unused_versions):
        assert not unused_versions
        return Archive(self.p, arena, ())

    def append(self, slot):
        before = self.objects.work['allocated_objects']
        packet = super().append(slot)
        self.retention.boundary(self.objects.work['allocated_objects']-before)
        return packet

    def detach(self):
        assert self.pending is None and not self.detached
        self.retention.detach()
        for node in self.nodes:
            if type(node) is Leaf:
                node.store.detach()
                node.store.versions.clear()
        archive = self.make_archive(self.objects, self.block_versions)
        self.nodes = self.root = self.objects = self.block_versions = None
        self.detached = True
        return archive
