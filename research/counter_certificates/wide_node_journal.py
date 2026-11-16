"""Undo touched fusion words/cells without copying full pending-key arrays.

New or rebuilt fusion controls still pay their ordinary arity-sized setup.
Operation counters retain rejected work; accepted semantic state rolls back.
"""

from collections import Counter

from check_dynamic_bit_compression import Compression
from check_dynamic_fusion_node import Node as Control
from fusion_microtree import LocalNode, MicroTree
import check_selective_retention as retained
import selective_node_journal as base


class Tracked:
    def __setattr__(self, name, value):
        journal = vars(self).get('_journal')
        if journal is not None and name != '_journal' and name in vars(self):
            journal.record(('attr', self, name, getattr(self, name)))
        object.__setattr__(self, name, value)


class LoggedCompression(Tracked, Compression):
    def __init__(self, original, journal):
        object.__setattr__(self, '_journal', journal)
        # Fixed five-word control; never a key-array or routing-pool copy.
        for name in ('p', 'bits', 'shifts', 'reorder', 'positions', 'count'):
            object.__setattr__(self, name, getattr(original, name))


class LoggedControl(Tracked, Control):
    def __init__(self, profile, journal):
        object.__setattr__(self, '_journal', journal)
        super().__init__(profile)

    def __setattr__(self, name, value):
        journal = self._journal
        if name == 'compression' and not isinstance(value, LoggedCompression):
            value = LoggedCompression(value, journal)
        elif name == 'keys' and not isinstance(value, base.Cells):
            journal.work['initialized_key_cells'] += len(value)
            value = base.Cells(value, journal)
        super().__setattr__(name, value)


class LoggedLocal(Tracked, LocalNode):
    def __init__(self, profile, identity, leaf, journal):
        object.__setattr__(self, '_journal', journal)
        super().__init__(profile, identity, leaf)

    def __setattr__(self, name, value):
        if name == 'control' and not isinstance(value, LoggedControl):
            # LocalNode creates only an empty control. Rebuilds use the
            # LoggedTree factory directly and do not enter this branch.
            assert value.count == 0 and all(key is None for key in value.keys)
            value = LoggedControl(value.p, self._journal)
        super().__setattr__(name, value)


class LoggedTree(Tracked, MicroTree):
    def __init__(self, profile, journal):
        object.__setattr__(self, '_journal', journal)
        super().__init__(profile)

    def __setattr__(self, name, value):
        if name in ('nodes', 'free') and not isinstance(value, base.Cells):
            self._journal.work['initial_wrapped_cells'] += len(value)
            value = base.Cells(value, self._journal)
        super().__setattr__(name, value)

    def make_node(self, identity, leaf):
        return LoggedLocal(self.p, identity, leaf, self._journal)

    def make_control(self):
        return LoggedControl(self.p.fusion, self._journal)


class Journal(base.Journal):
    def __init__(self, node):
        base.compact(node)
        self.node, self.active, self.work = node, False, Counter()
        self.undo, self.saved, self.tails = [], [], []
        pending = node.pending
        assert pending.tree.count == 0
        pending.tree = LoggedTree(pending.p.micro, self)
        pending.order = pending.tree
        targets = [(node, ('children',)),
                   (pending, ('values', 'free', 'selectors')),
                   (node.queues, ('next', 'prev', 'bucket', 'head', 'tail', 'count', 'enext', 'eprev')),
                   (node.directory, ('values',))]
        for owner, names in targets:
            for name in names:
                value = getattr(owner, name)
                assert type(value) is list
                self.work['initial_wrapped_cells'] += len(value)
                setattr(owner, name, base.Cells(value, self))

    def begin(self):
        assert not self.active and not self.undo and not self.saved and not self.tails
        node, pending, directory = self.node, self.node.pending, self.node.directory
        self.save(node, ('highwater', 'ref'))
        self.save(pending, ('cursor', 'base', 'fresh'))
        self.save(node.queues, ('first', 'last'))
        self.save(directory, ('present', 'selectors', 'cursor', 'base', 'fresh'))
        for part in (pending, directory):
            assert isinstance(part.checkpoints, retained.Recent)
            assert isinstance(part.pages, retained.LivePages) and len(part.pages.live) == 2
            self.save(part.checkpoints, ('total', 'last'))
            self.save(part.pages, ('total',))
            self.saved.append((part.pages, 'live', dict(part.pages.live)))
            self.work['saved_page_references'] += 2
        fresh = pending.fresh
        self.save(fresh, ('cached',))
        self.tail(fresh.entries)
        self.tail(fresh.log.chunks)
        self.tail(fresh.log.heads)
        long = directory.pages[directory.fresh]
        self.tail(long.chunks)
        self.tail(long.heads)
        assert len(self.saved)+len(self.tails) <= 40
        self.work['saved_control_fields'] += len(self.saved)+len(self.tails)
        self.work['attempts'] += 1
        self.active = True
