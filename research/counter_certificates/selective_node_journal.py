"""Undo only touched fields of a current selective buffer node.

Initial wrapping is linear in node capacity. Each later attempt saves fixed
control metadata and changed cells, not whole field arrays. Predecessor
containers remain correctness oracles; this is not a durable transaction.
"""

from collections import Counter

import check_selective_retention as retained


class Cells(list):
    def __init__(self, values, journal):
        super().__init__(values)
        self.journal = journal

    def __setitem__(self, index, value):
        assert type(index) is int
        old = self[index]
        self.journal.record(('set', self, index, old))
        list.__setitem__(self, index, value)

    def append(self, value):
        self.journal.record(('pop', self, len(self), None))
        list.append(self, value)

    def pop(self, index=-1):
        value = self[index]
        actual = index if index >= 0 else len(self)+index
        self.journal.record(('insert', self, actual, value))
        return list.pop(self, index)

    def insert(self, index, value):
        actual = max(0, len(self)+index) if index < 0 else min(index, len(self))
        self.journal.record(('pop', self, actual, None))
        list.insert(self, actual, value)


class Fields(dict):
    def __init__(self, values, journal):
        super().__init__(values)
        self.journal = journal

    def __setitem__(self, key, value):
        self.journal.record(('dict_set' if key in self else 'dict_del', self, key, self.get(key)))
        dict.__setitem__(self, key, value)

    def pop(self, key):
        old = self[key]
        self.journal.record(('dict_set', self, key, old))
        return dict.pop(self, key)


def compact(node):
    for part in (node.pending, node.directory):
        if not isinstance(part.checkpoints, retained.Recent):
            assert len(part.checkpoints) == 1
            part.checkpoints = retained.Recent(part.checkpoints)
        if not isinstance(part.pages, retained.LivePages):
            assert len(part.pages) == 2
            part.pages = retained.LivePages(part.pages)
    node.pending.pages.prune(node.pending.base.page, node.pending.fresh.number)
    node.directory.pages.prune(node.directory.base.page, node.directory.fresh)


class Journal:
    def __init__(self, node):
        compact(node)
        self.node, self.active, self.work = node, False, Counter()
        self.undo, self.saved, self.tails = [], [], []
        targets = [(node, ('children',)),
                   (node.pending, ('keys', 'values')),
                   (node.pending.order, ('free',)),
                   (node.queues, ('next', 'prev', 'bucket', 'head', 'tail', 'count', 'enext', 'eprev')),
                   (node.directory, ('values',))]
        for owner, names in targets:
            for name in names:
                old = getattr(owner, name)
                assert type(old) is list
                self.work['initial_wrapped_cells'] += len(old)
                setattr(owner, name, Cells(old, self))
        self.work['initial_wrapped_cells'] += len(node.pending.handles)
        node.pending.handles = Fields(node.pending.handles, self)

    def record(self, record):
        if self.active:
            self.undo.append(record)
            self.work['recorded_cell_changes'] += 1
            self.work['maximum_undo_records'] = max(self.work['maximum_undo_records'], len(self.undo))

    def save(self, owner, names):
        for name in names:
            self.saved.append((owner, name, getattr(owner, name)))

    def tail(self, values):
        self.tails.append((values, len(values)))

    def begin(self):
        assert not self.active and not self.undo and not self.saved and not self.tails
        node, pending, directory = self.node, self.node.pending, self.node.directory
        self.save(node, ('highwater', 'ref'))
        self.save(pending, ('cursor', 'selectors', 'base', 'fresh'))
        self.save(pending.order, ('index', 'inverse', 'active', 'count'))
        self.save(node.queues, ('first', 'last'))
        self.save(directory, ('present', 'selectors', 'cursor', 'base', 'fresh'))
        for part in (pending, directory):
            assert isinstance(part.checkpoints, retained.Recent)
            assert isinstance(part.pages, retained.LivePages) and len(part.pages.live) == 2
            self.save(part.checkpoints, ('total', 'last'))
            self.save(part.pages, ('total',))
            # Exactly two page references, never all historical pages/fields.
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

    def clear(self):
        self.undo, self.saved, self.tails = [], [], []

    def commit(self):
        assert self.active
        compact(self.node)
        self.active = False
        self.work['commits'] += 1
        self.clear()

    def rollback(self):
        assert self.active
        self.active = False
        for kind, container, index, value in reversed(self.undo):
            if kind == 'set':
                list.__setitem__(container, index, value)
            elif kind == 'pop':
                list.pop(container, index)
            elif kind == 'insert':
                list.insert(container, index, value)
            elif kind == 'dict_set':
                dict.__setitem__(container, index, value)
            elif kind == 'attr':
                object.__setattr__(container, index, value)
            else:
                assert kind == 'dict_del'
                dict.__delitem__(container, index)
        for owner, name, value in self.saved:
            setattr(owner, name, value)
        for values, length in self.tails:
            del values[length:]
        self.work['rollbacks'] += 1
        self.clear()
