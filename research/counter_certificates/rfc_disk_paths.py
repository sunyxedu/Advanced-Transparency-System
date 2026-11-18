"""Paced on-disk storage for byte-identical historical RFC 9162 authentication paths."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import struct

from ct_cold_disclosure import TreeHash, visit
from packed_digit_runs import require
from vindex_history import fold, peak_nodes, uint
from vindex_prefix_store import CompactFrontiers, PeakFile, Prefix, WORD, read_at, write_at


ENTRY = struct.Struct('>QQ')  # Prefix extent offset in words, cumulative raw byte length.
SLOT = 1+WORD


def trailing(rank):
    return (rank & -rank).bit_length()-1


def postorder(end, height):
    return 2*end-end.bit_count()-1-(trailing(end)-height)


def epoch_block(i):
    epoch = i.bit_length()-1
    bottom = (epoch+1).bit_length()-1
    width = 1 << bottom
    return epoch, bottom, width, i-i%width


def heap_slot(block, width, start, height):
    return (width >> height) + ((start-block) >> height)-1


def row_words(epoch, bottom, width):
    return 2*width-1+epoch-bottom


class Files:
    names = ('raw', 'checkpoints', 'postorder', 'global', 'rows', 'peaks')

    def __init__(self, directory, *, create=False):
        paths = {name: Path(directory)/name for name in self.names}
        if create:
            require(all(not p.exists() for p in paths.values()), 'archive files already exist')
        with ExitStack() as stack:
            self.files = {name: stack.enter_context(path.open('xb+' if create else 'rb'))
                          for name, path in paths.items()}
            self.handles = stack.pop_all()
        self.peaks = PeakFile(self.files['peaks'])

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.handles.close()

    def size(self, name):
        return os.fstat(self.files[name].fileno()).st_size

    def read(self, name, offset, size):
        return read_at(self.files[name].fileno(), offset, size)

    def write(self, name, offset, data):
        write_at(self.files[name].fileno(), offset, data)

    def extend(self, name, size):
        os.ftruncate(self.files[name].fileno(), size)


@dataclass
class Copy:
    block: int
    stop: int
    digest: bytes


class Writer:
    """Single writer for a newly created research archive; published descriptors are written last."""

    def __init__(self, files):
        require(all(files.size(name) == 0 for name in files.names), 'writer requires a fresh archive')
        self.files = files
        self.frontier = CompactFrontiers(files.peaks)
        self.raw_end = 0
        self.jobs = {}

    def _slot(self, block, slot, value):
        at = SLOT*(4*block+slot)
        # Readers can use the postorder fallback until the digest has been copied.
        self.files.write('rows', at+1, value)
        self.files.write('rows', at, b'\x01')

    def _pace(self, end):
        for epoch in tuple(self.jobs):
            levels = self.jobs[epoch]
            bottom = (epoch+1).bit_length()-1
            width = 1 << bottom
            for height in range(bottom+(end % width), epoch, width):
                job = levels.get(height)
                if job is not None:
                    self._slot(job.block, 2*width-1+height-bottom, job.digest)
                    job.block += width
                    if job.block == job.stop:
                        del levels[height]
            if not levels:
                del self.jobs[epoch]

    def _new_block(self, epoch, bottom, width, block):
        self.files.extend('rows', SLOT*(4*block+row_words(epoch,bottom,width)))
        for height in range(bottom, epoch):
            if block & (1 << height):
                end = block >> height << height
                value = self.files.read('postorder', WORD*postorder(end, height), WORD)
                self._slot(block, 2*width-1+height-bottom, value)

    def append(self, raw):
        require(type(raw) is bytes and uint(self.raw_end+len(raw)) and uint(self.frontier.count+1),
                'source append outside archive profile')
        i = self.frontier.count
        end = i+1
        self._pace(end)
        completed = self.frontier.append_leaf(TreeHash.leaf(raw))
        self.files.write('postorder', WORD*(2*i-i.bit_count()), b''.join(completed))
        if i:
            epoch, bottom, width, block = epoch_block(i)
            if i == block:
                self._new_block(epoch, bottom, width, block)
            for height, node in enumerate(completed):
                length = 1 << height
                if height <= bottom:
                    self._slot(block, heap_slot(block, width, end-length, height), node)
                if bottom <= height < epoch and end % (2*length) == 0:
                    levels = self.jobs.setdefault(epoch, {})
                    require(height not in levels, 'unfinished prior copy at this level')
                    levels[height] = Copy(end-2*length, end-length, node)
        if end & (end-1) == 0:
            k = end.bit_length()-1
            if k:
                self.files.write('global', WORD*(2*k-1), completed[k-1]+completed[k])
            else:
                self.files.write('global', 0, completed[0])
        ref = self.frontier.retain()
        self.files.write('raw', self.raw_end, raw)
        self.raw_end += len(raw)
        self.files.write('checkpoints', ENTRY.size*i, ENTRY.pack(ref.offset, self.raw_end))


    def checkpoint(self, cache=None):
        """Return the original root to sign, collecting requested suffixes in the same fold."""
        if cache is None:
            return self.frontier.root()
        return cache.publish(self.frontier.count, self.frontier.peaks, checkpoint=True)


class Reader:
    def __init__(self, files):
        self.files = files

    def _size(self, size):
        require(uint(size) and size <= self.files.size('checkpoints')//ENTRY.size, 'unpublished archive size')

    def perfect(self, start, width):
        require(uint(start) and uint(width) and width and width & (width-1) == 0
                and start % width == 0, 'invalid aligned subtree')
        self._size(start+width)
        at = postorder(start+width, width.bit_length()-1)
        return self.files.read('postorder', WORD*at, WORD)

    def _peaks(self, size):
        if not size:
            return ()
        offset, _ = ENTRY.unpack(self.files.read('checkpoints', ENTRY.size*(size-1), ENTRY.size))
        return self.files.peaks.frontier(Prefix(size, offset))

    def root(self, size):
        self._size(size)
        return fold(self._peaks(size)) if size else TreeHash.empty

    def record(self, index):
        require(uint(index), 'bad raw position')
        self._size(index+1)
        first = max(0, index-1)
        bounds = self.files.read('checkpoints', ENTRY.size*first, ENTRY.size*(index-first+1))
        start = ENTRY.unpack_from(bounds)[1] if index else 0
        end = ENTRY.unpack_from(bounds, len(bounds)-ENTRY.size)[1]
        require(start <= end, 'raw record bounds')
        return self.files.read('raw', start, end-start)

    def _siblings(self, index, height):
        if not height:
            return []
        epoch = index.bit_length()-1
        row = b''
        if index:
            epoch, bottom, width, block = epoch_block(index)
            row = self.files.read('rows', SLOT*4*block, SLOT*row_words(epoch,bottom,width))
        global_nodes = b''
        if height > epoch:
            global_nodes = self.files.read('global', 0, WORD*2*height)
        path = []
        for level in range(height):
            length = 1 << level
            start = ((index >> level) ^ 1) << level
            if level >= epoch:
                slot = 2*level + int(level != epoch)
                path.append(global_nodes[WORD*slot:WORD*(slot+1)])
            else:
                slot = (heap_slot(block, width, start, level) if level < bottom
                        else 2*width-1+level-bottom)
                at = SLOT*slot
                if row[at]:
                    path.append(row[at+1:at+SLOT])
                else:
                    path.append(self.perfect(start, length))
        return path

    def inclusion(self, index, size):
        self._size(size)
        require(uint(index) and index < size, 'inclusion position')
        peaks = self._peaks(size)
        for j, (start, length, _) in enumerate(peak_nodes(size, iter(peaks))):
            if index < start+length:
                path = self._siblings(index, length.bit_length()-1)
                if j+1 < len(peaks):
                    path.append(fold(peaks[j+1:]))
                path.extend(reversed(peaks[:j]))
                return tuple(path)
        raise ValueError('inconsistent prefix peaks')

    def consistency(self, old, size):
        self._size(size)
        require(uint(old) and old <= size, 'consistency endpoints')
        if not old or old == size:
            return ()
        height = trailing(old)
        path = self.inclusion(old-1,size)[height:]
        if old & (old-1):
            return (self.perfect(old-(1 << height), 1 << height), *path)
        return path


    def disclose(self, positions, size):
        """Return records and the shared original RFC multiproof in left-to-right traversal order."""
        self._size(size)
        require(type(positions) is tuple and all(uint(i) and i < size for i in positions)
                and all(a < b for a,b in zip(positions, positions[1:])), 'noncanonical raw disclosure')
        if not positions:
            return (), ()
        peaks = self._peaks(size)
        suffixes, suffix = {}, None
        for start, _, node in reversed(tuple(peak_nodes(size, iter(peaks)))):
            suffix = node if suffix is None else TreeHash.join(node, suffix)
            suffixes[start] = suffix
        records, siblings = [], []
        def outside(start, width):
            if width & (width-1):
                value = suffixes[start]
            else:
                value = self.perfect(start,width)
            siblings.append(value)
        def inside(index):
            records.append(self.record(index))
        visit(size, [(p,p+1) for p in positions], outside, inside, lambda a,b: None)
        return tuple(records), tuple(siblings)
