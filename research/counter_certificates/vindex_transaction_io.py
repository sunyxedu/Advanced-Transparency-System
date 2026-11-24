"""Transaction-local, aligned physical reads over existing immutable native archives."""

from bisect import bisect_right
from collections import Counter, defaultdict
import os

from packed_digit_runs import require


class FileAccess:
    def __init__(self, file, role):
        self.fd = file.fileno()
        self.name = os.path.basename(file.name)
        self.size = os.fstat(self.fd).st_size
        self.role = role
        self.sections = []
        self.starts = []

    def describe(self, sections):
        self.sections = sorted((at, at + size, role) for at, size, role in sections if size)
        self.starts = [item[0] for item in self.sections]
        require(all(x[1] <= y[0] for x, y in zip(self.sections, self.sections[1:])),
                'overlapping physical native sections')

    def classify(self, at, n):
        if self.starts:
            i = bisect_right(self.starts, at) - 1
            if i >= 0 and at + n <= self.sections[i][1]:
                return self.sections[i][2]
        return self.role


class TransactionIO:
    def __init__(self, width=4096):
        require(width > 0, 'invalid physical sector')
        self.width = width
        self.files = {}
        self.clear()

    def file(self, file, role='header'):
        fd = file.fileno()
        if fd not in self.files:
            self.files[fd] = FileAccess(file, role)
        return self.files[fd]

    def clear(self):
        self.contents = {}
        self.roles = defaultdict(set)
        self.logical = Counter()
        self.actual = 0

    def take(self, info, at, n):
        require(0 <= at <= info.size and 0 <= n <= info.size - at, 'native read outside physical file')
        if not n:
            return b''
        role = info.classify(at, n)
        self.logical[role] += n
        first = at // self.width
        last = (at + n - 1) // self.width
        pages = []
        for ix in range(first, last + 1):
            key = (info.fd, ix)
            self.roles[role].add(key)
            if key not in self.contents:
                start = ix * self.width
                size = min(self.width, info.size - start)
                data = os.pread(info.fd, size, start)
                require(len(data) == size, 'short immutable file read')
                self.contents[key] = data
                self.actual += size
            pages.append(self.contents[key])
        joined = pages[0] if first == last else b''.join(pages)
        offset = at % self.width
        return joined[offset:offset + n]

    def counts(self):
        out = Counter(transaction_blocks=len(self.contents), pread_bytes=self.actual)
        for role, pages in self.roles.items():
            out['blocks_' + role] = len(pages)
        for role, size in self.logical.items():
            out['logical_bytes_' + role] = size
        for fd, _ in self.contents:
            out['file_blocks_' + self.files[fd].name] += 1
        return out


def classify_archive(io, archive):
    """Map conceptual sections to physical addresses, allowing a block to straddle roles."""
    for source in (archive.map, archive.meta):
        info = io.file(source.file)
        sections = []
        for name, (at, size, *_) in source.tables.items():
            if name in ('root_ids', 'extreme'):
                role = 'roots'
            elif source is archive.map or name in ('branch_sites', 'bits', 'leaf_sites'):
                role = 'directory'
            else:
                role = 'value_metadata'
            sections.append((at, size, role))
        info.describe(sections)
    for name, source in archive.store.items():
        io.file(source.file).role = name
