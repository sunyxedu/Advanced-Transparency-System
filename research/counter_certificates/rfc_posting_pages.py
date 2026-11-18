"""Private short-query witnesses with at most two posting pages; long answers use native paths."""

from bisect import bisect_left
from dataclasses import dataclass

from ct_cold_disclosure import TreeHash, visit
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_argument import CatalogHash, MAX_BYTES, Row, digest32
from rfc_catalog_query import Query, consistency_path, verify_consistency
from rfc_posting_state import MapPath, Read, State, locate, verify_read


@dataclass(frozen=True)
class Pages:
    first: int
    rows: tuple
    siblings: tuple


@dataclass(frozen=True)
class PrivateQuery:
    consistency: tuple
    path: MapPath
    pages: Pages | None
    records: tuple


def dimensions(end):
    height = 1 + end.bit_length()
    return height, 1 << (height+1).bit_length()


def witness(archive, pin, query):
    require(type(pin) is int and 0 <= pin <= archive.state.end and type(query) is Query, 'query pin')
    query.validate(pin)
    height, width = dimensions(archive.state.end)
    path, _ = locate(archive.map, query.key)
    link = consistency_path(archive.raw.at(archive.state.end), pin)
    if query.start == query.stop or path.entry is None or path.entry.key != query.key:
        return PrivateQuery(link, path, None, ())
    rows, tree = archive.postings[query.key]
    b = bisect_left(rows, query.stop, key=lambda row: row.position)
    a = b if query.latest else bisect_left(rows, query.start, hi=b, key=lambda row: row.position)
    if b-a >= height:
        return archive.read(pin, query)
    total = len(rows)
    first, last = max(0, a-1)//width, min(b, total-1)//width
    assert 0 <= last-first <= 1
    cut = tree.at(total)
    chunks = tuple(tuple(rows[i*width:(i+1)*width]) for i in range(first, last+1))
    gaps = []

    def outside(i, size):
        start = i*width
        gaps.append(cut.subroot(start, min(size*width, total-start)))

    count = (total+width-1)//width
    visit(count, [(first, last+1)], outside, lambda i: None, lambda l, r: None)
    hits = rows[a:b] if not query.latest else (rows[b-1:b] if b and rows[b-1].position >= query.start else ())
    records = tuple((row.position, archive.records[row.position]) for row in hits)
    return PrivateQuery(link, path, Pages(first, chunks, tuple(gaps)), records)


def checked_pages(entry, pages, end, query):
    height, width = dimensions(end)
    count = (entry.count+width-1)//width
    require(type(pages) is Pages and type(pages.first) is int and type(pages.rows) is tuple
            and 1 <= len(pages.rows) <= 2 and 0 <= pages.first <= count-len(pages.rows),
            'page window')
    require(type(pages.siblings) is tuple and len(pages.siblings) <= 2*count.bit_length()
            and all(map(digest32, pages.siblings)), 'page path')
    stop = pages.first+len(pages.rows)
    roots, selected, last = [], [], -1
    for i, rows in enumerate(pages.rows, pages.first):
        require(type(rows) is tuple and len(rows) == min(width, entry.count-i*width),
                'ragged posting page')
        builder = Directory(CatalogHash, False)
        for row in rows:
            require(type(row) is Row and row.key == query.key and type(row.position) is int
                    and last < row.position < end, 'chronological page row')
            builder.append_leaf(CatalogHash.leaf(row))
            last = row.position
            if query.start <= last < query.stop:
                if query.latest:
                    selected[:] = [row]
                else:
                    selected.append(row)
        roots.append(builder.root())
    fence = query.stop if query.latest else query.start
    require(pages.first == 0 or pages.rows[0][0].position < fence, 'missing left posting fence')
    require(stop == count or last >= query.stop, 'missing right posting fence')
    siblings = iter(pages.siblings)

    def outside(_start, _size):
        node = next(siblings, None)
        require(node is not None, 'short posting page path')
        return node

    root = visit(count, [(pages.first, stop)], outside, lambda i: roots[i-pages.first], CatalogHash.join)
    require(next(siblings, None) is None and root == entry.root, 'posting page commitment')
    require(len(selected) < height, 'long answer requires ordinary posting opening')
    return selected


def replay_query(state, pin, original, query, data):
    """Native relation replay. The short private witness is input to a future succinct prover."""
    require(type(query) is Query and type(state) is State, 'posting query')
    if type(data) is Read:
        records = verify_read(state, pin, original, query, data)
        require(len(records) >= dimensions(state.end)[0], 'short answer on long branch')
        return records
    require(type(data) is PrivateQuery and type(data.records) is tuple and type(data.path) is MapPath,
            'private posting query')
    state.digest()
    query.validate(pin)
    verify_consistency(pin, state.end, original, state.raw, data.consistency)
    entry = data.path.open(query.key, state.mapping)
    if entry is None or query.start == query.stop:
        require(data.pages is None and not data.records, 'empty posting query')
        return ()
    require(entry.count <= state.end, 'posting count')
    selected = checked_pages(entry, data.pages, state.end, query)
    require(len(data.records) == len(selected), 'returned count')
    for row, item in zip(selected, data.records):
        require(type(item) is tuple and len(item) == 2 and type(item[0]) is int
                and item[0] == row.position and type(item[1]) is bytes and len(item[1]) <= MAX_BYTES
                and TreeHash.leaf(item[1]) == row.raw_digest, 'returned posting')
    return data.records
