"""Check stopped streams, independent historical readers, transfer bounds and original RFC proof bytes."""

import argparse
from base64 import b64decode
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from check_vindex_history import rejected
from ct_cold_disclosure import TreeHash, visit
from rank_page_cover import Directory, split_size
from rfc_catalog_query import consistency_path, verify_consistency
from rfc_disk_paths import Files, Reader, Writer, SLOT, WORD
from vindex_prefix_store import PeakFile


class LoggedPeaks(PeakFile):
    def __init__(self, file, trace):
        super().__init__(file)
        self.trace = trace

    def read_span(self, at, words):
        self.trace.append(('peaks', words*WORD))
        return super().read_span(at, words)


class LoggedFiles(Files):
    def __init__(self, work, *, create=False):
        super().__init__(work, create=create)
        self.trace = []
        self.peaks = LoggedPeaks(self.files['peaks'], self.trace)

    def read(self, name, offset, size):
        self.trace.append((name, size))
        return super().read(name,offset,size)


class LoggedWriter(Writer):
    def __init__(self, files):
        super().__init__(files)
        self.tick = None
        self.peak_tick = self.total_copies = self.all_slots = 0

    def _slot(self, *args):
        self.all_slots += 1
        if self.tick is not None:
            self.tick += 1
        super()._slot(*args)

    def _pace(self, end):
        self.tick = 0
        super()._pace(end)
        self.total_copies += self.tick
        self.peak_tick = max(self.peak_tick, self.tick)
        assert self.tick <= 4
        self.tick = None


def independent_path(cut, position):
    first, width = 0, cut.n
    siblings = []
    while width > 1:
        left = split_size(width)
        if position < first+left:
            siblings.append(cut.subroot(first+left, width-left))
            width = left
        else:
            siblings.append(cut.subroot(first,left))
            first, width = first+left, width-left
    return tuple(reversed(siblings))


def exported_go(reader, path):
    checks = 0
    for line in path.read_bytes().splitlines():
        n, i, root, inc, consistency = json.loads(line)
        assert reader.root(n) == b64decode(root)
        assert reader.inclusion(i, n) == tuple(b64decode(x) for x in inc or ())
        assert reader.consistency(i+1, n) == tuple(b64decode(x) for x in consistency or ())
        checks += 1
    return checks


def archive(work, vectors):
    rng = Random(251)
    count = 8201
    tree = Directory(TreeHash, True)
    data = [bytes([p]) if p < 65 else (b'' if p % 97 == 0 else rng.randbytes(p % 81)) for p in range(count)]
    reads = with_fallback = short_pins = 0
    max_spans = []
    def query(reader, cut, index):
        nonlocal reads, with_fallback
        files = reader.files
        files.trace.clear()
        assert reader.inclusion(index, cut.n) == independent_path(cut,index)
        fallback = sum(name=='postorder' for name,_ in files.trace)
        # One checkpoint locator, one peak span, one local row, one global region and one fallback.
        assert fallback <= 1 and len(files.trace) <= 5
        assert sum(size for _,size in files.trace) <= 10*SLOT*(1+cut.n.bit_length())
        with_fallback += fallback
        reads += 1
        return len(files.trace)
    with LoggedFiles(work, create=True) as files:
        writer = LoggedWriter(files)
        reader = Reader(files)
        assert reader.root(0) == TreeHash.empty
        for n, raw in enumerate(data, 1):
            writer.append(raw)
            tree.append_leaf(TreeHash.leaf(raw))
            cut = tree.at(n)
            assert reader.root(n) == cut.root and reader.record(n-1) == raw
            if n <= 129:
                indices = range(n)
            else:
                indices = {0, n-1, n//3, rng.randrange(n)}
                if n & (n-1) == 0:
                    indices.update(range(0, n, max(1,n//120)))
                    # Check the intervals on all sides of this longest binary carry immediately.
                    indices.update(n-2**h for h in range(n.bit_length()))
            for i in indices:
                max_spans.append(query(reader, cut, i))
                assert reader.consistency(i+1,n) == consistency_path(cut,i+1)
            if n%127 == 0:
                prior = rng.randrange(1,n)
                query(reader, tree.at(prior), rng.randrange(prior))
                short_pins += 1
        assert (writer.frontier.count, files.size('postorder')) == (count, WORD*(2*count-count.bit_count()))
        assert writer.total_copies and with_fallback and writer.all_slots < 6*count
        assert files.size('rows') <= 4*(count+count.bit_length()+1)*SLOT
        summary = dict(appends=count, paced_writes=writer.total_copies, max_paced_in_tick=writer.peak_tick,
                       total_row_writes=writer.all_slots, pending_levels=sum(len(e) for e in writer.jobs.values()))
        assert summary['pending_levels'] > 0
    # Current live writer state and the copy schedule are unavailable to this reader.
    with LoggedFiles(work) as files:
        reader = Reader(files)
        go_cases = exported_go(reader,vectors) if vectors else 0
        for _ in range(4096):
            n = rng.randrange(1,count+1)
            i = rng.randrange(n)
            cut = tree.at(n)
            max_spans.append(query(reader,cut,i))
            assert reader.record(i) == data[i]
            old = rng.randrange(n+1)
            files.trace.clear()
            path = reader.consistency(old,n)
            assert len(files.trace) <= 6 and path == consistency_path(cut,old)
            verify_consistency(old,n,tree.at(old).root,cut.root,path)
        for j in range(640):
            n = rng.randrange(1, count+1)
            u = j % 57 if j % 31 else n
            positions = tuple(sorted(rng.sample(range(n),min(u,n))))
            records, proof = reader.disclose(positions,n)
            assert records == tuple(data[p] for p in positions)
            expected = []
            cut = tree.at(n)
            if positions:
                visit(n, [(p,p+1) for p in positions], lambda s,k: expected.append(cut.subroot(s,k)),
                      lambda _: None, lambda a,b: None)
            assert proof == tuple(expected)
        rejected(reader.disclose, (3,3),count)
        rejected(reader.disclose, (count,),count)
        rejected(reader.record,count)
        rejected(reader.inclusion,0,0)
        rejected(reader.root,count+1)
        rejected(reader.consistency,count,1)
    return dict(**summary, inclusion_reads=reads, fallback_queries=with_fallback, historical_during_growth=short_pins,
                max_inclusion_regions=max(max_spans), paired_upstream_vectors=go_cases, shared_payload_openings=640)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--vectors', type=Path, help='JSONL from rfc_disk_reference.go.in')
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        print(json.dumps(archive(Path(tmp),args.vectors), sort_keys=True))
