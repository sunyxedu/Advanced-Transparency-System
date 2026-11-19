"""Directory ingestion can use certified source handles without reading any original record body."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as svc
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory


class Guard:
    def __init__(self, records):
        self.records = records
        self.open = False

    def __len__(self):
        return len(self.records)

    def __getitem__(self,index):
        assert self.open, "directory ingestion read a raw record from the shared archive"
        return self.records[index]


def run():
    rng = Random(61067)
    raw = [i.to_bytes(8,"big")+rng.randbytes(i%25) for i in range(108)]
    labels = [tuple(f"k-{rng.randrange(33)}".encode() for _ in range(i%4)) for i in range(len(raw))]
    tree = Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    view, policy = Guard(raw), sha256(b"manifest-only diagnostic").digest()
    total = 0
    for mode in range(1,7):
        original = svc.Archive(mode,policy,Random(753))
        consumer = svc.Archive(mode,policy,Random(753),raw_view=(tree,view))
        view.open = False
        for i in range(0,len(raw),9):
            data,keys=raw[i:i+9],labels[i:i+9]
            m,rows=cm.make(policy,i,data,keys)
            source=m.statement()
            rejected(consumer.ingest,replace(m,base=i+1),rows,source)
            if rows:
                rejected(consumer.ingest,m,rows[:-1],source)
            assert consumer.ingest(m,rows,source) == original.prepare(data,keys,source)
            total += 1
        view.open = True
        for prefix in (0,7,52,len(raw)):
            for k in (b"k-1",b"missing"):
                for last in (False,True):
                    evidence=consumer.evidence(prefix,k,0,prefix,last)
                    expect=tuple((i,raw[i]) for i in range(prefix) if k in labels[i])
                    assert svc.read(consumer.p,mode,consumer.state,prefix,tree.at(prefix).root,k,0,prefix,last,
                                    evidence)==(expect[-1:] if last else expect)
    return total


if __name__ == "__main__":
    print("byte-identical endpoint witnesses without a raw read",run())
