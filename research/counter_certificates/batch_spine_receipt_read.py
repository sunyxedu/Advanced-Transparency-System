"""Open the exact suspended issue and verify its raw return under a transferred batch-spine receipt."""

from dataclasses import astuple
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from batch_spine_hashes import Head
from batch_spine_service import Archive,read_records
import batch_spine_source as source
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
from external_prefix_caps import encode,decode
from packed_digit_runs import require


def provision(job):
    archive=Archive(1)
    for n,items in zip(job.dates,job.batches,strict=True):archive.publish(n,items)
    for cut,h in zip(job.cuts,archive.history.heads,strict=True):
        require(cut.head()==h.wire() and cut.root()==h.root,'published source differs from official service archive')
    return archive


def evidence(job,archive,raw,q):
    e,n,root,k,lo,hi,last,*_=q
    cut=job.cuts[e]
    require((cut.end,cut.raw)==(n,root),'wrong original queried issuance')
    opened=archive.records(e,k,lo,hi,last,raw.at(n),job.records)
    return [list(astuple(cut)),source.opening(job.history,e),opened]


def read(journal,q,proof):
    e,n,raw,k,lo,hi,last,*extra=q
    require(type(e) is int and type(n) is int and type(k) is bytes and 1<=len(k)<=1024 and
            all(33<=v<=126 for v in k) and type(lo) is int and type(hi) is int and
            0<=lo<=hi<=n and type(last) is bool,'invalid scoped original request')
    fields,path,opening=proof;cut=source.Cut(*fields)
    source.verify_cut(journal,cut,path)
    require((e,n,raw)==(cut.epoch,cut.end,cut.raw),'wrong original historical raw pin')
    if extra:
        require(len(extra)==1 and extra[0]==cut.root(),'wrong prior published batch-spine root')
    return read_records(Head(*cut.head()),n,raw,k,lo,hi,last,opening)


def receive(config,queries,packet):
    trust,host,note,image=config;trust=Trust(*trust)
    tag,receipt,signature,proofs=packet
    require(tag in (b'SpCold01',b'SpCold02') and len(queries)==len(proofs),'unknown batch-spine proof role')
    with TemporaryDirectory() as tmp:
        cert=Path(tmp)/'stock.receipt';cert.write_bytes(receipt)
        journal=verified_journal(host,image,cert)
    signed=source.bind(journal,trust,signature,note,compact=tag==b'SpCold02')
    return [signed,[read(journal,q,p) for q,p in zip(queries,proofs,strict=True)]]


if __name__=='__main__':
    from ordered_catalog_cold_crossover import unpack
    sys.stdout.buffer.write(encode(receive(decode(Path(sys.argv[1]).read_bytes()),
        decode(Path(sys.argv[2]).read_bytes()),unpack(sys.stdin.buffer.read()))))
