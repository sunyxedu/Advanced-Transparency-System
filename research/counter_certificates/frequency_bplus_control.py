"""Measure the existing B+ pages using the exact same CARRY input and parent as the frequency guest."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from build_frequency_bank_source import AREA,SCRATCH,build
from check_frequency_bank_source import saved
from check_ordered_catalog_cut_source import stock
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from flat_sorted_source import Anchor,Material
import frequency_bank_source as source
from monotone_graph import Reader
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import verify_inclusion
from snapshot_hash_archive import Archive


BINARY='frequency_bplus_control'
OUT=AREA/'matched-bplus'
APPROVED=OUT/'approved'
FILES=[f'step/src/bin/{BINARY}/main.rs','step/src/bin/flat_sorted_source/pages.rs']


def execute(case,n):
    folder=OUT/(case+str(n));folder.mkdir(exist_ok=True,parents=True)
    same=source.prepare(case,n)
    source_bin=APPROVED/(BINARY+'.bin')
    inputs=AREA/(case+str(n))/'input'
    require(inputs.read_bytes()==same.job,'the two target guests must take literally identical application input')
    journal=folder/'executed'
    perf=stock(['execute',source_bin,inputs,journal,same.original.parent],folder,'execute',2)
    # The signed B+ control at 464 already has genuine historical membership for Sabre8 and Sabre16.
    end=464 if case=='sabre' else 144
    db=build_case(case,end)
    official=AREA.parent/'flat-sorted-source-2026-11-22'
    pin=(official/'approved/flat_sorted_source.id').read_text().strip()
    original=official/(case+str(end))/'receipt'
    statement=Anchor.parse(verified_journal(source.HOST,pin,original))
    history=Archive(stride=2,top_level=3)
    material=Material(db,history)
    require(statement.policy==same.original.trust.policy and statement.last==material.cuts[-1] and
            statement.catalogue==material.catalogue.root(),'wrong registered B+ semantic root')
    data=journal.read_bytes()
    r=Reader(data)
    require(r.take(8)==b'FQBplus1' and r.take(32)==same.original.trust.raw_image and
            r.take(32)==statement.policy and r.take(32)==sha256(same.original.prior).digest() and r.number(4)==len(same.dates),
            'wrong direct CARRY origin')
    roots=[]
    prefix=Directory(TreeHash,True)
    for e,(t,expected_raw) in enumerate(zip(same.dates,same.raw_roots,strict=True),1):
        cut=material.cuts[e]
        row,path=material.opening(e)
        require(cut.epoch==e and cut.size==t and cut.raw==expected_raw and cut.count==same.snapshots[e-1].pin.occurrences,
                'wrong matched historical occurrence population or raw source')
        verify_inclusion(statement.last.epoch,e-1,cut.leaf(),statement.catalogue,tuple(path))
        require(row==cut.wire() and r.take(112)==row[4:],'CARRY-only guest returned a different canonical B+ shape')
        prefix.append_leaf(cut.leaf())
        roots.append([t,cut.count,cut.digest.hex()])
    require(r.take(32)==prefix.root(),'wrong exact chronological B+ history')
    r.done()
    if end==n:
        require(prefix.root()==statement.catalogue,'different actual standalone B+ historical root')
    report=dict(case=case,n=n,image=(APPROVED/(BINARY+'.id')).read_text().strip(),
                laboratory_execution_only=True,stock_proof_generated=False,segments=perf['segments'],cycles=perf['user_cycles'],
                input_bytes=len(same.job),input_sha256=sha256(same.job).hexdigest(),journal_bytes=len(data),
                journal_sha256=sha256(data).hexdigest(),parent_sha256=sha256(same.original.parent.read_bytes()).hexdigest(),
                old_genuine_bplus_receipt_sha256=sha256(original.read_bytes()).hexdigest(),
                registered_historical_bplus_roots=roots,calculated_history=prefix.root().hex(),stats=perf)
    saved(folder/'execution.json',report)
    print(case,n,report['cycles'],report['segments'],roots[-1],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('build','execute'))
    p.add_argument('--revision',default='HEAD')
    args=p.parse_args()
    if args.action=='build':
        build(args.revision,SCRATCH,APPROVED,binary=BINARY,target_files=FILES)
    else:
        for case,n in [('sabre',16),('go',144),('sabre',464)]:
            execute(case,n)
