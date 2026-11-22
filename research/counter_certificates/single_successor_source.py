"""Seal predecessor/rolling-state point roots atop an actually certified historical BH occurrence stream."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from check_flat_sorted_source import env as native_env
from check_native_crossover import put
from check_shared_window_service import open128
from ct_semantic_index import varint,verified_journal
import flat_sorted_source as flat
from monotone_graph import Reader,field
from original_extension_indexes import build_case
from packed_digit_runs import require
from pascal_source_native import old_shape
from snapshot_hash_archive import Archive
from single_successor_index import Index


ROOT=Path('tmp/single-successor-2026-11-22')
BH=Path('tmp/flat-sorted-source-2026-11-22')
NAMES=('global','per-key','optimal')


@dataclass(frozen=True)
class Approved:
    native:object
    name:str
    n:int
    keys:int
    vector:bytes
    terminals:bytes


def witness(archive,source,parent,mode):
    root,shape,leaves=old_shape(archive)
    original=flat.Anchor.parse(parent)
    assert (original.last.count,original.last.digest)==root
    rows=[(k,p,archive.raw_hashes[p]) for k,p in sorted(archive.terms)]
    assert [archive.terms[k,p] for k,p,_ in rows]==leaves
    a=Index(rows)
    tag=bytes([NAMES.index(mode)])
    data=bytearray(b'SCinput1'+tag+bytes.fromhex(source)+field(parent)+shape+pack('>I',len(a.names)))
    seen=set()
    for k in a.names:
        ps=a.by_key[k]
        data.extend(k.to_bytes(32,'big')+varint(len(ps)))
        prev=0
        for p in ps:
            data.extend(varint(p-prev));prev=p+1
            if p not in seen:data.extend(archive.raw_hashes[p]);seen.add(p)
    from ct_cold_disclosure import TreeHash
    expected=(b'SCclaim1'+tag+bytes.fromhex(source)+sha256(parent).digest()+pack('>QQ',len(rows),len(a.names))
             +(a.occ.root()+a.term.root() if mode=='per-key' else (a.optimized[0] if mode=='optimal' else a.global_tree.root())+TreeHash.empty))
    return a,bytes(data),expected


def stage(case,n,mode):
    s=open128(case) if n==128 else build_case(case,n)
    base=BH/(case if n==128 else case+str(n))
    source=(BH/'approved/flat_sorted_source.id').read_text().strip()
    parent=verified_journal(s.host,source,base/'receipt')
    archive=Archive()
    material=flat.Material(s,archive)
    a,data,expected=witness(archive,source,parent,mode)
    folder=ROOT/(case+str(n))/mode
    folder.mkdir(parents=True,exist_ok=True)
    put(folder/'input',bytes(data));put(folder/'expected',expected)
    return s,a,folder,base/'receipt',source,parent


def accept(kind,trust,image,bh_image,original,host,notes,receipt,bh_claim,prior,signed,qs,mode):
    return bind_receipt(kind,trust,bh_image,original,notes,verified_journal(host,image,receipt),bh_claim,prior,signed,qs,mode)


def bind_receipt(kind,trust,bh_image,original,notes,verified,bh_claim,prior,signed,qs,mode):
    """Bind a journal already verified against the independently approved successor guest and backend."""
    statement=Reader(verified)
    require(statement.take(8)==b'SCclaim1' and statement.number(1)==NAMES.index(mode)
            and statement.take(32)==bytes.fromhex(bh_image) and statement.take(32)==sha256(bh_claim).digest(),
            'different successor source or parent')
    n,d=statement.number(8),statement.number(8)
    primary,heads=statement.take(32),statement.take(32)
    statement.done()
    endpoint=flat.Anchor.parse(bh_claim).last
    require(n==endpoint.count and d<=n,'wrong original occurrence count')
    if prior.startswith(b'ASold001'):
        from alphabetic_source import expand_endpoint
        prior=expand_endpoint(kind,trust,qs,prior,endpoint.size,endpoint.epoch,endpoint.chain,endpoint.raw)
    anchored=flat.bind(kind,trust,original,prior,bh_claim,signed,notes)
    return Approved(anchored,mode,n,d,primary,heads)


def run(case,n,mode,prove):
    s,a,area,old,source,parent=stage(case,n,mode)
    approved=ROOT/('optimal-approved' if mode=='optimal' else 'approved')
    target=approved/'successor_source.bin'
    image=(approved/'successor_source.id').read_text().strip()
    settings=native_env(Path('tmp'),8)
    with (area/'execute.log').open('w') as log:
        subprocess.run([s.host,'execute',target,area/'input',area/'executed',old],env=settings,check=True,stdout=log,stderr=log)
    expected=(area/'expected').read_bytes()
    assert (area/'executed').read_bytes()==expected
    report=dict(records=n,mode=mode,occurrences=len(a.rows),distinct_keys=len(a.names),issuer_image=source,
                bh_parent_sha256=sha256(parent).hexdigest(),assumed_genuine_parent_receipt=old.stat().st_size,
                private_bytes=(area/'input').stat().st_size,journal_bytes=len(expected),program=image,
                native=(area/'execute.log').read_text().strip())
    put(area/'cost.json',(json.dumps(report,indent=2)+'\n').encode());print(report,flush=True)
    if prove:
        receipt=area/'receipt'
        if not receipt.is_file():
            temporary=area/'new.receipt'
            with (area/'prove.log').open('w') as log:
                subprocess.run([s.host,'prove',target,area/'input',temporary,'succinct',old],env=settings,check=True,stdout=log,stderr=log)
            require(verified_journal(s.host,image,temporary)==expected,'different newly derived journal')
            temporary.replace(receipt)
        assert verified_journal(s.host,image,receipt)==expected
        report.update(receipt_bytes=receipt.stat().st_size,receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),
                      stock=(area/'prove.log').read_text().strip())
        for k in ('ordinary','grouped'):
            prior=verified_journal(s.host,s.images[k],s.receipts[k])
            context=accept(k,s.trust,image,source,s.images[k],s.host,s.notes,receipt,parent,prior,s.signature,[],mode)
            assert context.native.native[2:]==s.sources[k][2:]
        put(area/'verified.json',(json.dumps(report,indent=2)+'\n').encode());print(report,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('n',type=int)
    p.add_argument('mode',choices=NAMES);p.add_argument('--prove',action='store_true')
    a=p.parse_args();run(a.case,a.n,a.mode,a.prove)
