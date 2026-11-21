"""Check both canonical source formats against a recursive split oracle and the native guest predicate."""

import argparse
from hashlib import sha256
from pathlib import Path
from random import Random
import subprocess

import checkpoint_manifest as manifest
import checkpoint_service as service
from checkpoint_buffer import compact_ref
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory


def reference(rows):
    def root(part):
        if not part:
            return sha256(b"CPGEMPTY").digest()
        if len(part) == 1:
            k,r = part[0]
            return sha256(b"CPGROW02"+k.to_bytes(32,"big")+compact_ref(r)).digest()
        left = 1 << ((len(part)-1).bit_length()-1)
        return sha256(b"CPGPAIR2"+root(part[:left])+root(part[left:])).digest()
    return sha256(b"CPGRPS02"+len(rows).to_bytes(4,"big")+root(rows)).digest()


def check(native):
    policy = sha256(b"versioned catalog test").digest()
    tree,records = Directory(TreeHash,True),[]
    formats = [service.Archive(9,policy,Random(117),raw_view=(tree,records)) for _ in (False,True)]
    bulk = service.Archive(4,policy,Random(117),raw_view=(tree,records))
    good = bad = 0
    wrong_batch = 0
    for j,n in enumerate((0,1,3,2,7,8,9,16,17,31,32,33)):
        keys = [f"known-{k}".encode() for k in range(n)]
        raw = [f"record-{j}-0".encode(),f"record-{j}-1".encode()]
        labels = [keys,keys[::3]]
        base = len(records)
        for row in raw:
            tree.append_leaf(TreeHash.leaf(row))
            records.append(row)
        for enabled,store in zip((False,True),formats,strict=True):
            old = store.state
            src,nodes = manifest.make(policy,base,raw,labels,tree_catalogue=enabled)
            claim = src.statement()
            if enabled: assert claim[-32:] == reference(src.rows)
            tape,journal = store.ingest(src,nodes,claim,stride=1)
            assert subprocess.run([native,"--ordered-source"],input=claim+tape,capture_output=True,check=True).stdout == journal
            assert journal == service.statement(policy,9,old,store.state)
            good += 1
            if enabled:
                prefix = 8+1+72
                assert tape[prefix:prefix+124] == claim
                changed = claim[:-1]+bytes([claim[-1]^1])
                changed_tape = tape[:prefix]+changed+tape[prefix+124:]
                result = subprocess.run([native,"--ordered-source"],input=changed+changed_tape,capture_output=True)
                assert result.returncode != 0
                bad += 1
                assert subprocess.run([native,"--bulk-source"],input=claim+tape,capture_output=True).returncode != 0
                joint,public = bulk.ingest(src,nodes,claim)
                assert subprocess.run([native,"--bulk-source"],input=claim+joint,capture_output=True,check=True).stdout == public
                assert subprocess.run([native,"--ordered-source"],input=claim+joint,capture_output=True).returncode != 0
                wrong_batch += 2
        assert formats[0].state == formats[1].state
    print(good,"accepted source/old-tree combinations",bad,"changed catalog roots rejected",wrong_batch,"wrong update formats rejected")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("native",type=Path)
    check(p.parse_args().native)
