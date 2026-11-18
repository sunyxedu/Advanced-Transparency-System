"""Count logical live directory fields on an authenticated prefix, excluding shared postings."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from balance_radix import Head
from check_ct_certified_service import policy
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import bound_leaf
from hash_replay_directory import Directory as Replay, Layout
from rfc_typed_belt import Stream, TypedBelt
from single_posting_merkle import Directory as Patricia


def inspect(args):
    data = args.corpus.read_bytes()
    subprocess.run([args.verifier,"verify-prefix"],input=data,capture_output=True,check=True)
    records = [b64decode(v,validate=True) for v in json.loads(data)["Texts"]]
    mapper = sha256(args.wasm.read_bytes()).digest()
    binary = Patricia()
    alternatives = [Replay(Layout(256,b)) for b in args.bits]
    postings,heads = {},{}
    incidences = 0
    with policy(args.reader,args.wasm,mapper) as project:
        for start in range(0,len(records),256):
            block = records[start:start+256]
            for i,(raw,names) in enumerate(zip(block,project(block),strict=True),start):
                digest = TreeHash.leaf(raw)
                for label in sorted(set(names)):
                    key = route(label)
                    if key not in postings:
                        postings[key] = TypedBelt(Stream.PAYLOAD)
                    belt = postings[key]
                    belt.append_leaf(bound_leaf(i,digest))
                    head = Head(i+1,belt.manager.count,belt.root)
                    heads[key] = head
                    incidences += 1
                    binary.put(key,head)
                    for directory in alternatives:
                        directory.put(key,head)
    distinct = len(heads)
    counts = {"merkle":dict(branches=max(0,distinct-1),leaves=distinct,
                            directory_digest_fields=max(0,2*distinct-1),root=binary.root.hex())}
    for directory in alternatives:
        branches = len(directory.rows)
        entries = sum(len(row.children.slots) for row in directory.rows.values())
        base = sum(len(row.base) for row in directory.rows.values())
        events = sum(len(row.pending) for row in directory.rows.values())
        internal = entries-distinct
        assert internal == branches-1 and base+events <= 2*entries
        # Headers have two digests; each internal edge stores one child header
        # digest; frozen base rows have one and pending events have old and new.
        counts[f"candidate-{directory.layout.bits}"] = dict(
            branches=branches,leaves=distinct,frozen_entries=base,pending_events=events,
            directory_digest_fields=2*branches+internal+base+2*events,root=directory.root.hex())
        for key in list(heads)[::97]:
            assert binary.open(key).open(binary.root,key) == heads[key]
            assert directory.layout.open(directory.root,key,directory.open(key)) == heads[key]
    return dict(records=len(records),incidences=incidences,distinct=distinct,policy=mapper.hex(),
                corpus=sha256(data).hexdigest(),profiles=counts)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--bits",type=int,nargs="+",default=[2,4,8])
    a=p.parse_args()
    result=inspect(a)
    a.output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))
