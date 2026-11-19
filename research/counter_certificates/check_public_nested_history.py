"""Count actual reference-verifier SHA operations on held-out operator-authenticated raw logs."""

import argparse
from base64 import b64decode
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys

import cbor2
import bitmap_merkle
import checkpoint_buffer
import checkpoint_routing as checkpoint
import checkpoint_shared_cut as shared
import deferred_terminal
import terminal_bucket_log as buckets
from check_ct_certified_service import policy
from check_public_directory_work import wire
from ct_balance_log import route
import ct_cold_disclosure
from ct_cold_disclosure import TreeHash
import nested_binary_control as binary
import nested_buffer
import nested_frozen
import nested_paced as paced
import nested_postings as hist
import nested_routing as nested
import nested_terminal
from rank_page_cover import Directory
import rfc_typed_belt
from rfc_catalog_query import consistency_path, verify_consistency
import single_posting_merkle
from sha256_prefix_work import Prefixes, padded


class Meter:
    modules = (bitmap_merkle, binary, checkpoint_buffer, checkpoint, ct_cold_disclosure, deferred_terminal, buckets, hist, nested, nested_buffer, nested_frozen, paced,
               nested_terminal, rfc_typed_belt, single_posting_merkle)

    def __init__(self, history=None):
        self.calls = self.blocks = 0
        self.history = history
        self.local = Prefixes() if history is not None else None

    def hash(self, data):
        self.calls += 1
        self.blocks += (len(data)+9+63)//64
        if self.history is not None:
            complete = padded(data)
            self.local.add(complete)
            self.history.add(complete)
        return sha256(data)

    def __enter__(self):
        for module in self.modules:
            assert module.sha256 is sha256
            module.sha256 = self.hash
        return self

    def __exit__(self, *_):
        for module in self.modules:
            module.sha256 = sha256


def size(proof):
    return len(cbor2.dumps(wire(proof), canonical=True))


def check(a):
    corpus = a.corpus.read_bytes()
    verifier = [sys.executable, a.verifier] if a.ct else [a.verifier]
    subprocess.run([*verifier, "verify-prefix"], input=corpus, capture_output=True, check=True)
    data = json.loads(corpus)
    raw = [b64decode(v, validate=True) for v in data["Texts"]]
    assert 0 < a.start < len(raw) and a.start % 16 == len(raw) % 16 == 0
    prior_hash = None
    if a.prior is not None:
        prior = a.prior.read_bytes()
        subprocess.run([*verifier, "verify-prefix"], input=prior, capture_output=True, check=True)
        assert json.loads(prior)["Texts"] == data["Texts"][:a.start]
        prior_hash = sha256(prior).hexdigest()
    mapper = sha256(a.wasm.read_bytes()).digest()
    expected_policy = ("e773dff5876963a255a19c4023e7fa396a24aaf5a237a6f014943f03ac877c36" if a.ct else
                       "2c76dc5b91c0abd769bca876d224aaf7eb8d675873246787819bdba47bae2423")
    assert mapper.hex() == expected_policy
    labels = []
    with policy(a.reader, a.wasm, mapper) as project:
        for start in range(0, len(raw), 256):
            labels.extend(project(raw[start:start+256]))
    tree = Directory(TreeHash, True)
    keys, by_key, leaves = {}, {}, []
    for i, (record, names) in enumerate(zip(raw, labels, strict=True)):
        leaf = TreeHash.leaf(record)
        leaves.append(leaf)
        tree.append_leaf(leaf)
        for name in set(names):
            if name not in keys:
                keys[name] = route(name)
            by_key.setdefault(keys[name], []).append(i)
    p = nested.Profile(256, a.bits, a.group, a.tag_bits)
    index = nested.Archive(p, Random(0x4e504c47))
    batch_variants = {"nested": (index, nested.verify_call, nested.read)}
    if a.checkpoint_buffer:
        cp = checkpoint.Profile(256, a.bits, a.group, a.tag_bits)
        batch_variants["checkpoint"] = (checkpoint.Archive(cp, Random(0x4e504c47)), checkpoint.verify, checkpoint.read)
    full_batch = {}
    if a.shared_endpoint:
        hp = checkpoint.Profile(256,a.bits,a.group,a.tag_bits)
        full_batch["shared-endpoint"] = (shared.Archive(hp),shared.verify,checkpoint.read)
    if a.terminal_buckets:
        for name, direct in (("bucket-buffered",False),("bucket-binary",True)):
            bp = buckets.Profile(256,a.bits,a.group,a.tag_bits,direct=direct,terminal_capacity=a.bucket_capacity)
            full_batch[name] = (buckets.Archive(bp),buckets.verify,buckets.read)
    if a.bucket_batch:
        for name, direct in (("batched-buffered",False),("batched-binary",True)):
            bp = buckets.Profile(256,a.bits,a.group,a.tag_bits,direct=direct,terminal_capacity=a.bucket_capacity,batch=True)
            full_batch[name] = (buckets.Archive(bp),buckets.verify,buckets.read)
    paced_index = paced.Archive(paced.Profile(256, a.bits, a.group, a.tag_bits), Random(0x4e504c47)) if a.paced else None
    control = binary.Archive()
    totals = {k: Counter() for k in (*batch_variants, "single", "joint")}
    if a.paced:
        totals["paced"] = Counter()
    totals.update({name:Counter() for name in full_batch})
    histories = {k: Prefixes() for k in totals} if a.compression_cache else {}
    batches = []
    for start in range(0, len(raw), 16):
        grouped = {}
        for i in range(start, start+16):
            for name in set(labels[i]):
                grouped.setdefault(name, hist.Group()).append(hist.Node.single(i, leaves[i]))
        rows = [(keys[name], grouped[name].root()) for name in sorted(grouped)]
        refs = [(k, n.ref) for k, n in rows]
        old_binary = control.single.root
        paths, cut, ops = control.add(rows)
        def batch_program(model, verify):
            blocks = []
            for j in range(0, len(rows), p.layout.capacity):
                old = model.root
                proof = model.add(rows[j:j+p.layout.capacity])
                blocks.append((old, refs[j:j+p.layout.capacity], proof, model.root))
            def check_blocks():
                for old, portion, proof, new in blocks:
                    assert model.p.seal(verify(model.p, 0, 0, old, portion, proof)) == new
            return check_blocks, tuple(b[2] for b in blocks)
        variants = [(name, *batch_program(model, verify)) for name, (model, verify, _) in batch_variants.items()]
        def whole_program(model, verify):
            previous = model.root
            complete = model.add(rows)
            new = model.root
            def check_complete():
                assert verify(model.p,previous,refs,complete) == new
            return check_complete,complete
        variants.extend((name,*whole_program(model,verify)) for name,(model,verify,_) in full_batch.items())
        if "shared-endpoint" in full_batch and "checkpoint" in batch_variants:
            assert full_batch["shared-endpoint"][0].root == batch_variants["checkpoint"][0].root
        paced_steps = []
        if paced_index is not None:
            for key, node in rows:
                old = paced_index.root
                step = paced_index.add(key, node)
                paced_steps.append((old, key, node.ref, step, paced_index.root))

        def checked_single():
            assert binary.verify_single(old_binary, refs, paths, ops) == control.single.root

        def checked_joint():
            assert binary.verify_joint(old_binary, refs, cut, ops) == control.single.root

        def checked_paced():
            for old, key, child, step, new in paced_steps:
                assert paced_index.p.seal(paced.verify(paced_index.p, 0, 0, old, key, child, step)) == new

        variants.extend((("single", checked_single, (paths, ops)), ("joint", checked_joint, (cut, ops))))
        if paced_index is not None:
            variants += (("paced", checked_paced, tuple(v[3] for v in paced_steps)),)
        for kind, check_step, evidence in variants:
            if start < a.start and not histories:
                check_step()
                continue
            history = histories.get(kind)
            before_cache = len(history.edges) if history is not None else 0
            with Meter(history) as m:
                check_step()
            if start < a.start:
                continue
            stats = dict(hashes=m.calls, sha_blocks=m.blocks, witness_bytes=size(evidence))
            if history is not None:
                stats.update(batch_distinct_blocks=len(m.local.edges),
                             new_blocks_since_genesis=len(history.edges)-before_cache)
            totals[kind].update(stats)
            batches.append(dict(start=start, kind=kind, **stats))
    old_keys = sorted(k for k, pos in by_key.items() if pos[0] < a.start)
    missing = route(b"nested-holdout.absent.")
    assert missing not in by_key
    chosen = {missing, max(old_keys, key=lambda k: bisect_left(by_key[k], a.start)), *old_keys[::max(1,len(old_keys)//9)]}
    queries = []
    for n in sorted({0, 1, a.start-1, a.start, a.start+1, a.start+(len(raw)-a.start)//2, len(raw)-1, len(raw)}):
        verify_consistency(n, len(raw), tree.at(n).root, tree.root(), consistency_path(tree.at(len(raw)), n))
        for key in sorted(chosen):
            pos = by_key.get(key, ())
            for low in {0, n//2, n}:
                for latest in (False, True):
                    truth = pos[bisect_left(pos, low):bisect_left(pos, n)]
                    target = tuple((i, leaves[i]) for i in (truth[-1:] if latest else truth))
                    readers = [(name, model, reader) for name, (model, _, reader) in batch_variants.items()]
                    readers.append(("single", control, binary.read))
                    if paced_index is not None:
                        readers.append(("paced", paced_index, paced.read))
                    readers.extend((name,model,reader) for name,(model,_,reader) in full_batch.items())
                    for mode, model, reader in readers:
                        proof = model.open(key, low, n, latest)
                        root = control.single.root if mode == "single" else model.root
                        with Meter() as m:
                            if mode == "single":
                                answer = binary.read(root, key, low, n, latest, proof)
                            else:
                                answer = reader(model.p, root, key, low, n, latest, proof)
                        assert answer == target and all(TreeHash.leaf(raw[i]) == h for i, h in answer)
                        queries.append(dict(mode=mode, pin=n, low=low, latest=latest, returned=len(target),
                                            proof_bytes=size(proof), hashes=m.calls, sha_blocks=m.blocks))
    medians = {name: median(q["proof_bytes"] for q in queries if q["mode"] == name and q["pin"] > q["low"]
                            and not q["returned"]) for name in totals if name != "joint"}
    result = dict(dataset="ct" if a.ct else "sumdb", from_raw=a.start, to_raw=len(raw), source_coverage="native replay",
                  mapper=mapper.hex(), corpus=sha256(corpus).hexdigest(), prior_corpus=prior_hash, root=tree.root().hex(),
                  raw_batch=16, packet=a.group, fanout=1 << a.bits, tag_bits=a.tag_bits, seed=0x4e504c47, keys=len(keys),
                  terminal_capacity=full_batch["bucket-buffered"][0].p.bucket.capacity if a.terminal_buckets else None,
                  retained_compression_edges={k: len(tree.edges) for k, tree in histories.items()},
                  summary=totals, cold_empty_nontrivial_median=medians, batches=batches, queries=queries)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, separators=(",", ":"))+"\n")
    print(json.dumps(dict(summary=totals, cold_empty=medians, queries=len(queries))), flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("verifier", "corpus", "reader", "wasm", "output"):
        p.add_argument(name, type=Path)
    p.add_argument("--start", type=int, required=True)
    p.add_argument("--ct", action="store_true")
    p.add_argument("--prior", type=Path)
    p.add_argument("--paced", action="store_true")
    p.add_argument("--checkpoint-buffer", action="store_true")
    p.add_argument("--shared-endpoint", action="store_true")
    p.add_argument("--terminal-buckets", action="store_true")
    p.add_argument("--bucket-batch", action="store_true")
    p.add_argument("--bucket-capacity",type=int)
    p.add_argument("--compression-cache", action="store_true")
    p.add_argument("--bits", type=int, default=3)
    p.add_argument("--group", type=int, default=8)
    p.add_argument("--tag-bits", type=int, default=10)
    check(p.parse_args())
