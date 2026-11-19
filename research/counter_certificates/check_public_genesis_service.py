"""Verify a complete from-genesis service receipt against an operator-signed checksum-log history."""

import argparse
from base64 import b64decode
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from time import perf_counter

from check_ct_certified_service import policy
from check_public_directory_work import source_journal
from check_vindex_history import rejected
from ct_balance_log import GENESIS, verify_chain_profile
from ct_cold_disclosure import TreeHash
from ct_segment_log import Archive, read
from ct_semantic_index import verified_journal
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency


def check(a):
    raw_file = a.corpus.read_bytes()
    subprocess.run([a.verifier, "verify-prefix"], input=raw_file, check=True, capture_output=True)
    corpus = json.loads(raw_file)
    rows = [b64decode(v, validate=True) for v in corpus["Texts"]]
    signed = b64decode(corpus["SignedHead"], validate=True).splitlines()
    assert signed[0] == b"go.sum database tree"
    signed_size = int(signed[1])
    signed_root = b64decode(signed[2], validate=True)
    tree = Directory(TreeHash, True)
    for row in rows:
        tree.append_leaf(TreeHash.leaf(row))
    archive_cut = tree.at(len(rows))
    verify_consistency(len(rows), signed_size, archive_cut.root, signed_root,
                       tuple(b64decode(v, validate=True) for v in corpus["ToHead"]))
    images = json.loads(a.images.read_bytes())
    mapper = sha256(a.wasm.read_bytes()).digest()
    assert mapper.hex() == images["policy"] and 0 < a.count <= len(rows)
    raw = rows[:a.count]
    with policy(a.reader, a.wasm, mapper) as project:
        labels = project(raw)
    source = verified_journal(a.host, images["source"], a.source)
    assert source == source_journal(mapper, raw, labels)
    keys = sorted({key for row in labels for key in row})
    absent = b"genesis-service.absent."
    assert absent not in keys
    keys.append(absent)
    pins = []
    for size in range(len(raw)+1):
        root = tree.at(size).root
        verify_consistency(size, len(rows), root, archive_cut.root, consistency_path(archive_cut, size))
        pins.append(root)
    a.output.mkdir(parents=True, exist_ok=True)
    reports = {}
    for kind in a.kinds:
        archive = Archive(3, (8,), mapper, kind=kind)
        witness, old, new = archive.prepare(raw, labels, source)
        assert old == GENESIS
        path = a.output / (kind+".input")
        path.write_bytes(witness)
        proof = a.output / (kind+".receipt")
        report = a.output / (kind+".json")
        metrics = {}
        if proof.exists():
            if report.exists():
                previous = json.loads(report.read_bytes())
                assert previous["receipt_sha256"] == sha256(proof.read_bytes()).hexdigest()
                metrics = {k: previous[k] for k in ("seconds", "prover") if k in previous}
        else:
            temp = a.output / (kind+".partial-receipt")
            started = perf_counter()
            process = subprocess.run([a.host, "prove", a.program, path, temp, "succinct", a.source],
                                     check=True, capture_output=True, text=True)
            metrics = dict(seconds=perf_counter()-started, prover=process.stdout.strip())
            assert verify_chain_profile(a.host, images["step"], [temp], mapper, archive.code) == new
            temp.replace(proof)
        trusted = verify_chain_profile(a.host, images["step"], [proof], mapper, archive.code)
        assert trusted == new
        reads = positives = 0
        for pin, original in enumerate(pins):
            for key in keys:
                for lo in range(pin+1):
                    for latest in (False, True):
                        evidence = archive.evidence(pin, key, lo, pin, latest)
                        answer = read(archive.profile, trusted, pin, original, key, lo, pin, latest, evidence)
                        expected = tuple((i, raw[i]) for i in range(lo, pin) if key in labels[i])
                        assert answer == (expected[-1:] if latest else expected)
                        reads += 1
                        positives += bool(answer)
        key = next(k for row in labels for k in row)
        evidence = archive.evidence(a.count, key, 0, a.count, False)
        rejected(read, archive.profile, trusted, a.count, bytes(32), key, 0, a.count, False, evidence)
        rejected(read, archive.profile, trusted, a.count, pins[-1], key, 0, a.count,
                 False, replace(evidence, payloads=()))
        reports[kind] = dict(**metrics, reads=reads, positive_reads=positives, receipt_bytes=proof.stat().st_size,
                             receipt_sha256=sha256(proof.read_bytes()).hexdigest(),
                             witness_bytes=len(witness), state_sha256=sha256(trusted.encode()).hexdigest())
        report.write_text(json.dumps(reports[kind], indent=2)+"\n")
        print(kind, json.dumps(reports[kind]), flush=True)
    summary = dict(source_image=images["source"], step_image=images["step"], policy=mapper.hex(),
                   source_receipt_sha256=sha256(a.source.read_bytes()).hexdigest(),
                   corpus_sha256=sha256(raw_file).hexdigest(), archive_size=len(rows), archive_root=archive_cut.root.hex(),
                   operator_size=signed_size, operator_root=signed_root.hex(), records=a.count, keys=len(keys)-1,
                   prefix_root=pins[-1].hex(), derived_prefixes=len(pins), results=reports)
    (a.output/"service.json").write_text(json.dumps(summary, indent=2)+"\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("verifier", "corpus", "reader", "wasm", "host", "images", "program", "source", "output"):
        p.add_argument(name, type=Path)
    p.add_argument("--count", type=int, default=16)
    p.add_argument("--kinds", nargs="+", choices=("packet", "single", "joint"), default=("packet", "single"))
    check(p.parse_args())
