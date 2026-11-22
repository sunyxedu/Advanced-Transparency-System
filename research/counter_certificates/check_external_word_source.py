"""Check an original mapper/leaf/recursive-directory pipeline with independently opened CPU bursts."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_ct_certified_service import policy
from check_external_log_prefix import existing_root, original_step
import checkpoint_service as service
import compact_checkpoint_query as cold
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
from external_prefix_work import WorkAtoms
from external_word_source import Source
from rfc_catalog_query import consistency_path
from source_public_sample import load


def run(a):
    sample = load(a.corpus.read_bytes(), a.verifier, a.ct_log)
    assert sample.base == 0 and a.cuts and all(x < y for x,y in zip([0]+a.cuts,a.cuts)) and a.cuts[-1] <= sample.end
    policy_id = sha256(a.wasm.read_bytes()).digest()
    raw_size = max(len(row)+1 for row in sample.slice(0,a.cuts[-1]))
    origin = (a.ct_log or "sum.golang.org").encode()
    settings = [a.budget, raw_size] if a.work_limit is None else [a.budget, raw_size, a.work_limit]
    context = caps.hashed(b"CAPWLOG1", origin, policy_id, bytes([a.mode]), WorkAtoms.identifier,
                          caps.encode(settings), sha256(a.native.read_bytes()).digest(),
                          sha256(a.reader.read_bytes()).digest())
    directory = service.Archive(a.mode, policy_id, Random(637), raw_view=(sample.tree,sample.rows))
    states = [directory.state]
    initial = boundaries.state_digest(context, states[0])
    archive = caps.Archive(context, initial, witness_bound=True, atom_codec=WorkAtoms)
    labels, witnesses, packets, counts = [], [], [], []
    ticks = opened = hidden = max_work = 0
    with policy(a.reader, a.wasm, policy_id) as build:
        machine = Source(context,policy_id,a.mode,a.native,build,a.budget,raw_size,a.work_limit)
        for lo, hi in zip([0]+a.cuts,a.cuts):
            rows = sample.slice(lo,hi)
            names = build(rows)
            labels.extend(names)
            old, new, ordinary = original_step(directory,policy_id,rows,names,1)
            tape = caps.decode(ordinary)[-1]
            data, count = machine.build(old,new,rows,names,tape)
            for _, body in caps.decode(data):
                step = caps.decode(body)
                if step[0] == 2:
                    addresses, _, siblings, slots = step[2]
                    ticks += len(slots)
                    opened += len(addresses)
                    hidden += len(siblings)
                    max_work = max(max_work, len(slots)+2*(2*len(addresses)+len(siblings)-1))
            archive.append(boundaries.state_digest(context,new),data)
            states.append(new)
            headers = [g.header for g in archive.groups]
            packets.append(archive.publish(boundary=boundaries.evidence(headers,states,sample.tree)))
            counts.append(count)
            witnesses.append(data)
    del archive
    signed = sample.tree.at(sample.end).root
    def verify(packet, atom_count, machine):
        return caps.verify(context, initial, atom_count, packet, machine.check, atom_codec=WorkAtoms,
                           check_boundaries=lambda hs, data: boundaries.check(context, hs, data))
    with policy(a.reader, a.wasm, policy_id) as fresh:
        machine = Source(context,policy_id,a.mode,a.native,fresh,a.budget,raw_size,a.work_limit)
        for i, (state, packet) in enumerate(zip(states[1:],packets,strict=True),1):
            assert verify(packet,i,machine) == boundaries.state_digest(context,state)
            existing_root(state,sample.end,signed,consistency_path(sample.tree.at(sample.end),state.size))

    rejections = 0
    for kind in (1,2,4):
        parts = caps.decode(witnesses[0])
        for item in parts:
            op = caps.decode(item[1])
            if op[0] != kind:
                continue
            if kind == 1:
                # Change the bytes passed to the actual mapper and initialized memory.
                val = bytearray(op[2] or b"\0")
                val[-1] ^= 1
                op[2] = bytes(val)
            elif kind == 2:
                op[2][3][0] = len(op[2][0])
            else:
                op[2][0][0] = caps.hashed(b"substituted normalized RFC leaf")
            item[1] = caps.encode(op)
            break
        else:
            raise AssertionError("missing negative control")
        false = caps.Archive(context, initial, witness_bound=True, atom_codec=WorkAtoms)
        false.append(boundaries.state_digest(context,states[1]),caps.encode(parts))
        hdr = [g.header for g in false.groups]
        test = false.publish(boundary=boundaries.evidence(hdr,states,sample.tree))
        with policy(a.reader, a.wasm, policy_id) as fresh:
            machine = Source(context,policy_id,a.mode,a.native,fresh,a.budget,raw_size,a.work_limit)
            try:
                verify(test,1,machine)
            except ValueError:
                rejections += 1
            else:
                raise AssertionError("accepted changed original data, CPU access, or source close")

    keys = sorted({k for row in labels for k in row})[:10]+[b"unseen-word-source.example."]
    queries = 0
    for tip in range(a.cuts[-1]+1):
        for key in keys:
            truth = tuple((i,sample.rows[i]) for i in range(tip) if key in labels[i])
            for latest in (False,True):
                packet = cold.encode(directory,tip,key,0,tip,latest)
                assert cold.read(directory.p,a.mode,states[-1],tip,sample.tree.at(tip).root,key,0,tip,latest,packet) == (
                    truth[-1:] if latest else truth)
                queries += 1
    assert a.work_limit is None or max_work <= a.work_limit
    result = dict(origin=origin.decode(), records=a.cuts[-1], signed_size=sample.signed_size, verified_sample_size=sample.end, cuts=a.cuts,
                  source_bytes=sum(len(x) for x in sample.slice(0,a.cuts[-1])), mode=a.mode,
                  work_steps=counts, cpu_instructions=ticks, authenticated_addresses=opened, sibling_subtrees=hidden,
                  instructions_per_burst=a.budget, changed_data_access_or_close_rejected=rejections,
                  historical_queries=queries, exact_packet_bytes=len(packets[-1]), proof_backend="full disclosure",
                  final_raw=states[-1].raw.hex(), verified_burst_work_limit=a.work_limit, max_burst_work=max_work)
    a.output.write_text(json.dumps(result, indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("corpus","verifier","reader","wasm","native","output"):
        p.add_argument(name, type=Path)
    p.add_argument("--ct-log", choices=("argon","sabre"))
    p.add_argument("--cuts", type=int, nargs="+", required=True)
    p.add_argument("--mode", type=int, choices=(4,9), default=9)
    p.add_argument("--budget", type=int, default=4096)
    p.add_argument("--work-limit", type=int)
    run(p.parse_args())
