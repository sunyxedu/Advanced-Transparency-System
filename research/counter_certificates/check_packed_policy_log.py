"""Read a signed original log with one packed proof of both raw leaves and a stateful key policy."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_external_log_prefix import existing_root, original_step
import checkpoint_service as service
import compact_checkpoint_query as cold
import external_prefix_boundaries as boundaries
import external_prefix_caps as caps
from external_vm_prefix import View
from packed_policy_source import Codec
from rfc_catalog_query import consistency_path
from source_public_sample import load
from geometric_history.packed_word_policy import Policy
from geometric_history.word_program import WordProgram


def fixture(width, capacity):
    raw_slots = (capacity+width//8-1)//(width//8)
    end = raw_slots+2
    code = []
    def op(name,v=0):
        code.append((name,v))
    def put(slot,v):
        op("SET_A",v)
        op("SET_B",slot)
        op("STORE")
    op("SET_B",0)
    op("LOAD")
    op("SET_B",1)
    op("ADD")
    op("SET_B",end)
    op("STORE")
    op("SET_B",1)
    op("AND")
    op("SET_B",1)
    op("ADD")
    op("SET_B",end+1)
    op("STORE")
    op("SET_B",1)
    op("LOAD")
    jump = len(code)
    op("JZ")
    put(end+2,1)
    op("SET_B",2)
    op("LOAD")
    op("SET_B",15)
    op("AND")
    op("SET_B",65)
    op("ADD")
    op("SET_B",end+3)
    op("STORE")
    put(end+4,1)
    put(end+5,33)
    branch = len(code)
    op("JMP")
    code[jump] = ("JZ",len(code))
    put(end+1,0)
    code[branch] = ("JMP",len(code))
    op("HALT")
    program = WordProgram(width,end+6,end,tuple(code))
    return Policy(program,capacity,(0,),(end,),end+1,((end+2,end+3,1),(end+4,end+5,1)),len(code))


def run(a):
    sample = load(a.corpus.read_bytes(),a.verifier,a.ct_log)
    assert sample.base == 0 and a.cuts and all(0 <= lo < hi <= sample.end for lo,hi in zip([0]+a.cuts,a.cuts))
    maximum = max(len(v) for v in sample.slice(0,a.cuts[-1]))
    capacity = 1 << (max(1,maximum)-1).bit_length()
    p = fixture(a.width,capacity)
    origin = (a.ct_log or "sum.golang.org").encode()
    codec = Codec(origin,p,a.mode,a.native,a.repetitions)
    ctx = codec.application
    archive = caps.Archive(ctx,boundaries.state_digest(ctx,codec.genesis),atom_codec=codec,witness_bound=True)
    directory = service.Archive(a.mode,p.identifier,Random(613),raw_view=(sample.tree,sample.rows))
    states,packets,counts,labels = [codec.genesis],[],[],[]
    state = p.initial
    for lo,hi in zip([0]+a.cuts,a.cuts):
        before_state = state
        rows, raw = [],sample.slice(lo,hi)
        for i,record in enumerate(raw,lo):
            state,keys,tape = p.derive(state,record)
            expected = [bytes([65+(record[0]&15)])]+([b"!"] if i%2 == 0 else []) if record else []
            assert keys == expected
            labels.append(tuple(keys))
            rows.append([len(record),sha256(b"\x00"+record).digest(),keys,tape.wire()])
        old,new,ordinary = original_step(directory,p.identifier,raw,[r[2] for r in rows],1)
        assert states[-1].logical == old
        end = View(new,p.state_root(state))
        meta = caps.encode([states[-1].encode(),end.encode(),rows,caps.decode(ordinary)[3]])
        archive.append(boundaries.state_digest(ctx,end),caps.encode([meta,before_state,raw]))
        sealed = archive.cached[archive.count-1].word
        counts.append(dict(native_compressions=sealed.compressions,verification_batches=sealed.batches,
                           word_tables=len(sealed.word.circuit.gates)+len(sealed.word.circuit.aux),
                           grid_side=codec.grid.q,meta_bytes=len(meta)))
        states.append(end)
        heads = [g.header for g in archive.groups]
        packets.append(archive.publish(boundary=boundaries.evidence(heads,states,sample.tree)))
    del archive
    reader = Codec(origin,p,a.mode,a.native,a.repetitions)
    initial = boundaries.state_digest(ctx,reader.genesis)
    signed = sample.tree.at(sample.end).root
    for i,packet in enumerate(packets,1):
        actual = caps.verify(ctx,initial,i,packet,reader.directory,atom_codec=reader,
                             check_boundaries=lambda hs,data:boundaries.check(ctx,hs,data,state_type=View))
        assert actual == boundaries.state_digest(ctx,states[i])
        existing_root(states[i],sample.end,signed,consistency_path(sample.tree.at(sample.end),states[i].size))
    keys = sorted({v for group in labels for v in group}|{b"NEVER"})
    queries = 0
    for pin in range(states[-1].size+1):
        root = sample.tree.at(pin).root
        for key in keys:
            for lo in {0,pin//2,pin}:
                want = tuple((i,sample.rows[i]) for i in range(lo,pin) if key in labels[i])
                for latest in (False,True):
                    wire = cold.encode(directory,pin,key,lo,pin,latest)
                    assert cold.read(directory.p,a.mode,states[-1].logical,pin,root,key,lo,pin,latest,wire) == (
                        want[-1:] if latest else want)
                    queries += 1
    result = dict(origin=origin.decode(),signed_size=sample.end,records=states[-1].size,mode=a.mode,
                  original_cuts=a.cuts,word_width=a.width,repetitions=a.repetitions,atoms=counts,
                  historical_queries=queries,receipts_bytes=list(map(len,packets)),raw=states[-1].raw.hex(),
                  policy=p.identifier.hex(),directory=states[-1].mapping.hex(),continuation=states[-1].continuation.hex())
    a.output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))


if __name__ == "__main__":
    cmd = argparse.ArgumentParser()
    for name in ("corpus","verifier","native","output"):
        cmd.add_argument(name,type=Path)
    cmd.add_argument("--ct-log",choices=("argon","sabre"))
    cmd.add_argument("--mode",type=int,choices=(4,9),default=9)
    cmd.add_argument("--width",type=int,choices=(16,32),default=16)
    cmd.add_argument("--repetitions",type=int,default=1)
    cmd.add_argument("--cuts",nargs="+",type=int,required=True)
    run(cmd.parse_args())
