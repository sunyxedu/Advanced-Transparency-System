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
from packed_policy_source import Codec,MeasuredCodec
from rfc_catalog_query import consistency_path
from source_public_sample import load
import weighted_prefix_archive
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
    def make_codec():
        args = (origin,p,a.mode,a.native,a.repetitions)
        if a.weighted_cache is not None:
            return MeasuredCodec(*args,cuts=a.cuts,lines=a.lines,tree_catalogue=a.tree_catalogue)
        return Codec(*args,lines=a.lines,tree_catalogue=a.tree_catalogue)
    codec = make_codec()
    ctx = codec.application
    def new_directory():
        return service.Archive(a.mode,p.identifier,Random(613),raw_view=(sample.tree,sample.rows))
    directory = new_directory()
    states,packets,counts,labels = [codec.genesis],[],[],[]
    sizes = (0,*a.cuts)
    def build_atom(store,state,i):
        lo,hi = sizes[i:i+2]
        before_state = state
        rows, raw = [],sample.slice(lo,hi)
        for pos,record in enumerate(raw,lo):
            state,keys,tape = p.derive(state,record)
            expected = [bytes([65+(record[0]&15)])]+([b"!"] if pos%2 == 0 else []) if record else []
            assert keys == expected
            rows.append([len(record),sha256(b"\x00"+record).digest(),keys,tape.wire()])
        old,new,ordinary = original_step(store,p.identifier,raw,[r[2] for r in rows],1,tree_catalogue=a.tree_catalogue)
        before = View(old,p.state_root(before_state))
        end = View(new,p.state_root(state))
        meta = caps.encode([before.encode(),end.encode(),rows,caps.decode(ordinary)[3]])
        span = caps.Span(i,i+1,boundaries.state_digest(ctx,before),boundaries.state_digest(ctx,end))
        return span,caps.encode([meta,before_state,raw]),end,state,[tuple(r[2]) for r in rows],len(meta)

    replayed = restored = 0
    def restore(lo,stop):
        nonlocal replayed,restored
        copy = new_directory()
        prior = p.initial
        for j in range(stop):
            span,body,_,prior,_,_ = build_atom(copy,prior,j)
            replayed += 1
            if j >= lo:
                restored += 1
                yield span,body
    initial = boundaries.state_digest(ctx,codec.genesis)
    direct = caps.Archive(ctx,initial,witness_bound=True)
    direct_packets = []
    if a.weighted_cache is None:
        archive = caps.Archive(ctx,initial,atom_codec=codec,witness_bound=True)
    else:
        archive = weighted_prefix_archive.Archive(ctx,initial,
                    lambda s,atoms:boundaries.fine_evidence(s,atoms,states,sample.tree),
                    cache_ratio=a.weighted_cache,restore=restore,atom_codec=codec)
    state = p.initial
    for i in range(len(a.cuts)):
        span,body,end,state,keys,meta_bytes = build_atom(directory,state,i)
        assert span.before == boundaries.state_digest(ctx,states[-1])
        labels.extend(keys)
        states.append(end)
        archive.append(span.after,body)
        if i in archive.cached:
            sealed = archive.cached[i].word
            counts.append(dict(native_compressions=sealed.compressions,verification_batches=sealed.batches,
                               word_tables=len(sealed.word.circuit.gates)+len(sealed.word.circuit.aux),
                               ordinary_tables=len(sealed.word.circuit.gates),product_tables=len(sealed.word.circuit.aux),
                               grid_side=codec.grid.q,meta_bytes=meta_bytes))
        else:
            mass = archive.prefix_mass[-1]-archive.prefix_mass[-2]
            counts.append(dict(word_tables=mass,grid_side=codec.grid.q,meta_bytes=meta_bytes))
        heads = [g.header for g in archive.groups]
        packets.append(archive.publish(boundary=boundaries.evidence(heads,states,sample.tree)))
        meta,saved,raw = caps.decode(body)
        start,stop,_,dir_tape = caps.decode(meta)
        direct.append(span.after,caps.encode([start,stop,saved,raw,dir_tape]))
        heads = [g.header for g in direct.groups]
        direct_packets.append(direct.publish(boundary=boundaries.evidence(heads,states,sample.tree)))
    del archive,direct
    reader = make_codec()
    initial = boundaries.state_digest(ctx,reader.genesis)
    signed = sample.tree.at(sample.end).root
    for i,packet in enumerate(packets,1):
        extra = {}
        if a.weighted_cache is not None:
            extra["fine_check"] = lambda h,atoms,data:boundaries.fine_check(ctx,h,atoms,data,sizes.__getitem__,state_type=View)
        actual = caps.verify(ctx,initial,i,packet,reader.directory,atom_codec=reader,**extra,
                             check_boundaries=lambda hs,data:boundaries.check(ctx,hs,data,state_type=View))
        assert actual == boundaries.state_digest(ctx,states[i])
        assert caps.verify(ctx,initial,i,direct_packets[i-1],reader.literal,
                           check_boundaries=lambda hs,data:boundaries.check(ctx,hs,data,state_type=View)) == actual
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
    result = dict(origin=origin.decode(),signed_size=sample.signed_size, verified_sample_size=sample.end,records=states[-1].size,mode=a.mode,
                  original_cuts=a.cuts,word_width=a.width,repetitions=a.repetitions,atoms=counts,two_line_layout=a.lines,
                  historical_queries=queries,receipts_bytes=list(map(len,packets)),raw=states[-1].raw.hex(),
                  direct_replay_receipts_bytes=list(map(len,direct_packets)),
                  policy=p.identifier.hex(),directory=states[-1].mapping.hex(),continuation=states[-1].continuation.hex())
    if a.weighted_cache is not None:
        result.update(cache_ratio=a.weighted_cache,from_genesis_replayed_blocks=replayed,
                      rebuilt_packed_blocks=restored,packet_hashes=[sha256(packet).hexdigest() for packet in packets])
    result["tree_catalogue"] = a.tree_catalogue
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
    cmd.add_argument("--lines",action="store_true")
    cmd.add_argument("--weighted-cache",type=int)
    cmd.add_argument("--tree-catalogue",action="store_true")
    cmd.add_argument("--cuts",nargs="+",type=int,required=True)
    run(cmd.parse_args())
