"""Serve one historical batch with per-request earlier or later certified static roots and shared raw gaps."""

from bisect import bisect_left, bisect_right
from collections import defaultdict

from ct_cold_disclosure import TreeHash
import compact_snapshot_hash as compact
import flat_sorted_source as flat
import fork_checkpoint as carry
import mixed_earlier_cover as mixed
import mixed_source_frames as frames
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as ranks
import shared_issuance_cover as issued
from shared_window_service import release
import snapshot_hash_archive as index
import snapshot_window_service as static
from vindex_history import uint


def _summary(program, questions, tip, allowed, deadlines):
    require(type(program) is list and len(program)==len(questions)==len(deadlines),'wrong request itinerary')
    ids = {tip} | {q[0] for q in questions}
    needed = set()
    for item, deadline in zip(program, deadlines):
        require(type(item) is list and len(item) in (1,3) and all(uint(v) and v<=tip for v in item)
                and uint(deadline) and deadline<=tip,'invalid release instruction')
        c = item[0]
        require(c in allowed and c<=deadline,'snapshot unavailable by this read deadline')
        ids.add(c)
        if len(item)==3:
            a,b = item[1:]
            require(c<=a<b<=deadline,'invalid raw continuation range')
            ids.update(range(a,b+1))
            needed.update(range(a,b))
    return sorted(ids), sorted(needed)


def _split(normal, program, sizes, positions):
    groups = defaultdict(list)
    outputs = []
    for q, instruction in zip(normal, program, strict=True):
        key,lo,hi,latest = q
        c = instruction[0]
        seam = sizes[c]
        if lo<hi and hi>seam:
            require(len(instruction)==3,'uncovered suffix')
            a,b = instruction[1:]
            require(sizes[a]<=max(lo,seam) and hi<=sizes[b],'unchecked raw positions in original query')
        else:
            require(len(instruction)==1,'redundant raw gap')
        old, _, tail = mixed.partition_positions([q], positions, seam)
        at = None
        if old:
            at = c,len(groups[c])
            groups[c].append(old[0])
        outputs.append((at,tail[0]))
    return groups,outputs


def build(m, kind, questions, *, choices, allowed, deadlines):
    source = m.s
    tip = m.frames.cuts[-1]
    sizes = [v.size for v in m.frames.cuts]
    require(len(choices)==len(questions),'wrong site count')
    program=[]
    for c,q in zip(choices, questions):
        _,_,_,_,lo,hi,_,_ = q
        require(uint(c) and c<len(sizes),'unknown chosen root')
        if lo<hi and hi>sizes[c]:
            a=max(c,bisect_right(sizes,lo)-1)
            b=bisect_left(sizes,hi)
            program.append([c,a,b])
        else:
            program.append([c])
    ids, required = _summary(program,questions,tip.epoch,allowed,deadlines)
    views={i:source.views[kind][i] for i in ids}
    normal,pins=static.parameters(kind,source.sources[kind],views,questions,tip.size,tip.raw)
    rows=defaultdict(list)
    raw_positions=[]
    slabs=[]
    # These are the actual ordered original native group annotations. The reader
    # reconstructs each genuine CPSRC001 and compares exact consecutive CARRY clocks.
    if required:
        annotations=frames.annotation(m,required[0])
        for i in required:
            start,stop=sizes[i:i+2]
            raw_positions.extend(range(start,stop))
            slabs.append([list(source.raw[start:stop]),annotations[i-required[0]]])
            for key,pos,_ in m.frames.records[i]:
                rows[key].append(pos)
        for group in rows.values():
            group.sort()
    flat_groups,_=_split(normal,program,sizes,rows)
    covers=[]
    for c,queries in sorted(flat_groups.items()):
        cut,path=m.frames.opening(c)
        view=m.archive.snapshot(c)
        body=compact.compact(view.head,queries,view.prove(queries,source.raw))
        covers.append([cut,list(path),body])
    links=bytearray()
    ranks._raw_packet(source.tree.at(tip.size),ranks._params(tip.size,pins),raw_positions,pins,links)
    return [b'BWcover1',program,source.catalogues[kind].prove(ids),bytes(links),slabs,covers]


def read(approved, questions, packet, *, allowed, deadlines):
    require(type(packet) is list and len(packet)==6 and packet[0]==b'BWcover1','wrong two-sided window packet')
    _,program,path,rawlinks,slabs,covers=packet
    tip=approved.anchor.last
    ids, required=_summary(program,questions,tip.epoch,allowed,deadlines)
    views,clocks=issued.verify_with_clocks(approved.native,ids,path)
    require(clocks[tip.epoch]==tip.chain,'wrong original terminal source')
    normal,pins=static.parameters(approved.kind,approved.native,views,questions,tip.size,tip.raw)
    sizes={i:release(approved.kind,v)[0] for i,v in views.items()}
    require(type(slabs) is list and len(slabs)==len(required),'missing original frame')
    bodies={}
    positions=defaultdict(list)
    hashes={}
    for i,slab in zip(required,slabs):
        require(type(slab) is list and len(slab)==2,'invalid frame payload')
        block,annotation=slab
        start,stop=sizes[i],sizes[i+1]
        require(type(block) is list and len(block)==stop-start and stop>start and all(type(v) is bytes for v in block),
                'incomplete raw interval')
        leaves=[TreeHash.leaf(v) for v in block]
        for j,(value,h) in enumerate(zip(block,leaves),start):
            bodies[j]=value
            hashes[j]=h
        statement,rows=frames.annotated_frame(approved.anchor.policy,start,leaves,annotation)
        require(carry.append(clocks[i],statement.statement())==clocks[i+1],'incorrect original stateful mapper output')
        for key,pos,_ in rows:
            positions[key].append(pos)
    for group in positions.values():
        group.sort()
    reader=Reader(rawlinks)
    ranks._read_raw(tip.size,ranks._params(tip.size,pins),sorted(hashes),pins,hashes,reader)
    reader.done()
    groups,outputs=_split(normal,program,sizes,positions)
    require(type(covers) is list and len(covers)==len(groups),'missing static source opening')
    indexed={}
    for c,opening in zip(sorted(groups),covers):
        require(type(opening) is list and len(opening)==3,'invalid static source proof')
        wire,branch,body=opening
        cut=flat.read_cut(approved,wire,branch)
        size,raw,_=release(approved.kind,views[c])
        require((cut.epoch,cut.size,cut.raw,cut.chain)==(c,size,raw,clocks[c]),'different flat/native historical cut')
        indexed[c]=index.read(cut,groups[c],body)
    result=tuple((indexed[old[0]][old[1]] if old is not None else ())
                 +tuple((p,bodies[p]) for p in suffix) for old,suffix in outputs)
    return result,dict(scanned_frames=len(required),scanned_rows=len(bodies),scanned_bytes=sum(map(len,bodies.values())),
                       static_roots=len(groups),native_cuts=len(ids))
