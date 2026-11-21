"""Directly authenticate the complete original posting descriptors for one raw publication."""

from dataclasses import replace
from hashlib import sha256
from struct import pack

from causal_graph_cells import Cut, emit, finish, frame_seed
from causal_graph_receipt import profile_wire
from causal_graph_source import Stamp
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
import rfc_source_batch as raw_batch


def advance(p, old, index, frame, summary, peaks):
    require(summary.statement()==frame.journal and summary.policy==p.policy and summary.base==old.size
            and frame.before==old.continuation, 'different original grouped policy or machine state')
    end=old.size+summary.count
    raw=raw_batch.append(old.size,old.raw,peaks,summary.count,raw_batch.phase(old.size,summary.count),summary.roots)
    cut=Cut(end,old.events+len(summary.rows),0,raw,frame.after,sha256(frame.journal).digest(),bytes(32))
    chain=frame_seed(p.scope,index,old,cut)
    units=[]
    seen=set()
    for k,ref in summary.rows:
        require(k not in seen and old.size<=ref.first<=ref.last<end,'duplicated or misplaced original group')
        seen.add(k)
        leaf=TreeHash.leaf(ref.encode())
        units.append((k,ref.first,leaf))
        chain=emit(chain,k,ref.first,leaf)
    return Stamp.from_cut(index,replace(cut,tape=finish(chain))),units


def segment(p,trust,start,prior,parts):
    mode=trust.parts[2]
    pieces=[b'BGsegin1',bytes([mode]),profile_wire(p,trust.origin.encode(),trust.raw_image),pack('>Q',start),
            replace(prior,rows=0).wire(),*parts[0][1][0],pack('>I',len(parts))]
    for journal,(_,summary),cut in parts:
        pieces.extend((journal,cut.continuation if mode==1 else b'',pack('>I',len(summary.roots)),*summary.roots,
                       pack('>I',len(summary.rows))))
        for key,ref in summary.rows:
            pieces.extend((key.to_bytes(32,'big'),ref.encode()))
    return b''.join(pieces)


