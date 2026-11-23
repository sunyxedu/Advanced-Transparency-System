"""Verified cold history batches at the original binary directory and the pinned RFC checkpoints."""

from pathlib import Path
from bisect import bisect_right
from struct import pack
from tempfile import TemporaryDirectory

import binary_historical_control as binary
import compact_history_read as history
from ct_balance_log import route
import external_prefix_caps as caps
from monotone_graph import Reader, field
import nested_binary_control as typed
import nested_terminal as terminal
from packed_digit_runs import require
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
import shared_issuance_cover as catalogue
import single_posting_merkle as pat
from vindex_history import digest, uint


def _routes(keys):
    names={route(k):k for k in keys}
    require(len(names)==len(keys),"queried names collide under the route hash")
    return names,tuple(sorted(names))


def directory(archive, keys, *, derived=False, epoch=None):
    _,routes=_routes(keys)
    out=bytearray(b"RBdir002" if derived else b"RBdir001")
    def visit(node,queries):
        if node is None:
            out.append(0)
        elif not queries:
            out.extend(b"\x01"+node.digest)
        elif type(node) is pat.Leaf:
            if node.key in queries:
                out.append(2)
                width=((len(queries)-1).bit_length()+7)//8
                out.extend(queries.index(node.key).to_bytes(width,"big"))
                if epoch is None:
                    item=archive.base.index.ends[node.key].top.item
                else:
                    dates,versions=archive.versions[node.key]
                    at=bisect_right(dates,archive.states[epoch].state.size)-1
                    require(at>=0,'key has no native head at requested issuance')
                    item=versions[at].item
                require(typed.head(item)==node.head,"different native terminal")
                if derived:
                    out.append(item.inputs!=1)
                    if item.inputs!=1:
                        out.extend(pack(">QI",item.inputs,item.height)+item.root)
                else:
                    out.extend(field(caps.encode(history.item_wire(item))))
            else:
                out.extend(b"\x04"+node.key.to_bytes(32,"big")+node.head.encode()[1:])
        else:
            out.extend(bytes([3,node.bit]))
            visit(node.left,tuple(k for k in queries if not pat.direction(k,node.bit)))
            visit(node.right,tuple(k for k in queries if pat.direction(k,node.bit)))
    if routes:
        visit(archive.native[-1 if epoch is None else epoch],routes)
    return bytes(out)


def directory_read(expected,keys,packet,*,derived=False,values=None):
    names,routes=_routes(keys)
    result={k:() for k in keys}
    r=Reader(packet)
    require(r.take(8)==(b"RBdir002" if derived else b"RBdir001"),"wrong native directory variant")
    def visit(queries,parent):
        tag=r.number(1)
        if not tag:
            require(parent<0,"empty original dictionary child")
            return pat.EMPTY
        if not queries:
            require(tag==1,"unexpected exposed dictionary branch")
            return r.take(32)
        if tag==2:
            width=((len(queries)-1).bit_length()+7)//8
            idx=r.number(width)
            require(idx<len(queries),"incorrect present-key reference")
            key=queries[idx]
            if derived:
                mode=r.number(1)
                require(mode<=1,"unknown terminal expression")
                if mode:
                    inputs,height,ending=r.number(8),r.number(4),r.take(32)
                    require(inputs>1,"noncanonical nested terminal")
                if values is None:
                    result[names[key]]=(None,)
                    return bytes(32)
                root,=values[names[key]]
                item=terminal.Item(inputs,height,root,ending) if mode else terminal.one(root)
            else:
                item=history.item_from(caps.decode(r.take(r.number(4))))
            require(item is not None,"missing native terminal")
            result[names[key]]=(item.ref,)
            return pat.leaf(key,typed.head(item)).digest
        if tag==4:
            key=int.from_bytes(r.take(32),"big")
            require(key not in queries,"hidden queried dictionary entry")
            return pat.leaf(key,pat.Head(r.number(8),r.number(8),r.take(32))).digest
        require(tag==3,"missing dictionary path")
        bit=r.number(1)
        require(bit>parent,"unordered Patricia path")
        left=visit(tuple(k for k in queries if not pat.direction(k,bit)),bit)
        right=visit(tuple(k for k in queries if pat.direction(k,bit)),bit)
        return pat.fork_hash(bit,left,right)
    if routes:
        actual=visit(routes,-1)
        if not derived or values is not None:
            require(actual==expected,"incorrect source-certified dictionary")
    r.done()
    return result


def requests_at(requests,views,final):
    pins={final.size:final.raw}
    qs={}
    for req in requests:
        i,n,root,k,lo,hi,last,mapping=req
        require(uint(i) and i in views and views[i].mapping==mapping and uint(n) and n<=views[i].size
                and digest(root) and uint(lo) and uint(hi) and lo<=hi<=n and type(last) is bool,
                "different historical release, epoch or raw window")
        require(pins.setdefault(n,root)==root,"contradictory old native roots")
        qs.setdefault(k,[]).append((n,lo,hi,last))
    return pins,qs


def build(s,requests,tariff=joint.Tariff(),*,strategy="best",derived=True,bulk=True,alternate_heads=(),external_bodies=False,wanted_out=None):
    source=s.sources["ordinary"]
    final=source[1].state
    ids=sorted({req[0] for req in requests})
    issued=s.catalogues["ordinary"].prove(ids)
    views=catalogue.verify(source,ids,issued)
    pins,qs=requests_at(requests,views,final)
    paths=directory(s.ordinary,qs,derived=derived)
    refs=directory_read(final.mapping,qs,paths,derived=derived)
    nodes,claimed={},{}
    for k,rows in qs.items():
        _,forest=s.postings(k)
        require((len(forest)==len(refs[k]) if derived else tuple(n.ref for n in forest)==refs[k]),
                "directory does not match materialized history")
        nodes[k]=forest
        claimed[k]=joint.batch_positions(forest,rows)
    body,stats=inferred.encode(s.tree.at(final.size),nodes,qs,claimed,pins,s.raw,tariff,
                               strategy=strategy,derive_roots=derived,bulk=bulk,alternate_heads=alternate_heads,
                               external_bodies=external_bodies,wanted_out=wanted_out)
    return caps.encode([b"RBviews2" if derived else b"RBviews1",issued,paths,body]),dict(stats,issuances=len(issued),directory=len(paths))


def read(source,requests,packet,*,alternate_heads=(),supplied_rows=None):
    value=caps.decode(packet)
    require(type(value) is list and len(value)==4 and value[0] in (b"RBviews1",b"RBviews2"),"invalid original batch envelope")
    tag,issued,paths,body=value
    ids=sorted({r[0] for r in requests})
    views=catalogue.verify(source,ids,issued)
    final=source[1].state
    pins,qs=requests_at(requests,views,final)
    return read_program(final,requests,pins,qs,paths,body,derived=tag==b"RBviews2",
                        alternate_heads=alternate_heads,supplied_rows=supplied_rows)


def read_program(final,requests,pins,qs,paths,body,*,derived=True,alternate_heads=(),supplied_rows=None):
    refs=directory_read(final.mapping,qs,paths,derived=derived)
    def bind(actual):
        directory_read(final.mapping,qs,paths,derived=True,values=actual)
    answers,stats=inferred.read(final.size,refs,qs,pins,body,bind_roots=bind if derived else None,
                                alternate_heads=alternate_heads,supplied_rows=supplied_rows)
    return tuple(answers[k,n,lo,hi,last] for _,n,_,k,lo,hi,last,_ in requests),stats


def cold(trust,image,host,notes,requests,packet,*,alternate_heads=()):
    v=caps.decode(packet)
    require(type(v) is list and len(v)==4 and v[0]==b"RBcold01" and type(v[1]) is bytes,
            "bad original cold response")
    with TemporaryDirectory() as d:
        path=Path(d)/"source.receipt"
        path.write_bytes(v[1])
        source=binary.verify_source(trust,image,[path],host,v[2],notes)
    return read(source,requests,v[3],alternate_heads=alternate_heads)
