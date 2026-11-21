"""Portable position-page snapshots with explicit stored tree hashes and the shared original leaf store."""

from io import BytesIO
from struct import unpack
import cbor2

import blocked_postings as bp
import ordered_positions as positions
import opaque_postings as opaque
import nested_postings as hist
from packed_digit_runs import require
import posting_page_tree as avl


def freeze(cap,value):
    def end(f):
        if f is None: return None
        e=f.end
        if type(f) is opaque.Fragment:
            ps,shape=opaque.shape_data(f.shape,e.count)
            return [e.encode(),shape,positions.encode(e.first,e.last+1,ps)]
        return [e.encode(),positions.encode(e.first,e.last+1,f.positions())]
    def tree(node):
        label=node.summary.encode()
        if node.positions is not None:
            r=node.summary.ref
            return [label,positions.encode(r.first,r.last+1,node.positions)]
        a,b=node.children
        return [label,tree(a),tree(b)]
    return cbor2.dumps([b"PBSTORE2" if type(value) is opaque.List else b"PBSTORE1",cap,end(value.left),tree(value.center) if value.center else None,end(value.right)],canonical=True)


def restore(cap,expected,wire,raw_hash):
    require(type(wire) is bytes,"invalid saved position pages")
    stream=BytesIO(wire)
    obj=cbor2.load(stream)
    require(not stream.read(1) and type(obj) is list and len(obj)==5 and obj[0] in (b"PBSTORE1",b"PBSTORE2") and obj[1]==cap,"wrong page snapshot format")
    def end(data):
        if data is None:return None
        if obj[0]==b"PBSTORE2":
            require(type(data) is list and len(data)==3 and type(data[0]) is bytes and len(data[0])==56,"bad archived fragment")
            ref=hist.Ref(*unpack(">QQQ",data[0][:24]),data[0][24:])
            require(0<ref.count<cap,"wrong archived fragment count")
            ps=positions.decode(ref.first,ref.last+1,ref.count,data[2])
            f=opaque.reconstruct(data[1],tuple((i,raw_hash(i)) for i in ps),True)
            require(f.end==ref,"wrong saved fragment shape or contents")
            return f
        require(type(data) is list and len(data)==2 and type(data[0]) is bytes and len(data[0])==88,"bad saved fragment")
        nl,nr,first,last=unpack(">IIQQ",data[0][:24])
        require(0<nl+nr<cap,"bad saved fragment extent")
        ps=positions.decode(first,last+1,nl+nr,data[1])
        rows=tuple((i,raw_hash(i)) for i in ps)
        f=bp.push(None,rows[:nl],True,True)
        f=bp.push(f,rows[nl:],False,True)
        require(f.end.encode()==data[0],"wrong archived fragment")
        return f
    def tree(data):
        require(type(data) is list and len(data) in (2,3) and type(data[0]) is bytes and len(data[0])==68,"bad saved page tree")
        if len(data)==2:
            h,pages,first,last,count=unpack(">IQQQQ",data[0][:36])
            require(h==1 and pages==1 and 0<count<2*cap,"bad archived leaf")
            ps=positions.decode(first,last+1,count,data[1])
            out=bp.page(cap,tuple((i,raw_hash(i)) for i in ps),True)
        else:out=avl.node(tree(data[1]),tree(data[2]))
        require(out.summary.encode()==data[0],"wrong archived page digest")
        return out
    list_type=opaque.List if obj[0]==b"PBSTORE2" else bp.List
    value=list_type(end(obj[2]),tree(obj[3]) if obj[3] is not None else None,end(obj[4]))
    require(value.descriptor.ref(cap)==expected,"different frozen original history")
    return value
