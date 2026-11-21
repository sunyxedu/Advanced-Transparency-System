"""Exercise jointly packed original ordinals, partial boundary groups and native type separation."""

from hashlib import sha256
import json

from check_causal_graph_log import fixture, reject
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import group_boundary_log as groups
from rank_page_cover import Directory
import registered_rows as rows
import registered_window as single
from versioned_slot_log import SourceFrame


def main():
    p=fixture()[0]
    target=b'constant-target'
    data=[f'original {i}'.encode() for i in range(192)]
    names=[(target,target) if i%8 in (0,2,5) else () for i in range(len(data))]
    tree=Directory(TreeHash,True)
    for row in data:
        tree.append_leaf(TreeHash.leaf(row))
    a=groups.Archive(p,tree,data,joint_births=True)
    for lo in range(0,len(data),8):
        end=lo+8
        summary,handles=manifest.make(p.policy,lo,data[lo:end],names[lo:end],tree_catalogue=True)
        frame=SourceFrame(a.states[-1].cut.continuation,sha256(summary.statement()).digest(),summary.statement())
        a.ingest(frame,summary,handles)
    src=rows.VerifiedGroupSource(p,a.states[-1],None,None)
    view=rows.at(src,*a.issued(24))
    latest=a.roots[-1]
    checked=0
    for lo,hi in ((0,192),(1,188),(3,5),(11,147),(15,16),(96,96)):
        for last in (False,True):
            request=[24,192,tree.at(192).root,target,lo,hi,last,view.root]
            wire=groups.query(a,24,192,target,lo,hi,last)
            base=groups.query(a,24,192,target,lo,hi,last,basic=True)
            want=tuple((i,data[i]) for i in range(lo,hi) if target in names[i])
            if last:want=want[-1:]
            assert groups.read(src,latest,view,request,wire)==groups.read(src,latest,view,request,base)==want
            assert len(wire)<=len(base)
            if lo==0 and hi==192 and not last:
                packet=caps.decode(wire)
                assert packet[0]==b'BGquery2'
                packed_bytes,individual_bytes=len(wire),len(base)
                packet[2][0]+=1
                reject(lambda:groups.read(src,latest,view,request,caps.encode(packet)))
                reject(lambda:single.read(src,latest,view,request,wire))
            checked+=1
    return dict(queries=checked,groups=a.states[-1].cut.events,positions=72,
                packed_full_bytes=packed_bytes,separate_full_bytes=individual_bytes)


if __name__=='__main__':
    print(json.dumps(main()))
