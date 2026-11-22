"""Detached bridges to the authenticated original Sabre and Go heads, including their exact full sizes."""

import argparse
from base64 import b64decode
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import requests

from ackermann_peak_log import Layout as Hierarchy
from banded_peak_log import Layout, verify_batch, verify_link, visit
from check_shared_window_genesis import config
from check_signed_projection import load
from ct_cold_disclosure import TreeHash
from ct_public_prefix import LOGS
import external_prefix_caps as caps
from nested_peak_log import NestedLayout
from optimal_peak_phase import BoundedLayout, OptimalLayout
from packed_digit_runs import require
from peak_signed_frontier import Frontier
from rank_page_cover import Directory, split_size
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion
from rfc_source_batch import aligned_widths
from shared_window_genesis_head import Addresses, pack_head, public_roots
from shared_window_inputs import known_nodes


RFC=Layout()
LAYOUTS={'rfc':RFC,'old_linear':Layout.growing(forward=True),'nested':NestedLayout.growing(),
         'hierarchy':Hierarchy(),'rank_two':BoundedLayout(2),'optimal':OptimalLayout()}


def acquire_tail(case,out):
    store,trust,_,_,_,go=config(case)
    source=load(store,'signed-head')[0]
    n,roots=public_roots(trust.origin,pack_head(trust.origin,source),go)
    if case=='sabre':
        response=requests.get(LOGS[trust.origin].url+'ct/v1/get-entry-and-proof',
                              params={'leaf_index':n-1,'tree_size':n},timeout=20)
        response.raise_for_status()
        data=response.json()
        verify_inclusion(n,n-1,TreeHash.leaf(b64decode(data['leaf_input'],validate=True)),roots[n],
                         tuple(b64decode(v,validate=True) for v in data['audit_path']))
        target=out/'sabre-final-opening.json'
        packet=(json.dumps({k:data[k] for k in ('leaf_input','audit_path')})+'\n').encode()
    else:
        packet=subprocess.run([go,'fetch-interval',str(n-1),'1'],input=source,capture_output=True,check=True).stdout
        checked=json.loads(subprocess.run([go,'verify-interval'],input=packet,capture_output=True,check=True).stdout)
        data=json.loads(packet)
        require(data['Base']==n-1 and len(data['Texts'])==1 and b64decode(data['SignedHead'],validate=True)==source
                and bytes.fromhex(checked['New'])==roots[n],'unmatched genuine Go tail')
        target=out/'go-final-interval.json'
    out.mkdir(parents=True,exist_ok=True)
    target.write_bytes(packet)


class ExternalArchive:
    def __init__(self,case,out):
        store,trust,_,_,_,self.go=config(case)
        self.origin=trust.origin
        rawfile='sabre128.json' if case=='sabre' else 'go49152.json'
        specimen=json.loads((Path('tmp/checkpoint-boundaries-2026-11-19')/rawfile).read_bytes())
        self.early=[b64decode(v,validate=True) for v in specimen['Texts']]
        tree=self.tree=Directory(TreeHash,True)
        for row in self.early:
            tree.append_leaf(TreeHash.leaf(row))
        source=load(store,'signed-head')
        self.head=pack_head(trust.origin,source[0])
        n,self.pins=public_roots(trust.origin,self.head,self.go)
        self.n=n
        self.cells={}
        sampled=source[1]
        require(tree.count==sampled and tree.root()==source[2],'wrong genuine raw corpus')
        def add_path(a,b,ha,hb,wire):
            verify_consistency(a,b,ha,hb,tuple(wire))
            for address,v in zip(consistency_path(Addresses(b),a),wire,strict=True):
                self.put(address,v)
        add_path(sampled,n,source[2],self.pins[n],source[4])
        if trust.origin in LOGS and LOGS[trust.origin].size<n:
            p=LOGS[trust.origin].size
            add_path(sampled,p,source[2],self.pins[p],source[5])
            add_path(p,n,self.pins[p],self.pins[n],source[6])
        if case=='sabre':
            archived=json.loads((out/'sabre-final-opening.json').read_bytes())
            self.tail=b64decode(archived['leaf_input'],validate=True)
            siblings=tuple(b64decode(v,validate=True) for v in archived['audit_path'])
            verify_inclusion(n,n-1,TreeHash.leaf(self.tail),self.pins[n],siblings)
            for address,v in zip(inclusion_path(Addresses(n),n-1),siblings,strict=True):
                self.put(address,v)
        else:
            packet=(out/'go-final-interval.json').read_bytes()
            verified=subprocess.run([self.go,'verify-interval'],input=packet,capture_output=True,check=True)
            claims=json.loads(verified.stdout)
            archived=json.loads(packet)
            require(archived['Base']==n-1 and len(archived['Texts'])==1 and bytes.fromhex(claims['New'])==self.pins[n]
                    and b64decode(archived['SignedHead'],validate=True)==source[0], 'wrong genuine final Go interval')
            self.tail=b64decode(archived['Texts'][0],validate=True)
            pos=0
            for width,h in zip(aligned_widths(0,n-1),claims['Peaks'],strict=True):
                self.put((pos,width),bytes.fromhex(h))
                pos+=width
        self.put((n-1,1),TreeHash.leaf(self.tail))
        require(self.rfc(0,n)==self.pins[n], 'genuine available subtree roots do not reconstruct signed head')

    def put(self,address,value):
        require(self.cells.setdefault(address,value)==value,'inconsistent historical tree material')

    def rfc(self,a,w):
        if not w:
            return TreeHash.empty
        if (a,w) not in self.cells:
            if a+w<=self.tree.count and w.bit_count()==1:
                self.cells[a,w]=self.tree.layers[w.bit_length()-1][a//w]
            else:
                require(w>1,'missing genuine external hash')
                k=split_size(w)
                self.cells[a,w]=TreeHash.join(self.rfc(a,k),self.rfc(a+k,w-k))
        return self.cells[a,w]

    @staticmethod
    def is_rfc(node):
        return node.left is None or (node.left.size==split_size(node.size)
                                    and ExternalArchive.is_rfc(node.left) and ExternalArchive.is_rfc(node.right))

    def native(self,node):
        if node is None or self.is_rfc(node):
            return TreeHash.empty if node is None else self.rfc(node.start,node.size)
        return TreeHash.join(self.native(node.left),self.native(node.right))

    def record(self,p):
        return self.tail if p==self.n-1 else self.early[p]


def heads(layout,m,held,external):
    ordered=[(m,layout,held),*((n,RFC,h) for n,h in external.items())]
    ordered.sort(key=lambda x:x[0])
    return [(l,n) for n,l,_ in ordered],[h for _,_,h in ordered]


def verify_signed(origin,go,layout,m,held,positions,packet):
    compact,raw,proof=caps.decode(packet)
    n,pins=public_roots(origin,compact,go)
    require(m<=n and type(raw) is list and len(raw)==len(positions),'unbound alternate cutoff or payload count')
    views,roots=heads(layout,m,held,pins)
    plan=Frontier(views,positions)
    records=dict(zip(positions,raw,strict=True))
    work=plan.verify(roots,records,proof,rfc_prefixes=(m,) if m<n else ())
    if m<n:
        work['derived_old_rfc']=work.pop('rfc_prefixes')[m].hex()
    return records,work


def opening(archive,layout,size,root,indices,raw):
    if not indices:
        return []
    answer=[]
    visit(layout,size,indices,lambda item:answer.append(archive.native(item)),lambda _:None,lambda *_:None)
    verify_batch(layout,size,root,indices,tuple(raw[p] for p in indices),tuple(answer))
    return answer


def native_controls(archive,m,positions,raw):
    """Verify ordinary RFC paths, then compare the best separate-proof digest dictionary and the joint RFC optimum."""
    n=archive.n
    refs={**archive.pins,m:archive.rfc(0,m)}
    consistent=[]
    for a,b in zip(sorted(refs),sorted(refs)[1:]):
        path=consistency_path(SimpleNamespace(n=b,subroot=archive.rfc),a)
        verify_consistency(a,b,refs[a],refs[b],path)
        consistent.extend(path)
    choices=[]
    choices.append(consistent+opening(archive,RFC,n,refs[n],positions,raw))
    j=bisect_left(positions,m)
    choices.append(consistent+opening(archive,RFC,m,refs[m],positions[:j],raw)
                   +opening(archive,RFC,n,refs[n],positions[j:],raw))
    known=set(known_nodes(raw).values())|set(refs.values())
    best=min(choices,key=lambda a:len(set(a)-known))
    views,roots=heads(RFC,m,refs[m],archive.pins)
    joint=Frontier(views,positions)
    wire=joint.prove(archive.native,raw)
    joint.verify(roots,raw,wire)
    return wire,dict(conventional_consistency_words=len(consistent),separate_literal_words=len(best),
                     distinct_transmitted_words=len(set(best)-known),optimal_joint_rfc_words=len(wire)//32)


def aligned_controls(archive,layout,m,held,positions,raw):
    """Price the previous verified aligned-peak bridge; grant its ordinary native paths sharing in the same session."""
    n=archive.n
    def bridge(size):
        if layout==RFC and m==size:
            pieces=()
        else:
            values=[]
            for start,end in ((0,m),(m,size)):
                for width in aligned_widths(start,end):
                    values.append(archive.rfc(start,width))
                    start+=width
            pieces=tuple(values)
        verify_link(layout,m,held,RFC,size,archive.pins[size],pieces)
        return list(pieces)
    native=[]
    for a,b in zip(sorted(archive.pins),sorted(archive.pins)[1:]):
        proof=consistency_path(SimpleNamespace(n=b,subroot=archive.rfc),a)
        verify_consistency(a,b,archive.pins[a],archive.pins[b],proof)
        native.extend(proof)
    split=bisect_left(positions,m)
    membership=[opening(archive,RFC,n,archive.pins[n],positions,raw),
                opening(archive,layout,m,held,positions[:split],raw)
                +opening(archive,RFC,n,archive.pins[n],positions[split:],raw)]
    known={held,*archive.pins.values(),*known_nodes(raw).values()}
    choices=[native+bridge(target)+e for target in archive.pins if m<=target for e in membership]
    best=min(choices,key=lambda a:len(set(a)-known))
    return dict(actual_literal_words=len(best),unique_paid_words=len(set(best)-known))


def exercise(case,out):
    data=ExternalArchive(case,out)
    sample,n=len(data.early),data.n
    sizes=sorted({15,31,127,128,min(8191,sample),sample-1,sample,n-1,n})
    result={}
    for m in sizes:
        tests={'empty':(), 'first':(0,), 'last':(n-1,), 'mixed':tuple(sorted({0,7, min(m//3,sample-1),
                                                      min(max(0,m-1),sample-1),sample-1,n-1}))}
        for group,positions in tests.items():
            raw={p:data.record(p) for p in positions}
            rfc_wire,control=native_controls(data,m,positions,raw)
            for name,layout in LAYOUTS.items():
                held=data.native(layout.tree(m))
                views,roots=heads(layout,m,held,data.pins)
                plan=Frontier(views,positions)
                wire=plan.prove(data.native,raw)
                packet=caps.encode([data.head,[raw[p] for p in positions],wire])
                received,work=verify_signed(data.origin,data.go,layout,m,held,positions,packet)
                require(received==raw,'different signed native records')
                if m<n:
                    require(wire==rfc_wire and work['derived_old_rfc']==data.rfc(0,m).hex(),
                            'strict alternate and native RFC frontiers differ')
                pair=Frontier([(layout,m),(RFC,n)],positions)
                pair_wire=pair.prove(data.native,raw)
                pair.verify((held,data.pins[n]),raw,pair_wire)
                where=out/case/name/str(m)
                where.mkdir(parents=True,exist_ok=True)
                (where/group).write_bytes(packet)
                result.setdefault(str(m),{}).setdefault(group,{})[name]=dict(
                    held=held.hex(),rfc_at_old=data.rfc(0,m).hex(),response=len(packet),positions=positions,
                    raw_original_bytes=sum(map(len,raw.values())),proof_words=len(wire)//32,work=work,rfc_control=control,
                    original_answer=sha256(caps.encode([raw[p] for p in positions])).hexdigest(),
                    two_roots_only_words=len(pair_wire)//32,previous_aligned=aligned_controls(data,layout,m,held,positions,raw))
    last=(out/case/'optimal'/str(n)/'last').read_bytes()
    claimed=bytes.fromhex(result[str(n)]['last']['optimal']['held'])
    signed,raw,wire=caps.decode(last)
    bad=[(claimed,caps.encode([signed,[b'altered signed record'],wire])),
         (bytes([claimed[0]^1])+claimed[1:],last),(claimed,caps.encode([signed,raw,wire+bytes(32)]))]
    for old,packet in bad:
        try:
            verify_signed(data.origin,data.go,LAYOUTS['optimal'],n,old,(n-1,),packet)
        except ValueError:
            pass
        else:
            raise AssertionError('accepted corrupted real signed-head bridge')
    final=dict(external_signed_size=n,installed_raw_anchors=sorted(data.pins),sampled_from_genesis=sample,
               actual_last_record_bytes=len(data.tail),compact_signed_head_bytes=len(caps.encode(data.head)),
               external_signature_covers='original RFC tree',malformed_signed_bridges_rejected=len(bad),outputs=result)
    (out/case/'signed.json').write_text(json.dumps(final,indent=2)+'\n')
    return final


def detached(case,out):
    _,trust,_,_,_,go=config(case)
    report=json.loads((out/case/'signed.json').read_bytes())
    count=0
    for size,groups in report['outputs'].items():
        for group,choices in groups.items():
            for name,record in choices.items():
                packet=(out/case/name/size/group).read_bytes()
                positions=tuple(record['positions'])
                values,work=verify_signed(trust.origin,go,LAYOUTS[name],int(size),bytes.fromhex(record['held']),
                                          positions,packet)
                require(len(packet)==record['response'] and work==record['work']
                        and sha256(caps.encode([values[p] for p in positions])).hexdigest()==record['original_answer'],
                        'independent cold record, proof or hash-count mismatch')
                count+=1
    (out/case/'detached.json').write_text(json.dumps(dict(independently_verified=count))+'\n')
    return count


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('case',choices=('sabre','go'))
    cli.add_argument('out',type=Path)
    mode=cli.add_mutually_exclusive_group()
    mode.add_argument('--fetch-tail',action='store_true')
    mode.add_argument('--detached',action='store_true')
    a=cli.parse_args()
    if a.detached:
        print(a.case,detached(a.case,a.out))
    else:
        if a.fetch_tail:
            acquire_tail(a.case,a.out)
        info=exercise(a.case,a.out)
        nodes=info['outputs'][str(info['external_signed_size'])]
        print(a.case,info['external_signed_size'],{name:{k:(x['proof_words'],x['response']) for k,x in v.items()}
                                                   for name,v in nodes.items()})
