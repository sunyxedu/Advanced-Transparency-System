"""Fresh multiscale gates from full guarded B+ windows on a legal append-only source."""

from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess

from check_causal_cochange_origin import public
from check_coded_historical_bands import expected_shape
from check_ct_certified_service import policy
from check_signed_native_hard import BASE,ORIGIN,tools
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from native_archive_orbit import reverse_bits
from rank_page_cover import Directory
from snapshot_hash_archive import Archive,read
from weighted_group_dictionary import branch


OUT=Path('tmp/coded-historical-bands-2026-11-25')


def grid(tree):
    root=tree.pages[tree.root]
    assert root.level>0 and len(root.slots)>=2
    top=root.slots[0]
    layers=[[] for _ in range(tree.pages[top].level+1)]
    todo=[top]
    while todo:
        pid=todo.pop();page=tree.pages[pid]
        assert len(page.slots)==2
        layers[page.level].append(pid)
        if page.level:todo.extend(reversed(page.slots))
    assert all(len(row)==len(layers[0])>>j for j,row in enumerate(layers))
    return layers


def generate(n,issuer):
    candidates=sorted((f'example.org/native/grid-{i:05d}'.encode() for i in range(4*n)),key=route)
    routed=[route(k) for k in candidates]
    assert len(set(routed))==len(routed)
    initial=candidates[::4]
    probe=Archive()
    probe.publish(n,[(route(k),i,TreeHash.leaf(k)) for i,k in enumerate(initial)])
    leaves=grid(probe)[0];d=len(leaves);h=d.bit_length()-1
    assert d==1<<h
    starts=[probe.pages[pid].slots[0][1] for pid in leaves]
    names=initial.copy()
    for add in (1,2):
        for t in range(d):
            leaf=reverse_bits(t,h)
            names.append(candidates[4*starts[leaf]+add])
    job={'Items':[dict(Name=k.decode(),Version=0) for k in names]}
    signed=json.loads(subprocess.check_output([issuer],input=json.dumps(job).encode()))
    note=b64decode(signed['Note'],validate=True);pk=OUT/'sorted-source.pub';pk.write_text(signed['Public'])
    (OUT/'sorted-raw.note').write_bytes(note)
    check=json.loads(subprocess.check_output([issuer,'verify',pk],input=note))
    records=[b64decode(s,validate=True) for s in signed['Rows']]
    assert check['Origin']==ORIGIN and check['Size']==len(records)==len(names)
    _,trust,wasm,driver,_=public('go')
    observed=[]
    with policy(driver,wasm,trust.policy) as engine:
        for i in range(0,len(records),64):observed.extend(engine(records[i:i+64]))
    assert [tuple(row) for row in observed]==[(k,) for k in names]
    raw=Directory(TreeHash,True)
    for record in records:raw.append_leaf(TreeHash.leaf(record))
    assert raw.root()==b64decode(check['Hash'],validate=True)
    return names,records,dict(origin=ORIGIN,local_test_signature=True,registered_wasm=trust.policy.hex(),
                              raw_terminal=len(records),raw_root=raw.root().hex(),first_issue=n,stable_leaf_pages=d)


def test(n,names,bodies,k,d,stride):
    tree=Archive()
    terms=[(route(key),p,TreeHash.leaf(b)) for p,(key,b) in enumerate(zip(names,bodies,strict=True))]
    tree.publish(n,terms[:n]);layers=grid(tree);pages=len(layers[0]);regions=pages//k
    h=regions.bit_length()-1;logk=k.bit_length()-1
    assert 1<<h==regions and 1<<logk==k and stride%2==1 and stride<=1<<(d-1)
    page_count=len(tree.pages)
    topology={p:page for p,page in enumerate(tree.pages) if page.level}
    stamp={p:-1 for row in layers for p in row}
    exempt={v[1] for v in tree.live}
    addresses={};digests=set();queried=roots=0
    epochs=[];wire_lengths=[];samples=[];native_heads=[tree.heads[-1].digest]
    for t in range(2*regions):
        base=n+t*k
        head=tree.publish(base+k,terms[base:base+k])
        native_heads.append(head.digest)
        assert tree.root==tree.heads[1].page
        assert all(tree.pages[pid]==original for pid,original in topology.items())
        assert len(tree.pages)==page_count
        selected=[];req=[]
        for a in range(k):
            region=reverse_bits(a,logk)
            slot=(region<<h)|reverse_bits(t%regions,h)
            for j,level in enumerate(layers):stamp[level[slot>>j]]=t
            p=base+a;pid=layers[0][slot];page=tree.pages[pid]
            assert (terms[p][0],p) in page.slots and len(page.slots)==3+(t>=regions)
            if t<regions:
                assert page.slots[1]==(terms[p][0],p)
            selected.append((region,slot,p))
            req.append((terms[p][0],p,p+1,False))
        if not regions//2<=t<regions or t%stride:continue
        snap=tree.snapshot(len(tree.heads)-1)
        # Both real neighboring guard rows are in the same three-item leaf page.
        packet=snap.prove(req,bodies)
        assert packet[0]==b'BHquery1'
        answers=read(head,req,packet)
        assert [list(hits) for hits in answers]==[[(p,bodies[p])] for _,_,p in selected]
        frontier={(row[1],row[2]) for row in packet[1] if isinstance(row,list) and row[0]==0}
        queried+=1;epochs.append(len(tree.heads)-1)
        wire_lengths.append(len(frontier))
        for region,slot,_ in selected:
            for j in range(d,h,d):
                target=layers[j][(slot>>j)^1]
                assert snap.summary(target) in frontier
                nodes,first=expected_shape(h,j,t,d,stride)
                assert first>=0 and stamp[target]==t-(regions>>j)//2
                assert len(nodes)==sum(min(stride,1<<r) for r in range(d))
                for (lev,i),born in nodes.items():
                    global_site=(region<<(h-lev))+i
                    pid=layers[lev][global_site]
                    assert stamp[pid]==born
                    l,r=tree.pages[pid].slots
                    nl,lh=snap.summary(l);nr,rh=snap.summary(r)
                    val=branch(nl,lh,nr,rh)
                    address=b'ASbranch'+pack('>Q',nl)+lh+pack('>Q',nr)+rh
                    assert val==sha256(address).digest()==snap.summary(pid)[1]
                    assert address not in addresses and val not in digests
                    addresses[address]=(pid,born);digests.add(val)
                roots+=1
                if len(samples)<4:samples.append([t,head.size,region,j,snap.summary(target)[1].hex()])
    assert roots==queried*k*((h-1)//d)
    assert len(addresses)==roots*sum(min(stride,1<<r) for r in range(d))
    assert not digests.intersection(exempt|set(native_heads)|{v[1] for v in tree.live})
    return dict(seed_occurrences=n,leaf_pages=pages,regions=k,local_height=h,local_depth=d,stride=stride,
                published_after_seed=2*regions,actual_checked_issuances=epochs,complete_guarded_joint_queries=queried,
                distinct_required_band_roots=roots,distinct_charged_native_inputs=len(addresses),
                frontier_words_range=[min(wire_lengths),max(wire_lengths)],samples=samples)


if __name__=='__main__':
    OUT.mkdir(exist_ok=True,parents=True)
    issuer=BASE/'64/build/raw-issuer'
    if not issuer.is_file():_,issuer,_=tools(BASE/'64')
    seed=2048
    names,records,info=generate(seed,issuer)
    checks=[test(seed,names,records,k,3,3) for k in (1,2)]
    (OUT/'sorted.json').write_text(json.dumps(dict(source=info,checks=checks),indent=2)+'\n')
    print(info,[(r['regions'],r['complete_guarded_joint_queries'],r['distinct_required_band_roots'],
                 r['distinct_charged_native_inputs']) for r in checks])
