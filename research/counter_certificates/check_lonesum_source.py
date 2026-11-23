"""Reconstruct all key/position memberships from certified margins and selected genuine original raw columns."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import HOST,public
from check_original_anchor_source import actual
from ct_balance_log import route
from ct_cold_disclosure import TreeHash,visit
from detached_graph_read import Trust
import external_prefix_caps as caps
import ferrers_native_guards as signs
import ferrers_profile as codes
import lonesum_rfc_cover as cover
import margin_source as margin
from monotone_graph import Reader
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_manifest_source as carry


AREA=Path('tmp/lonesum-rfc-cover-2026-11-23')
ENTRY=Path(__file__).resolve()


def margins(frames):
    values=Counter()
    for m in frames:
        for key,ref in m.rows:values[key]+=ref.count
    keys=sorted(values)
    return keys,[values[k] for k in keys]


def ids(mask):
    while mask:
        bit=mask&-mask;yield bit.bit_length()-1;mask^=bit


def guard_frames(frames,keys,exposed,nodes,split):
    licensed=0
    for i,m in enumerate(frames):
        points={k:[] for k,_ in m.rows}
        for p,members in exposed.items():
            if m.base<=p<m.base+m.count:
                for j in ids(members):
                    k=keys[j];require(k in points,'claimed key absent from original frame');points[k].append(p)
        for j,(k,ref) in enumerate(m.rows):
            top=ref if nodes is None else nodes[i][j]
            answers=signs.native_cells(top,points[k],split)
            require(all(answers.values()),'claimed occupied original cell is absent')
            licensed+=len(answers)
    require(licensed==sum(m.bit_count() for m in exposed.values()),'one of the claimed output keys was not licensed')


def model_hash(keys,cols):
    width=(len(keys)+7)//8
    return sha256(caps.encode([[k.to_bytes(32,'big') for k in keys],b''.join(v.to_bytes(width,'big') for v in cols)])).digest()


def source_info(trust,host,notes,header):
    proof,signed,normalized,fan_tape=header
    with TemporaryDirectory() as td:
        f=Path(td)/'margin';f.write_bytes(proof)
        journal,raw,epochs,expected=margin.authorise(trust,host,f,signed,notes)
    size=int.from_bytes(journal[40:48],'big')
    source=carry.disclose(carry.Carry(trust,size,epochs,journal[52:]),signed,normalized,notes)
    require(source.binary_views[-1].raw==raw,'original endpoint mismatch')
    tab=Directory(TreeHash,False);counts=[]
    for e,(m,data) in enumerate(zip(source.manifests,fan_tape,strict=True),1):
        fan=codes.decode_fanout(m.count,len(m.rows),data)
        rows=[(k.to_bytes(32,'big'),a.first,a.last,a.count) for k,a in m.rows]
        tab.append_leaf(margin.leaf(e,m.base,m.count,source.binary_views[e].raw,margin.fields(rows,fan)))
        counts.extend(fan)
    require(tab.root()==expected,'wrong historical fanout license')
    return source,counts


def read(trust,host,notes,held,packet):
    tag,header,answer=packet
    if tag==b'LCcarry1':
        seal,signed,normalized=header
        with TemporaryDirectory() as td:
            path=Path(td)/'seal';path.write_bytes(seal)
            source=carry.verify(trust,path,host,signed,normalized,notes)
    else:
        require(tag==b'LCroot01','wrong column source format')
        source,fan=source_info(trust,host,notes,header)
    e,n,raw,mapping=held
    require(type(e)is int and 0<e<len(source.binary_views),'wrong historical epoch')
    root=source.binary_views[e]
    require((n,raw,mapping)==(root.size,root.raw,root.mapping),'different original root, size or map')
    frames=source.manifests[:e];keys,d=margins(frames)
    if answer==b'LCbounds':
        numeric={k:i for i,k in enumerate(keys)};all_columns=[0]*n
        for m in frames:
            for key,ref in m.rows:
                require(ref.count<=2 or ref.count==ref.last-ref.first+1,'source extrema do not determine this row')
                points=range(ref.first,ref.last+1) if ref.count==ref.last-ref.first+1 else (ref.first,ref.last)
                for p in points:all_columns[p]|=1<<numeric[key]
        return model_hash(keys,all_columns)
    require(tag==b'LCroot01','missing original source fanout license')
    selector,members,bodies,frontier,guard=answer
    require(type(selector)is bytes and len(selector)==(n+7)//8,'wrong opened-position bitmap')
    selected=int.from_bytes(selector,'little');require(selected<1<<n,'extra selected positions')
    opened=list(ids(selected));require(len(bodies)==len(opened),'wrong original raw count')
    cols=codes.posting_read(len(keys),[fan[p] for p in opened],None,members)
    exposed={p:sum(1<<j for j in col) for p,col in zip(opened,cols,strict=True)}
    q=Reader(guard);guard_frames(frames,keys,exposed,None,signs.read_step(q));q.done()
    raw_map=dict(zip(opened,bodies,strict=True));r=Reader(frontier)
    if opened:
        h=visit(n,[(p,p+1) for p in opened],lambda a,w:r.take(32),lambda p:TreeHash.leaf(raw_map[p]),TreeHash.join)
        require(h==raw,'invalid original collective RFC proof')
    r.done()
    return model_hash(keys,cover.decode(d,fan[:n],exposed))


def make_answer(frames,keys,columns,opened,nodes,cut,rows):
    chosen=sorted(opened);exposed={p:columns[p] for p in chosen}
    guard=bytearray();guard_frames(frames,keys,exposed,nodes,signs.write_step(guard))
    extra=bytearray()
    def missing(a,n):
        h=cut.subroot(a,n);extra.extend(h);return h
    if chosen:
        value=visit(cut.n,[(p,p+1) for p in chosen],missing,lambda p:TreeHash.leaf(rows[p]),TreeHash.join)
        require(value==cut.root,'different honest proof')
    mask=sum(1<<p for p in chosen).to_bytes((cut.n+7)//8,'little')
    codeset=codes.posting([tuple(ids(columns[p])) for p in chosen],len(keys))
    return [mask,codeset,[rows[p] for p in chosen],bytes(extra),bytes(guard)]


def isolated(cfg,held,notes,wire):
    with TemporaryDirectory() as td:
        d=Path(td);(d/'q').write_bytes(caps.encode(held));(d/'proof').write_bytes(wire);(d/'trust').write_bytes(cfg)
        (d/'host').symlink_to(HOST.resolve());(d/'note').symlink_to(notes.resolve())
        run=subprocess.run([sys.executable,ENTRY,'child'],cwd=d,capture_output=True)
        require(run.returncode==0,run.stderr.decode(errors='replace'));return run.stdout


def run(case,n):
    s,k,parent,signed=actual(case,n);graph,trust,_,_,notes=public(case);config=(graph/'trust').read_bytes()
    seal=margin.AREA/(case+str(n))/'receipt'
    ms=carry.from_binary_job(trust,s.ordinary.job()[0])
    fan=[len(set(v)) for v in s.labels[:n]]
    header=[seal.read_bytes(),signed,carry.encode(ms),[codes.encode_fanout(fan[m.base:m.base+m.count]) for m in ms]]
    source,c=source_info(trust,HOST,notes,header)
    require(c==fan and tuple(source.binary_views)==tuple(s.views['ordinary']),'wrong verified original history')
    nodes=[];known_all=True
    for i,m in enumerate(ms):
        _,roots=carry.stored_frame(s,i,m.base,m.base+m.count,rows=True)
        require(tuple((k,r.ref) for k,r in roots)==m.rows,'different native original rows')
        nodes.append([v for _,v in roots]);known_all &= all(a.count<=2 or a.count==a.last-a.first+1 for _,a in m.rows)
    results=[];setup=len(best_transport(header)[0])
    for e in sorted({1,k}):
        head=s.views['ordinary'][e];t=head.size;held=[e,t,head.raw,head.mapping];keys,d=margins(ms[:e]);by={k:i for i,k in enumerate(keys)}
        cols=[sum(1<<by[route(label)] for label in set(items)) for items in s.labels[:t]]
        require([v.bit_count() for v in cols]==fan[:t],'different true original key sets')
        w=list(map(len,s.raw[:t]));tree=cover.Tree(t);gold=model_hash(keys,cols)
        rounded=cover.half_cover(cols,w,32);raw_additive=cover.independent(cols,w);exact,choose,states=cover.exact(cols,w,32)
        require(rounded.twice_lower<=2*exact<=2*rounded.price<=2*rounded.twice_lower,'invalid genuine exact-flow bound')
        arms={}
        for name,opened in [('exact-rfc',choose),('additive',raw_additive),('rounded',rounded.opened),('all',set(range(t)))]:
            item=make_answer(ms[:e],keys,cols,opened,nodes[:e],s.tree.at(t),s.raw)
            packet=[b'LCroot01',header,item]
            primary=sum(len(v) for v in item[2])+len(item[3]);require(primary==tree.price(opened,w,32),'different physical raw byte tariff')
            require(read(trust,HOST,notes,held,packet)==gold,'cold source output mismatch')
            wire,mode=best_transport(packet);require(isolated(config,held,notes,wire)==gold,'independent licensed original history mismatch')
            arms[name]=dict(raw_plus_hash=primary,raw_bytes=sum(map(len,item[2])),opened=len(opened),frontier_bytes=len(item[3]),
                semantic_list_bytes=len(item[1]),native_positive_guard_bytes=len(item[4]),selector_bytes=len(item[0]),
                warm_fields=len(best_transport(item)[0]),full_cold=len(wire),compression=mode)
            if name=='exact-rfc' and opened:
                modified=caps.decode(caps.encode(packet));modified[-1][2][0]+=b'x'
                try:read(trust,HOST,notes,held,modified)
                except ValueError:pass
                else:raise AssertionError('accepted a false opened original record')
                choices=[p for p in sorted(opened) if 0<cols[p].bit_count()<len(keys)]
                if choices:
                    chosen=choices[0];wrong=cols[chosen]
                    wrong^=wrong&-wrong
                    absent=((1<<len(keys))-1)&~cols[chosen];wrong|=absent&-absent
                    changed=caps.decode(caps.encode(packet))
                    changed[-1][1]=codes.posting([tuple(ids(wrong if p==chosen else cols[p])) for p in sorted(opened)],len(keys))
                    try:read(trust,HOST,notes,held,changed)
                    except ValueError:pass
                    else:raise AssertionError('accepted a false output key of identical cardinality')
        if all(a.count<=2 or a.count==a.last-a.first+1 for m in ms[:e] for _,a in m.rows):
            for kind,meta in [(b'LCroot01',header),(b'LCcarry1',[parent.read_bytes(),signed,header[2]])]:
                blob,method=best_transport([kind,meta,b'LCbounds'])
                require(isolated(config,held,notes,blob)==gold,'original group-extrema result changed')
                arms['existing-extrema-'+kind.decode()]=dict(raw_plus_hash=0,opened=0,full_cold=len(blob),compression=method)
        results.append(dict(epoch=e,n=t,row_keys=len(keys),types=len(set(cols)),flow_twice_lower=rounded.twice_lower,
            maximal_type_chains_enumerated=states,flow_arcs=rounded.arcs,arms=arms,matrix_sha256=gold.hex()))
    output=dict(case=case,source_end=n,source_seal_sha256=sha256(seal.read_bytes()).hexdigest(),full_source_fields=setup,
        original_row_extrema_and_counts_already_determine_all=known_all,raw_scope='historical complete key incidences, hidden raw bytes excluded',
        native_source='verified cumulative original source and fanout receipt, all original frame groups, signed operator root',reads=results)
    AREA.mkdir(exist_ok=True,parents=True);(AREA/(case+str(n)+'.json')).write_text(json.dumps(output,indent=2)+'\n')
    print(case,[(v['n'],v['flow_twice_lower'],{k:x['raw_plus_hash'] for k,x in v['arms'].items()}) for v in results],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',nargs='?',type=int);a=p.parse_args()
    if a.case=='child':
        cfg=Trust(*caps.decode(Path('trust').read_bytes()));held=caps.decode(Path('q').read_bytes());packet=transport(Path('proof').read_bytes())
        sys.stdout.buffer.write(read(cfg,Path('host').resolve(),Path('note').resolve(),held,packet))
    else:run(a.case,a.n)
