"""Build and price optimized counted and count-free append openings on every original dated VIndex key."""

from base64 import b64decode, b64encode
from bisect import bisect_left
from collections import Counter, defaultdict
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

import zstandard

from check_native_index_transition import DEST, KEY, scopes
from check_native_posting_appends import replay
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode, encode
from length_hidden_append import check_suffix, shape_pair
from native_index_transition import transition
from optimal_posting_guards import make, pair
from packed_digit_runs import require
from posting_append_controls import control_pair
from rank_page_cover import Directory
from vindex_cold_windows import authenticate_raw
from vindex_external_audit import EMPTY
from vindex_history import leaf
from universal_posting_append import decode as universal_decode,make as universal_make
from vindex_signed_extension import AREA, CUTS, signed_corpus


GUARDED_COUNT=('count','gap','ef','control','gcount','gbase')
GUARDED_SHAPE=(*GUARDED_COUNT,'shape','mix','gshape','gmix')
COUNT_CONTROLS=(*GUARDED_COUNT,'ncount','nbase')
SHAPE_OPTIONS=(*GUARDED_SHAPE,'ncount','nbase','nshape','nmix')
UNIVERSAL_COUNT=(*COUNT_CONTROLS,'ucount','ubase')
UNIVERSAL_SHAPE=(*SHAPE_OPTIONS,'ucount','ubase','ushape','umix')
NEW=('gcount','gshape','gbase','gmix','ncount','nshape','nbase','nmix','ucount','ushape','ubase','umix')
SOURCE=('count','gap','ef','control','shape','mix')
COMPRESS=zstandard.ZstdCompressor(level=3)


def write_bytes(path,value):
    # Service comparators may start reading as soon as the final filename appears.
    with NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(value);temporary=Path(f.name)
    temporary.replace(path)


def verified_pair(packet,old_size,new_size,suffix):
    values=check_suffix(None,0,old_size,new_size,suffix,packet)
    if not packet or packet[:4] in (b'LHA1',b'LHA2'):
        return shape_pair(0,old_size,values,packet)
    if packet[:4]==b'UPA1':
        proof=universal_decode(0,old_size,packet)
        return proof.old_root,proof.roots(new_size,values,[len(values)])[0]
    if packet[:4] in (b'GCT1',b'GSH1',b'NCT1',b'NSH1'):
        return pair(0,old_size,values,packet)
    return control_pair(0,old_size,values,packet)


def choices(old,candidate_count,candidate_shape,numeric_count,numeric_shape,universal_count,universal_shape):
    # Retain the old choice on byte ties: an existing tie rule should not
    # change compression and masquerade as an improvement in a new proof.
    base=min((old['count'],old['gap'],old['ef'],candidate_count),key=len)
    gm=min((base,old['shape'],candidate_shape),key=len)
    nb=min((base,numeric_count),key=len)
    nm=min((nb,gm,numeric_shape),key=len);ub=min((nb,universal_count),key=len)
    return dict(gcount=candidate_count,gshape=candidate_shape,gbase=base,gmix=gm,
                ncount=numeric_count,nshape=numeric_shape,nbase=nb,nmix=nm,ucount=universal_count,ushape=universal_shape,
                ubase=ub,umix=min((ub,nm,universal_shape),key=len))


def update_stats(stat,proofs):
    stat['rows']+=1
    for k,data in proofs.items():stat[k]+=len(data)
    for a,b in [('gcount','count'),('gshape','shape'),('gshape','gcount'),('gbase','control'),('gmix','gbase'),('gmix','mix'),
                ('ncount','gcount'),('ncount','count'),('nbase','gbase'),('nshape','gshape'),('nshape','ncount'),
                ('nmix','nbase'),('nmix','gmix'),('ucount','ncount'),('ushape','nshape'),('ushape','ucount'),
                ('ubase','nbase'),('umix','ubase'),('umix','nmix')]:
        symbol='lt' if len(proofs[a])<len(proofs[b]) else 'gt' if len(proofs[a])>len(proofs[b]) else 'eq'
        stat[f'{a}_{symbol}_{b}']+=1


def price(common,scope_size,compressed_scope,data):
    compressed_aux=len(COMPRESS.compress(data));joint=encode([common,data])
    return dict(aux=len(data),aux_zstd3=compressed_aux,split_bytes=scope_size+len(data),joint_bytes=len(joint),
                split_zstd3=compressed_scope+compressed_aux,joint_zstd3=len(COMPRESS.compress(joint)))


def archive():
    raw,tree,note,proof,source=signed_corpus()
    postings=replay(raw)
    expected=json.loads((AREA/'all-multi-independent.json').read_bytes())
    cuts=[];previous=[];new_packets=[{name:[] for name in NEW} for _ in CUTS];occ=[{} for _ in CUTS]
    for i in range(len(CUTS)):
        candidates={name:decode((DEST/f'{name}-{i}').read_bytes()) for name in SOURCE}
        cut=candidates['count'][0]
        require(all(c==cut and len(w)==len(candidates['count'][1]) for c,w in candidates.values()),'different physical old native map cut or key extent')
        cuts.append(cut);previous.append({k:body[1] for k,body in candidates.items()})
    stats=defaultdict(Counter);best=None;one=None
    for name,rows in sorted(postings.items()):
        values=Directory(TreeHash,True)
        for p in rows:values.append_leaf(leaf(p))
        begin=0
        for i,t in enumerate(CUTS):
            s=CUTS[i-1] if i else 0
            end=bisect_left(rows,t);fresh=rows[begin:end]
            if not fresh:continue
            earlier=values.at(begin);ref=(earlier.root if begin else None,values.at(end).root)
            idx=len(occ[i]);occ[i][name]=fresh
            old={k:v[idx] for k,v in previous[i].items()}
            require(old['control']==min((old[k] for k in ('count','gap','ef')),key=len) and old['mix']==min((old['control'],old['shape']),key=len),
                    'old source portfolio wire differs from the published choice')
            counted=make(earlier,rows,len(fresh),counted=True);shaped=make(earlier,rows,len(fresh),counted=False)
            numeric_count=make(earlier,rows,len(fresh),counted=True,ordinal_start=0)
            numeric_shape=make(earlier,rows,len(fresh),counted=False,ordinal_start=0)
            universal_count=universal_make(earlier,rows,len(fresh),start=0,counted=True)
            universal_shape=universal_make(earlier,rows,len(fresh),start=0)
            require(universal_decode(0,s,universal_count).known_count==begin,'counted universal proof lacks the true old count')
            proofs={**old,**choices(old,counted,shaped,numeric_count,numeric_shape,universal_count,universal_shape)}
            for witness in set(proofs.values()):require(verified_pair(witness,s,t,fresh)==ref,'wrong old or extended native per-key root')
            for k in NEW:new_packets[i][k].append(proofs[k])
            update_stats(stats['all'],proofs)
            if begin:
                update_stats(stats['already_present'],proofs)
                update_stats(stats['one' if len(fresh)==1 else 'several'],proofs)
                gain=len(proofs['ubase'])-len(proofs['umix'])
                record=dict(key=name.decode(),raw_range=[s,t],old_occurrences=begin,new_occurrences=len(fresh),
                            saved=gain,proof_bytes={k:len(proofs[k]) for k in proofs})
                if best is None or best['saved']<gain:best=record
                if len(fresh)==1 and (one is None or one['saved']<gain):one=record
            else:update_stats(stats['born'],proofs)
            begin=end
    # Verify the complete map under each encoding before publishing a candidate
    # file, including births. Only the signed raw prefix and earlier root enter
    # the state transition; no stand-alone downstream map is trusted as input.
    root=EMPTY;output=Directory(TreeHash,False);issued=[];pins=[];charges=[]
    for i,t in enumerate(CUTS):
        s=CUTS[i-1] if i else 0
        scope=(DEST/f'raw-{i}').read_bytes();common=decode(scope);receipt,rows=common;compressed_scope=len(COMPRESS.compress(scope))
        require(rows==raw[s:t] and len(occ[i])==len(previous[i]['count']),'wrong original raw or changed-key extent')
        r=expected[i];target=bytes.fromhex(r['map']);payment={}
        for kind in NEW:
            proofs=new_packets[i][kind]
            require(transition(root,0,s,t,occ[i],proofs,cuts[i])==target,'guarded full transition does not match the signed original map')
            aux=encode([cuts[i],proofs]);write_bytes(DEST/f'{kind}-{i}',aux)
            payment[kind]=price(common,len(scope),compressed_scope,aux)
        for kind in SOURCE:payment[kind]=price(common,len(scope),compressed_scope,(DEST/f'{kind}-{i}').read_bytes())
        root=target
        chunks=receipt.split(b'\n\n');fields=chunks[1].splitlines();note_lines=chunks[2].splitlines()
        require(fields[2]==f'index {i}'.encode(),'unexpected native chronological position')
        output.append_leaf(TreeHash.leaf(b64decode(fields[1].removeprefix(b'extra '),validate=True)))
        require(int(note_lines[1])==i+1 and b64decode(note_lines[2],validate=True)==output.root(),'inconsistent original native output chronology')
        pin=dict(Size=t,Raw=tree.at(t).root.hex(),Map=root.hex());pins.append(pin)
        issued.append(dict(**pin,Windows={KEY:dict(Keys=b64encode(receipt).decode(),Pages=[])}))
        charges.append(dict(start=s,end=t,changed=len(occ[i]),shared_map_cut=len(cuts[i]),shared_raw_and_native_keys=len(scope),fees=payment))
    shared=(DEST/'original-source').read_bytes();signed,official=decode(shared)
    require(signed==note and tuple(official)==proof,'different original endpoint or consistency path')
    official_size=authenticate_raw('go',tree.count,tree.root(),[signed,[official]],config('go')[-1]);scopes(issued,pins)
    menus={}
    for framing in ('aux','aux_zstd3','split_bytes','joint_bytes','split_zstd3','joint_zstd3'):
        for label,arms in [('prior_counted',('count','gap','ef','control')),('prior_with_shape',SOURCE),
                           ('guarded_strong_counted',GUARDED_COUNT),('guarded_with_shape',GUARDED_SHAPE),
                           ('ordinal_strong_counted',COUNT_CONTROLS),('ordinal_with_shape',SHAPE_OPTIONS),
                           ('universal_strong_counted',UNIVERSAL_COUNT),('universal_with_shape',UNIVERSAL_SHAPE)]:
            schedule=[min(arms,key=lambda arm:stage['fees'][arm][framing]) for stage in charges]
            # The split/joint modes use the same original receipt as the prior
            # measured harness. Auxiliary fees are kept separate from raw data.
            total=sum(stage['fees'][arm][framing] for stage,arm in zip(charges,schedule,strict=True))
            if not framing.startswith('aux'):total+=len(shared)
            menus[label+'_'+framing]=dict(bytes=total,schedule=schedule)
    result=dict(source=source,official_size=official_size,final_native=root.hex(),common_source_bytes=len(shared),
                protocol='GCT1/GSH1, NCT1/NSH1 and counted/finite UPA1; ordinal floor 0; same native map cut per epoch; Zstd3',
                keys_by_update={key:dict(v) for key,v in stats.items()},epochs=charges,menus=menus,best_example=best,best_one_example=one)
    write_bytes(DEST/'guarded-report.json',(json.dumps(result,indent=2)+'\n').encode())
    print('guarded native comparisons',stats['all']['rows'],stats['one']['rows'],{k:v['bytes'] for k,v in menus.items() if k.endswith('joint_zstd3')},flush=True)


if __name__=='__main__':archive()
