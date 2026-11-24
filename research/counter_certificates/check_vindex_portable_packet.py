"""Two isolated, complete original-SumDB window receipts using portable stock VIndex reconstruction."""

from base64 import b64decode,b64encode
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

import zstandard
from check_shared_window_genesis import config
from check_vindex_portable_old import AREA,DATA,PREFIX,build
from ct_cold_disclosure import TreeHash,visit
from external_prefix_caps import encode,decode
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency
from shared_window_genesis_head import public_roots
from vindex_history import Page,leaf,verify_raw_records
from vindex_numeric_windows import Window
from vindex_portable_old import Material,recover
from vindex_seam_suffix import binary_old,find_seam,residual
from vindex_signed_extension import CUTS,BASE,ORIGINAL,STEP,piece,signed_corpus


def d64(s):return b64decode(s,validate=True)
def e64(b):return b64encode(b).decode('ascii')


def out_head(keys):
    binding=keys.split(b'\n\n',1)[1];proof,cp=binding.split(b'\n\n',1);lines=cp.splitlines()
    return int(lines[1]),d64(lines[2]),d64(proof.splitlines()[1].removeprefix(b'extra '))


def original_before(n):
    body=json.loads((ORIGINAL if n==BASE else piece(n-STEP)).read_bytes())
    return [d64(v) for v in body['ToHead' if n==BASE else 'NewToHead']]


def binary_native(raw):
    from io import BytesIO
    from native_reorder_tape import natural,take
    from vindex_portable_old import render
    f=BytesIO(raw);c=natural(f);hs=[take(f,32) for _ in range(c.bit_count())];ps=[];p=-1
    while f.tell()<len(raw):p+=natural(f)+1;ps.append(p)
    return render(c,hs,ps)


def read(encoded,cache,scope,exe,keyfile,go):
    common,number,a,late,program=decode(encoded);mode=('stock','binary-old','clip','seam','seam-scan')[number];oldkeys,newkeys,raw_cert,out_proof,originals,raw_hidden=common
    donor=late if late is not None else decode(cache);states=scope['states'];q=scope['request'];name,lo,hi=q
    signed,raw_link,last_link=raw_cert;first_size,second_size=states[0]['Size'],states[1]['Size']
    raw1=bytes.fromhex(states[0]['Raw']);raw2=bytes.fromhex(states[1]['Raw']);official,authority=public_roots('sum.golang.org',signed,go)
    verify_consistency(first_size,second_size,raw1,raw2,tuple(raw_link));verify_consistency(second_size,official,raw2,authority[official],tuple(last_link))
    o1,h1,_=out_head(oldkeys);o2,h2,_=out_head(newkeys);verify_consistency(o1,o2,h1,h2,tuple(out_proof))
    job=dict(Old=0,New=1,A=len(a),B=len(donor),Key=name,Lo=lo,Hi=hi,Steps=[])
    if mode=='stock':
        require(program is None,'unexpected stock scheduler');before=first_size
        for i,p in enumerate(a):
            decoded=Page.parse(p,0,before);job['Steps'].append([0,i,len(decoded.positions)]);before=decoded.positions[0]
    elif mode=='clip':
        require(program is None,'unexpected native clip scheduler');stanza=oldkeys.split(b'\n\n',1)[0].splitlines()
        root=d64(stanza[-1].split(b' ')[1]);before=second_size;materials=[]
        for body in donor:
            m=Material(body,before);materials.append(m);before=m.page.positions[0]
        recipe=recover(materials,root,first_size,lo);require(recipe is not None,'no reconstituted old page')
        job['Steps']=[[1,x.material,x.end] for x in recipe]
    elif mode=='binary-old':job['Direct']=e64(binary_native(program))
    elif mode in ('seam','seam-scan'):job.update(Seam=True,Dictionary=mode=='seam-scan',Residual=e64(program))
    else:raise ValueError('unknown native old verifier mode')
    with TemporaryDirectory() as fresh:
        folder=Path(fresh);pins=folder/'pins';views=folder/'received';pins.write_text(json.dumps(states));docs=[]
        for s,k,raws in zip(states,[oldkeys,newkeys],[a,donor],strict=True):
            docs.append(dict(**s,Windows={name:dict(Keys=e64(k),Pages=[e64(v) for v in raws])}))
        views.write_text(json.dumps(docs));r=run([exe,keyfile,pins,views,'return'],input=json.dumps([job]).encode(),cwd=fresh,capture_output=True)
        require(r.returncode==0,'two pinned native qualifications, supplied pages or old-root check rejected')
        positions=tuple(json.loads(r.stdout) or [])
    return verify_raw_records(first_size,raw1,positions,tuple(originals),tuple(raw_hidden))


def go():
    rows,raw,signed,_,_=signed_corpus();source=json.loads((DATA/(PREFIX+'responses.json')).read_bytes());events=decode((DATA/'mapped.cbor').read_bytes())[1]
    native=build();vkey=(DATA/(PREFIX+'operator.pub')).resolve();notes=config('go')[-1].resolve();out=Directory(TreeHash,True)
    for s in source:out.append_leaf(TreeHash.leaf(out_head(d64(next(iter(s['Windows'].values()))['Keys']))[2]))
    result={}
    for label,i,j,key,lo in [('shown-positions',0,1,'github.com/!google!cloud!platform/kubernetes',0),('compact-only',1,7,'github.com/kubernetes/kubernetes',55695)]:
        e,n=CUTS[i],CUTS[j];query=Window(key,lo,e);original=tuple(p for p in events[key.encode()] if query.lo<=p<query.hi);hidden=[];old=raw.at(e)
        if original:visit(e,[(p,p+1) for p in original],lambda a,n:hidden.append(old.subroot(a,n)),lambda x:None,lambda x,y:None)
        oldsrc,newsrc=source[i]['Windows'][key],source[j]['Windows'][key];oldkeys,newkeys=d64(oldsrc['Keys']),d64(newsrc['Keys']);a=[d64(p) for p in oldsrc['Pages']];b=[d64(p) for p in newsrc['Pages']]
        base=[oldkeys,newkeys,[signed,consistency_path(raw.at(n),e),original_before(n)],consistency_path(out.at(j+1),i+1),[rows[p] for p in original],hidden]
        ss=[{field:source[t][field] for field in ('Size','Raw','Map')} for t in (i,j)];scope=dict(states=ss,request=[key,lo,e]);preload=encode(b[:1]);check=tuple((p,rows[p]) for p in original)
        real=events[key.encode()];oldps=real[:bisect_left(real,e)];tree=Directory(TreeHash,True)
        for p in oldps:tree.append_leaf(leaf(p))
        root=tree.root();head=Material(b[0],n);seam=find_seam(head.page,root);binary,_=binary_old(oldps,tree,e,lo)
        methods={'stock':(a,[],None),'binary-old':([],[],binary)}
        recipe=recover([head],root,e,lo)
        if recipe is not None:methods['clip']=([],b[:1],None)
        if seam:
            for tag,dict_ in [('seam',None),('seam-scan',{leaf(p):p for p in oldps})]:
                data,_=residual(seam,oldps,tree,e,lo,dict_);methods[tag]=([],b[:1],data)
        folder=AREA/label;folder.mkdir(exist_ok=True,parents=True);(folder/'request.json').write_text(json.dumps(scope));(folder/'warm-cached-values').write_bytes(preload)
        metrics={}
        for mode,(oldpages,newpages,program) in methods.items():
            number=('stock','binary-old','clip','seam','seam-scan').index(mode)
            cold=encode([base,number,oldpages,newpages,program]);warm=encode([base,number,oldpages,None if newpages else [],program])
            require(read(cold,None,scope,native,vkey,notes)==read(warm,preload,scope,native,vkey,notes)==check,'complete returned signed records changed')
            (folder/(mode+'.cold')).write_bytes(cold);(folder/(mode+'.warm')).write_bytes(warm)
            z=zstandard.ZstdCompressor(level=9);zd=zstandard.ZstdCompressor(level=9,dict_data=zstandard.ZstdCompressionDict(preload,dict_type=zstandard.DICT_TYPE_RAWCONTENT))
            metrics[mode]=dict(cold_bytes=len(cold),warm_response_bytes=len(warm),cold_zstd9=len(z.compress(cold)),warm_zstd9_after_preload=len(zd.compress(warm)))
        corrupt=decode(cold);corrupt[0][4][0]+=b'?'
        try:read(encode(corrupt),None,scope,native,vkey,notes)
        except ValueError:pass
        else:raise ValueError('changed raw body accepted')
        result[label]=dict(old=e,new=n,positions=original,returned_bytes=sum(len(rows[p]) for p in original),old_and_new_keys_bytes=[len(oldkeys),len(newkeys)],cached_donor_bytes=len(preload),official_signed_size=71661705,raw_attachment_cbor=len(encode(base[2:])),modes=metrics)
    (AREA/'complete-packets.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result),flush=True)


if __name__=='__main__':go()
