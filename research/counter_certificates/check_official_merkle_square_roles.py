"""Run the authors' pinned MerkleSquare core on individual genuine occurrences at original releases."""

import argparse
from base64 import b64decode,b64encode
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from shutil import copyfile,which
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

import zstandard

from check_catalog_splice_source import collect
from check_merkle_square_public import MODULE,SUMS,PIN
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from packed_digit_runs import require
from rank_page_batches import Ed25519
from vindex_history import verify_raw_records


HERE=Path(__file__).resolve().parent
OUT=Path('tmp/official-msq-occurrence-2026-11-25')
UPSTREAM=Path('tmp/merkle-square-theory-2026-11-18/upstream')
ZIP=zstandard.ZstdCompressor(level=3)
COUNTER_SOURCE='''package crypto
var benchCalls, benchBytes, benchPermutations uint64
func recordOwnerBench(parts [][]byte) {
  var n uint64
  for _, p := range parts { n += uint64(len(p)) }
  benchCalls++; benchBytes += n; benchPermutations += 1+n/168
}
func ReadOwnerBench() (uint64,uint64,uint64) { return benchCalls,benchBytes,benchPermutations }
'''


def b64(s):
    return b64encode(s).decode()


def un(s):
    return b64decode(s,validate=True) if s is not None else b''


def build(out):
    out.mkdir(exist_ok=True,parents=True)
    tree=subprocess.check_output(['git','-C',UPSTREAM,'archive',PIN,'core','lib/crypto'])
    digest=sha256(tree).hexdigest()
    go=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin/go'
    if not go.exists():
        go=Path(which('go') or '/usr/local/go/bin/go')
    env=dict(os.environ,GOWORK='off',GOTOOLCHAIN='local',GOPROXY='off',GOSUMDB='off')
    ids={}
    for mode in ('clean','counters'):
        dest=(out/mode).resolve()
        with TemporaryDirectory(dir=out) as tmp:
            f=Path(tmp)
            with tarfile.open(fileobj=BytesIO(tree)) as tar:
                tar.extractall(f,filter='data')
            for name,loc in [('roles','main.go'),('wire','wire.go'),('inventory','core/benchmark_inventory.go')]:
                copyfile(HERE/('merklesquare_occurrence_'+name+'.go.in'),f/loc)
            (f/'go.mod').write_text(MODULE)
            (f/'go.sum').write_text(SUMS)
            if mode=='counters':
                source=f/'lib/crypto/crypto.go'
                s=source.read_text()
                token='func Hash(ms ...[]byte) []byte {'
                require(s.count(token)==1,'unknown pinned SHAKE implementation')
                source.write_text(s.replace(token,token+'\n\trecordOwnerBench(ms)'))
                (f/'lib/crypto/benchmark_counters.go').write_text(COUNTER_SOURCE)
                hook='import "github.com/ucbrise/MerkleSquare/lib/crypto"\nfunc snapshot() counts {a,b,c:=crypto.ReadOwnerBench();return counts{a,b,c}}'
            else:
                hook='func snapshot() counts {return counts{}}'
            (f/'measure.go').write_text('package main\n'+hook+'\n')
            subprocess.run([go,'build','-mod=readonly','-trimpath','-buildvcs=false','-o',dest,'.'],cwd=f,env=env,check=True)
            ids[mode]=sha256(dest.read_bytes()).hexdigest()
    (out/'identity.json').write_text(json.dumps(dict(pin=PIN,source_archive_sha256=digest,binaries=ids,
                 go=subprocess.check_output([go,'version'],text=True).strip()),indent=2)+'\n')


def stable(v):
    if isinstance(v,dict):
        return {k:stable(x) for k,x in v.items() if k not in ('Gen','Verify','NativeAppend','OwnerPreparation') and not k.endswith('NS')}
    return v


def blob_claim(c):
    return [c['Pos'],un(c['Value']),un(c['Sig'])]


def json_claim(x):
    return dict(Pos=x[0],Value=b64(x[1]),Sig=b64(x[2]) if x[2] else None)


def wire_answer(a):
    return [a['Kind'],a['Start'],un(a['Proof']),[blob_claim(x) for x in a['Hits'] or []],
            blob_claim(a['Master']) if a.get('Master') else None,un(a.get('MasterProof'))]


def json_answer(data):
    kind,start,proof,hits,master,mk=data
    return dict(Kind=kind,Start=start,Proof=b64(proof) if proof else None,Hits=[json_claim(x) for x in hits],
                Master=json_claim(master) if master else None,MasterProof=b64(mk) if mk else None)


def read_service(trust,requests,packets,binary):
    case,policy,signed,pub=trust
    jobs=[]
    expected=[]
    for request,packet in zip(requests,packets,strict=True):
        epoch,t,key,lo,hi,latest=request
        message,signature,native,raw,rawproof=decode(packet)
        require(Ed25519().verify(pub,message,signature),'wrong experimental issuer')
        tag,origin,mapped,acl,serial,raw_n,raw_root,n,peaks=decode(message)
        require((tag,origin,mapped,acl,serial,raw_n)==(b'MSq-individual-v1',case,policy,signed,epoch,t) and
                type(peaks) is list and len(peaks)==n.bit_count() and all(len(x)==32 for x in peaks) and
                0<=lo<=hi<=t,'wrong source profile, occurrence count or release')
        a=json_answer(native)
        jobs.append(dict(Q=dict(Epoch=epoch,Lo=lo,Hi=hi,Key=b64(key),Latest=latest),A=a,
                         Head=dict(Size=n,Roots=list(map(b64,peaks))),Signed=signed))
        expected.append((t,raw_root,native[3],raw,rawproof))
    positions=json.loads(subprocess.check_output([binary],input=json.dumps(dict(Check=jobs)).encode()))
    result=[]
    for hits,(t,root,claims,bodies,proof) in zip(positions,expected,strict=True):
        by={c[0]:c[1] for c in claims}
        rows=tuple(int.from_bytes(by[p][:8],'big') for p in hits)
        require(len(rows)==len(bodies) and all(TreeHash.leaf(z)==by[p][8:40] for z,p in zip(bodies,hits,strict=True)),
                'official occurrence does not bind the returned original body')
        if rows:
            require(len(proof)%32==0,'truncated external raw path')
            verify_raw_records(t,root,rows,tuple(bodies),tuple(proof[i:i+32] for i in range(0,len(proof),32)))
        else:
            require(not proof,'unrequested original raw evidence')
        result.append(rows)
    return result


def exercise(case,signed,owner_budget,binaries):
    records,tree,dates,labels,independent,mapper,origin=collect(case)
    live=[(k,p,TreeHash.leaf(records[p])) for p,ks in enumerate(labels) for k in sorted(set(ks))]
    direct=[(k,p,TreeHash.leaf(records[p])) for p,ks in enumerate(independent) for k in sorted(set(ks))]
    require(live==direct,'different original stateful normalization')
    pref=[0]
    for ks in labels:
        pref.append(pref[-1]+len(set(ks)))
    counts=Counter(k for k,_,_ in live)
    keys=list(dict.fromkeys([counts.most_common(1)[0][0],min(counts,key=lambda k:(counts[k],k)),
             min(counts,key=lambda k:(abs(counts[k]-3),k)),b'!!ats-splice-absent!!']))
    requests=[]
    questions=[]
    for e in sorted({(len(dates)-1)*i//9 for i in range(10)}):
        t=dates[e]
        for key in keys:
            for lo,hi,last in ((0,t,False),(t//2,t,False),(0,t,True),(t//3,t//3,False)):
                requests.append([e,t,key,lo,hi,last]);questions.append(dict(Epoch=e,Key=b64(key),Lo=lo,Hi=hi,Latest=last))
    data=dict(Entries=[dict(Key=b64(k),RawPos=p,Leaf=b64(h)) for k,p,h in live],
              Cuts=[dict(RawEnd=t,N=pref[t],RawRoot=b64(tree.at(t).root)) for t in dates],Queries=questions,
              Signed=signed,OwnerBudget=owner_budget)
    payload=json.dumps(data,separators=(',',':')).encode()
    results={mode:json.loads(subprocess.check_output([binaries/mode],input=payload,env=dict(os.environ,GOMAXPROCS='1')))
             for mode in ('clean','counters')}
    regular,counted=results['clean'],results['counters']
    require(stable(regular)==stable(counted),'instrumented run changed genuine proofs or roots')
    for k,v in regular['Roles'].items():
        counted['Roles'][k]['GenNS']=v['GenNS'];counted['Roles'][k]['VerifyNS']=v['VerifyNS']
    for k in ('SignNS','AppendNS','ApplicationVerifyNS'):
        counted[k]=regular[k]
    sig=Ed25519();pub,secret=sig.new_key()
    trust=[case.encode(),mapper,signed,pub]
    heads=[]
    for i,(c,d) in enumerate(zip(data['Cuts'],regular['Heads'],strict=True)):
        require(d['Size']==c['N'],'unrelated native epoch')
        msg=encode([b'MSq-individual-v1',case.encode(),mapper,signed,i,c['RawEnd'],un(c['RawRoot']),d['Size'],[un(x) for x in d['Roots']]])
        heads.append((msg,sig.sign(secret,msg)))
    packets=[];truth=[];cost=Counter()
    for req,a in zip(requests,regular['Queries'],strict=True):
        i,t,key,lo,hi,last=req
        xs=[p for p in range(lo,hi) if key in labels[p]]
        if last:
            xs=xs[-1:]
        raw=[records[p] for p in xs]
        siblings=raw_sides(tree.at(t),xs,records) if xs else b''
        native=wire_answer(a)
        msg,stamp=heads[i]
        packet=encode([msg,stamp,native,raw,siblings]);packets.append(packet);truth.append(tuple(xs))
        cost.update(queries=1,returned=len(xs),returned_raw_bytes=sum(map(len,raw)),external_RFC_path_bytes=len(siblings),
                    compact_native_authenticated_bytes=len(encode(native)),with_scope_without_raw_bytes=len(encode([msg,stamp,native])),
                    complete_wire_bytes=len(packet),complete_Zstd_bytes=len(ZIP.compress(packet)),
                    primary_proof_bytes=len(native[2]),master_proof_bytes=len(native[5]),
                    native_hit_value_signature_bytes=sum(len(v)+len(s) for _,v,s in native[3]))
    pair=OUT/(case+('-signed' if signed else '-bare'))
    pair.mkdir(parents=True,exist_ok=True)
    data_file=pair/'detached.cbor';data_file.write_bytes(encode([trust,requests,packets]))
    checked=json.loads(subprocess.check_output([sys.executable,__file__,'--read',data_file,'--binaries',binaries]))
    require([tuple(x) for x in checked]==truth,'detached upstream/raw result differs')
    counted.pop('Queries');counted.pop('Heads')
    report=dict(case=case,official_commit=PIN,clean_counter_equivalence=True,raw_rows=len(records),raw_bytes=sum(map(len,records)),
                original_calendar=dates,projection=origin,policy_sha256=mapper.hex(),locally_signed_master=signed,
                wire=dict(cost),native=counted,experimental_signed_clock_bytes=sum(len(a)+len(b) for a,b in heads))
    (pair/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,counted['Rows'],len(dates),counted['MonitoredRows'],cost['complete_Zstd_bytes'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--build',action='store_true');p.add_argument('--read',type=Path)
    p.add_argument('--binaries',type=Path,default=OUT/'bin');p.add_argument('--case',choices=('go144','sabre464','sabre','argon','go49152'))
    p.add_argument('--bare',action='store_true');p.add_argument('--owner-budget',type=int,default=0)
    a=p.parse_args();b=a.binaries.resolve()
    if a.build:
        build(b)
    elif a.read:
        print(json.dumps(read_service(*decode(a.read.read_bytes()),b/'clean')))
    else:
        require(a.case is not None,'missing source fixture');exercise(a.case,not a.bare,a.owner_budget,b)
