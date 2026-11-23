"""Time a fresh warm verifier from detached old roots, typed windows and complete replies, without the publisher archive."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from struct import pack
from subprocess import check_output
import sys
from time import perf_counter,process_time

import zstandard
from checkpoint_service import State
import external_prefix_caps as caps
from four_slot_archive import verify
from named_prefix_patricia import Layout,LEXICAL
import named_patricia_source as src
from packed_digit_runs import require


OUT=Path('tmp/hot-slot-real-2026-11-23')
ARMS=('bit','plain','insured','insured-repeat','sha-opt')


def native_memory():
    def value(path,field):
        row=next(s for s in Path(path).read_text().splitlines() if s.startswith(field+':'))
        return int(row.split()[1])
    return dict(peak_kib=value('/proc/self/status','VmHWM'),end_pss_kib=value('/proc/self/smaps_rollup','Pss'))


def prepare(case,width,axis):
    from check_four_slot_windows import query_fixture
    from check_four_slot_workloads import OUT as controls
    from four_slot_archive import reload
    n=case+str(width);label=OUT/n/axis;area=label/'reader';area.mkdir(exist_ok=True)
    rows,sample,views,queries=query_fixture(case,width);filtered=[];gold=sha256()
    for e,size,q,p,expected in queries:filtered.append((e,q));gold.update(caps.encode(expected))
    common=[0 if axis=='hash' else LEXICAL,[v.encode() for v in views],filtered,gold.digest()]
    (area/'common').write_bytes(caps.encode(common));encoder=zstandard.ZstdCompressor(level=9)
    for name in ARMS:
        file=controls/n/(axis+'-binary')/'directory' if name=='bit' else label/(name+'.directory')
        db=reload(file.read_bytes());roots=b''.join(db.root(e) for e in range(len(views)))
        if name!='bit':
            reference=json.loads((label/(name+'.json')).read_text())['new_root_sequence']
        else:reference=json.loads((file.parent/'measured.json').read_text())['roots_digest']
        require(sha256(roots).hexdigest()==reference,'server did not use the previously held old roots')
        (area/(name+'.roots')).write_bytes(roots)
        flat_words=[]
        with (area/(name+'.replies')).open('wb') as stream:
            for e,size,q,part,wanted in queries:
                packet=b'QZ1'+encoder.compress(src.response(db,e,q,part,sample.tree.at(size),rows))
                stream.write(pack('>I',len(packet)));stream.write(packet)
                if name=='plain':
                    stats={};verify(db.layout,db.root(e),q[0],db.proof(e,q[0]),statistics=stats);flat_words.append(stats.get('siblings',0))
        if name=='plain':(area/'flat-words').write_bytes(caps.encode(flat_words))
    return area


def receiver(area,arm):
    axis,states,queries,expected=caps.decode((area/'common').read_bytes());layout=Layout(axis)
    raw=(area/(arm+'.roots')).read_bytes();views=list(map(State.decode,states));require(len(raw)==32*len(views),'bad held roots')
    held=[raw[i:i+32] for i in range(0,len(raw),32)];decode=zstandard.ZstdDecompressor();gold=sha256();blocks=0;payload=0
    words=[];flat=caps.decode((area/'flat-words').read_bytes())
    def point(layout,root,name,packet):
        nonlocal blocks
        report={};h=verify(layout,root,name,packet,statistics=report);blocks+=report.get('blocks',0);words.append(report.get('siblings',0));return h
    t=perf_counter();cpu=process_time()
    with (area/(arm+'.replies')).open('rb') as stream:
        for epoch,query in queries:
            field=stream.read(4);require(len(field)==4,'truncated old response')
            n=int.from_bytes(field,'big');packet=stream.read(n);require(len(packet)==n and packet[:3]==b'QZ1','damaged transport')
            wire=decode.decompress(packet[3:],allow_extra_data=False);records=src.read(layout,held[epoch],views[epoch],query,wire,verify_point=point)
            gold.update(caps.encode(records));payload+=len(packet)
        require(not stream.read(1) and gold.digest()==expected,'different independently held historical answers')
    wall=perf_counter()-t;consumed=process_time()-cpu
    differences=[initial-actual for initial,actual in zip(flat,words,strict=True)]
    if arm!='bit':require(all(v>=0 and v%2==0 for v in differences),'a true native hot digit grew the sibling count')
    timing=dict(wall=wall,cpu=consumed,sibling_words=sum(words),strict_word_improvements=sum(v>0 for v in differences),**native_memory(),
                query_count=len(queries),directory_blocks=blocks,reply_bytes=payload,framing_bytes=len(queries)*4)
    return timing


def batch(case,width,axis,repeats):
    area=prepare(case,width,axis);rng=Random(6192);samples={arm:[] for arm in ARMS};jobs=list(ARMS)
    for run in range(repeats):
        rng.shuffle(jobs)
        for arm in jobs:
            line=check_output([sys.executable,__file__,'--read',str(area),arm])
            samples[arm].append(json.loads(line))
    out={}
    for arm,rows in samples.items():
        stats={k:median(x[k] for x in rows) for k in rows[0]};out[arm]=dict(medians=stats,fresh=rows)
        print(case,axis,arm,round(stats['wall'],4),round(stats['cpu'],4),stats['directory_blocks'],stats['reply_bytes'],flush=True)
    (area/'results.json').write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--read':
        print(json.dumps(receiver(Path(sys.argv[2]),sys.argv[3])))
    else:
        args=argparse.ArgumentParser(description=__doc__);args.add_argument('case');args.add_argument('width',type=int)
        args.add_argument('axis',choices=('hash','lex'));args.add_argument('--repeats',type=int,default=5)
        a=args.parse_args();batch(a.case,a.width,a.axis,a.repeats)
