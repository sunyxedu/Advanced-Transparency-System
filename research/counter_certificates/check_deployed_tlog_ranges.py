"""Account for real authenticated Go checksum-log HTTP objects, sparse 206 reads, and offline RFC range evidence."""

import argparse
from base64 import b64decode
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

import deployed_tlog_range as tiles
from packed_digit_runs import require
from source_public_sample import load


def build(folder):
    local=folder/'native';local.mkdir(parents=True,exist_ok=True)
    home=Path.home()/'go/pkg/mod';mod=home/'golang.org/x/mod@v0.43.0'
    tool=home/'golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin/go'
    require(mod.is_dir() and tool.is_file(),'pinned official Go library/toolchain missing')
    (local/'go.mod').write_text(f'module deployedtileaudit\ngo 1.26.0\nrequire golang.org/x/mod v0.43.0\nreplace golang.org/x/mod => {mod}\n')
    shutil.copyfile(Path(__file__).with_name('deployed_tlog_tiles')/'main.go',local/'main.go')
    dest=(folder/'stock-tiles').resolve()
    subprocess.run([tool,'build','-trimpath','-o',dest,'.'],cwd=local,env=dict(os.environ,GOTOOLCHAIN='local',GOPROXY='off'),check=True)
    return dest


def run(folder,root,online):
    from original_extension_indexes import build_case
    program=build(folder)
    corpus=root/'checkpoint-boundaries-2026-11-19/go49152.json'
    values=load(corpus.read_bytes(),root/'streaming-source-2026-11-19/public-go',None)
    signed=b64decode(json.loads(corpus.read_bytes())['SignedHead'],validate=True)
    verified=tiles.sdk(program,'inspect',signed);N=verified['Size'];head=bytes.fromhex(verified['Root'])
    data=build_case('go',144,root=root);assert data.sources['ordinary'][2]==N and data.views['ordinary'][-1].raw==values.tree.at(144).root
    retained={N:head,144:data.views['ordinary'][-1].raw,49152:values.tree.at(49152).root}
    cases={'one-old':(144,15,16),'adjacent-old':(144,16,18),'tail-old':(144,127,144),'entire-old':(144,0,144),
           'tile-last':(49152,255,256),'tile-cross':(49152,255,257),'tile-next':(49152,257,258),
           'tile-window':(49152,250,263),'one-full-tile':(49152,0,256),'sample-tail':(49152,49148,49152),
           'shard-cross':(N,65535,65537),'signed-tip':(N,N-4,N)}
    store=tiles.Store(folder/'http',online)
    # A publisher knows byte offsets from reading actual original entry tiles; a cold client receives only two words per needed span.
    hints={};hints_bytes=0
    for old,lo,hi in cases.values():
        for ix in range(lo//256,(hi-1)//256+1):
            width=min(256,N-256*ix);path=tiles.tile(-1,ix,width)
            if path not in hints:
                body,_=store.get(path);hints[path]=tiles.records(body,width);hints_bytes+=len(body)
    modes=('sdk-full','sdk-prefix','http-ranges','http-one-span')
    result={};warm={v:tiles.Cache(store) for v in modes};local=folder/'sdk-store';local.mkdir(exist_ok=True)
    for name,(old,lo,hi) in cases.items():
        truth=[]
        for pos in range(lo,hi):
            ix=pos//256;width=min(256,N-256*ix);path=tiles.tile(-1,ix,width);truth.append(hints[path][pos%256][2])
        if hi<=values.end:assert tuple(truth)==values.rows[lo:hi]
        per={}
        for mode in modes:
            fresh=tiles.Cache(store)
            pair={}
            for label,client in (('cold',fresh),('repeat',fresh),('ordered_session',warm[mode])):
                actual,charges=tiles.query(client,hints,program,signed,N,head,old,retained[old],lo,hi,mode,local)
                assert actual==truth
                cost=asdict(charges);cost['wire_body_plus_offset_advice']=cost['bodies']+cost['offset_advice']
                pair[label]=cost
            assert pair['repeat']['gets']==0 and pair['repeat']['offset_advice']==0
            per[mode]=pair
        packet,siblings=tiles.relay(tiles.Cache(store),program,signed,N,head,old,retained[old],lo,hi,truth,local)
        assert tiles.read_relay(program,old,retained[old],lo,hi,packet)==truth
        (folder/(name+'.proof')).write_bytes(packet)
        result[name]=dict(old=old,root=retained[old].hex(),left=lo,right=hi,returned_raw_bytes=sum(map(len,truth)),
                          siblings=siblings,standalone= len(packet),already_held_note=len(packet)-len(signed)-4,
                          wire_sha256=sha256(packet).hexdigest(),methods=per)
        (folder/'progress.json').write_text(json.dumps(result,sort_keys=True)+'\n')
    # Corrupt independent wire bytes, original pin, and the stock loader's opaque hash tile.
    test=cases['tile-cross'];old,lo,hi=test;packet=(folder/'tile-cross.proof').read_bytes()
    checks={}
    def refuse(name,fn):
        try:fn()
        except (ValueError,AssertionError):checks[name]=True;return
        raise AssertionError(name)
    for i,name in ((12,'signature'),(12+len(signed)+4,'data'),(len(packet)-1,'sibling')):
        bad=packet[:i]+bytes([packet[i]^1])+packet[i+1:]
        refuse(name,lambda:tiles.read_relay(program,old,retained[old],lo,hi,bad))
    refuse('historical-pin',lambda:tiles.read_relay(program,old,bytes(32),lo,hi,packet))
    with TemporaryDirectory() as tmp:
        dest=Path(tmp);cells=[(0,1)];wanted=tiles.sdk(program,'plan',signed,cells)['Objects']
        for name in wanted:
            out=dest/name;out.parent.mkdir(exist_ok=True,parents=True);body,_=store.get(name);out.write_bytes(body)
        p=dest/wanted[-1];body=p.read_bytes();p.write_bytes(bytes([body[0]^1])+body[1:]);refuse('stock-corrupt-hash-tile',lambda:tiles.sdk(program,'verify',signed,cells,dest))
    return dict(signed_size=N,signed_root=head.hex(),signed_bytes=len(signed),signed_sha256=sha256(signed).hexdigest(),
                full_origin_data_for_offset_publisher=dict(unique_tiles=len(hints),uncompressed_bytes=hints_bytes),
                native_version='golang.org/x/mod v0.43.0',native_sha256=sha256(program.read_bytes()).hexdigest(),cases=result,rejected=checks)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=Path('tmp/deployed-tlog-tiles-2026-11-22'))
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--fetch',action='store_true')
    p.add_argument('--read');a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    if a.read:
        d=json.loads((a.out/'results.json').read_text())['cases'][a.read];tool=build(a.out)
        rows=tiles.read_relay(tool,d['old'],bytes.fromhex(d['root']),d['left'],d['right'],(a.out/(a.read+'.proof')).read_bytes())
        print(json.dumps(dict(count=len(rows),bytes=sum(map(len,rows)),ordered_hashes=[sha256(v).hexdigest() for v in rows])))
    else:
        result=run(a.out,a.root,a.fetch);(a.out/'results.json').write_text(json.dumps(result,sort_keys=True)+'\n')
        print(json.dumps({k:v for k,v in result.items() if k!='cases'},sort_keys=True))
