"""Independently execute the pinned WASM and original Go mapper over the same complete signed Go raw prefix."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from check_signed_projection import load
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_window_genesis as replay
import shared_window_genesis_head as signing


SIZE=49152
START=45056
CALENDAR=(16,20,128,*range(4096,START+1,4096),*range(START+16,SIZE+1,16))
UPSTREAM='28790bca21a6dde587fce9c68d40372e31dff274'
MAPPER_PATH='vindex/mapfn/examples/sumdb/main.go'
CORPUS=Path('tmp/checkpoint-boundaries-2026-11-19/go49152.json')
NATIVE_SOURCE=Path('tmp/typed-belt-argument-2026-11-18/incubator')
REFERENCE=Path('tmp/checkpoint-boundaries-2026-11-19/msq-final-go49152/reference.json')


NATIVE_DRIVER='''package main
import ("bytes"; "crypto/sha256"; "encoding/hex"; "encoding/json"; "io"; "os"; "unsafe"; "golang.org/x/mod/module"; "golang.org/x/mod/semver")
func labelsFor(records [][]byte) [][]string {
    labels := make([][]string,len(records))
    for i,raw := range records {
        labels[i]=[]string{}
        MapSumDBLeaf(raw,func(key []byte){ labels[i]=append(labels[i],string(key)) })
    }
    return labels
}
func main() {
    input,output:=json.NewDecoder(os.Stdin),json.NewEncoder(os.Stdout)
    if len(os.Args)==4 && os.Args[1]=="project" {
        data,err:=os.ReadFile(os.Args[2]); if err!=nil { panic(err) }
        pin:=sha256.Sum256(data)
        if hex.EncodeToString(pin[:])!=os.Args[3] || os.Args[3]!="2c76dc5b91c0abd769bca876d224aaf7eb8d675873246787819bdba47bae2423" {
            panic("different approved source policy")
        }
        for {
            var rows [][]byte
            if err:=input.Decode(&rows); err==io.EOF { return } else if err!=nil { panic(err) }
            if err:=output.Encode(labelsFor(rows)); err!=nil { panic(err) }
        }
    }
    var data struct { Texts [][]byte }
    if err := input.Decode(&data); err != nil { panic(err) }
    if err := output.Encode(labelsFor(data.Texts)); err != nil { panic(err) }
}
'''


def original():
    store,trust,_,wasm,reader,go=config('go')
    source=CORPUS.read_bytes()
    subprocess.run([go,'verify-prefix'],input=source,capture_output=True,check=True)
    obj=json.loads(source)
    values=[b64decode(v,validate=True) for v in obj['Texts']]
    signed=load(store,'signed-head')
    require(len(values)==SIZE and b64decode(obj['SignedHead'],validate=True)==signed[0],
            'wrong independently signed Go sample')
    tree=Directory(TreeHash,True)
    for v in values:
        tree.append_leaf(TreeHash.leaf(v))
    attachment=signing.prove(trust.origin,signed,tree,SIZE,go)
    return trust,wasm,reader,go,values,tree,attachment


def build_native(output):
    def pinned(path):
        return subprocess.run(['git','-C',NATIVE_SOURCE,'show',UPSTREAM+':'+path],capture_output=True,check=True).stdout
    source=pinned(MAPPER_PATH)
    prepared=(NATIVE_SOURCE/'vindex/mapfn/examples/localpreparedsumdb/main.go').read_bytes()
    implementation=source[source.index(b'var goModSuffix'):]
    require(implementation==prepared[prepared.index(b'var goModSuffix'):], 'different original mapper implementation')
    binary=(output/'native-go-mapper').resolve()
    go=shutil.which('go') or '/usr/local/go/bin/go'
    with TemporaryDirectory() as temp:
        folder=Path(temp)
        (folder/'go.mod').write_bytes(pinned('go.mod'))
        (folder/'go.sum').write_bytes(pinned('go.sum'))
        (folder/'main.go').write_bytes(NATIVE_DRIVER.encode()+implementation)
        subprocess.run([go,'build','-mod=readonly','-trimpath','-buildvcs=false','-o',binary,'.'],cwd=folder,
                       env=dict(os.environ,GOWORK='off',GOTOOLCHAIN='go1.27.4',GOPROXY='off'),check=True)
    return binary,sha256(implementation).hexdigest()


def extract(output,*,pack=False):
    trust,wasm,reader,go,rows,tree,signed=original()
    require(sha256(wasm.read_bytes()).digest()==trust.policy,'incorrect approved Go WASM')
    n,words,forks=signing.read(trust.origin,tree.at(SIZE),signed,go)
    started=perf_counter()
    actual=[]
    with policy(reader,wasm,trust.policy) as project:
        for i in range(0,SIZE,256):
            actual.extend(project(rows[i:i+256]))
    t_wasm=perf_counter()-started
    binary,fn=build_native(output)
    started=perf_counter()
    observed=json.loads(subprocess.run([binary],input=CORPUS.read_bytes(),capture_output=True,check=True).stdout)
    t_native=perf_counter()-started
    require(len(actual)==len(observed)==SIZE and all(tuple(x.encode() for x in b)==a for a,b in zip(actual,observed,strict=True)),
            'native mapper and approved WASM differ on original records')
    wire=caps.encode(actual)
    (output/'wasm-labels.cbor').write_bytes(wire)
    (output/'native-labels.cbor').write_bytes(caps.encode([[x.encode() for x in row] for row in observed]))
    result=dict(records=SIZE,raw_bytes=sum(map(len,rows)),root=tree.root().hex(),signed_size=n,signed_forks=forks,
                signed_words=words,approved_wasm=trust.policy.hex(),source_wasm_bytes=wasm.stat().st_size,
                native_source=UPSTREAM,native_function=fn,native_binary=sha256(binary.read_bytes()).hexdigest(),
                exact_label_rows=SIZE,associations=sum(len(set(row)) for row in actual),keys=len({k for v in actual for k in v}),
                emitting_raw_rows=sum(bool(v) for v in actual),natural_calendar=CALENDAR,
                explicitly_computed_sizes=CALENDAR[3:],previously_certified_sizes=[0,*CALENDAR[:3]],
                batch=256,wasm_seconds=t_wasm,native_process_seconds=t_native,labels_digest=sha256(wire).hexdigest())
    (output/'source.json').write_text(json.dumps(result,indent=2)+'\n')
    if pack:
        for mode,code in [('installed',None),('fetched',wasm.read_bytes())]:
            start=perf_counter()
            blob,m=replay.pack(signed,rows,code)
            (output/(mode+'.wire')).write_bytes(blob)
            m.update(seconds=perf_counter()-start,bytes=len(blob))
            (output/(mode+'-price.json')).write_text(json.dumps(m,indent=2)+'\n')
    return result


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('output',type=Path)
    cli.add_argument('--pack',action='store_true')
    args=cli.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    report=extract(args.output,pack=args.pack)
    print({k:report[k] for k in ('records','associations','keys','wasm_seconds','native_process_seconds')})
