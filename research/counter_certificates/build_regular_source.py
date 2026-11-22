"""Rebuild the exact WASM-id specializer and a statement-identical generic interpreter from one committed snapshot."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tomllib


def run(out,revision,*,matrix=False,prove=False):
    root=Path(__file__).resolve().parents[2];area='research/counter_certificates/ct_semantic_vm'
    commit=subprocess.check_output(['git','rev-parse',revision+'^{commit}'],cwd=root,text=True).strip()
    copy=out/('guest-source-'+commit[:12]);copy.mkdir(parents=True,exist_ok=True)
    with tarfile.open(fileobj=BytesIO(subprocess.check_output(['git','archive',commit,area],cwd=root))) as tar:
        tar.extractall(copy,filter='data')
    vm=copy/area;tc=(root/'tmp/ct-semantic-vm-2026-11-18').resolve();host=tc/'target/release/ct-semantic-host'
    flags='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"'
    target=out/('rebuild-'+commit[:12]);arch='riscv32im-risc0-zkvm-elf'
    env=dict(os.environ,RUSTC=str(tc/'rust/bin/rustc'),CARGO_TARGET_DIR=str(target),CARGO_NET_OFFLINE='true',
             CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS=flags,VINDEX_POLICY_SHA256='00'*32,
             RISC0_DEV_MODE='0',RISC0_SERVER_PATH=str(tc/'sdk/r0vm'))
    report={}
    def one(kind,features,ident,*,locked=True):
        generic=kind=='reference'
        cargo=vm/'policy_runtime/Cargo.toml' if generic else vm/'Cargo.toml'
        name='log-policy-runtime' if generic else 'regular_source'
        cmd=['cargo','build',*(['--locked'] if locked else []),'--offline','--release','--target',arch,'--manifest-path',cargo,'--bin',name]
        if not generic:cmd+=['-p','ct-semantic-step']
        if features:cmd+=['--features',','.join(features)]
        with (out/(ident+'-build.log')).open('w') as log:subprocess.run(cmd,env=env,check=True,stdout=log,stderr=log)
        binary=out/(ident+'.bin');image=subprocess.check_output([host,'pack',target/arch/'release'/name,binary],text=True).strip()
        (out/(ident+'.id')).write_text(image+'\n');journal=out/(ident+'.journal')
        private=out/('reference.input' if generic else 'source.input')
        if generic and not private.exists():
            import struct
            import external_prefix_caps as caps
            code=(out/'policy.wasm').read_bytes();frames=caps.decode((out/'regular-frames').read_bytes())
            private.write_bytes(b'RGref001'+struct.pack('<I',len(code))+code+struct.pack('<I',len(frames))
                                +b''.join(struct.pack('<I',len(f))+f for f in frames))
        status=subprocess.check_output([host,'execute',binary,private,journal],env=env,text=True).strip()
        (out/(ident+'-execute.log')).write_text(status+'\n')
        if journal.read_bytes()!=(out/'expected').read_bytes(): raise ValueError('different original public cumulative source journal')
        report[ident]=dict(image=image,execution=status,packed_sha256=sha256(binary.read_bytes()).hexdigest(),features=features)
    one('special',[],'rebuilt-special');one('reference',['carry-reference'],'rebuilt-reference')
    if matrix:
        one('special',['recycling-heap'],'special-recycling');one('special',['recycling-heap','stack-sha'],'special-recycling-stack')
        one('reference',['carry-reference','stack-sha'],'reference-recycling-stack')
        # This build-only allocator change gives a second same-allocator control. The original manifest is never modified.
        p=vm/'policy_runtime/Cargo.toml';text=p.read_text();needle='"std", "heap-embedded-alloc"'
        if text.count(needle)!=1:raise ValueError('unexpected generic source allocator')
        lock=p.with_name('Cargo.lock');old_lock=lock.read_bytes()
        try:
            p.write_text(text.replace(needle,'"std"'))
            one('reference',['carry-reference'],'reference-bump',locked=False)
            def identities(data):
                return {(q['name'],q['version'],q.get('source'),q.get('checksum')) for q in tomllib.loads(data.decode())['package']}
            if not identities(lock.read_bytes())<=identities(old_lock):
                raise ValueError('allocator-only comparison changed a dependency version or source')
            one('reference',['carry-reference','stack-sha'],'reference-bump-stack')
            one('special',['stack-sha'],'special-bump-stack')
        finally:p.write_text(text);lock.write_bytes(old_lock)
    result=dict(commit=commit,compiler=subprocess.check_output([env['RUSTC'],'--version'],text=True).strip(),
                host_sha256=sha256(host.read_bytes()).hexdigest(),prover_sha256=sha256((tc/'sdk/r0vm').read_bytes()).hexdigest(),runs=report)
    (out/'reproducible-build.json').write_text(json.dumps(result,indent=2)+'\n')
    if prove:
        image=report['rebuilt-special']['image'];binary=out/'rebuilt-special.bin';private=out/'source.input';receipt=out/'source.receipt'
        subprocess.run([host,'prove',binary,private,receipt,'succinct'],env=env,check=True)
        journal=out/'verified.journal';subprocess.run([host,'verify',image,receipt,journal],env=env,check=True)
        if journal.read_bytes()!=(out/'expected').read_bytes():raise ValueError('different original registered source receipt')
    return result


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('out',type=Path);cli.add_argument('--revision',default='HEAD')
    cli.add_argument('--matrix',action='store_true');cli.add_argument('--prove',action='store_true');a=cli.parse_args()
    print(json.dumps(run(a.out.resolve(),a.revision,matrix=a.matrix,prove=a.prove)))
