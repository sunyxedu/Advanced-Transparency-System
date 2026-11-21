"""Build a measured guest using the RISC Zero 3.1.0 SDK, Rust r0.1.97.0 and RV32IM GCC.

The snapshot directory is produced by mapper/prepare_image.py and mapper/link_image.py.
The pinned Go module is built with GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 and
go build -trimpath -ldflags=-buildid= -buildmode=c-shared in mapfn/examples/ct.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess


HERE = Path(__file__).resolve().parent
ELF = struct.Struct('<16sHHIIIIIHHHHHH')
LOAD = struct.Struct('<IIIIIIII')
PAGE = 4096


def compact_image(source, output):
    """Preserve the RISC Zero word image, including any originally mapped ELF header."""
    data=source.read_bytes()
    ident,kind,machine,version,entry,table,_,flags,_,width,count,*_=ELF.unpack_from(data)
    if ident[:6]!=b'\x7fELF\x01\x01' or (kind,machine,width)!=(2,243,LOAD.size):
        raise ValueError('expected the RV32IM static guest ELF')
    pages,permissions,segments={},{},[]
    for i in range(count):
        typ,offset,addr,_,length,memory,perm,_=LOAD.unpack_from(data,table+i*width)
        if typ!=1:
            continue
        if (length>memory or offset+length>len(data) or addr%4 or
                any(addr<end and start<addr+memory for start,end in segments)):
            raise ValueError('unsupported load layout')
        segments.append((addr,addr+memory))
        at=0
        while at<length:
            page,begin=divmod(addr+at,PAGE)
            take=min(length-at,PAGE-begin)
            part=data[offset+at:offset+at+take]
            if any(part):
                pages.setdefault(page,bytearray(PAGE))[begin:begin+take]=part
                permissions[page]=permissions.get(page,0)|perm
            at+=take
    runs=[]
    for page,part in sorted(pages.items()):
        if runs and page==runs[-1][0]+len(runs[-1][1])//PAGE and permissions[page]==runs[-1][2]:
            runs[-1][1].extend(part)
        else:
            runs.append((page,part,permissions[page]))
    offset=(ELF.size+len(runs)*LOAD.size+PAGE-1)//PAGE*PAGE
    head=bytearray(ELF.pack(ident,kind,machine,version,entry,ELF.size,0,flags,ELF.size,LOAD.size,len(runs),0,0,0))
    for page,part,perm in runs:
        head.extend(LOAD.pack(1,offset,page*PAGE,page*PAGE,len(part),len(part),perm,PAGE))
        offset+=len(part)
    with output.open('wb') as file:
        file.write(head)
        file.write(bytes((-len(head))%PAGE))
        for _,part,_ in runs:
            file.write(part)


def build(snapshot, target, rustc, gcc, host, executable, *, checkpoint=False, resume=False, fork=False, integrated=False, catalogued=False, stream=False):
    target_name='riscv32im-risc0-zkvm-elf'
    libgcc=subprocess.check_output([gcc,'-march=rv32im','-mabi=ilp32','-print-libgcc-file-name'],text=True).strip()
    environment=dict(os.environ,RUSTC=str(rustc),CARGO_TARGET_DIR=str(target),
                     CT_MAPPER_LIB=str(snapshot/'libctmapper.a'),CT_RV_LIBGCC=libgcc,
                     CT_SNAPSHOT_LINK=str(snapshot/'ct-memory.ld'))
    metadata=json.loads((snapshot/'snapshot.json').read_bytes())
    policy=metadata.get('module_sha256','e773dff5876963a255a19c4023e7fa396a24aaf5a237a6f014943f03ac877c36')
    if len(policy)!=64 or bytes.fromhex(policy).hex()!=policy:
        raise ValueError('invalid prepared policy fingerprint')
    environment['VINDEX_POLICY_SHA256']=policy
    environment['CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS']=(
        '-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"')
    feature=('catalogued-source' if catalogued else 'integrated-source' if integrated else 'forked-source' if fork else 'resumable-source' if resume
             else 'stream-checkpoint' if stream else 'checkpoint-source' if checkpoint else None)
    features=['--features',feature] if feature else []
    subprocess.run(['cargo','build','--locked','--release','--target',target_name,'--manifest-path',HERE/'Cargo.toml',
                    '-p','ct-semantic-guest','--bin',executable,*features],env=environment,check=True)
    artifact=('checkpoint-catalogue' if catalogued else 'checkpoint-integrated' if integrated else 'checkpoint-fork' if fork else 'checkpoint-resume' if resume
              else 'checkpoint-stream' if stream else 'checkpoint-source' if checkpoint else executable)
    elf=snapshot/(artifact+'.elf')
    shutil.copyfile(target/target_name/'release'/executable,elf)
    compact=snapshot/(artifact+'.compact.elf')
    compact_image(elf,compact)
    ids=[]
    for path in (elf,compact):
        packed=path.with_suffix('.bin')
        ids.append(subprocess.check_output([host,'pack',path,packed],text=True).strip())
    if ids[0]!=ids[1]:
        raise ValueError('compact ELF changed the true RISC Zero image ID')
    if fork or integrated or catalogued:
        symbols=subprocess.check_output(['nm','-n',elf],text=True).splitlines()
        addresses=[int(s.split()[0],16) for s in symbols if s.endswith(' LOG_FRAME_ACTIVE')]
        if len(addresses)!=1 or addresses[0]%4:
            raise ValueError('missing aligned checkpoint frame marker')
        (snapshot/'marker').write_text(str(addresses[0])+'\n')
    if resume or fork or integrated or catalogued or stream or executable=='checkpoint_classes':
        (snapshot/'source.id').write_text(ids[0]+'\n')
    print(ids[0])


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for field in ('snapshot','target','rustc','gcc','host'):
        parser.add_argument(field,type=Path)
    parser.add_argument('--bin')
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--checkpoint-source',action='store_true')
    mode.add_argument('--stream-checkpoint',action='store_true')
    mode.add_argument('--resume-source',action='store_true')
    mode.add_argument('--fork-source',action='store_true')
    mode.add_argument('--integrated',action='store_true')
    mode.add_argument('--catalogued',action='store_true')
    args=parser.parse_args()
    specialized=args.resume_source or args.fork_source or args.integrated or args.catalogued
    executable=args.bin or ('checkpoint_classes' if specialized else 'ct-semantic-guest')
    if specialized and executable!='checkpoint_classes':
        parser.error('the streaming source uses the checkpoint_classes guest')
    if args.stream_checkpoint and executable!='ct-semantic-guest':
        parser.error('the raw-only streaming mapper uses the ct-semantic-guest binary')
    build(*(getattr(args,name).resolve() for name in ('snapshot','target','rustc','gcc','host')),executable,
          checkpoint=args.checkpoint_source,resume=args.resume_source,fork=args.fork_source,integrated=args.integrated,
          catalogued=args.catalogued,stream=args.stream_checkpoint)
