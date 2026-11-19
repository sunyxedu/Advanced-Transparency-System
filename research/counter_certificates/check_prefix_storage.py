"""Restart the real verifier with a saved machine and just its latest normal-halt receipt."""

import argparse
import json
from pathlib import Path
from shutil import copyfile
import subprocess
from tempfile import TemporaryDirectory

from ct_semantic_index import verified_journal
from packed_digit_runs import require


def check(args):
    image=(args.images/"source.id").read_text().strip()
    marker=(args.images/"marker").read_text().strip()
    action="live-prove" if args.integrated else "fork-prove"
    name="checkpoint-integrated.compact.bin" if args.integrated else "checkpoint-fork.compact.bin"
    step=args.runtime/str(args.epoch)
    receipt=step/"source.receipt"
    journal=verified_journal(args.host,image,receipt)
    require(journal==(step/"journal").read_bytes(),"standalone publication differs from its expected journal")
    with TemporaryDirectory() as directory:
        out=Path(directory)
        snapshot=out/"snapshot.bin"
        copyfile(args.runtime/snapshot.name,snapshot)
        command=[args.runner,action,args.images/name,marker,str(args.po2),out]
        def restore():
            return subprocess.run(command,input=b"",capture_output=True)
        require(restore().returncode!=0,"restored a published snapshot without its last receipt")
        last=out/str(args.epoch)/"source.receipt"
        last.parent.mkdir()
        if args.epoch>1 and (args.runtime/str(args.epoch-1)/"source.receipt").is_file():
            copyfile(args.runtime/str(args.epoch-1)/"source.receipt",last)
            require(restore().returncode!=0,"restored using a different epoch")
        copyfile(receipt,last)
        result=restore()
        require(result.returncode==0,result.stderr.decode(errors="replace")[-1200:])
        # The runner acquired its normal writer lock and received no new source or checkpoint input.
        require(not result.stdout and {p.name for p in out.iterdir()}=={snapshot.name,str(args.epoch),"writer.lock"},
                "unexpected output while restoring an idle publication")
        return dict(epoch=args.epoch,image=image,journal_prefix=journal[:8].decode(),snapshot_bytes=snapshot.stat().st_size,
                    latest_receipt_bytes=last.stat().st_size,older_receipts_supplied=0)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("host","runner","images","runtime"):
        p.add_argument(field,type=Path)
    p.add_argument("epoch",type=int)
    p.add_argument("--po2",type=int,default=19)
    p.add_argument("--integrated",action="store_true")
    print(json.dumps(check(p.parse_args()),indent=2))
