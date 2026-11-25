"""Build authenticated upper control layers and compare their actual buy-once and per-receipt prices."""

from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
from time import perf_counter

from check_source_receipt_transport import AREA,BIN,REPO,digest
from multihead_repair_receiver import best_transport
from packed_digit_runs import require


def inventory():
    files=defaultdict(list);seen=set()
    root=REPO/"tmp"
    for pat in ("*/*/receipt","*/*/*.receipt","*/*/*/receipt","*/*/*/*.receipt"):
        for f in sorted(root.glob(pat)):
            if not f.is_file() or AREA in f.parents:continue
            with f.open("rb") as handle:
                head=handle.read(12)
                if len(head)!=12 or head[:4]!=b"\1\0\0\0":continue
                length=int.from_bytes(head[4:],"little")
                if length<1 or 12+length*4+32>f.stat().st_size:continue
                handle.seek(12+length*4);control=handle.read(32).hex()
            h=digest(f.read_bytes())
            if h not in seen:
                seen.add(h);files[control].append(f)
    return files


def geometry(n,q,cap,width):
    probability=lambda k:(1-k/n)**q
    total=cap*probability(n//cap)
    size=2*cap
    while size<=width:
        total+=size*(probability(n//size)-probability(2*n//size))
        size*=2
    return total


def run_banks():
    root=AREA/"control"
    root.mkdir(parents=True,exist_ok=True)
    choices=inventory()
    data={}
    for ident,files in sorted(choices.items(),key=lambda p:-len(p[1])):
        folder=root/ident;folder.mkdir(exist_ok=True)
        (folder/"donors").write_text("".join(str(f)+"\n" for f in files))
        sizes={}
        for width in (32,64,128,256,512,1024,2048,4096):
            target=folder/f"level-{width}"
            start=perf_counter()
            result=run([BIN,"harvest",ident,str(width),folder/"donors",target],capture_output=True)
            if result.returncode:
                require(b"incomplete original control layer" in result.stderr,result.stderr.decode())
                break
            public=target.read_bytes();compressed,c=best_transport(public)
            sizes[width]=dict(file=len(public),charged_transport=len(compressed),transport=c,
                              first_donors=int(result.stdout.split()[0]),construction_wall=perf_counter()-start,
                              expected_saved_digest_words=geometry(1<<20,50,32,width))
        data[ident]=dict(available_distinct_receipts=len(files),levels=sizes)
    for receipt_root in sorted((AREA/"receipts").iterdir()):
        receipt=(receipt_root/"original.receipt").read_bytes()
        stop=12+4*int.from_bytes(receipt[4:12],"little")
        ident=receipt[stop:stop+32].hex()
        folder=root/ident
        price={}
        for width,setup in data[ident]["levels"].items():
            bank=folder/f"level-{width}"
            enc=receipt_root/f"bank-{width}.packet"
            recovered=AREA/"bank.recovered"
            run([BIN,"pack-bank","positions","radix",bank,receipt_root/"original.receipt",enc],check=True,capture_output=True)
            run([BIN,"unpack-bank",bank,enc,recovered],check=True,capture_output=True)
            require(recovered.read_bytes()==receipt,"public control bank changed the original receipt")
            wire,codec=best_transport(enc.read_bytes())
            (receipt_root/f"bank-{width}.wire").write_bytes(wire)
            no_bank=(receipt_root/"positions-radix.wire").stat().st_size
            save=no_bank-len(wire)
            price[width]=dict(bytes=len(wire),codec=codec,raw=enc.stat().st_size,saved_bytes=save,
                              identical_receipt_count_to_amortize=(setup["charged_transport"]+save-1)//save if save>0 else None)
        (receipt_root/"bank-prices.json").write_text(json.dumps(price,indent=2)+"\n")
    (root/"report.json").write_text(json.dumps(data,indent=2)+"\n")
    print([(v["available_distinct_receipts"],list(v["levels"])[-1] if v["levels"] else None) for v in data.values()])


if __name__=="__main__":
    run_banks()
