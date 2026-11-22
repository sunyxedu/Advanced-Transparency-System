"""Prepare attachment-only and fully resolved split/pause memory proof jobs at one original release."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from packed_digit_runs import require


def field(data):
    return pack(">I",len(data)) + data


def verify_split_bundle(host, image, receipt, quilt_host, claims_path, proof, pre, post, terminal_journal):
    """Check the resolved native claim ledger and the same memory relation at the caller's pinned endpoints."""
    claims = json.loads(Path(claims_path).read_bytes())
    require((bytes.fromhex(claims["pre"]), bytes.fromhex(claims["post"])) == (pre,post),
            "native bundle did not start and finish at the expected application roots")
    pairs = claims["segments"]
    tape = b"".join(bytes.fromhex(a+b) for a,b in pairs)
    require(pairs and len(tape)==64*len(pairs), "invalid masked native ledger")
    expected = b"NQseals1"+pack(">I",len(pairs))+sha256(tape).digest()+sha256(terminal_journal).digest()
    with TemporaryDirectory() as tmp:
        result = Path(tmp)/"journal"
        subprocess.run([host,"verify",image,receipt,result],capture_output=True,check=True)
        require(result.read_bytes() == expected, "different authenticated native segment roots or pause journal")
    subprocess.run([quilt_host,"verify",claims_path,proof],capture_output=True,check=True)


def prepare(quilt, original, output, receipts=()):
    claims = json.loads((quilt / "prepare.claims.json").read_bytes())
    proof = (quilt / "prepare.wire").read_bytes()
    parts = json.loads((original / "segments.json").read_bytes())
    require(parts and len(parts) == len(claims["segments"]) and parts[0]["pre"] == claims["pre"]
            and parts[-1]["post"] == claims["post"] and parts[-1]["exit"] == "pause"
            and all(a["exit"] == "split" and a["post"] == b["pre"] for a,b in zip(parts,parts[1:])),
            "source is not the matched series of native splits ending at the original pause")
    endpoints = bytes.fromhex(claims["pre"]+claims["post"])
    tape = b"".join(bytes.fromhex(a+b) for a,b in claims["segments"])
    k = pack(">I",len(parts))
    output.mkdir(parents=True,exist_ok=True)
    published_journal = (original / "journal").read_bytes()
    committed_pair = sha256(tape).digest() + sha256(published_journal).digest()
    for mode, name, tag in ((0,"link",b"NQlink01"),(1,"pause",b"NQpaus01")):
        journal = published_journal if mode else b""
        data = b"NQstep01" + bytes([mode]) + k + endpoints + tape + field(journal) + field(proof)
        expected = tag + k + endpoints + sha256(tape).digest()
        if mode:
            expected += sha256(journal).digest()
        (output / (name+".input")).write_bytes(data)
        (output / (name+".expected")).write_bytes(expected)
    (output / "seals.input").write_bytes(b"NQstep01\x02" + k + bytes(64) + tape + field(published_journal) + field(b""))
    (output / "seals.expected").write_bytes(b"NQseals1" + k + committed_pair)
    if receipts:
        require(len(receipts) == len(parts), "expected a real SDK segment receipt for every masked pair")
        data = bytearray(b"NQrawi01\x00" + k + endpoints + tape + field(published_journal) + field(proof))
        for file in receipts:
            encoded = file.read_bytes()
            # The locked SDK SegmentReceipt starts with its fixint bincode Vec<u32> seal.
            length = 4*int.from_bytes(encoded[:8], "little")
            require(4 <= length <= len(encoded)-8, "truncated original segment seal")
            data.extend(field(encoded[8:8+length]))
        (output / "raw.input").write_bytes(data)
        (output / "raw.expected").write_bytes(b"NQrawp01\x00" + k + endpoints + committed_pair)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("quilt", "original", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--receipts", type=Path, nargs="+", default=())
    args = parser.parse_args()
    prepare(args.quilt,args.original,args.output,args.receipts)
