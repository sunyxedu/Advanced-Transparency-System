"""Decode a source receipt transport, then run the previously registered cold application verifier."""

from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory

from carry_sha_group_controls import read as read_control
from carry_sha_group_service import receive as read_catalogue
from external_prefix_caps import encode, decode
from ordered_catalog_cold_crossover import unpack
from packed_digit_runs import require
import shared_window_genesis as genesis


def receive(public, questions, dispatch, packet, tool):
    if packet.startswith((genesis.TAG,b"GRB")):
        return read_control(public,questions,packet)
    obj=unpack(packet)
    require(isinstance(obj,list) and len(obj)>=3 and type(obj[1]) is bytes,"invalid source response")
    if obj[1].startswith((b"SrcFri01",b"SrcFri02")):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)
            (p/"transport").write_bytes(obj[1])
            proc=run([tool,"unpack",p/"transport",p/"original"],capture_output=True)
            require(proc.returncode==0,"failed original receipt expansion")
            obj[1]=(p/"original").read_bytes()
    native=b"RC1"+encode(obj)
    if dispatch in ("full_IV","allowed_suffix"):
        return read_catalogue(public[:4],questions,native,allow_midstates=dispatch=="allowed_suffix")[:2]
    if dispatch=="fused":
        import fused_frequency_source
        return fused_frequency_source.receive("sabre",questions,encode(obj))
    return read_control(public,questions,native)


if __name__=="__main__":
    cfg,questions,dispatch,tool=decode(Path(sys.argv[1]).read_bytes())
    sys.stdout.buffer.write(encode(receive(cfg,questions,dispatch,sys.stdin.buffer.read(),tool)))
