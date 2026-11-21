"""Read previously published weighted line packets from disk without generating replacement proofs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_external_log_prefix import existing_root,original_step
from check_packed_policy_log import fixture
import checkpoint_service as service
import external_prefix_boundaries as bounds
import external_prefix_caps as caps
from external_vm_prefix import View
from packed_policy_source import MeasuredCodec
from rfc_catalog_query import consistency_path
from source_public_sample import load


def run(a):
    original = load(a.corpus.read_bytes(),a.verifier,a.ct_log)
    assert original.base == 0 and a.cuts and a.cuts[-1] <= original.end
    cap = max(len(r) for r in original.slice(0,a.cuts[-1]))
    p = fixture(a.width,1 << (max(1,cap)-1).bit_length())
    codec = MeasuredCodec((a.ct_log or "sum.golang.org").encode(),p,9,a.native,a.repetitions,
                          lines=True,cuts=a.cuts,tree_catalogue=a.tree_catalogue)
    ctx, sizes = codec.application,(0,*a.cuts)
    init = bounds.state_digest(ctx,codec.genesis)
    store = service.Archive(9,p.identifier,Random(613),raw_view=(original.tree,original.rows))
    state = p.initial
    hashes = []
    for i,(lo,hi) in enumerate(zip(sizes,sizes[1:]),1):
        assert lo < hi
        rows = original.slice(lo,hi)
        names = []
        for raw in rows:
            state,keys,_ = p.derive(state,raw,routing=False)
            names.append(keys)
        _,logical,_ = original_step(store,p.identifier,rows,names,1,tree_catalogue=a.tree_catalogue)
        wanted = View(logical,p.state_root(state))
        packet = (a.packets/f"{i}.packet").read_bytes()
        assert caps.verify(ctx,init,i,packet,codec.directory,atom_codec=codec,
                 check_boundaries=lambda hs,d:bounds.check(ctx,hs,d,state_type=View),
                 fine_check=lambda h,ats,d:bounds.fine_check(ctx,h,ats,d,sizes.__getitem__,state_type=View)
                 ) == bounds.state_digest(ctx,wanted)
        existing_root(wanted,original.end,original.tree.at(original.end).root,consistency_path(original.tree.at(original.end),hi))
        hashes.append(sha256(packet).hexdigest())
    if a.reference:
        assert hashes == json.loads(a.reference.read_bytes())["packet_hashes"]
    print(json.dumps(dict(decoded_earlier_packets=len(hashes),original_signed_size=original.end,packet_hashes=hashes)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("corpus","verifier","native","packets"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--reference",type=Path)
    parser.add_argument("--ct-log",choices=("sabre","argon"))
    parser.add_argument("--width",type=int,default=16)
    parser.add_argument("--repetitions",type=int,default=1)
    parser.add_argument("--cuts",type=int,nargs="+",required=True)
    parser.add_argument("--tree-catalogue",action="store_true")
    run(parser.parse_args())
