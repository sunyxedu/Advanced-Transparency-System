"""Check that a self-consistent directory for different keys fails the joint original-byte proof."""

import argparse
from pathlib import Path
from random import Random

from check_external_log_prefix import original_step
from check_packed_policy_log import fixture
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
import external_prefix_boundaries as bound
import external_prefix_caps as caps
from external_vm_prefix import View
from packed_policy_source import Codec
from rank_page_cover import Directory


def rejected(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("inconsistent source certificate accepted")


def run(native):
    p = fixture(16,8)
    codec = Codec(b"joint source validation",p,9,native,4,lines=True,tree_catalogue=True)
    ctx,old = codec.application,codec.genesis
    raw = b"record"
    state,correct,tape = p.derive(p.initial,raw)
    assert correct != [b"Z",b"!"] and len(correct) == 2
    claimed = [b"Z",b"!"]
    tree = Directory(TreeHash,True)
    leaf = TreeHash.leaf(raw)
    tree.append_leaf(leaf)
    server = service.Archive(9,p.identifier,Random(613),raw_view=(tree,[raw]))
    _,logical,ordinary = original_step(server,p.identifier,(raw,),(claimed,),1,tree_catalogue=True)
    new = View(logical,p.state_root(state))
    states = (old,new)
    span = caps.Span(0,1,bound.state_digest(ctx,old),bound.state_digest(ctx,new))
    dt = caps.decode(ordinary)[3]
    meta = caps.encode([old.encode(),new.encode(),[[len(raw),leaf,claimed,tape.wire()]],dt])
    codec.directory(span,meta)
    rejected(lambda:codec.literal(span,caps.encode([old.encode(),new.encode(),p.initial,[raw],dt])))
    archive = caps.Archive(ctx,span.before,atom_codec=codec,witness_bound=True)
    archive.append(span.after,caps.encode([meta,p.initial,[raw]]))
    hs = [g.header for g in archive.groups]
    packet = archive.publish(boundary=bound.evidence(hs,states,tree))
    rejected(lambda:caps.verify(ctx,span.before,1,packet,codec.directory,atom_codec=codec,
             check_boundaries=lambda h,d:bound.check(ctx,h,d,state_type=View)))
    print("native directory accepted its valid rows; both detached original-source checks rejected the wrong key")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("native",type=Path)
    run(p.parse_args().native)
