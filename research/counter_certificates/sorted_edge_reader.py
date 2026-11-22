"""Read closed or conditionally pinned source intervals under an explicit authority contract."""

from pathlib import Path
from tempfile import TemporaryDirectory

import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader
from packed_digit_runs import require
import snapshot_window_service as windows
import sorted_edit_raw_service as raw
from ct_semantic_index import verified_journal


def journal(host,image,receipt):
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/'edge.receipt'
        f.write_bytes(receipt)
        return verified_journal(host,image.hex(),f)


def cold(kind,trust,bootstrap,incremental,edge,issuer,host,notes,requests,context,packet):
    parts=caps.decode(context)
    require(type(parts) is list and len(parts)==(2 if kind=='raw' else 3) and type(parts[0]) is bytes,
            'wrong closed source context')
    result=journal(host,edge,parts[0])
    r=Reader(result)
    if kind=='raw':
        require(r.take(8)==b'ETraw001' and [r.take(32) for _ in range(4)]==[bootstrap,incremental,edge,trust.raw_image],
                'incorrect raw interval authority')
        end,root=raw.projection(trust,r,parts[1],notes)
        return raw.read(end,root,requests,packet)
    require(kind in ('ordinary','grouped') and r.take(8)==b'ETbound1'
            and [r.take(32) for _ in range(3)]==[bootstrap,incremental,edge],'wrong native interval authority')
    claim=r.take(len(r.data)-r.at)
    end=flat.Anchor.parse(claim).last
    prior=parts[1]
    if prior[:8]==b'ASold001':
        prior=windows.expand_endpoint(kind,trust,requests,prior,end.size,end.epoch,end.chain,end.raw)
    approved=flat.bind(kind,trust,issuer,prior,claim,parts[2],notes)
    return windows.read(approved,requests,packet)


def relative(result,edge,policy,old_cut,old_catalogue):
    """Requires an authenticated old sorted state; origin and mapper terminal evidence are supplied separately."""
    r=Reader(result)
    require(r.take(8)==b'ETedge01' and r.take(32)==edge and r.take(32)==policy,'different edit relation')
    first,root=flat.Cut.parse(r),r.take(32)
    require(first==old_cut and root==old_catalogue,'incorrect trusted old sorted state')
    last,root=flat.Cut.parse(r),r.take(32)
    r.done()
    require(last.size>first.size and last.epoch>first.epoch,'empty relative transition')
    return last,root
