"""Authenticate a dyadic cover catalogue from one genuine original BH tuple disclosure and adjacent native cuts."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import expand_endpoint
from check_successor_historical_roots import opening,recover
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from packed_digit_runs import require
import shared_issuance_cover as issued
from shared_window_service import release
import shared_window_codec as codec
from single_successor_index import Index
from single_successor_source import ROOT,stage
from snapshot_hash_archive import Archive
from successor_age_covers import Cover,Shelf,retained


def discover(approved,ends,prior,tuples):
    n=approved.anchor.last.epoch
    require(type(ends) is list and ends==sorted(set(ends)) and ends and ends[-1]==n and ends[0]>=0,'invalid suggested cover schedule')
    needed={0,n,*ends,*(e+1 for e in ends[:-1])}
    views,clocks=issued.verify_with_clocks(approved.native,sorted(needed),prior)
    base=recover(approved.anchor.last,tuples)
    pos=sorted(p for _,p,_ in base.rows)
    def extent(e):
        size,h,_=release(approved.kind,views[e]);return size,h,bisect_left(pos,size)
    covers=[]
    before=0
    for e in ends:
        size,raw,count=extent(e)
        band=(count+1).bit_length()-1
        require((extent(before)[2]+1).bit_length()-1==band,'skipped occupied source band')
        if e!=n:
            require((extent(e+1)[2]+1).bit_length()-1>band,'claimed band endpoint was replaced independently')
        before=e+1
        a=Index([row for row in base.rows if row[1]<size])
        covers.append(Cover(e,size,raw,clocks[e],count,len(a.names),a.occ.root(),a.term.root()))
    return Shelf(tuple(covers))


def run(case,n):
    s,_,_,receipt,image,bh=stage(case,n,'global')
    archive=Archive();m=flat.Material(s,archive)
    disclosed=opening(archive,len(m.cuts)-1)
    # Only the public cover suggestion uses the recorded at-all-epochs simulation.
    policy=json.loads((ROOT/(case+str(n))/'ages.json').read_bytes())['policies']['dyadic']
    epochs=policy['retained_epochs'];expected=bytes.fromhex(policy['catalogue_root'])
    result={}
    for k in ('ordinary','grouped'):
        j=verified_journal(s.host,s.images[k],s.receipts[k])
        approved=flat.cold(k,s.trust,image,receipt,s.images[k],j,s.signature,s.host,s.notes)
        ids=sorted({0,len(m.cuts)-1,*epochs,*(e+1 for e in epochs[:-1])})
        steps=s.catalogues[k].prove(ids)
        # This source-install role assumes no previously held derived or native application roots.
        # Send the full approved original journal, native signature, selected cuts, and once-disclosed source.
        wire=codec.encode([b'SCinst01',receipt.read_bytes(),j,caps.encode(s.signature),epochs,steps,disclosed])[0]
        _,cert,original,sign,selected,proof,rows=codec.decode(wire)
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            f=Path(tmp)/'parent.receipt';f.write_bytes(cert)
            source=flat.cold(k,s.trust,image,f,s.images[k],original,caps.decode(sign),s.host,s.notes)
        shelf=discover(source,selected,proof,rows)
        assert shelf.tree.root()==expected
        if len(epochs)>1:
            try:discover(source,epochs[1:],s.catalogues[k].prove(sorted({0,len(m.cuts)-1,*epochs[1:],*(e+1 for e in epochs[1:-1])})),rows)
            except ValueError:pass
            else:raise AssertionError('omitted occupied retained band')
        out=ROOT/(case+str(n))/'old-cuts'
        out.mkdir(exist_ok=True,parents=True)
        (out/(k+'-dyadic-install.wire')).write_bytes(wire)
        result[k]=dict(installed_bytes=len(wire),cover_native_digest=expected.hex(),true_native_cut_ids=ids,
                       native_cut_bytes=len(steps),source_tuple_disclosure_bytes=len(disclosed),receipt=receipt.stat().st_size,
                       actual_basis='Original signed source, genuine stock BH with included original issuer, verified sparse boundary cuts, local reconstruction of all retained roots.')
    (ROOT/(case+str(n))/'age-install.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,n,result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
