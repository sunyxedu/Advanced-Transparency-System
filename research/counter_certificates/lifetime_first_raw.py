"""Full raw disclosure with the original mapper and either a genuine CARRY receipt or a public calendar."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import checkpoint_manifest as manifest
from check_ct_certified_service import policy
from ct_cold_disclosure import TreeHash
from multihead_repair_receiver import best_transport
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_manifest_source as carry
import shared_window_genesis as genesis
from shared_window_service import checked_requests


CARRY=b'LFraw001'
PUBLIC=b'LFrawP01'


def choices(original,receipt,signed,*,public_calendar=None):
    views=original.views['ordinary']
    dates=[v.size for v in views[1:]]
    rows=original.raw[:dates[-1]]
    profiles={'raw-carry':(CARRY,receipt)}
    if public_calendar is not None:
        require(tuple(public_calendar)==tuple(dates),'different agreed original calendar')
        profiles['raw-canonical']=PUBLIC,b''
    best={}
    for i in range(3):
        tape=genesis.record_tape(rows,i)
        for name,(tag,cert) in profiles.items():
            # An agreed public calendar need not also be included in the network response.
            body=[tag,dates if tag!=PUBLIC else None,i,tape]
            packet,codec=best_transport([b'LFfirst1',cert,signed,body])
            if name not in best or len(packet)<len(best[name][1]):
                best[name]=codec,packet
    return best


def read(trust,host,note,requests,receipt,signed,body,mapper,public_calendar):
    require(mapper is not None and len(body)==4,'original mapper and complete raw disclosure required')
    tag,dates,layout,tape=body
    if tag==PUBLIC:
        require(receipt==b'' and dates is None and public_calendar is not None,
                'raw-only canonical reading needs the installed issuance calendar')
        dates=tuple(public_calendar)
    require(type(dates) in (list,tuple) and dates and len(dates)<trust.rules().stride
            and all(type(b) is int and 0<b-a<=1<<20 for a,b in zip((0,*dates),dates))
            and type(dates[-1]) is int and 0<dates[-1]<1<<64 and type(layout) is int and layout in range(3),
            'bad original raw frame calendar or tape encoding')
    licensed=None
    if tag!=PUBLIC:
        with TemporaryDirectory() as d:
            path=Path(d)/'original'
            path.write_bytes(receipt)
            require(tag==CARRY,'unknown raw disclosure authority')
            licensed=carry.authenticate(trust,path,host)
            require((licensed.epochs,licensed.size)==(len(dates),dates[-1]),'unbound original frame count or terminal extent')
    rows=genesis.records(tape,layout,dates[-1])
    return replay_rows(trust,signed,note,requests,dates,rows,mapper,licensed=licensed)


def replay_rows(trust,signed,note,requests,dates,rows,mapper,*,licensed=None):
    driver,wasm=mapper
    require(sha256(Path(wasm).read_bytes()).digest()==trust.policy,'unapproved original mapper')
    require(len(rows)==dates[-1] and 0<len(dates)<trust.rules().stride and
            all(type(b) is int and 0<b-a<=1<<20 for a,b in zip((0,*dates),dates)),
            'incomplete original replay or invalid frame calendar')
    indexed=Directory(TreeHash,True)
    leaves=[TreeHash.leaf(r) for r in rows]
    for h in leaves:
        indexed.append_leaf(h)
    pins,_,_=genesis.public_request(dates,requests)
    for n,h in pins.items():
        require(indexed.at(n).root==h,'different original raw pin')
    frames=[]
    positions=defaultdict(list)
    names={q[3] for q in requests}
    start=0
    with policy(driver,wasm,trust.policy) as run:
        for stop in dates:
            labels=[]
            for a in range(start,stop,256):
                segment=run(rows[a:min(a+256,stop)])
                require(len(segment)==min(a+256,stop)-a,'incomplete original mapper output')
                for j,observed in enumerate(segment,a):
                    for name in set(observed)&names:
                        positions[name].append(j)
                labels.extend(segment)
            m,_=manifest.from_leaves(trust.policy,start,leaves[start:stop],labels)
            frames.append(m)
            start=stop
    if licensed is not None:
        projection=carry.open_frames(licensed,tuple(frames),signed,note)
    else:
        # The agreed calendar determines the canonical views. The rebuild checks the operator signature and consistency.
        projection=carry._rebuild(trust,tuple(frames),signed,note)
    checked_requests('ordinary',requests,projection.binary,dict(enumerate(projection.binary_views)))
    answers=[]
    for _,_,_,name,lo,hi,last,_ in requests:
        matches=positions[name]
        a,b=bisect_left(matches,lo),bisect_left(matches,hi)
        selected=matches[max(a,b-1) if last else a:b]
        answers.append(tuple((p,rows[p]) for p in selected))
    return tuple(answers),projection
