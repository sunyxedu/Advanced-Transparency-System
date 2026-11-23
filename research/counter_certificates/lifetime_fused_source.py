"""Answer and enroll from the same completely opened original CARRY source."""

from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import manifest_window_control as whole
from multihead_repair_receiver import best_transport,transport
import nested_postings as posting
from nested_terminal import Frontier
from packed_digit_runs import require
import rank_source_windows as ranked
import shared_manifest_source as carry
import shared_window_inputs as raw
from shared_window_service import checked_requests


def _pins(questions,source,views):
    pins=checked_requests('ordinary',questions,source,dict(enumerate(views)))
    return pins,{v.size:v.raw for v in views}


def _literal(original,frames,questions):
    from lifetime_transpose_source import posting_wire
    views=original.views['ordinary']
    pins,certified=_pins(questions,original.sources['ordinary'],views)
    paths=[]
    records={}
    for e,_,_,name,lo,hi,latest,_ in questions:
        dates,roots=original.ordinary.versions.get(route(name),((),()))
        j=bisect_right(dates,views[e].size)-1
        nodes=[roots[j].history] if j>=0 else []
        path=posting.prove(nodes,lo,hi,latest)
        paths.append(posting_wire(path))
        for pos,h in posting.read(tuple(v.ref for v in nodes),lo,hi,latest,path):
            record=original.raw[pos]
            require(TreeHash.leaf(record)==h,'wrong original body in publisher archive')
            records[pos]=record
    return [b'LFplain1',carry.encode(frames),paths,raw.produce(original.tree,pins,certified,records),
            [records[p] for p in sorted(records)]]


def _read_literal(original,signed,note,questions,body):
    from lifetime_transpose_source import posting_read
    require(len(body)==5,'bad literal original query')
    _,normalized,paths,bridge,records=body
    projection=carry.disclose(original,signed,normalized,note)
    pins,certified=_pins(questions,projection.binary,projection.binary_views)
    dates_by_key=defaultdict(set)
    for epoch,_,_,name,*_ in questions:
        dates_by_key[route(name)].add(epoch)
    heads={}
    for key,dates in dates_by_key.items():
        rows=projection.by_key.get(key,())
        manager=Frontier()
        start=0
        head=None
        for epoch in sorted(dates):
            while start<len(rows) and rows[start][0]<=epoch:
                head=manager.append_leaf(rows[start][1]).ref
                start+=1
            heads[epoch,key]=(head,) if head is not None else ()
    expected={}
    results=[]
    for q,path in zip(questions,paths,strict=True):
        epoch,_,_,name,lo,hi,latest,_=q
        matches=posting.read(heads[epoch,route(name)],lo,hi,latest,posting_read(path))
        for p,h in matches:
            require(expected.setdefault(p,h)==h,'contradictory authenticated body hashes')
        results.append(matches)
    values={}
    for p,record in zip(sorted(expected),records,strict=True):
        require(type(record) is bytes and TreeHash.leaf(record)==expected[p],'different original body')
        values[p]=record
    raw.verify(pins,certified,values,bridge)
    return tuple(tuple((p,values[p]) for p,_ in matches) for matches in results),projection


def packed_choices(original,receipt,signed,questions,*,allow_replay=False,public_calendar=None):
    """Return each complete losslessly transported original-source packet, including receipt and signature."""
    frames=carry.from_binary_job(original.trust,original.ordinary.job()[0])
    kind='ordinary'
    views=dict(enumerate(original.views[kind]))
    # Every route is disclosed through the terminal date even if the requested views are earlier.
    # Enrollment can therefore recover the full horizon from any of the three choices.
    bulk=whole.produce(kind,questions,frames,original.raw,original.labels,original.tree,original.sources[kind],views)
    indirect,_=ranked.build(original,questions,early=False)
    alternatives={'literal':_literal(original,frames,questions),'complete-groups':bulk,'ranked':indirect}
    output={}
    for name,body in alternatives.items():
        packet,codec=best_transport([b'LFfirst1',receipt,signed,body])
        output[name]=codec,packet
    if allow_replay:
        from lifetime_first_raw import choices
        output.update(choices(original,receipt,signed,public_calendar=public_calendar))
    else:
        require(public_calendar is None,'raw controls require local replay')
    return output


def permitted(authority,name):
    require(authority in ('carry','canonical'),'unknown required source authority')
    return authority=='canonical' or name!='raw-canonical'


def read_projection(trust,host,note,questions,packet,*,authority='carry',mapper=None,public_calendar=None):
    fields=transport(packet)
    require(type(fields) is list and len(fields)==4 and fields[0]==b'LFfirst1'
            and type(fields[1]) is bytes,'unknown complete lifetime source packet')
    _,receipt,signed,body=fields
    require(type(body) is list and body,'missing original source disclosure')
    import lifetime_first_raw as replay
    names={replay.CARRY:'raw-carry',replay.PUBLIC:'raw-canonical'}
    require(permitted(authority,names.get(body[0],'carry')),'packet does not establish the required original authority')
    if body[0] in names:
        return replay.read(trust,host,note,questions,receipt,signed,body,mapper,public_calendar)
    with TemporaryDirectory() as d:
        p=Path(d)/'original'
        p.write_bytes(receipt)
        original=carry.authenticate(trust,p,host)
    if body[0]==b'MRframe1':
        from mixed_ranked_frames import read_projection as mixed_read
        return mixed_read(original,signed,note,questions,body,mapper)
    if body[0]==b'LFplain1':
        return _read_literal(original,signed,note,questions,body)
    observed={}
    if body[0]==b'SWsource':
        answers=whole.verify('ordinary',original,signed,questions,body,note,observed=observed)
    else:
        require(body[0]==b'RBcarry1','incomplete horizon or unknown original source mode')
        answers,_=ranked.read('ordinary',original,signed,questions,body,note,observed=observed)
    return tuple(answers),observed['projection']
