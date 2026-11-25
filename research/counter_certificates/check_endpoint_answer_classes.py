"""Check equality across names and historical cuts with genuine, fully enrolled key emissions."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import random
from time import perf_counter, process_time

import numpy as np

from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_shared_window_service import open128, wanted
from check_version_page_service import load
from check_window_content_roots import OUT
from check_window_enumeration import original_maps
from endpoint_answer_classes import EndpointClasses
from external_prefix_caps import decode, encode
import group_boundary_log as grouped
from packed_digit_runs import require
import shared_window_service as reads


def lineage(case, policy):
    origin = 'sum.golang.org' if case in ('go','go49152') else case
    return sha256(encode([b'endpoint-class/1',origin,policy])).digest()


def fingerprint(index, cut):
    h = sha256(b'EPtable1'+index.scope)
    for position,row in index.rows.items():
        if position >= cut:
            break
        h.update(encode([position,row.lexical,row.from_lexical,row.lengths,
                         row.shared[row.width:row.width+len(row.lexical)]]))
    return h.hexdigest()


def examples(rows):
    postings, frozen = defaultdict(list),{}
    ids, content, hist, multiple, differing = {},{},Counter(),None,None
    scope = sha256(b'original end-cohort equality test').digest()
    index = EndpointClasses(scope)
    for p,raw in enumerate(rows):
        keys = sorted(set(raw))
        for k in keys:
            postings[k].append(p)
        index.append(p,keys)
        if not keys:
            continue
        for k in keys:
            ps = postings[k]
            for size in range(1,len(ps)+1):
                value = tuple(ps[-size:])
                identity = index.answer(k,p,size)
                require(ids.setdefault(value,identity) == identity and content.setdefault(identity,value) == value,
                        'source-scoped class and actual sequence disagree')
                frozen[k,p,size] = identity
        for k,z in combinations(keys,2):
            same = 0
            for a,b in zip(reversed(postings[k]),reversed(postings[z])):
                if a != b:
                    break
                same += 1
            require(index.rows[p].common(index.rows[p].rank(k),index.rows[p].rank(z)) == same,
                    'wrong exact LCP for two genuine names')
            if same >= 2 and multiple is None:
                multiple = k,z,p,same
            if same < min(len(postings[k]),len(postings[z])) and differing is None:
                differing = k,z,p,same+1
    for (k,p,n),identity in frozen.items():
        require(index.answer(k,p,n) == identity,'future raw rows changed an old canonical class')
    for v in ids:
        hist[len(v)] += 1
    count,terms,profile = index.census()
    require(count == len(ids) and profile == [hist[i] for i in range(1,max(hist,default=0)+1)],'wrong exact equality census')
    return index,postings,dict(all_rank_answers=len(frozen),distinct=count,runs=terms,
                 previous_ids_rechecked=len(frozen),equal=multiple,different=differing)


def enrolled_rows(rows,scope):
    index = EndpointClasses(scope)
    widths = Counter()
    sample = []
    starts = process_time()
    for p,raw in enumerate(rows):
        keys = sorted(set(raw))
        index.append(p,keys)
        if keys:
            widths[len(keys)] += 1
            if len(sample) < 512 and (p%113 == 0 or len(keys) > 1):
                for k in keys[:3]:
                    n = index.last[k][2]
                    sample.append((k,p,n,index.answer(k,p,n)))
    for k,p,n,id in sample:
        require(index.answer(k,p,n) == id,'old authenticated canonical identifier changed')
    count,runs,h = index.census()
    raw_classes = sum(x[2]*(x[2]+1)//2 for x in index.last.values())
    return index,dict(logical_rank_intervals=raw_classes,distinct_answers=count,cross_key_duplicates=raw_classes-count,
                     emitted_key_rows=sum(n*g for g,n in widths.items()),nonempty_endpoints=sum(widths.values()),
                     compact_length_runs=runs,max_fanout=max(widths,default=0),widths=dict(widths),
                     census_and_online_cpu=process_time()-starts,old_classes_rechecked=len(sample),
                     per_length_counts_sha256=sha256(encode(h)).hexdigest())


def retrospective(postings):
    """Independent suffix array of all reversed posting lists, with a different delimiter per key."""
    tokens, depths = [],[]
    d = len(postings)
    for i,k in enumerate(sorted(postings)):
        seq = postings[k]
        tokens.extend(d+p for p in reversed(seq))
        depths.extend(range(len(seq),0,-1))
        tokens.append(i)
        depths.append(0)
    if not tokens:
        return 0,0,[]
    n = len(tokens)
    _,r = np.unique(np.asarray(tokens,dtype=np.int64),return_inverse=True)
    width = 1
    while True:
        second = np.zeros(n,dtype=np.int64)
        if width < n:
            second[:-width] = r[width:]+1
        order = np.lexsort((second,r))
        change = (r[order[1:]] != r[order[:-1]]) | (second[order[1:]] != second[order[:-1]])
        ids = np.empty(n,dtype=np.int64)
        ids[order[0]] = 0
        ids[order[1:]] = np.cumsum(change)
        if int(ids[order[-1]]) == n-1:
            break
        r = ids
        width *= 2
    # Kasai's chronological-position pass on the independent concatenated text.
    col = order.tolist()
    ranks = ids.tolist()
    difference = [0]*(max(depths)+2)
    blocks = matched = 0
    for i in range(n):
        ix = ranks[i]
        if ix:
            other = col[ix-1]
            while i+matched < n and other+matched < n and tokens[i+matched] == tokens[other+matched]:
                matched += 1
        else:
            matched = 0
        require(matched <= depths[i],'shared an unexpected catalogue terminator')
        if matched < depths[i]:
            difference[matched+1] += 1
            difference[depths[i]+1] -= 1
            blocks += 1
        matched = max(0,matched-1)
    at, profile = 0,[]
    for v in difference[1:-1]:
        at += v
        profile.append(at)
    return sum(profile),blocks,profile


def fixture():
    r = random.Random(4751)
    shapes = [[(b'a',b'b'),(b'a',b'b'),(b'c',),(b'a',b'b',b'c'),(b'c',b'a'),(b'a',b'b')]]
    names = [bytes([i+97]) for i in range(6)]
    shapes.extend([[r.sample(names,r.randint(0,6)) for _ in range(11)] for _ in range(40)])
    for rows in shapes:
        _,positions,result = examples(rows)
        total,ranges,_ = retrospective(positions)
        require((total,ranges) == (result['distinct'],result['runs']),'different general suffix-array count')
    _,_,known = examples(shapes[0])
    require(known['equal'] and known['different'],'missing positive and negative same-end test')
    print('41 arbitrary event sequences, exact cross-name classes and extension stability passed')


def sealed(case):
    data = open128(case)
    complete = data.labels[:len(data.raw)]
    scope = lineage(case,data.trust.policy)
    _,positions,full = examples(complete)
    index,summary = enrolled_rows(complete,scope)
    require(summary['distinct_answers'] == full['distinct'],'small independent certified relation differs')
    candidates = [v for v in (full['equal'],full['different']) if v]
    if not candidates:
        k = max(positions,key=lambda k:len(positions[k]))
        candidates = [(k,k,positions[k][-1],min(2,len(positions[k])))]
    views = {}
    for kind in ('ordinary','grouped'):
        states = data.views[kind]
        state_receipt = encode([data.receipts[kind].read_bytes(),data.signature])
        source = reads.original_source(kind,data.trust,data.images[kind],data.host,data.notes,state_receipt)
        q = []
        for k,z,p,m in candidates:
            early = next(i for i,x in enumerate(states) if reads.release(kind,x)[0] > p)
            for e in sorted({early,len(states)-1}):
                for name in (k,z):
                    ps = positions[name]
                    last = bisect_left(ps,p+1)
                    lo = ps[last-m]
                    q.append([e,p+1,data.tree.at(p+1).root,name,lo,p+1,False,reads.release(kind,states[e])[2]])
        archive = data.ordinary if kind == 'ordinary' else data.grouped
        prover = reads.Prover(kind,source,archive,states,data.catalogues[kind],data.tree,data.raw,complete)
        old = [decode(archive.best(e,n,k,l,h,w) if kind == 'ordinary' else
               grouped.query(archive,e,n,k,l,h,w)) for e,n,_,k,l,h,w,_ in q]
        packet = prover.individual(q,old)
        accepted = reads.verify(kind,source,q,packet,factor_answers=True)
        target = wanted(data,q)
        native_ids = index.answers(accepted)
        for i,(view,truth,identity) in enumerate(zip(accepted,target,native_ids,strict=True)):
            require(tuple(view) == truth,'changed actual signed native historical window')
            for j in range(i):
                require((target[j] == truth) == (native_ids[j] == identity),
                        'different roots or requesting names changed exact original equality')
        views[kind] = dict(receipt_context_bytes=len(state_receipt),original_query_packet_bytes=len(encode(packet)),
                           queries=len(q),positive_equal_distinct_name=sum(q[i][3] != q[j][3] and target[i] == target[j]
                              for i in range(len(q)) for j in range(i)),signed_raw_size=source[2])
    def report(v):
        if v is None: return None
        a,b,p,m = v
        return dict(first_key=a.decode(),second_key=b.decode(),endpoint=p,length=m,
                    first_class=index.answer(a,p,m).order_rank,second_class=index.answer(b,p,m).order_rank)
    filtered = None
    if full['different']:
        a,b,p,m = full['different']
        k = next(v for v in (a,b) if index.answer(v,p,m).order_rank != 0)
        part = EndpointClasses(scope)
        for i,names in enumerate(complete[:p+1]):
            part.append(i,[k] if k in names else [])
        filtered = dict(name=k.decode(),position=p,length=m,complete_class=index.answer(k,p,m).order_rank,
                        selected_only=part.answer(k,p,m).order_rank)
        require(filtered['complete_class'] != filtered['selected_only'],'selected-column test failed to exercise authority')
    save_report(OUT/(case+'-endpoint-classes.json'),dict(**summary,exhaustive_prior_checks=full['previous_ids_rechecked'],
                origin=scope.hex(), prefix_fingerprints={'128':[data.tree.at(128).root.hex(),fingerprint(index,128)]},
                sealed_source=views,equal=report(full['equal']),different=report(full['different']),selected_only_example=filtered))


def large(case):
    _,caps,records,raw,posts,signed,pins = load(case)
    required = original_maps(posts,caps,pins)
    rows = defaultdict(list)
    for k,ps in posts.items():
        for p in ps:
            rows[p].append(k)
    # This index sees one complete authorized emission at a time. It is never passed future occurrences.
    start = perf_counter()
    _,trust,_,wasm,_,_ = config('go' if case in ('go','go49152') else 'sabre')
    require(sha256(wasm.read_bytes()).digest() == trust.policy,'unapproved original mapper')
    scope = lineage(case,trust.policy)
    index,report = enrolled_rows((rows.get(i,()) for i in range(len(records))),scope)
    online = perf_counter()-start
    begin = process_time()
    distinct,runs,profile = retrospective(posts)
    retrospective_cpu = process_time()-begin
    require((distinct,runs,sha256(encode(profile)).hexdigest()) ==
            (report['distinct_answers'],report['compact_length_runs'],report['per_length_counts_sha256']),
            'independent global suffix ordering changed the real census')
    stops = {n for n in (128,49152,len(records)) if n <= len(records)}
    stamps = {str(n):[raw.at(n).root.hex(),fingerprint(index,n)] for n in sorted(stops)}
    report.update(raw_records=len(records),signed_size=signed,verified_map_epochs=len(caps),
                  origin=scope.hex(),prefix_fingerprints=stamps,
                  verified_map_groups=required,elapsed=online,retrospective_suffix_array_cpu=retrospective_cpu,
                  raw_tip=raw.at(caps[-1]).root.hex(),
                  role='Complete signed raw prefix and governed persistent mapper, all original map digests rebuilt. '
                       'The representative IDs are meaningful only to independently enrolled views of the same consistent source.')
    save_report(OUT/(case+'-large-endpoints.json'),report)
    print(case,report['distinct_answers'],report['cross_key_duplicates'],report['compact_length_runs'],flush=True)


def compare():
    import json
    pairs = [('go-endpoint-classes','go49152-large-endpoints',128),
             ('go-endpoint-classes','go-large-endpoints',128),
             ('go49152-large-endpoints','go-large-endpoints',49152),
             ('sabre-endpoint-classes','sabre-large-endpoints',128)]
    passed = []
    for old,new,n in pairs:
        left,right = [json.loads((OUT/(s+'.json')).read_bytes()) for s in (old,new)]
        a,b = left['prefix_fingerprints'][str(n)],right['prefix_fingerprints'][str(n)]
        require(left['origin'] == right['origin'] and a == b,'another authentic issuance changed the original answer classes')
        passed.append(dict(old=old,new=new,cut=n,raw=a[0],all_endpoint_classes=a[1]))
    save_report(OUT/'endpoint-crossover.json',dict(verified=passed))
    print('Four complete common original prefixes confirmed across replays, issuers, and different calendars.')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('case',nargs='?',choices=('go','go49152','sabre','argon','compare'))
    p.add_argument('--sealed',action='store_true')
    args = p.parse_args()
    if args.case is None: fixture()
    elif args.case == 'compare': compare()
    elif args.sealed: sealed(args.case)
    else: large(args.case)
