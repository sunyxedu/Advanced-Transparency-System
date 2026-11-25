"""Catch up an enrolled directory clock from one held digest and one authorized endpoint."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import catchup_carry_cut as cuts
from check_ct_certified_service import policy as mapper
from checkpoint_manifest import from_leaves
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
from detached_graph_read import Trust, signed_link
from external_prefix_caps import encode
from fork_checkpoint import append
from issued_catalog_splice import publish
from ordered_catalog_cold_crossover import unpack
from ordered_catalog_receipt import verify_query
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from rfc_source_batch import aligned_widths, fold, push_aligned
import rolling_carry_catalog as roll
from shared_manifest_source import authenticate
from shared_window_genesis import records
from vindex_cold_public import decode_increasing
from vindex_history import verify_raw_records


def authorization(cfg,trust,cert,profile,link,endpoint):
    if profile is None:
        require(cert is None, "extra unused certificate")
        return None,None
    with TemporaryDirectory() as tmp:
        seal = Path(tmp)/"receipt"
        seal.write_bytes(cert)
        if profile == b"CARRY":
            auth = authenticate(trust,seal,cfg[1])
            require((auth.epochs,auth.size) == tuple(endpoint),"wrong CARRY checkpoint")
            return auth.target,None
        tag,prior,opened = profile
        require(tag == b"FLAT","unauthorized source projection")
        import flat_sorted_source as flat
        proof = flat.cold("ordinary",trust,cfg[5],seal,cfg[6],prior,link,cfg[1],cfg[2])
        cut = flat.read_cut(proof,*opened)
        require((cut.epoch,cut.size)==tuple(endpoint),"wrong authenticated B+ history cut")
        return cut.chain,(cut.raw,proof.native[2])


def state_step(scope,state,t,manifest,tiles,occ,new_heads):
    base,e,chain,old_raw,n,old_heads,hist = state
    require(base < t == base+manifest.count and manifest.base == base,"discontinuous source frame")
    raw = roll.checked_peaks(base,old_raw)
    for w,h in tiles:
        push_aligned(raw,w,h)
    raw_hashes = [h for _,h in raw]
    pin = fold(tuple(raw_hashes))
    record = [t,pin,n+occ,new_heads]
    history = roll.checked_peaks(e,hist)
    push_aligned(history,1,TreeHash.leaf(roll.framed_entry(scope,*record)))
    return [t,e+1,append(chain,manifest.statement()),raw_hashes,n+occ,new_heads,[h for _,h in history]],record


def parse_request(q):
    e,t,pin,key,lo,hi,last = q
    require(type(e) is int and e>0 and type(t) is int and 0<=lo<=hi<=t
            and type(pin) is bytes and len(pin)==32 and key_bytes(key) and type(last) is bool,
            "bad caller's historical request")
    return e,t,pin,key,lo,hi,last


def split_queries(questions,base,names):
    """Only request an old latest witness when the recovered suffix supplies no later hit."""
    specs,per_query = {},[]
    for q in questions:
        _,_,_,key,lo,hi,last = parse_request(q)
        ps = names.get(key,())
        new = ps[bisect_left(ps,max(lo,base)):bisect_left(ps,hi)]
        if last: new = new[-1:]
        old = None
        if lo < min(base,hi) and not (last and new):
            old = (key,lo,min(base,hi),last)
            specs.setdefault(old,len(specs))
        per_query.append((old,new))
    return list(specs),per_query


def open_old(heads,specs,mode,evidence):
    if mode == b"each":
        require(len(specs)==len(evidence),"wrong number of prior query witnesses")
        return {spec:verify_query(heads,*spec[:3],proof,latest=spec[3])
                for spec,proof in zip(specs,evidence,strict=True)}
    require(mode == b"bands", "unknown prior range policy")
    spans = {}
    for key,lo,hi,_ in specs:
        a,b = spans.get(key,(lo,hi))
        spans[key] = (min(a,lo), max(b,hi))
    require(len(evidence)==len(spans),"missing old key band")
    available = {}
    for (key,(a,b)),proof in zip(spans.items(),evidence,strict=True):
        hits = verify_query(heads,key,a,b,proof)
        available[key] = ([p for p,_ in hits],hits)
    out = {}
    for spec in specs:
        k,a,b,last = spec
        positions,hits = available[k]
        ok = hits[bisect_left(positions,a):bisect_left(positions,b)]
        out[spec] = ok[-1:] if last else ok
    return out


def retained_prefix(cfg,start):
    from external_prefix_caps import decode
    epoch=cfg[9] if len(cfg)>9 else start
    require(type(epoch) is int and 0<=epoch<=start,"raw cache beyond validated start")
    cached=decode(Path(cfg[8]).read_bytes())
    count=cfg[7][epoch-1] if epoch else 0
    require(type(cached) is list and len(cached)==count and all(type(v) is bytes for v in cached),
            "incomplete prior raw store")
    return cached


def restore_columns(cfg,held,want,q,packet,*,approved_frames=None,resident=False,delivered=None):
    tag,cert,profile,link,state,fields,bank,old_mode,old_proofs,bodies,raw_proof,previous = packet
    scope = roll.context(Trust(*cfg[0]))
    trust = Trust(*cfg[0])
    genesis_rebuild = tag==b"CGgen001"
    require((genesis_rebuild and state==roll.genesis()) or
            (tag in (b"CGbulk01",b"CGeach01") and roll.state_digest(scope,state)==held),
            "wrong retained state or restoration contract")
    base,e,_,old_raw,old_n,old_heads,old_history = state
    roll.checked_peaks(base,old_raw)
    roll.checked_peaks(old_n,old_heads)
    roll.checked_peaks(e,old_history)
    start,finish,end = want
    require(0<=start<finish and (genesis_rebuild or e==start) and 0<len(fields)==finish-e
            and fields[-1][0]==end,"different requested contact")
    if start==0:
        require(state==roll.genesis() and roll.state_digest(scope,state)==held,"unrelated genesis")
    target,flat = authorization(cfg,trust,cert,profile,link,(finish,end))
    require(target is not None,"enrolled catch-up requires source authorization")
    dates,frame_material,by_key = [],[],defaultdict(list)
    lo = base
    for t,cols,words,opaque in fields:
        require(type(t) is int and lo<t<=lo+(1<<20) and type(words) is bytes,"invalid new frame extent")
        mapped = set()
        prior = b""
        for k,s in cols:
            ps = decode_increasing(s)
            require(key_bytes(k) and prior<k and ps and lo<=ps[0]<=ps[-1]<t,"bad proposed literal positions")
            prior = k
            by_key[k].extend(ps)
            mapped.update(ps)
        frame_material.append((lo,t,cols,words,opaque,sorted(mapped)))
        dates.append(t)
        lo = t
    specs,plan = split_queries(q,base,by_key)
    witnessed = open_old(old_heads,specs,old_mode,old_proofs)
    positions = [[p for p,_ in witnessed.get(s,())]+list(fresh) for s,fresh in plan]
    used = sorted({p for ps in positions for p in ps})
    cached=retained_prefix(cfg,start) if resident else []
    transmitted=[p for p in used if p>=len(cached)]
    require(type(bodies) is list and len(transmitted)==len(bodies) and all(type(v) is bytes for v in bodies),
            "wrong original returned raw bodies")
    raw = dict(zip(transmitted,bodies,strict=True))
    raw.update((p,cached[p]) for p in used if p<len(cached))
    bodies=[raw[p] for p in used]
    hashes = {p:TreeHash.leaf(v) for p,v in raw.items()}
    for s,_ in plan:
        require(all(hashes[p]==h for p,h in witnessed.get(s,())),"wrong historical raw bytes")
    fresh,frames = [],[]
    for lo,t,cols,words,opaque,mapped in frame_material:
        for p in mapped:
            if p<len(cached) and p not in hashes: hashes[p]=TreeHash.leaf(cached[p])
        missing = [p for p in mapped if p not in hashes]
        require(len(words) == 32*len(missing),"wrong uncovered source leaf hash count")
        supplied = {p:words[32*i:32*i+32] for i,p in enumerate(missing)}
        digest_bytes = b"".join(hashes[p] if p in hashes else supplied[p] for p in mapped)
        m,added,tiles,_ = roll.group_delta(trust.policy,lo,t,cols,digest_bytes,opaque)
        fresh.append(added)
        frames.append((t,m,tiles))
    if tag in (b"CGbulk01",b"CGgen001"):
        all_heads,costs = cuts.verify(old_n,old_heads,fresh,bank)
    else:
        require(len(bank)==len(fresh),"missing separated transition proofs")
        from issued_catalog_splice import verify
        n,h,all_heads = old_n,old_heads,[]
        total = 0
        for new,cut in zip(fresh,bank,strict=True):
            h,j = verify(n,h,new,cut)
            total += j
            all_heads.append(h)
            n += len(new)
        costs = dict(connectors=total)
    current = state
    received = {}
    for i,((t,m,tiles),new,h) in enumerate(zip(frames,fresh,all_heads,strict=True),e+1):
        current,entry = state_step(scope,current,t,m,tiles,len(new),h)
        received[i] = entry
        if genesis_rebuild and i==start:
            require(roll.state_digest(scope,current)==held,"not the previously held registered state")
    require(current[2]==target,"new source statements do not extend the registered old chain")
    terminal_raw = received[finish][1]
    if flat is None:
        signed,_ = signed_link(trust.origin,link,SimpleNamespace(size=end,raw=terminal_raw),cfg[2])
    else:
        require(flat[0]==terminal_raw,"different licensed B+ raw cutoff")
        signed = flat[1]
    if e:
        received[e] = [base,fold(tuple(old_raw)),old_n,old_heads]
    requested_old = sorted({question[0] for question in q if question[0]<e})
    require(len(previous)==len(requested_old),"missing or extra historical context")
    for i,(entry,path) in zip(requested_old,previous,strict=True):
        received[i] = roll.old_entry(trust,held,state,i-1,entry,path)
    for question in q:
        i,t,pin,*_ = question
        require(i in received and list(received[i][:2])==[t,pin],"wrong held original historical pin")
    if used:
        verify_raw_records(end,terminal_raw,tuple(used),tuple(bodies),tuple(raw_proof))
    else: require(not raw_proof,"unrequested raw path")
    values=[[[p,raw[p]] for p in ps] for ps in positions]
    answers=[[len(row),sha256(encode(row)).digest()] for row in values]
    if delivered is not None: delivered["answers"]=values
    if approved_frames is not None:
        approved_frames.extend(m for _,m,_ in frames)
    return [roll.state_digest(scope,current),current,[received[i] for i in range(start+1,finish+1)],answers,
            dict(**costs,signed=signed,source_receipts=1,external_links=1)]


def raw_replay(cfg,held,want,questions,packet,delivered=None):
    tag,cert,profile,link,dates,layout,tape = packet
    trust = Trust(*cfg[0])
    scope = roll.context(trust)
    start,finish,end = want
    require(tag in (b"CGraw001",b"CGwarm01") and type(dates) is list and len(dates)==finish and dates[-1]==end
            and 0<=start<finish and all(a<b<=a+(1<<20) for a,b in zip([0,*dates[:-1]],dates)),
            "wrong raw recovery calendar")
    if tag==b"CGwarm01":
        cached=retained_prefix(cfg,start)
        rows=cached+records(tape,layout,end-len(cached))
    else: rows = records(tape,layout,end)
    target,flat = authorization(cfg,trust,cert,profile,link,(finish,end))
    require(flat is None,"raw replay expects the original CARRY registration or public calendar")
    if target is None:
        require(list(cfg[7][:finish])==dates,"raw-only mode requires its approved public calendar")
    require(sha256(Path(cfg[3]).read_bytes()).digest()==trust.policy,"different installed original mapper")
    state,peaks = roll.genesis(),[]
    old = roll.state_digest(scope,state) if start==0 else None
    views,labels = [],[]
    with mapper(Path(cfg[4]),Path(cfg[3]),trust.policy) as engine:
        for i,t in enumerate(dates,1):
            base = state[0]
            fields = rows[base:t]
            classified = engine(fields)
            require(len(fields)==len(classified),"incomplete raw mapper")
            labels.extend(classified)
            leaves = [TreeHash.leaf(v) for v in fields]
            m,_ = from_leaves(trust.policy,base,leaves,classified)
            new = [leaf(k,p,leaves[p-base]) for p,ks in enumerate(classified,base) for k in sorted(set(ks))]
            peaks,_,_ = publish(peaks,new)
            tiles = list(zip(aligned_widths(base,t),m.roots,strict=True))
            state,entry=state_step(scope,state,t,m,tiles,len(new),[v.head.digest for v in peaks])
            if i==start: old=roll.state_digest(scope,state)
            views.append(entry)
    require(old==held and (target is None or state[2]==target),"raw replay did not recover the old or final source")
    signed,_=signed_link(trust.origin,link,SimpleNamespace(size=end,raw=views[-1][1]),cfg[2])
    answers=[]
    values=[]
    for question in questions:
        i,t,pin,k,lo,hi,last = parse_request(question)
        require(i<=finish and views[i-1][:2]==[t,pin],"wrong requested historical raw view")
        ps=[p for p in range(lo,hi) if k in labels[p]]
        if last: ps=ps[-1:]
        hits=[[p,rows[p]] for p in ps]
        values.append(hits)
        answers.append([len(ps),sha256(encode(hits)).digest()])
    if delivered is not None: delivered.update(answers=values,raw_prefix=rows)
    return [roll.state_digest(scope,state),state,views[start:],answers,
            dict(signed=signed,source_receipts=int(target is not None),external_links=1,mapped_raw_rows=end)]


def flat_queries(cfg,questions,packet,delivered=None):
    import flat_sorted_source as flat
    import snapshot_hash_archive
    tag,receipt,link,prior,by_cut = packet
    require(tag==b"CGquery1","wrong direct B+ reader")
    trust = Trust(*cfg[0])
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/"receipt"
        f.write_bytes(receipt)
        authority=flat.cold("ordinary",trust,cfg[5],f,cfg[6],prior,link,cfg[1],cfg[2])
    grouped=defaultdict(list)
    for index,question in enumerate(questions):
        e,t,pin,k,lo,hi,last=parse_request(question)
        grouped[e].append((index,t,pin,k,lo,hi,last))
    require(len(grouped)==len(by_cut),"missing B+ opening")
    answers=[None]*len(questions)
    values=[None]*len(questions)
    from ct_balance_log import route
    for (e,queries),(opening,proof) in zip(grouped.items(),by_cut,strict=True):
        cut=flat.read_cut(authority,*opening)
        require(all((cut.epoch,cut.size,cut.raw)==(e,v[1],v[2]) for v in queries),"different raw history")
        hits=snapshot_hash_archive.read(cut,[(route(v[3]),*v[4:]) for v in queries],proof)
        for v,items in zip(queries,hits,strict=True):
            values[v[0]]=[list(x) for x in items]
            answers[v[0]]=[len(items),sha256(encode(values[v[0]])).digest()]
    if delivered is not None: delivered["answers"]=values
    return [answers,authority.native[2]]


def original_native_views(cfg,request,packet,delivered=None):
    from monotone_graph import Reader
    from shared_manifest_source import TAG,Carry,_payload,_histories,check_frame_chain
    tag,cert,old_tape,*body=packet
    held,want,questions=request[:3]
    trust=Trust(*cfg[0])
    new=[]
    restored=restore_columns(cfg,held,want,questions,[b"CGbulk01",cert,*body],approved_frames=new,delivered=delivered)
    start=body[2]
    base,epoch,chain=start[:3]
    old=[]
    if epoch:
        r=Reader(old_tape)
        require(r.take(8)==TAG,"wrong retained native source format")
        i=0
        for _ in range(epoch):
            m=_payload(r,trust.policy,i,r.number(4),r.number(4))
            i+=m.count
            old.append(m)
        r.done()
    else: require(old_tape==b"","unused earlier source")
    check_frame_chain(Carry(trust,base,epoch,chain),old)
    _,ordinary,_,grouped=_histories(trust,tuple(old+new))
    rows=[[o.state.encode(),g.index,g.root,g.cut.wire(),g.row_root,g.birth_root]
          for o,g in zip(ordinary[epoch+1:],grouped[epoch+1:],strict=True)]
    return [restored,rows]


def unchanged(cfg,held,want,queries,packet,delivered=None):
    _,state,old_entries,proofs,bodies,raw_side=packet
    trust=Trust(*cfg[0]);scope=roll.context(trust)
    a,b,end=want
    require(roll.state_digest(scope,state)==held and a==b==state[1] and end==state[0],
            "unrelated retained checkpoint")
    if a==0: require(state==roll.genesis() and not queries,"noncanonical empty state")
    roll.checked_peaks(state[0],state[3]);roll.checked_peaks(state[4],state[5]);roll.checked_peaks(a,state[-1])
    certified={a:[end,fold(tuple(state[3])),state[4],state[5]]} if a else {}
    earlier=sorted({q[0] for q in queries if q[0]<a})
    require(len(earlier)==len(old_entries) and len(queries)==len(proofs),"wrong retained history evidence")
    for i,(entry,path) in zip(earlier,old_entries,strict=True):
        certified[i]=roll.old_entry(trust,held,state,i-1,entry,path)
    hits=[]
    for request,proof in zip(queries,proofs,strict=True):
        i,t,raw,k,lo,hi,last=parse_request(request)
        require(i in certified and list(certified[i][:2])==[t,raw],"wrong retained original raw pin")
        hits.append(verify_query(certified[i][3],k,lo,hi,proof,latest=last))
    positions=sorted({p for row in hits for p,_ in row})
    require(len(positions)==len(bodies),"wrong retained body count")
    returned=dict(zip(positions,bodies,strict=True))
    if positions: verify_raw_records(end,certified[a][1],tuple(positions),tuple(bodies),tuple(raw_side))
    else: require(not raw_side,"unused raw inclusion")
    out=[]
    values=[]
    for row in hits:
        require(all(TreeHash.leaf(returned[p])==h for p,h in row),"incorrect old original body")
        values.append([[p,returned[p]] for p,_ in row])
        out.append([len(row),sha256(encode(values[-1])).digest()])
    if delivered is not None: delivered["answers"]=values
    return [held,state,[],out,dict(source_receipts=0,external_links=0)]


def receive(cfg,request,packet,*,delivered=None):
    require(len(request) in (3,4),"invalid contact request")
    held,want,queries = request[:3]
    if len(request)==4:
        require(len(cfg)>9 and request[3]==cfg[9],"wrong declared raw cache")
    if packet[0]==b"CGstay01": return unchanged(cfg,held,want,queries,packet,delivered=delivered)
    if packet[0]==b"CGloc001":
        _,cert,tag,*fields=packet
        return restore_columns(cfg,held,want,queries,[tag,cert,*fields],resident=True,delivered=delivered)
    if packet[0]==b"CGquery1": return flat_queries(cfg,queries,packet,delivered=delivered)
    if packet[0]==b"CGboth01": return original_native_views(cfg,request,packet,delivered=delivered)
    return (raw_replay(cfg,held,want,queries,packet,delivered=delivered) if packet[0] in (b"CGraw001",b"CGwarm01")
            else restore_columns(cfg,held,want,queries,packet,delivered=delivered))


if __name__=="__main__":
    import sys
    from external_prefix_caps import decode
    config = decode(Path(sys.argv[1]).read_bytes())
    request = decode(Path(sys.argv[2]).read_bytes())
    wire=sys.stdin.buffer.read()
    if wire.startswith(b"CGZ1"):
        from carry_splice_reader import unpack as carry_unpack
        width=int.from_bytes(wire[4:8],"big")
        require(0<width<len(wire)-8,"bad certificate transport")
        receipt=carry_unpack(wire[8:8+width])
        tag,*body=carry_unpack(wire[8+width:])
        packet=[tag,receipt,*body]
    elif wire[:1] in (b"N",b"Z"):
        from carry_splice_reader import unpack as carry_unpack
        packet=carry_unpack(wire)
    else: packet=unpack(wire)
    reveal=len(sys.argv)==4 and sys.argv[3]=="--deliver"
    delivered={} if reveal else None
    checked=receive(config,request,packet,delivered=delivered)
    sys.stdout.buffer.write(encode([checked,delivered] if reveal else checked))
