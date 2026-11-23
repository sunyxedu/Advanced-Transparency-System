"""Derive an adjacent-key posting directory from a genuine early source, then sparsely verify a separately issued tail."""

from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import adjacent_cohort_index as adjacent
import binary_historical_control as binary
import causal_cochange_origin as origin
from cochange_merkle_map import Ref, Session
from cochange_posting_index import key_head, source_step
import compact_history_read as history
from ct_balance_log import route
import external_prefix_caps as caps
from monotone_graph import Reader
import nested_terminal as terminal
from ownerless_cochange import Locator
from packed_digit_runs import require
import rank_batch_service as native
import rank_envelope_batch as envelope
import rank_inferred_batch as ranked
import rfc_source_batch as raw
import shared_issuance_cover as issued
import shared_manifest_source as carry


def complete_groups(old, reader):
    """A valid CCseal01 registers every old key in exactly one of these complete member maps."""
    roots = list(reader.enumerate(old.groups))
    require([g for g,_ in roots] == list(range(old.groups.count)), "missing original group")
    entries = {}
    for gid, encoded in roots:
        sub = Ref.read(encoded)
        require(sub.count > 0, "empty certified group")
        for key, head in reader.enumerate(sub):
            require(key not in entries and type(head) is bytes and len(head) == 32, "invalid original posting row")
            entries[key] = gid,head
    reader.finish()
    require(len(entries) == old.births.count, "incomplete authentic seed keys")
    return entries


def convert(entries, group_count, *, retain=False):
    keys = sorted(entries)
    ids = {k:i for i,k in enumerate(keys)}
    successor = dict(zip(keys,[*keys[1:],None])) if keys else {}
    submaps = [[] for _ in range(group_count)]
    store = {}
    writer = adjacent.SmallSession(store=store)
    for k in keys:
        g,head = entries[k]
        submaps[g].append((ids[k],writer.bound(k,successor[k],head)))
    require(all(submaps), "non-dense seed partition")
    top = writer.build([(i,writer.build(rows).wire()) for i,rows in enumerate(submaps)])
    state = adjacent.State(len(keys),keys[0] if keys else None,top)
    work = dict(seed_keys=len(keys),seed_groups=group_count,seed_structural_sha=writer.creations,
                seed_row_sha=writer.row_hashes,seed_root=state.root().hex())
    if not retain:
        return state,work
    archive = adjacent.Archive()
    archive.store = store
    # Local ordinal zero is the protected conversion boundary, not original genesis.
    archive.states = [state]
    archive.ids = ids
    archive.locator = Locator({ids[k]:entries[k][0] for k in keys},0)
    for k in keys:
        archive.meta[k] = successor[k],entries[k][1]
        archive.log[k].append((0,*archive.meta[k]))
    archive.catalogue.executemany("insert into names values(?)",[(adjacent.route(k),) for k in keys])
    return archive,work


def header(state):
    return [state.count,state.minimum,state.groups.wire()]


def parse_header(data):
    require(type(data) is list and len(data) == 3 and type(data[0]) is int and 0 <= data[0] < 1<<64
            and (data[1] is None or type(data[1]) is int and 0 <= data[1] < 1<<256)
            and (data[1] is None) == (data[0] == 0), "invalid retained adjacent state")
    return adjacent.State(data[0],data[1],Ref.read(data[2]))


def begin(trust, native_id, seed_id, host, notes, epoch, size, packet):
    require(type(packet) is list and len(packet) == 3 and packet[0] == b"CAseed01", "wrong adjacent conversion")
    _, original, openings = packet
    seed = origin.begin(trust,native_id,seed_id,host,notes,epoch,size,caps.encode(original))
    prior = origin.open_held(trust,native_id,sha256(seed).digest(),seed)[-1]
    rows = complete_groups(prior,Session(proof=openings))
    state, work = convert(rows,prior.groups.count)
    held = caps.encode([b"CAheld01",seed,header(state)])
    return held,dict(work,old_openings=len(openings),held_bytes=len(held))


def open_held(trust,native_id,pinned,held):
    require(sha256(held).digest() == pinned, "wrong retained adjacent source")
    marker,seed,encoded = caps.decode(held)
    require(marker == b"CAheld01", "different saved semantic method")
    prefix = origin.open_held(trust,native_id,sha256(seed).digest(),seed)
    return prefix,parse_header(encoded)


def clock(trust,epoch,size,root,chain):
    return SimpleNamespace(policy=trust.policy,scope=trust.rules().scope,epoch=epoch,size=size,raw=root,chain=chain)


def contextual(stamp,state):
    return sha256(caps.encode([b"CAview01",stamp.policy,stamp.scope,stamp.epoch,stamp.size,stamp.raw,stamp.chain,
                              state.root()])).digest()


def query(source,archive,local_cut,stamp,views,requests):
    pins, qs = native.requests_at(requests,views,stamp)
    state = archive.states[local_cut]
    session = adjacent.SmallSession(store=archive.store)
    items, desc, forests, claimed = [], [], {}, {}
    for key in sorted(qs):
        k = route(key)
        proof,_ = archive.opening(k,local_cut)
        value = adjacent.lookup(session,state,k,proof)
        # A positive locator's key is already requested. Its head can be derived from the native posting proof.
        desc.append(proof[1:4] if value is not None else proof)
        dates, versions = source.ordinary.versions.get(k,((),()))
        index = bisect_right(dates,stamp.size)-1
        item = versions[index].item if index>=0 else None
        require(key_head(item)==value,"original occurrence head differs from the verified adjacent row")
        if item is not None:
            items.append(item)
        _, forests[key] = source.postings(key,stamp.epoch)
        claimed[key] = envelope.batch_positions(forests[key],qs[key])
    choices=[]
    for derived in (False,True):
        heads=[(None if v.inputs==1 else [v.inputs,v.height,v.root]) if derived else history.item_wire(v) for v in items]
        body,_ = ranked.encode(source.tree.at(stamp.size),forests,qs,claimed,pins,source.raw,
                               derive_roots=derived,bulk=True)
        choices.append([b"CAquery3" if derived else b"CAquery2",desc,session.emitted,heads,body])
    return min(choices,key=lambda p:len(caps.encode(p)))


def answer(state,stamp,views,requests,packet):
    pins, qs = native.requests_at(requests,views,stamp)
    require(type(packet) is list and len(packet)==5 and packet[0] in (b"CAquery1",b"CAquery2",b"CAquery3")
            and len(packet[1])==len(qs),
            "wrong adjacent historical proof")
    tag, descriptors, nodes, heads, body = packet
    derived = tag==b"CAquery3"
    legacy = tag==b"CAquery1"
    parts = iter(heads)
    refs,terms = {},{}
    stop = object()
    for key,metadata in zip(sorted(qs),descriptors,strict=True):
        is_positive = (metadata is not None and metadata[0]==route(key)) if legacy else (
            type(metadata) is list and len(metadata)==3)
        if not is_positive:
            refs[key] = ()
        else:
            field = next(parts,stop)
            require(field is not stop,"missing positive posting")
            if derived:
                require(field is None or type(field) is list and len(field)==3 and type(field[0]) is int and field[0]>1,
                        "invalid inferred posting header")
                terms[key]=field
                refs[key]=(None,)
            else:
                typed=history.item_from(field)
                require(typed is not None,"missing licensed posting")
                terms[key]=typed
                refs[key]=(typed.ref,)
    require(next(parts,stop) is stop,"unneeded original posting")
    def bind(actual):
        session=adjacent.SmallSession(proof=nodes)
        for key,metadata in zip(sorted(qs),descriptors,strict=True):
            k=route(key)
            if key in terms:
                value=terms[key]
                if derived:
                    piece,=actual[key]
                    value=terminal.one(piece) if value is None else terminal.Item(value[0],value[1],piece,value[2])
                head=key_head(value)
                fact=metadata if legacy else [k,*metadata,head]
                require(adjacent.lookup(session,state,k,fact)==head,"substituted original posting head")
            else:
                require(adjacent.lookup(session,state,k,metadata) is None,"registered key reported absent")
        session.finish()
    if not derived:
        bind(None)
    answers,_ = ranked.read(stamp.size,refs,qs,pins,body,bind_roots=bind if derived else None)
    return tuple(answers[k,n,lo,hi,last] for _,n,_,k,lo,hi,last,_ in requests)


def seed_queries(trust,native_id,pin,held,requests,packet):
    prefix,state = open_held(trust,native_id,pin,held)
    endpoint, signed_n, signed_root, _, _ = prefix
    require(requests and all(q[0]<=endpoint.index for q in requests)
            and type(packet) is list and len(packet)==3 and packet[0]==b"CAearly1","invalid early query")
    source = trust.rules(),endpoint,signed_n,signed_root
    views, _ = issued.verify_with_clocks(source,sorted({endpoint.index}|{q[0] for q in requests}),packet[1])
    stamp = clock(trust,endpoint.index,endpoint.state.size,endpoint.state.raw,endpoint.vm)
    return answer(state,stamp,views,requests,packet[2]),dict(root=contextual(stamp,state).hex(),signed_size=signed_n)


def resume(trust,native_id,host,notes,pin,held,requests,packet):
    prefix,state = open_held(trust,native_id,pin,held)
    old = prefix[0]
    require(requests and type(packet) is list and len(packet)==8 and packet[0]==b"CAgrow01",
            "wrong licensed adjacent update")
    _,receipt,signed,paths,catalogue,peaks,steps,query_proof = packet
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"original.receipt"
        path.write_bytes(receipt)
        source=binary.verify_source(trust,native_id,[path],host,signed,notes)
    target=max(q[0] for q in requests)
    require(old.index < target <=source[1].index and len(steps)==target-old.index,"incomplete original interval")
    extra=[(i,) for i in range(old.index+1,target+1)]
    views,clocks,work=origin.origin_extension(source,prefix,paths,[*requests,*extra],catalogue)
    stamp=clock(trust,old.index,old.state.size,old.state.raw,old.vm)
    sizes=[]
    for encoded,updates,patch in steps:
        reader=Reader(encoded)
        require(reader.take(8)==carry.TAG,"invalid original release")
        m=carry._payload(reader,trust.policy,stamp.size,reader.number(4),reader.number(4));reader.done()
        edits,size,next_peaks,chain=source_step(stamp,m,updates,peaks)
        peaks=[h for _,h in next_peaks]
        stamp=clock(trust,stamp.epoch+1,size,raw.fold(peaks),chain)
        require((size,stamp.raw,chain)==(views[stamp.epoch].size,views[stamp.epoch].raw,clocks[stamp.epoch]),
                "normalized raw/semantic successor differs from independently issued native view")
        split,desc,preds,nodes=patch
        require(type(split) is int and split==1,"wrong certified refinement profile")
        checked=adjacent.SmallSession(proof=nodes)
        state,_,_=adjacent.update(checked,state,edits,split,desc,preds);checked.finish()
        sizes.append(dict(epoch=stamp.epoch,changes=len(edits),opened=len(nodes),keys=state.count,
                          receiver_created=checked.creations,receiver_structural_sha_blocks=checked.blocks,
                          receiver_row_sha=checked.row_hashes,receiver_row_sha_blocks=2*checked.row_hashes,
                          native=state.root().hex(),covered=contextual(stamp,state).hex()))
    return answer(state,stamp,views,requests,query_proof),dict(work,steps=sizes,covered=stamp.size,
                                                              root=contextual(stamp,state).hex())
