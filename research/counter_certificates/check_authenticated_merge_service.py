"""Check local merge certificates against genuine prior map scopes and original records."""

import argparse
from base64 import b64encode
from bisect import bisect_left
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from authenticated_merge_ranks import Merge, Sequence, split_token, token, verify_refutation, verify_window
from bench_vindex_dated_storage import Original
from check_causal_native_archive import authority
from check_shared_window_genesis import config
from check_signed_mpt_projection import check_official
from check_version_page_service import load
from ct_cold_disclosure import TreeHash, visit
from external_prefix_caps import decode, encode
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
from universal_posting_append import make, open_old
from vindex_cold_windows import authenticate_raw
from vindex_cold_public import decode_increasing, encode_increasing
from vindex_external_audit import verify_lookup
from vindex_history import JOIN, LEFT, OPEN, RIGHT, Opening, verify_positions


OUT = Path('tmp/authenticated-merge-ranks-2026-11-25')


def be(n):
    return n.to_bytes(8,'big')


def bill(part):
    import zstandard
    wire = encode(part)
    return dict(cbor=len(wire), zstd3=len(zstandard.ZstdCompressor(level=3).compress(wire)))


def negatives(fn):
    try:
        fn()
    except (ValueError,IndexError):
        return 1
    raise ValueError('invalid historical claim accepted')


def complete_options(arrays, end):
    """Exact decodable full-posting controls, including heavily occupied ranges."""
    options=[]
    for ps in arrays:
        body=encode_increasing(ps)
        require(decode_increasing(body)==ps,'bad delta posting control')
        rows=[[0,ps],[1,body],[2,b''.join(map(be,ps))]]
        if 2*len(ps)>end:
            missing=sorted(set(range(end)).difference(ps))
            tape=encode_increasing(missing)
            require(sorted(set(range(end)).difference(decode_increasing(tape)))==ps,'bad complement control')
            rows.append([3,tape])
        options.append(rows)
    return tuple(product(*options))


def suite(arrays):
    sources = [Sequence([be(v) for v in ps]) for ps in arrays]
    m = Merge(sources)
    actual = m.materialize()
    pins = [s.pin for s in sources]
    full = [split_token(b) for b in actual.rows]
    n = len(full)
    sample = [0,n//4,n//2,3*n//4,n-1]
    selected = []
    for at in sample:
        for stop in (at+1,min(n,at+8)):
            packet = m.rank_window(at,stop,parent=actual)
            decoded = verify_window(pins,('rank',at,stop),decode(encode(packet)),parent=actual.pin)
            require(decoded==full[at:stop], 'ranked window differs from complete source merge')
            without = m.rank_window(at,stop)
            require(verify_window(pins,('rank',at,stop),without)==decoded, 'untrusted parent affected output')
            selected.append(dict(rank=[at,stop],confirmed=bill(packet),virtual=bill(without),
                                 native_hidden=sum(len(x[2][1]) for x in packet[0])+len(packet[1])))
    bad, rejected = [], 0
    for at in sample:
        source, ordinal, row = full[at]
        # Keep a well-formed row and its true owner/index. Only its true
        # content differs; the parent itself may even stay in increasing order.
        candidate = token(source,ordinal,be(int.from_bytes(row,'big') ^ 1))
        changed = list(actual.rows)
        changed[at] = candidate
        proposed = Sequence(changed)
        proof = m.refute(proposed,at)
        require(verify_refutation(pins,proposed.pin,at,decode(encode(proof))), 'invalid rank refutation')
        rejected += negatives(lambda:verify_refutation(pins,actual.pin,at,proof))
        rejected += negatives(lambda:verify_refutation(pins,proposed.pin,at,[proof[0],proof[1],[]]))
        corrupt = m.rank_window(at,at+1,parent=proposed)
        rejected += negatives(lambda:verify_window(pins,('rank',at,at+1),corrupt,parent=proposed.pin))
        declared=[split_token(v) for v in changed]
        still_sorted=all((a[2],a[0],a[1])<(b[2],b[0],b[1]) for a,b in zip(declared,declared[1:]))
        bad.append(dict(rank=at, original=int.from_bytes(row,'big'), side=proof[1], bad_parent_sorted=still_sorted,
                        opened_children=len(proof[2]), certificate=bill(proof),
                        alternate_root=proposed.pin[1].hex()))
    # A wrong row at another rank does not invalidate a correctly answered
    # native interval. The result still comes directly from the true children.
    outside = m.rank_window(0,1,parent=proposed)
    require(verify_window(pins,('rank',0,1),outside,parent=proposed.pin)==full[:1],
            'unrelated damage changed the true queried prefix')
    return m,actual,dict(occurrences=n, source_counts=[len(ps) for ps in arrays], positives=selected,
                         single_wrong_rows=bad, rejected=rejected, complete_controls=bill(arrays))


def raw_part(cut, raws, positions):
    words = []
    data = [raws[p] for p in positions]
    ranges = [(p,p+1) for p in positions]
    if ranges:
        visit(cut.n,ranges,lambda i,k:words.append(cut.subroot(i,k)),lambda i:None,lambda a,b:None)
        by_pos = dict(zip(positions,data,strict=True))
        it = iter(words)
        want = visit(cut.n,ranges,lambda i,k:next(it),lambda i:TreeHash.leaf(by_pos[i]),TreeHash.join)
        require(want==cut.root and next(it,None) is None,'original raw returned at the wrong signed root')
    return [data,words]


def raw_check(n, root, positions, raw_wire):
    rows, words = raw_wire
    require(len(positions)==len(rows) and positions==sorted(set(positions)) and
            all(0<=i<n for i in positions), 'wrong raw return coordinates')
    if not positions:
        require(not words,'unsolicited raw proof')
        return
    by_pos, it = dict(zip(positions,rows,strict=True)), iter(words)
    restored = visit(n,[(p,p+1) for p in positions],lambda i,k:next(it),
                     lambda i:TreeHash.leaf(by_pos[i]),TreeHash.join)
    require(restored==root and next(it,None) is None,'incorrect original returned record')


def receiver(blob, expected_names, expected_request, origin, note, operator, offline):
    """Reads only the actual cold packet and installed public verification material."""
    attachment, new_pin, request, evidence, raw_wire = decode(blob)
    require(request == expected_request, 'unrequested merged view')
    end,rawroot,final_size,final_root,signed,history,maproot,windows,credential = attachment
    external = authenticate_raw(origin,final_size,final_root,signed,note)
    verify_consistency(end,final_size,rawroot,final_root,tuple(history))
    scope = dict(Size=end,Raw=rawroot.hex(),Map=maproot.hex())
    frames = {k.decode():dict(Keys=b64encode(v).decode(),Pages=[b64encode(p).decode() for p in pages])
              for k,v,pages in windows}
    require(frames and len(frames)==len(windows),'missing original signed index appointment')
    with TemporaryDirectory() as temp:
        path=Path(temp)/'pins'
        path.write_text(json.dumps([scope]))
        verified=run([offline,operator,path,*([] if origin=='go' else [origin])],check=True,capture_output=True,
                     input=json.dumps([dict(**scope,Windows=frames)]).encode())
        stock=json.loads(verified.stdout)
    require([c[0] for c in credential]==expected_names,'wrong original key set or order')
    pins=[]
    for name,v,p,count in credential:
        verify_lookup(maproot,name,v,p)
        size = open_old(v,0,end,count).known_count
        require(size is not None,'unspecified native count')
        pins.append((size,v))
    kind,lo,hi=request
    require(kind in ('key','rank','latest'),'unregistered query type')
    wanted=('rank',lo,hi) if kind=='rank' else (kind,be(lo),be(hi))
    got=verify_window(pins,wanted,evidence,parent=new_pin)
    positions=sorted({int.from_bytes(v,'big') for _,_,v in got})
    raw_check(end,rawroot,positions,raw_wire)
    return got,dict(external_size=external,stock=stock)


def ordinary_window(source,positions,end,lo,hi,latest=False):
    """Direct prior value-root window without a registered ordinal count."""
    a,b=bisect_left(positions,lo),bisect_left(positions,hi)
    expected=positions[a:b][-1:] if latest else positions[a:b]
    if latest:
        a = b
    first,stop=max(0,a-1),min(len(positions),b+1)
    hidden, ops=[],bytearray()
    def outside(i,n):
        hidden.append(source.cut.subroot(i,n))
        ops.append(LEFT if i+n<=first else RIGHT)
    visit(source.cut.n,[(first,stop)],outside,lambda i:ops.append(OPEN),lambda a,b:ops.append(JOIN))
    before=positions[a-1] if a else None
    after=positions[b] if b<len(positions) else None
    proof=Opening(before,tuple(positions[a:b]),after,tuple(hidden),bytes(ops))
    require(tuple(verify_positions(source.pin[1],0,end,lo,hi,latest,proof))==tuple(expected),
            'strong original posting-window control rejected')
    return [before,positions[a:b],after,hidden,bytes(ops)]


def native(case):
    loc,dates,raws,raw,posts,signed_size,pins = load(case)
    sig,held,operator,offline = authority(case,dates)
    origin = 'go' if case=='go49152' else case
    note = config('go' if origin=='go' else 'sabre')[-1].resolve()
    final = raw.at(dates[-1])
    require(authenticate_raw(origin,final.n,final.root,sig,note)==signed_size, 'unrelated upstream signed raw series')
    # At a genuine map issue, old signed scope plus a native MPT point binds
    # chosen posting roots. A bare posting digest does not expose its length.
    points = Original(loc,True)
    issued = sorted(dict(held))
    ends = sorted({issued[len(issued)//2],issued[-1]})
    out = []
    try:
        for end in ends:
            e = dates.index(end)+1
            cut, root = raw.at(end), pins[e]
            proof_to_final = consistency_path(final,end)
            verify_consistency(end,final.n,cut.root,final.root,proof_to_final)
            class Existing:
                def lookup(self,name,wire=True):
                    v,p,_ = points.lookup(e,name)
                    return (v,p) if wire else v
            signed_windows = [[name.encode(),body,pages] for name,(body,pages) in dict(held)[end].items()]
            with TemporaryDirectory() as d:
                approved = check_official(origin,Path(d),operator,offline,end,cut.root,root,Existing(),signed_windows)
            names = sorted(sorted(posts,key=lambda k:(-bisect_left(posts[k],end),k))[:3])
            arrays = [posts[name][:bisect_left(posts[name],end)] for name in names]
            model, parent, report = suite(arrays)
            entire=complete_options(arrays,end)
            credentials = []
            for name,ps,source in zip(names,arrays,model.children,strict=True):
                v,p,_ = points.lookup(e,name)
                verify_lookup(root,name,v,p)
                require(v==source.pin[1], 'supplied posting rows disagree with authentic named value root')
                count = make(source.cut,ps,1,counted=True)
                require(open_old(v,0,end,count).known_count==len(ps), 'native posting count is unlicensed')
                credentials.append([name,v,p,count])
            floor = end//2
            windows = []
            for kind,lo,hi in (('key',floor,min(end,floor+257)),('key',end-1,end),('latest',0,end),
                               ('rank',model.length//2,model.length//2+1)):
                ranged = kind!='rank'
                request = [kind,lo,hi]
                wanted = (kind,be(lo),be(hi)) if ranged else ('rank',lo,hi)
                generate = {'rank':model.rank_window,'latest':model.latest,'key':model.key_window}[kind]
                p = generate(*wanted[1:],parent=parent)
                got = verify_window([s.pin for s in model.children],wanted,p,parent=parent.pin)
                expected = sorted((v,j,i) for j,ps in enumerate(arrays) for i,v in enumerate(ps)
                                  if not ranged or lo<=v<hi)
                if not ranged:
                    expected=expected[lo:hi]
                elif kind=='latest':
                    expected=expected[-1:]
                require([(int.from_bytes(v,'big'),j,i) for j,i,v in got]==expected,
                        'cold merged historical raw window differs from original map')
                originals = sorted({v for v,_,_ in expected})
                raw_wire = raw_part(cut,raws,originals)
                # Package measurement exposes the full selected existing signed attachment,
                # cardinality guards, the new parent's local root, query, and all raw records.
                source_attach = [end,cut.root,dates[-1],final.root,sig,list(proof_to_final),root,signed_windows,credentials]
                packet = [source_attach,list(parent.pin),request,p,raw_wire]
                actual,public = receiver(encode(packet),names,request,origin,note,operator,offline)
                require(actual==got,'wire-only receiver disagrees with full source semantics')
                no_counts = [*source_attach[:-1],[c[:3] for c in credentials]]
                base = bill([no_counts,request,arrays,raw_wire])
                alternatives=[(bill([no_counts,request,list(v),raw_wire]),[a[0] for a in v]) for v in entire]
                packed, packing=min(alternatives,key=lambda item:item[0]['zstd3'])
                virtual = bill([source_attach,None,request,generate(*wanted[1:]),raw_wire])
                stock_wire = None
                if ranged:
                    direct=[ordinary_window(s,ps,end,lo,hi,kind=='latest') for s,ps in zip(model.children,arrays,strict=True)]
                    stock_wire=bill([no_counts,request,direct,raw_wire])
                windows.append(dict(request=request,rows=len(got),unique_originals=len(originals),
                                    native_projection=bill(p),raw_originals=bill(raw_wire),cold_with_materialized=bill(packet),
                                    cold_virtual=virtual,wire_only_authority=public,full_postings_no_count_guard=base,
                                    complete_packed_no_count_guard=packed,complete_packed_types=packing,
                                    direct_native_windows_no_count_guard=stock_wire))
            report.update(raw_cut=end,original_signed_size=signed_size,stock_acceptance=approved,
                          source_names=[s.decode() for s in names],input_roots=[s.pin[1].hex() for s in model.children],
                          index_root=root.hex(),parent_root=parent.pin[1].hex(),source_certificates=bill(credentials),
                          full_signed_raw_replay_with_names=bill([end,cut.root,dates[-1],final.root,sig,list(proof_to_final),names,raws[:end]]),
                          source_windows=windows)
            out.append(report)
    finally:
        points.close()
    return out


def legacy():
    from check_gopherwatch_frontier import freezes
    earlier,names,_,_,rows,_,_,_,_,_ = freezes()
    out = []
    for ix,values in enumerate(rows):
        live = [s for s in names if values[s]['index_value']]
        arrays = [values[s]['index_value'] for s in live]
        require(all(all(a<b for a,b in zip(ps,ps[1:])) for ps in arrays),'unsorted deployed postings')
        _,parent,report = suite(arrays)
        # The genuine protocol approved by freezes() authenticates the hash of
        # the complete BE64 list. Any per-position RFC root is a local conversion.
        public_lists = [b''.join(be(p) for p in ps) for ps in arrays]
        gaps=[encode_increasing(ps) for ps in arrays]
        require([decode_increasing(t) for t in gaps]==arrays,'unrelated compact legacy preimages')
        report.update(index_views=earlier['views'][ix],source_names=live,
                      existing_flat_sha256=[sha256(v).hexdigest() for v in public_lists],
                      mandatory_native_list_preimages=bill(public_lists),
                      lossless_native_list_gaps=bill(gaps),
                      complete_signed_source_capture=bill([values[s] for s in live]),
                      local_converted_parent=parent.pin[1].hex())
        out.append(report)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases',nargs='+',choices=('go','go49152','sabre','argon','legacy'))
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    for case in args.cases:
        report = legacy() if case=='legacy' else native(case)
        (OUT/f'{case}.json').write_text(json.dumps(report,indent=2)+'\n')
        print(case,[(s['occurrences'],sum(x['opened_children'] for x in s['single_wrong_rows'])) for s in report],flush=True)


if __name__=='__main__':
    main()
