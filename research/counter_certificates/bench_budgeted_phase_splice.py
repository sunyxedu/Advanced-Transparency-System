"""Measure complete phase-bank and query DAGs on original registered/signed histories."""

from bisect import bisect_left
from collections import Counter
from contextlib import ExitStack, closing
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import process_time

from budgeted_phase_splice import advance
from catalog_splice_storage import Archive, IssuedWriter, Writer
from check_catalog_splice_source import OUT as PRIOR, collect
from check_greedy_plus_one_catalogues import OUT as LOCAL
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import query_packet, verify_query
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from vindex_external_audit import SourceValues


AREA = Path("tmp/budgeted-phase-splice-2026-11-25")


class BankIndex:
    def __init__(self):
        self.indices = {}
        self.tables = []
        self.views = []

    def issue(self,t,cells,writer):
        ids = []
        for cell in cells:
            key = tuple((rank,writer.intern(node)) for rank,node in cell.pieces)
            if key not in self.indices:
                self.indices[key] = len(self.tables)
                self.tables.append(key)
            ids.append(self.indices[key])
        self.views.append((t,ids))

    def wire(self):
        return encode([b"phase-locator-1",self.tables,self.views])


def check_index(archive, packet, catalogue, phase_views, count_digests):
    tag,tables,dates = packet
    require(tag==b"phase-locator-1" and len(dates)==len(catalogue),"invalid phase locator")
    reader = archive.query()
    material = []
    for locators in tables:
        words = []
        width = 0
        for rank,handle in locators:
            node = reader.at(handle).head
            require(node.lo[0]==node.hi[0] and rank >= 0,"invalid pure node")
            words.append([node.lo[0],rank,node.n,node.digest])
            width += node.n
        material.append([width,sha256(b"ATS-phase-entries-1"+encode(words)).digest()])
    for (t,ids),view,(date,expected),count in zip(dates,catalogue,phase_views,count_digests,strict=True):
        require(date==t==view[0],"different registered boundary")
        actual = encode([b"phase-check-1",t,view[2],[material[i] for i in ids],count])
        require(sha256(actual).digest()==expected,"different registered phase state")


def inspect_windows(case, table, paths, identity, posts):
    baseline = json.loads((LOCAL/case/"report.json").read_bytes())
    earlier = decode((LOCAL/case/"authorized.cbor").read_bytes())
    totals = Counter()
    with ExitStack() as stack:
        raw = SourceValues(PRIOR/case,existing=True)
        stack.callback(raw.close)
        arms = []
        for label,folder,path,ident,tabs in [
                ("new",PRIOR/case,paths["query_issued"],identity,table),
                ("local_opt",PRIOR/case,LOCAL/case/"issued.rows",bytes.fromhex(baseline["catalogue_identity"]),earlier)]:
            archive = Archive(folder/"common",path,ident,raw_digest=lambda p:raw.subroot(p,1))
            stack.callback(archive.close)
            arms.append((label,archive,tabs))
        frequencies = sorted(posts,key=lambda k:(-len(posts[k]),k))
        for e in sorted({i*(len(table)-1)//5 for i in range(6)}):
            t,root,n,_ = table[e]
            for k in [frequencies[0],frequencies[len(frequencies)//2],frequencies[-1],b"!!phase-missing!!"]:
                for lo,last in [(max(0,t-48),False),(0,True)]:
                    ps = posts.get(k,[])
                    selected = ps[bisect_left(ps,lo):bisect_left(ps,t)]
                    if last: selected = selected[-1:]
                    hashes = [TreeHash.leaf(raw.rows(p)) for p in selected]
                    for label,archive,tabs in arms:
                        require(tabs[e][:3] == [t,root,n],"not the same raw-backed publication")
                        heads = archive.query().peaks(n)
                        wire = query_packet(heads,k,lo,t,latest=last)
                        got = verify_query(tabs[e][3],k,lo,t,wire,latest=last)
                        require(got == list(zip(selected,hashes,strict=True)),
                                "incomplete original window at held head")
                        totals[label+"_proof_bytes"] += len(wire)
                    totals["queries"] += 1
                    totals["returned_rows"] += len(selected)
    return totals


def run(case):
    rows,raw,dates,labels,second,policy,source = collect(case)
    output = AREA/case
    output.mkdir(exist_ok=True,parents=True)
    posts = {}
    leaves = []
    calendar = []
    dates_set = set(dates)
    sort_cost = Counter()
    def compare(a,b):
        sort_cost["name_sort_comparisons"] += 1
        return (a>b)-(a<b)
    from functools import cmp_to_key
    compare_key = cmp_to_key(compare)
    for i,(row,supplied,other) in enumerate(zip(rows,labels,second,strict=True)):
        names = sorted(dict.fromkeys(other),key=compare_key)
        sort_cost["raw_records"] += 1
        sort_cost["raw_bytes"] += len(row)
        sort_cost["mapper_emissions"] += len(other)
        sort_cost["distinct_key_record_pairs"] += len(names)
        require(names == sorted(set(supplied)),"raw mapper output differs")
        h = TreeHash.leaf(row)
        for k in names:
            posts.setdefault(k,[]).append(i)
            leaves.append(leaf(k,i,h))
        if i+1 in dates_set: calendar.append((i+1,len(leaves)))
    writers = {"pure":Writer(leaves),"query_all":Writer(leaves),"union_all":Writer(leaves),
               "query_issued":IssuedWriter(leaves),"union_issued":IssuedWriter(leaves)}
    indices = {k:BankIndex() for k in ("pure","union_all","union_issued")}
    paths = {k:output/(k+".rows") for k in writers}
    counts,stats,geometry = Counter(),Counter(),Counter()
    def save(v):
        for role in indices: writers[role].intern(v)
    def finished(cell):
        for role in ("query_all","union_all"): writers[role].catalogue(None,None,cell.root,None)
    table = []
    phase_rows = []
    heads = []
    leaf_index = 0
    pure_list_digests = set()
    count_digests = []
    t0 = process_time()
    for t,n in calendar:
        fresh = leaves[leaf_index:n]
        heads,_ = advance(heads,counts,fresh,stats,save=save,finished=finished)
        for role in ("query_issued","union_issued"):
            writers[role].issue(n,[v.root for v in heads])
        for role,index in indices.items(): index.issue(t,heads,writers[role])
        sets = []
        for v in heads:
            opening = encode([[node.head.lo[0],rank,node.head.n,node.head.digest] for rank,node in v.pieces])
            tag = sha256(b"ATS-phase-entries-1"+opening).digest()
            if tag not in pure_list_digests:
                pure_list_digests.add(tag)
                geometry["distinct_literal_phase_list_bytes"] += len(opening)
            geometry["all_literal_phase_list_bytes"] += len(opening)
            geometry["all_phase_refs"] += len(v.pieces)
            sets.append([v.root.head.n,tag])
        key_counts = encode(sorted(counts.items()))
        geometry["all_reference_count_opening_bytes"] += len(key_counts)
        count_digest = sha256(key_counts).digest()
        count_digests.append(count_digest)
        delta = Counter(v.head.lo[0] for v in fresh)
        geometry["all_changed_count_delta_bytes"] += len(encode(sorted(delta.items())))
        row = encode([b"phase-check-1",t,n,sets,count_digest])
        phase_rows.append([t,sha256(row).digest()])
        geometry["all_peak_digest_and_count_packets"] += len(row)
        table.append([t,raw.at(t).root,n,[v.root.head.digest for v in heads]])
        leaf_index = n
    elapsed = process_time()-t0
    require(counts == {k:len(ps) for k,ps in posts.items()} and leaf_index==len(leaves),
            "incorrect native posting ranks")
    require(stats["query_joins"] <= stats["canonical_query_join_budget"] and
            stats["coarsest_node_reads"] <= 2*stats["bank_entries_read"]-2*stats["merge_count"],
            "not bounded by phase input")
    ident = sha256(encode([b"budget-phase-splice-1",policy,table])).digest()
    registry = encode([b"budget-phase-public-1",policy,table,phase_rows])
    (output/"roots").write_bytes(registry)
    storage = {}
    for role,writer in writers.items():
        writer.write(paths[role],ident)
        index = indices[role].wire() if role in indices else b""
        if index: (output/(role+".index")).write_bytes(index)
        storage[role] = dict(nonleaf_nodes=len(writer.a),physical_row_bytes=paths[role].stat().st_size,
                             issued_phase_locator_bytes=len(index))
    control = json.loads((LOCAL/case/"report.json").read_bytes())
    require(sha256(encode([t[:3] for t in table])).hexdigest()==control["original_time_roots"],
            "different original causal baseline")
    require((control["occurrences"],control["epochs"]) == (len(leaves),len(table)), "different source")
    t0 = process_time()
    replay_heads,replay_counts=[],Counter()
    replay_from = 0
    replay_key_counts = 0
    for idx,(t,n) in enumerate(calendar):
        replay_heads,_=advance(replay_heads,replay_counts,leaves[replay_from:n])
        require([v.root.head.digest for v in replay_heads] == table[idx][3],"wrong genesis replay")
        sets = []
        for v in replay_heads:
            content = encode([[node.head.lo[0],rank,node.head.n,node.head.digest] for rank,node in v.pieces])
            sets.append([v.root.head.n,sha256(b"ATS-phase-entries-1"+content).digest()])
        exposed = encode([b"phase-check-1",t,n,sets,sha256(encode(sorted(replay_counts.items()))).digest()])
        require(sha256(exposed).digest() == phase_rows[idx][1], "unverified phase bank")
        replay_key_counts += len(replay_counts)
        replay_from = n
    replay_cpu = process_time()-t0
    with closing(SourceValues(PRIOR/case,existing=True)) as raw_store:
        for role in indices:
            index_file = output/(role+".index")
            with closing(Archive(PRIOR/case/"common",paths[role],ident,raw_digest=lambda p:raw_store.subroot(p,1))) as archive:
                packet = decode(index_file.read_bytes())
                check_index(archive,packet,table,phase_rows,count_digests)
                packet[1][0][0][0] += 1
                try:
                    check_index(archive,packet,table,phase_rows,count_digests)
                except ValueError:
                    pass
                else:
                    raise ValueError("accepted substituted phase rank")
    windows=inspect_windows(case,table,paths,ident,posts)
    report = dict(case=case,raw=len(rows),occurrences=len(leaves),distinct_keys=len(posts),epochs=len(table),
                  original_source=source,calendar_raw_pins=control["original_time_roots"],registry_bytes=len(registry),
                  layout_fingerprint=ident.hex(),physical=storage,phase_attachment=geometry,phase_count_rows=replay_key_counts,
                  query_windows=windows,construction=stats,source_sort=sort_cost,real_compile_including_io_and_attribution_cpu_s=elapsed,
                  replay_from_genesis_including_phase_checks_cpu_s=replay_cpu,
                  local_opt={k:control[k] for k in ("full_nodes","full_bytes","issued_nodes","issued_bytes","counts")},
                  common_layout_bytes=(PRIOR/case/"common").stat().st_size)
    (output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(case,stats,storage,flush=True)


if __name__=="__main__":
    for selected in sys.argv[1:]: run(selected)
