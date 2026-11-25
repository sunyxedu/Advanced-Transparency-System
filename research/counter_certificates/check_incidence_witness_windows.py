"""Price the five original cold requests when clients explicitly trust three independent replaying witnesses."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from adaptive_incidence import serve
from adaptive_incidence_storage import MAGIC,MixedReader
from bench_incidence_directory import OUT as DIR
from carry_splice_reader import unpack
from check_carry_splice_source import assets
from check_incidence_witnesses import OUT
from check_matched_vindex_pages import save_report
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust,signed_link
from external_prefix_caps import encode,decode
from incidence_witnesses import attest,entry,initial,read,statement,verify_head
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path
from vindex_external_audit import SourceValues


def race():
    from rank_page_batches import MLDSA44
    scheme = MLDSA44()
    issuer,peer = scheme.new_key(),scheme.new_key()
    ctx = sha256(b'independent witness transaction race').digest()
    public,private = issuer
    roots = [sha256(bytes([i])).digest() for i in range(2)]
    messages = [statement(ctx,initial(ctx),1,2,h,h) for h in roots]
    signatures = [scheme.sign(private,m) for m in messages]
    with TemporaryDirectory() as tmp:
        db = Path(tmp)/'witness'
        def try_vote(i):
            try:
                return attest(scheme,public,peer[1],db,ctx,messages[i],messages[i],signatures[i])
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            votes = list(pool.map(try_vote,range(2)))
        require(sum(v is not None for v in votes)==1,'two competing durable votes escaped')
        i = 0 if votes[0] is not None else 1
        require(try_vote(i)==votes[i] and try_vote(1-i) is None and scheme.verify(peer[0],b'IncVote1'+messages[i],votes[i]),
                'reopened witness did not preserve its conflict decision')


def report(suite):
    name,folder,cfg,_,dates,*_ = assets('sabre')
    where = OUT/name/(suite+'-adaptive-1')
    trust,heads = [decode((where/f).read_bytes()) for f in ('trust','heads')]
    pins = decode((DIR/name/'adaptive-1.pins').read_bytes())
    contexts = [verify_head(trust,c) for c in heads]
    hist = Directory(TreeHash,True)
    for i,((ctx,e,t,root,clock),pin) in enumerate(zip(contexts,pins,strict=True),1):
        require(i==e and t==dates[e-1],'wrong replay publication')
        hist.append_leaf(TreeHash.leaf(entry(ctx,e,t,root,pin)))
        require(hist.root()==clock,'different durable signed history')
    z = json.loads((DIR/name/'adaptive-1-cache.json').read_bytes())['8-heads']
    db = MixedReader(name,DIR/name/'adaptive-1-8-heads.rows',bytes.fromhex(z['identity']),MAGIC)
    store = SourceValues(folder,existing=True)
    prior = Path('tmp/carry-cut-splice-2026-11-25/sabre464/crossover')
    results = {}
    try:
        for qfile in sorted(prior.glob('*/query')):
            label = qfile.parent.name
            q = decode(qfile.read_bytes())
            e,t,raw,k,lo,hi,last = q
            link = unpack((Path('tmp/rolling-carry-catalog-2026-11-25')/name/f'{e}.delta').read_bytes())[-1]
            old_trust = Trust(*cfg[0])
            origin_size,_ = signed_link(old_trust.origin,link,SimpleNamespace(size=t,raw=raw),cfg[2])
            snap = db.snapshot(e)
            alternatives,positions = serve(db.request(k),snap,t,k,lo,hi,latest=last)
            bodies = [store.rows(p) for p in positions]
            expected = list(zip(positions,bodies,strict=True))
            gold = json.loads((qfile.parent/'verified.json').read_bytes())['answer_sha256']
            require(sha256(encode([origin_size,expected])).hexdigest()==gold,'different original answer')
            sides = raw_sides(SimpleNamespace(n=t,root=raw,subroot=store.subroot),positions,dict(expected)) if positions else b''
            cohorts = {}
            for cutoff in sorted({e,len(heads)}):
                path = list(inclusion_path(hist.at(cutoff),e-1))
                for strict in (False,True):
                    candidates = []
                    for tag,proof in alternatives:
                        packet = [heads[cutoff-1],snap.pin.fields(),path,proof,bodies,sides if strict else b'']
                        # Attach the independently verified real operator link, plus the new local semantic quorum.
                        wire,codec = best_transport([link,packet])
                        candidates.append((len(wire),tag,codec,wire))
                    length,tag,codec,wire = min(candidates)
                    signed,packet = transport(wire)
                    real,_ = signed_link(old_trust.origin,signed,SimpleNamespace(size=t,raw=raw),cfg[2])
                    require(real==origin_size and read(trust,[*q,strict],packet)==expected,'cold quorum package failed real verification')
                    cohorts[f'{cutoff}-'+('rfc' if strict else 'mapped')] = dict(bytes=length,codec=codec,form=tag,stamp_threshold=3)
            results[label] = dict(answers=gold,variants=cohorts)
    finally:
        db.close()
        store.close()
    save_report(where/'crossover.json',results)
    return {k:min(r['bytes'] for label,r in v['variants'].items() if label.endswith('mapped')) for k,v in results.items()}


if __name__ == '__main__':
    race()
    for suite in ('Ed25519','ML-DSA-44'):
        print(suite,report(suite),flush=True)
