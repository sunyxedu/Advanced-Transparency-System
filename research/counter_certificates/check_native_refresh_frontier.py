"""Price full-refresh native sides, and audit synchronized microhistories at an existing signed index."""

from base64 import b64decode
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from check_ct_certified_service import policy
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_signed_aided_archive import stock
from check_signed_native_hard import BASE, ORIGIN, scope_fields, service_packet, read_packet
from external_prefix_caps import decode
from ct_cold_disclosure import TreeHash
from native_archive_orbit import boundaries
from native_parent_words import xor
from native_refresh_frontier import refresh, batched, batched_requests
from native_signed_archive import Issued, layout, temporal
from packed_digit_runs import require
from public_repair_service import unwire
from rank_page_cover import Directory


OUT = Path('tmp/native-refresh-frontier-2026-11-24')


def full_snapshots():
    checks = roots = 0
    for h in range(1,9):
        n = 1 << h
        for e in range(3):
            leaves = [sha256(f'{h}-{e}-{i}'.encode()).digest() for i in range(n)]
            tree = [leaves]
            for _ in range(h):
                prev = tree[-1]
                tree.append([TreeHash.join(a,b) for a,b in zip(prev[::2],prev[1::2],strict=True)])
            budgets = {0,1,h,2*h,n//8,n//2,n-h-2,n-h-1}
            for t in sorted(t for t in budgets if t >= 0):
                r = refresh(h,3,t)
                s = r.block_height
                saved = {(j,i//2):xor(layer[i],layer[i+1]) for j,layer in enumerate(tree)
                         if s <= j < h for i in range(0,len(layer),2)}
                require(3*len(saved) == r.stored_words and r.lower_words <= r.stored_words, 'bad refresh word count')
                for target in range(n):
                    work = 0
                    def rebuild(j,i):
                        nonlocal work
                        if j == 0:
                            return leaves[i]
                        work += 1
                        return TreeHash.join(rebuild(j-1,2*i),rebuild(j-1,2*i+1))
                    at = target
                    value = leaves[at]
                    for j in range(h):
                        side = rebuild(j,at^1) if j < s else xor(value,saved[j,at//2])
                        require(side == tree[j][at^1], 'wrong cold native sibling')
                        value = TreeHash.join(side,value) if at&1 else TreeHash.join(value,side)
                        at //= 2
                    require(value == tree[-1][0] and work == r.point_joins <= t, 'invalid full-refresh native point')
                    checks += 1
            roots += 1
    return dict(issued_roots=roots,cold_paths=checks)


def signed(height,bits_in_batch):
    batch, n = 1 << bits_in_batch, 1 << height
    base = BASE/str(n)
    folder = base/f'batch{batch}'
    keys, split_bits = layout(height)
    ids = {k:i for i,k in enumerate(keys)}
    rows = decode((base/'rows.cbor').read_bytes())
    note = (base/'input.note').read_bytes()
    head = json.loads(subprocess.check_output([base/'build/raw-issuer','verify',base/'input.key'],input=note))
    require(head['Origin'] == ORIGIN and len(rows) == head['Size'] == 5*n, 'different signed original input')
    terminal = note,len(rows),b64decode(head['Hash'],validate=True)
    raw = Directory(TreeHash,True)
    for row in rows:
        raw.append_leaf(TreeHash.leaf(row))
    require(raw.root() == terminal[2], 'unrelated native raw tape')
    _,trust,_,wasm,driver,_ = config('go')
    mapped = []
    with policy(driver,wasm,trust.policy) as executor:
        for start in range(0,len(rows),64):
            tagged = executor(rows[start:start+64])
            require(all(len(tags) == 1 for tags in tagged), 'different approved mapping')
            mapped.extend(ids[tags[0]] for tags in tagged)
    seen, frames, anchors = {},[],[]
    old,start = Issued(height),0
    for frame in unwire((folder/'stock.wire').read_bytes()):
        end = frame['Size']
        m,r = old.append(rows[start:end],mapped[start:end])
        key0 = keys[0].decode()
        binding = b64decode(frame['Windows'][key0]['Keys'],validate=True).split(b'\n\n',1)[1]
        require(scope_fields(binding) == (end,r,m) and raw.at(end).root == r and
                (frame['Raw'],frame['Map']) == (r.hex(),m.hex()), 'different historical release')
        seen[end] = (r,m,binding)
        frames.append(dict(Size=end,Raw=r.hex(),Map=m.hex()))
        anchors.append(dict(**frames[-1],Windows={key0:frame['Windows'][key0]}))
        start = end
    offline,key = (base/'build/offline').resolve(),(folder/'output.key').resolve()
    issued = stock(frames,anchors,offline,key)
    answers = {}
    reports = []
    inner_height = height-bits_in_batch
    for t in (0,inner_height,inner_height+1,2*inner_height):
        stats = batched(height,bits_in_batch,2*n//batch,t)
        hidden, path, q = set(),set(),0
        for clock,slot,groups in batched_requests(height,bits_in_batch,2*n//batch,stats['depth']):
            end = n+batch*(clock+1)
            r,m,binding = seen[end]
            for group in groups:
                for j,i,birth in group:
                    _,word,last = temporal(old.hist[j][i],end)
                    require(last == n+birth and word not in hidden, 'reused or mistimed native version')
                    hidden.add(word)
            path.update(temporal(old.hist[j][slot >> j],end)[1] for j in range(1,height+1))
            if (end,slot) not in answers:
                ps = [p for p in old.posts[slot] if p < end]
                sides = [temporal(old.hist[j][i],end)[1] for j,i in sorted(boundaries(height,[slot]))]
                packet,_,_ = service_packet(note,raw,rows,end,[ps],sides,binding)
                frame,result,joins = read_packet(keys,split_bits,(end,[slot],r,m),packet,terminal)
                require(joins == height and result == (tuple((p,rows[p]) for p in ps),), 'different old raw answer')
                answers[end,slot] = frame
            q += 1
        width = (1 << stats['depth'])-1
        require(hidden.isdisjoint(path) and len(hidden)%width == 0 and
                stats['lower_inner'] == max(0,len(hidden)//width-q*t//width), 'native cone packing mismatch')
        reports.append(dict(T=t, queries=q, distinct_hidden=len(hidden), **stats))
    outs = list(answers.values())
    approved = stock([{k:x[k] for k in ('Size','Map','Raw')} for x in outs],outs,offline,key)
    return dict(batch=batch, epochs=len(frames), updates=2*n, raw_records=len(rows), policy=trust.policy.hex(),
                signed_by=ORIGIN, stock_calendar=issued, distinct_points=len(outs), stock_points=approved, arms=reports)


if __name__ == '__main__':
    report = dict(refresh=full_snapshots(), batched=[signed(8,b) for b in (0,1,2)])
    report['refresh_examples'] = [dict(h=10,E=100,T=t,**asdict(refresh(10,100,t))) for t in (0,2,8,32,128,512,1013)]
    save_report(OUT/'report.json',report)
    print(report['refresh'], [(z['batch'],z['distinct_points']) for z in report['batched']])
