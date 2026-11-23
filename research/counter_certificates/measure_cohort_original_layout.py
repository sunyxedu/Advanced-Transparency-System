"""Compare correlated-key native layouts on all real Go releases, using the original source-derived posting heads."""

from collections import Counter, defaultdict
import json
from pathlib import Path
from random import Random
from types import SimpleNamespace

from check_cochange_source import flat_update, live
from cochange_archive_storage import directory, locator
from cochange_merkle_map import EMPTY, Ref, Session
from cochange_posting_index import genesis, key_head
from cochange_recent_control import apply
from measure_run_source_controls import large_source,source_manifest
import nested_postings
import nested_terminal
from ownerless_cochange import Archive,Locator,lookup
from sampled_cohort_index import update as sampled_update
import compact_history_read as history


def update_bucket(session,root,edits):
    edits = sorted(edits)
    if all(prior is not None for _,prior,_ in edits):
        return session.replace(root,edits)
    if 2*len(edits)>=root.count:
        values = dict(session.enumerate(root))
        for k,old,new in edits:
            assert values.get(k)==old
            values[k]=new
        return session.build(sorted(values.items()))
    return session.update(root,edits)


class FixedBuckets:
    """Membership is checked in the actual hinted subgroup; a separate birth set supports genuine absence."""
    def __init__(self, group_for):
        self.assignment = group_for
        self.ids = {}
        self.top = self.birth = EMPTY
        self.store = {}
        self.states = []
        self.creations = 0

    def append(self,rows):
        session = Session(store=self.store)
        changes = defaultdict(list)
        born = []
        for k,old,new in rows:
            label = self.assignment.get(k, -1)
            gid = self.ids.setdefault(label,len(self.ids))
            changes[gid].append((k,old,new))
            if old is None:
                born.append((k,None,bytes(8)))
        edits = []
        for gid,rows in sorted(changes.items()):
            old = session.find(self.top,gid)
            root = Ref.read(old) if old else EMPTY
            new = update_bucket(session,root,rows)
            edits.append((gid,old,new.wire()))
        if edits:
            self.top = update_bucket(session,self.top,edits)
        if born:
            self.birth = update_bucket(session,self.birth,born)
        self.states.append(SimpleNamespace(births=self.birth,groups=self.top))
        self.creations += session.creations


def sampled_run(history,probability,seed):
    rng = Random(seed)
    birth = groups = EMPTY
    store,states = {},[]
    hints = Locator({},0)
    created = 0
    for e,rows in enumerate(history,1):
        assigned = [hints.current.get(k) for k,_,_ in rows]
        bit = int(rng.random()<probability)
        session = Session(store=store)
        birth,groups,moves,_ = sampled_update(session,birth,groups,rows,assigned,bit)
        hints.update(e,moves)
        created += session.creations
        states.append(SimpleNamespace(births=birth,groups=groups))
    return dict(created=created,groups=groups.count,packed=directory(states,store,grouped=True),
                locator=locator(hints,len(history)))


def original_changes(frames):
    postings = {}
    for manifest in frames:
        updates,rows = [],[]
        for k,ref in manifest.rows:
            posts = postings.setdefault(k,nested_terminal.Archive())
            step = posts.add(nested_postings.Node(ref))
            updates.append([[history.item_wire(x) for x in step.prior],step.old,step.new])
            old,new = nested_terminal.advance(ref,step)
            rows.append((k,key_head(old),key_head(new)))
        yield manifest,updates,rows


def main(area):
    s = large_source()
    frames = source_manifest(s)
    raw_views = s.views['ordinary']
    changes = defaultdict(list)
    timeline = []
    for e,m in enumerate(frames,1):
        for k,_ in m.rows:
            changes[k].append(e)
    perfect = {k:tuple(v) for k,v in changes.items()}
    # A second practical fixed assignment knows only training data up to an actual old 128-raw release.
    train_end = next(i for i,v in enumerate(raw_views) if v.size==128)
    trained = {k:tuple(t for t in v if t<=train_end) for k,v in changes.items() if v[0]<=train_end}
    oracle = FixedBuckets(perfect)
    frozen = FixedBuckets(trained)
    frozen_early = []
    known = {}
    base = genesis(s.trust.policy,s.trust.rules().scope)
    learned = Archive(base,{}, {},())
    flat_nodes,flat_states = {},[EMPTY]
    recent_nodes,recent_states,hints = {},[],{}
    rb = rg = EMPTY
    costs = Counter()
    spent = Counter()
    for e,(m,updates,rows) in enumerate(original_changes(frames),1):
        for k,old,new in rows:
            assert known.get(k)==old
            known[k] = new
        proof,work = learned.append(m,updates)
        assert (learned.latest.size,learned.latest.raw,learned.latest.chain)==(raw_views[e].size,raw_views[e].raw,s.ordinary.states[e].vm)
        costs['learned'] += work['created']
        timeline.append(rows)
        flat,flat_op = flat_update(flat_nodes,flat_states[-1],rows)
        flat_states.append(flat)
        costs['flat'] += flat_op.creations
        oracle.append(rows)
        recent = Session(store=recent_nodes)
        rb,rg,changed = apply(recent,rb,rg,rows,[hints.get(k) for k,_,_ in rows],e,keep_complete=True)
        hints.update(changed)
        recent_states.append(SimpleNamespace(births=rb,groups=rg))
        costs['last-update-keep-whole'] += recent.creations
        if e<=train_end:
            frozen_early.append(flat)
            costs['frozen-early-flat'] += flat_op.creations
        if e==train_end:
            # Read all current real heads once; reusing data in process saves copying, not authenticating the source.
            confirm = Session(store=flat_nodes)
            assert dict(confirm.enumerate(flat))==known
            spent['calibration_old_nodes_read'] = len(confirm.emitted)
            frozen.append([(k,None,v) for k,v in sorted(known.items())])
        elif e>train_end:
            frozen.append(rows)
        if e==len(frames) or e%40==0:
            q = Session(store=learned.nodes)
            for k in sorted(known)[::max(1,len(known)//25)]:
                assert lookup(q,learned.latest,k,learned.locator.at(k,e))==known[k]
    costs['future-fixed-buckets'] = oracle.creations
    costs['trained-frozen'] = frozen.creations+costs.pop('frozen-early-flat')
    packs = {}
    for name,states,nodes,grouped in [('learned',list(learned.states.values()),learned.nodes,True),
                                       ('flat',flat_states,flat_nodes,False),
                                       ('last-update-keep-whole',recent_states,recent_nodes,True),
                                       ('future-fixed-buckets',oracle.states,oracle.store,True),
                                       ('trained-frozen-after',frozen.states,frozen.store,True),
                                       ('trained-frozen-before',frozen_early,flat_nodes,False)]:
        packs[name] = dict(native_nodes=live(states,nodes,groups=grouped),**directory(states,nodes,grouped=grouped))
    learned_counts = Counter(tuple(v) for v in changes.values())
    report = dict(raw_records=len(s.raw),signed_size=s.sources['ordinary'][2],
                  releases=len(frames),distinct_keys=len(known),occurrences=sum(len(set(keys)) for keys in s.labels),
                  genuine_independent_bi_pins=[v.size for v in s.earlier.views['ordinary']],full_49k_cohort_stock_receipt=False,
                  groups=len(learned_counts),largest_group=max(learned_counts.values()),groups_of_one=sum(c==1 for c in learned_counts.values()),
                  training_end=train_end,ordinary_joins=dict(costs),extra=dict(spent),packed_directory=packs,
                  learned_locator=locator(learned.locator,len(frames)),final_raw=s.tree.at(len(s.raw)).root.hex(),
                  learned_root=learned.latest.root().hex())
    report['sampled_one_eighth'] = {seed:sampled_run(timeline,0.125,seed) for seed in range(3)}
    area.mkdir(parents=True,exist_ok=True)
    (area/'original-layout.json').write_text(json.dumps(report,indent=2)+'\n')
    print(len(known),len(learned_counts),dict(costs),{k:v['bytes'] for k,v in packs.items()},flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('area',type=Path)
    main(p.parse_args().area)
