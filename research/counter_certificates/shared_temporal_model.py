"""Raw/Event chronology composition for the shared-seed relation model.

Uses the same diagnostic multiple-key raw format and immutable source archive
as the earlier temporal model. No signatures or native runtime claims.
"""
from collections import Counter

import temporal_manifest_wire as w
from shared_temporal_wire import VERSION, SMALL_TAG, SMALL_LIMIT
from temporal_manifest_model import Archive as BaseArchive, Auditor as BaseAuditor, Manifest, births, path
from shared_seed_model import Table, BuildFailure, fixture, replay


class ExactSmall:
    def __init__(self, keys):
        self.keys = tuple(sorted(keys))
        self.counters = Counter(exact_small_tables=1)

    @property
    def descriptor(self):
        return [SMALL_TAG,list(self.keys)]

    def recipe(self):
        return [0]


def build_table(profile,keys,sampler,max_primary,max_pools):
    distinct = set(keys)
    if len(distinct) <= SMALL_LIMIT:
        return ExactSmall(distinct)
    return Table(profile,keys,sampler,max_primary=max_primary,max_pools=max_pools)


def replay_table(profile,own_keys,recipe):
    distinct = sorted(set(own_keys))
    if len(distinct) <= SMALL_LIMIT:
        w.shape(recipe,1)
        w.require(type(recipe[0]) is int and recipe[0] == 0 and bool(distinct))
        return [SMALL_TAG,distinct]
    return replay(profile,own_keys,recipe)


class Interval:
    def __init__(self, begin, end, core):
        self.begin,self.end,self.core = begin,end,core

    @property
    def descriptor(self):
        return self.core.descriptor


class Archive(BaseArchive):
    def __init__(self, profile, max_primary=64, max_pools=64):
        super().__init__(profile)
        self.max_primary,self.max_pools = max_primary,max_pools
        self.work = Counter()

    def append(self, raw_input, sampler=None):
        if self.failed:
            raise ValueError('failed shared-seed producer cannot append')
        try:
            raw = bytes(raw_input)
            keys,record_hash = w.project(self.profile,raw)
            w.require(self.raw.count < w.MAX_COUNT and len(self.events)+len(keys) <= w.MAX_COUNT)
            raw_position,old_event_count = self.raw.count,self.source.count
            self.raw_records.append(raw)
            recipes = []
            for key in keys:
                position = len(self.events)
                count,previous = self.heads.get(key,(0,w.chain_empty(self.profile,key)))
                chain = w.chain_next(self.profile,key,previous,position,raw_position,record_hash,count+1)
                event = [position,key,record_hash,count+1,chain,raw_position]
                self.events.append(event)
                self.heads[key] = count+1,chain
                descriptors,tables = [],[]
                for ref in births(self.profile,position+1):
                    begin,end = w.interval(self.profile,ref)
                    self.row_visits += end-begin
                    draw = (lambda phase,attempt,index,bits,ref=ref:
                            sampler(ref,phase,attempt,index,bits) if sampler else
                            fixture(self.profile,ref,phase,attempt,index,bits))
                    try:
                        core = build_table(self.profile,[event[1] for event in self.events[begin:end]],draw,
                                           self.max_primary,self.max_pools)
                    except BuildFailure as error:
                        self.work.update(error.counters)
                        raise
                    self.work.update(core.counters)
                    recipes.append(core.recipe())
                    tables.append(Interval(begin,end,core))
                    descriptors.append([ref,[begin,end],core.descriptor])
                    self.table_count += 1
                manifest = Manifest(self.profile,position+1,descriptors,tables)
                self.manifests.append(manifest)
                self.source.append(w.digest('source-leaf',self.profile,event,manifest.root))
            self.raw.append(record_hash)
            cp = w.checkpoint(self.profile,self.raw.count,self.source.count,self.raw.roots[-1],self.source.roots[-1])
            self.checkpoints.append(cp)
            return w.encode([VERSION,raw_position,old_event_count,recipes]),cp[:]
        except BaseException:
            self.failed = True
            raise

    def exclude(self, cp, key, ref):
        begin,_ = w.interval(self.profile,ref)
        if ref[0] == 0:
            assert self.events[begin][1] != key
            return ['leaf',self.source_open(cp,begin)]
        manifest,offset,interval = self.table_for(ref)
        core = interval.core
        table_open = [self.source_open(cp,manifest.end-1),manifest.descriptors[offset],path(manifest.tree,offset)]
        if isinstance(core,ExactSmall):
            assert key not in core.keys
            return ['small-table',table_open]
        slot,occupied = core.evaluate(key)
        owner = None
        if occupied:
            local,calls = core.owner(slot,lambda p:self.events[interval.begin+p][1])
            self.owner_calls += calls
            position = interval.begin+local
            assert self.events[position][1] != key
            owner = self.source_open(cp,position)
        return ['shared-table',table_open,[w.decode(core.proof(key)),owner]]

    def latest(self, raw_count, key):
        cp = self.checkpoints[raw_count]
        head = next((event for event in reversed(self.events[:cp[1]]) if event[1] == key),None)
        start = 0 if head is None else head[0]+1
        pieces = [self.exclude(cp,key,ref) for ref in w.cover(self.profile,start,cp[1])]
        return w.encode([VERSION,None if head is None else self.source_open(cp,head[0]),pieces,
                         None if head is None else self.raw_records[head[5]].hex()])


class Auditor(BaseAuditor):
    def append(self, own_raw_input, packet, advertised):
        if self.failed:
            raise ValueError('failed shared-seed auditor cannot continue')
        try:
            w.checked_checkpoint(self.profile,advertised)
            raw = bytes(own_raw_input)
            keys,record_hash = w.project(self.profile,raw)
            data = w.decode(packet)
            w.shape(data,4)
            version,raw_position,event_start,recipes = data
            w.require(type(version) is int and version == VERSION and w.natural(raw_position) and raw_position == self.raw.count and
                      w.natural(event_start) and event_start == self.source.count and type(recipes) is list)
            cursor = 0
            for key in keys:
                position = len(self.keys)
                self.keys.append(key)
                count,previous = self.heads.get(key,(0,w.chain_empty(self.profile,key)))
                chain = w.chain_next(self.profile,key,previous,position,raw_position,record_hash,count+1)
                event = [position,key,record_hash,count+1,chain,raw_position]
                self.heads[key] = count+1,chain
                end,radix = position+1,1 << self.profile[1]
                completed = w.valuation(radix,end)
                descriptors = []
                for offset in range(radix*completed+1):
                    level,within = divmod(offset,radix)
                    level += 1
                    child = radix**(level-1)
                    start = (end-1)//(radix*child)*(radix*child)
                    if within == 0:
                        ref,begin = [level,start,'P',(end-start)//child],start
                    else:
                        ref,begin = [level,start,'Q',within],start+within*child
                    w.require(cursor < len(recipes))
                    descriptor = replay_table(self.profile,self.keys[begin:end],recipes[cursor])
                    cursor += 1
                    self.row_visits += end-begin
                    self.accepted_tables += 1
                    descriptors.append([ref,[begin,end],descriptor])
                manifest = Manifest(self.profile,end,descriptors)
                self.source.append(w.digest('source-leaf',self.profile,event,manifest.root))
            w.require(cursor == len(recipes))
            self.raw.append(record_hash)
            w.require(self.current() == advertised)
            return self.current()
        except BaseException:
            self.failed = True
            raise
