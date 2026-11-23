"""Refine a certified key partition only at selected releases; verify sparse changes at every release."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256

from cochange_merkle_map import Ref,Session
from cochange_posting_index import refine,source_step,word
import ownerless_cochange as base
from packed_digit_runs import require
import rfc_source_batch as rfc


def update(session,births,groups,rows,hints,split):
    require(type(split) is int and split in (0,1),'invalid cohort calendar bit')
    if split:
        return refine(session,births,groups,rows,hints,migrate_owners=False,batch_lookup=True)
    require(len(rows)==len(hints),'incomplete unchanged-partition assignment')
    edits,born = defaultdict(list),[]
    seen = set()
    for (k,old,new),group in zip(rows,hints,strict=True):
        require(type(k) is int and 0<=k<1<<256 and k not in seen and type(new) is bytes and len(new)==32,
                'duplicate or invalid normalized source change')
        seen.add(k)
        if old is None:
            require(group is None,'new key assigned to a previously occupied group')
            born.append((k,new))
        else:
            require(type(old) is bytes and len(old)==32 and type(group) is int and 0<=group<groups.count,
                    'invalid old group hint')
            edits[group].append((k,old,new))
    ids = sorted(edits)
    refs = session.find_many(groups,ids)
    top = []
    for g in ids:
        require(refs[g] is not None,'no such old group')
        old = Ref.read(refs[g])
        new = session.replace(old,sorted(edits[g]))
        top.append((g,refs[g],new.wire()))
    moves = []
    if born:
        born.sort()
        gid = groups.count
        top.append((gid,None,session.build(born).wire()))
        moves = [(k,None,word(gid)) for k,_ in born]
        births = session.update(births,[(k,None,word(0)) for k,_ in born])
        groups = session.update(groups,top)
    else:
        groups = session.replace(groups,top)
    return births,groups,moves,dict(changed=len(rows),births=len(born),touched_groups=len(ids),splits=0,moved=0)


@dataclass(frozen=True)
class Issuance:
    core: base.State
    calendar: bytes

    @classmethod
    def seed(cls,licensed):
        return cls(base.State.seed(licensed),sha256(b'CSseed01'+licensed.root()).digest())

    def root(self):
        return sha256(b'CSroot01'+self.calendar+self.core.root()).digest()


def next_head(previous,end,peaks,clock,groups,births,bit):
    state = previous.core
    core = base.State(state.policy,state.scope,state.epoch+1,end,clock,rfc.fold([h for _,h in peaks]),births,groups)
    choices = sha256(b'CSdate01'+previous.calendar+word(core.epoch)+bytes([bit])+clock).digest()
    return Issuance(core,choices)


def transition(old, manifest, witness):
    require(type(witness) in (tuple,list) and len(witness)==6 and witness[0]==b'CSstep01','bad sampled transition')
    _,bit,hints,postings,raw_peaks,proof = witness
    changes,end,peaks,clock = source_step(old.core,manifest,postings,raw_peaks)
    session = Session(proof=proof)
    births,groups,_,_ = update(session,old.core.births,old.core.groups,changes,hints,bit)
    session.finish()
    return next_head(old,end,peaks,clock,groups,births,bit)


class Archive:
    def __init__(self,old,nodes,locations,peaks):
        self.latest = Issuance.seed(old)
        self.states = {old.epoch:self.latest}
        self.nodes = nodes
        self.locator = base.Locator(locations,old.epoch)
        self.peaks = tuple(peaks)

    def append(self,manifest,postings,bit):
        old = self.latest
        raw_peaks = [h for _,h in self.peaks]
        changes,end,peaks,clock = source_step(old.core,manifest,postings,raw_peaks)
        hints = [self.locator.current.get(k) for k,_,_ in changes]
        session = Session(store=self.nodes)
        births,groups,moves,stats = update(session,old.core.births,old.core.groups,changes,hints,bit)
        new = next_head(old,end,peaks,clock,groups,births,bit)
        proof = [b'CSstep01',bit,hints,postings,raw_peaks,session.emitted]
        require(transition(old,manifest,proof)==new,'source producer and root-only reader diverged')
        self.latest = self.states[new.core.epoch] = new
        self.peaks = peaks
        self.locator.update(new.core.epoch,moves)
        return proof,dict(**stats,created=session.creations,opened=len(session.emitted))
