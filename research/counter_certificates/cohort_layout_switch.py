"""Pay for authenticated whole-directory conversions when selecting between two native posting layouts."""

from collections import defaultdict
from dataclasses import dataclass,replace
from hashlib import sha256
from math import log

from cochange_merkle_map import EMPTY,Ref,Session,node_reference
from cochange_posting_index import source_step,word
from ownerless_cochange import Locator,State
from packed_digit_runs import require
import rfc_source_batch as rfc
from sampled_cohort_index import Issuance,update as grouped_update


class Selector:
    """Two-state metrical task system. A task is observed before choosing its serving state."""
    def __init__(self,initial=0):
        self.mode = initial
        self.cap = 0
        self.charge = 0
        self.optimum_by_band = 0
        self.work = [0,0]

    def choose(self,prices,population,unit=8):
        cap = 1 << (max(1,population)-1).bit_length()
        fee = cap*unit
        if cap != self.cap:
            self.optimum_by_band += min(self.work)
            self.work = [fee,fee]
            self.work[self.mode] = 0
            self.cap = cap
        a,b = [x+y for x,y in zip(self.work,prices,strict=True)]
        prev = self.mode
        if prices[0]>prices[1] and a>=b+fee:
            self.mode = 1
        if prices[1]>prices[0] and b>=a+fee:
            self.mode = 0
        self.work = [min(a,b+fee),min(b,a+fee)]
        self.charge += prices[self.mode]+fee*(prev!=self.mode)
        return self.mode


def phi(d,n):
    return d*(1+log(n/d)) if d else 0.


class Shadow:
    """No cryptographic trees. Streaming group sizes/IDs give the two current tariffs and migration hints."""
    def __init__(self,assignment=None):
        self.ids = dict(assignment or {})
        bins = defaultdict(set)
        for k,g in self.ids.items():
            bins[g].add(k)
        self.members = [bins[i] for i in range(len(bins))]
        require(all(self.members),'initial groups must be nonempty and consecutively numbered')

    def classify(self,rows,bit):
        touched = defaultdict(list)
        born = []
        for k,old,_ in rows:
            if old is None:
                require(k not in self.ids,'duplicate shadow birth')
                born.append(k)
            else:
                touched[self.ids[k]].append(k)
        d = len(rows)
        D = len(self.ids)+len(born)
        common = phi(len(born),D)
        new_groups = sum(len(keys)<len(self.members[g]) for g,keys in touched.items()) if bit else 0
        count = len(self.members)+new_groups+bool(born)
        outer = phi(len(touched)+new_groups+bool(born),count)
        inner = sum(phi(len(keys),len(self.members[g])) for g,keys in touched.items())
        return (phi(d,D),common+inner+len(born)+outer),D,touched,born

    def advance(self,touched,born,bit):
        moves = []
        if bit:
            for g in sorted(touched):
                keys = touched[g]
                group = self.members[g]
                if len(keys)==len(group):
                    continue
                changed = set(keys)
                moved = changed if 2*len(keys)<=len(group) else group-changed
                group.difference_update(moved)
                new = len(self.members)
                self.members.append(moved)
                self.ids.update((key,new) for key in moved)
                moves.extend((key,word(g),word(new)) for key in moved)
        if born:
            g = len(self.members)
            self.members.append(set(born))
            self.ids.update((key,g) for key in born)
            moves.extend((key,None,word(g)) for key in born)
        return moves


def repartition(session,births,groups,assignments,mode):
    """Check the current key/head universe and build the new representation at this exact same original cutoff."""
    if mode:
        require(groups==EMPTY and type(assignments) in (list,tuple) and len(assignments)==births.count,
                'incomplete flat-to-group migration')
        target = defaultdict(list)
        for entry,g in zip(session.enumerate(births),assignments,strict=True):
            require(type(g) is int and 0<=g<births.count,'invalid new group')
            target[g].append(entry)
        require(set(target)==set(range(len(target))),'destination groups contain a gap')
        # The existing flat head map is itself a genuine birth set; its old values become inert.
        return births,session.build([(g,session.build(target[g]).wire()) for g in range(len(target))])
    require(assignments is None,'flat target has a canonical placement')
    values = {}
    for _,value in session.enumerate(groups):
        for key,head in session.enumerate(Ref.read(value)):
            require(key not in values,'duplicate old cohort member')
            values[key] = head
    require(len(values)==births.count,'incomplete old partition')
    ordered = []
    for key,_ in session.enumerate(births):
        require(key in values,'unregistered old posting head')
        ordered.append((key,values.pop(key)))
    return session.build(ordered),EMPTY


def flat_step(session,births,groups,rows):
    if not rows:
        return births,groups
    require(groups==EMPTY,'flat representation carries a stale group directory')
    updates = sorted(rows)
    if all(old is not None for _,old,_ in updates):
        entries = session.replace(births,updates)
    elif len(rows)*2>=births.count:
        current = iter(session.enumerate(births))
        entry = next(current,None)
        result = []
        for k,old,value in updates:
            while entry is not None and entry[0]<k:
                result.append(entry)
                entry = next(current,None)
            if entry is not None and entry[0]==k:
                require(entry[1]==old,'incorrect old flat head')
                entry = next(current,None)
            else:
                require(old is None,'missing old flat head')
            result.append((k,value))
        if entry is not None:
            result.append(entry)
        result.extend(current)
        entries = session.build(result)
    else:
        entries = session.update(births,updates)
    return entries,EMPTY


def transition(session,old_mode,births,groups,rows,packet):
    require(type(packet) in (list,tuple) and len(packet)==4,'invalid layout switch')
    mode,assign,bit,hints = packet
    require(type(mode) is int and mode in (0,1) and type(bit) is int and bit in (0,1),'invalid path or sample bit')
    if mode!=old_mode:
        births,groups = repartition(session,births,groups,assign,mode)
    else:
        require(assign is None,'unnecessary layout replacement')
    if mode:
        births,groups,_,_ = grouped_update(session,births,groups,rows,hints,bit)
    else:
        require(hints==[],'flat lookup has no placement hints')
        births,groups = flat_step(session,births,groups,rows)
    return mode,births,groups


@dataclass(frozen=True)
class Version:
    mode: int
    births: Ref
    groups: Ref


class AdaptiveDirectory:
    def __init__(self,seed=None,locations=None,store=None,*,seed_epoch=0):
        self.state = seed if seed is not None else Version(0,EMPTY,EMPTY)
        self.store = {} if store is None else store
        self.shadow = Shadow(locations)
        self.locator = Locator(self.shadow.ids,seed_epoch)
        self.start = seed_epoch
        self.selector = Selector(self.state.mode)
        self.versions = [self.state]

    def append(self,rows,bit,*,force=None):
        old = self.state
        prices,D,touched,born = self.shadow.classify(rows,bit)
        mode = self.selector.choose(prices,D) if force is None else force
        assignment = None
        if mode==1 and old.mode==0:
            source_order = Session(store=self.store)
            assignment = [self.shadow.ids[k] for k,_ in source_order.enumerate(old.births)]
        hints = [self.shadow.ids.get(k) for k,_,_ in rows] if mode else []
        descriptor = [mode,assignment,bit,hints]
        writer = Session(store=self.store)
        actual = Version(*transition(writer,old.mode,old.births,old.groups,rows,descriptor))
        verifier = Session(proof=writer.emitted)
        checked = Version(*transition(verifier,old.mode,old.births,old.groups,rows,descriptor))
        verifier.finish()
        require(actual==checked,'different converted native version')
        self.locator.update(self.start+len(self.versions),self.shadow.advance(touched,born,bit))
        self.state = actual
        self.versions.append(actual)
        return [descriptor,writer.emitted],dict(created=writer.creations,opened=len(writer.emitted),
                                                switched=mode!=old.mode,mode=mode,prices=prices)

    def hint(self,key,epoch):
        if not self.start<=epoch<self.start+len(self.versions):
            raise ValueError('unknown posting layout epoch')
        gid = self.locator.at(key,epoch)
        return gid if gid is None or self.versions[epoch-self.start].mode else 0


@dataclass(frozen=True)
class SourceVersion:
    core: object
    mode: int
    calendar: bytes

    @classmethod
    def seed(cls,old):
        initial = Issuance.seed(old)
        return cls(initial.core,1,initial.calendar)

    def root(self):
        return sha256(b'CWroot01'+bytes([self.mode])+self.core.root()+self.calendar).digest()

    def query_view(self,store=None):
        """The verifier can derive a one-group occurrence lookup root directly from its flat digest."""
        if self.mode or self.core.births==EMPTY:
            return self.core
        fields = EMPTY,0,self.core.births.wire(),EMPTY
        top = node_reference(*fields)
        if store is not None:
            store[top] = fields
        return replace(self.core,groups=top)


def source_transition(old,manifest,witness):
    require(type(witness) in (list,tuple) and len(witness)==5 and witness[0]==b'CWstep01','wrong switching transition')
    _,postings,raw_peaks,fields,nodes = witness
    rows,end,peaks,clock = source_step(old.core,manifest,postings,raw_peaks)
    session = Session(proof=nodes)
    mode,births,groups = transition(session,old.mode,old.core.births,old.core.groups,rows,fields)
    session.finish()
    core = State(old.core.policy,old.core.scope,old.core.epoch+1,end,clock,rfc.fold([h for _,h in peaks]),births,groups)
    calendar = sha256(b'CWdate01'+old.calendar+word(core.epoch)+clock+bytes([mode,fields[2]])).digest()
    return SourceVersion(core,mode,calendar)
