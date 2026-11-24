"""Produce a complete actual BI first response under the same issuer, signature and historical questions."""

from bisect import bisect_left
from collections import defaultdict
from struct import pack

import rank_batch_service as native
from all_cutoff_window_service import AllCutoffs
from multihead_repair_receiver import best_transport
from ordered_batch_reader import OrderedBatch
from packed_digit_runs import require
from progressive_bi_source import frame
import shared_window_genesis as genesis


def make_first(data,questions,*,pair=None,raw_archive=None,allow_replay=False,capture=None):
    """Price actual whole and source-separated wires. Pair selection and extra producer work are explicit."""
    kind='ordinary'
    cert=data.receipts[kind].read_bytes()
    signed=data.signature
    prepared,_=best_transport([cert,signed])
    fees={}
    winner=None
    def submit(name,tag,body):
        nonlocal winner
        original,codec=best_transport([tag,cert,signed,body])
        component,comp_codec=best_transport([tag,body])
        separate=b'PBJ1'+frame(prepared)+component
        fee=min(len(original),len(separate))
        fees[name]=dict(whole=len(original),source_separated=len(separate),codec=codec,component_codec=comp_codec)
        selected=original if len(original)<=len(separate) else separate
        if capture is not None:
            capture[name]=selected
        if winner is None or fee<winner[0]:
            winner=fee,name,selected

    standard,_=native.build(data,questions)
    submit('native',b'RBcold01',standard)
    end=data.sources[kind][1].index
    if end>=2:
        candidate=(max(1,end//2),end) if pair is None else tuple(pair)
        b=OrderedBatch(data,questions,raw_model='record' if raw_archive is not None else 'whole',raw_archive=raw_archive)
        # Stock directory and posting programs at the first covering native view, with one honest
        # past-view opening per used date and one shared pool of exact returned bytes.
        from progressive_issuer_views import fields
        sizes=[s.size for s in data.views[kind]]
        earliest=[bisect_left(sizes,q[2]) for q in b.qs]
        candidates=[('earliest-joint',earliest)]
        if earliest:
            candidates.append(('single-cover-joint',[max(earliest)]*len(earliest)))
        for name,chosen in candidates:
            by_view=defaultdict(list)
            for e,q in zip(chosen,b.qs,strict=True):
                by_view[e].append(q)
            body=bytearray(b'PBmulti2'+pack('>Q',0)+frame(b.prelude(by_view))+frame(b.raw.encode(0)))
            for e in chosen:
                body.extend(e.to_bytes(b.view_width,'big'))
            for e,group in sorted(by_view.items()):
                directory,program,_=fields(data,e,group)
                body.extend(frame(directory)+frame(program))
            submit(name,b'PBcold01',bytes(body))
        model=AllCutoffs(b,candidate)
        if allow_replay:
            cost,h,path,_=model.bounded()
        elif model.candidates[0]==0:
            fee,path=model.static(0)
            h=0;cost=fee+model.rawfees[0]
        else:
            path=None
        if path is not None:
            for ranked,label in ((False,'ordered'),(True,'original-rank')):
                submit(label,b'PBcold01',model.message(cost,h,path,ranked=ranked))
    if allow_replay:
        calendar=[s.size for s in data.views[kind][1:]]
        raw=data.raw[:calendar[-1]]
        for layout in range(3):
            submit('replay-'+str(layout),b'PBreplay1',[calendar,layout,genesis.record_tape(raw,layout)])
    require(winner is not None,'no valid original source response')
    return winner[2],winner[1],fees


class PreparedSource:
    """Keep immutable source transport at the publisher; all cold clients still receive the full source."""
    def __init__(self,data,*,raw_archive=None,prepare_replay=True):
        import zstandard
        self.data=data
        self.raw_archive=raw_archive
        self.compress=zstandard.ZstdCompressor(level=3)
        self.cert=data.receipts['ordinary'].read_bytes()
        self.signed=data.signature
        packed,_=best_transport([self.cert,self.signed])
        self.prefix=b'PBJ1'+frame(packed)
        self.replay=None
        if prepare_replay:
            dates=[s.size for s in data.views['ordinary'][1:]]
            for layout in range(3):
                body=[dates,layout,genesis.record_tape(data.raw[:dates[-1]],layout)]
                piece,_=best_transport([b'PBreplay1',body])
                whole,_=best_transport([b'PBreplay1',self.cert,self.signed,body])
                value=min((self.prefix+piece,whole),key=len)
                if self.replay is None or len(value)<len(self.replay):
                    self.replay=value

    def pack(self,tag,body):
        import external_prefix_caps as wire
        data=wire.encode([tag,body])
        piece=min((b'RC1'+data,b'RZ1'+self.compress.compress(data)),key=len)
        return self.prefix+piece

    def native(self,questions):
        body,_=native.build(self.data,questions)
        return self.pack(b'RBcold01',body)

    def first(self,questions,*,pair,allow_replay=False):
        standard=self.native(questions)
        best=standard,'native'
        fees={'native':len(standard)}
        if allow_replay and self.replay is not None:
            fees['replay']=len(self.replay)
            if len(self.replay)<len(best[0]):
                best=self.replay,'replay'
        b=OrderedBatch(self.data,questions,raw_model='record' if self.raw_archive is not None else 'whole',
                       raw_archive=self.raw_archive)
        model=AllCutoffs(b,pair)
        if allow_replay:
            amount,h,path,_=model.bounded()
        else:
            if model.candidates[0]!=0:
                return best[0],best[1],fees
            charge,path=model.static(0)
            h=0;amount=model.rawfees[0]+charge
        for ranked,tag in ((False,'ordered'),(True,'original-rank')):
            packet=self.pack(b'PBcold01',model.message(amount,h,path,ranked=ranked))
            fees[tag]=len(packet)
            if len(packet)<len(best[0]):
                best=packet,tag
        return best[0],best[1],fees

    def separated(self,program,hint_bytes):
        """Detach the already self-delimiting original raw acquisition from its metadata."""
        from monotone_graph import Reader
        import external_prefix_caps as wire
        r=Reader(program)
        tag=r.take(8)
        require(tag in (b'PBmulti2',b'PBsweep1',b'PBsweep2'),'unsupported field layout')
        r.take(8)
        if tag!=b'PBmulti2':
            r.take(hint_bytes)
        r.take(r.number(4))
        split=r.at
        raw=r.take(r.number(4))
        meta=wire.encode([program[:split],program[r.at:]])
        coded=min((b'RC1'+meta,b'RZ1'+self.compress.compress(meta)),key=len)
        return b'PBE2'+self.prefix[4:]+frame(coded)+raw

    def priced_first(self,questions,*,pair,allow_replay=False,check_all=False):
        """Return a verified-source packet and an auditable physical lower bound for its alternatives."""
        from progressive_issuer_views import fields
        b=OrderedBatch(self.data,questions,raw_model='record' if self.raw_archive is not None else 'whole',
                       raw_archive=self.raw_archive)
        lower=len(self.prefix)+4+b.raw.cost(0)
        fees={}
        if allow_replay and self.replay is not None:
            best=self.replay,'replay'
            fees['replay']=len(self.replay)
            if not check_all and len(self.replay)<=lower:
                return best[0],best[1],lower,fees
        else:
            best=None
        def submit(label,program):
            nonlocal best
            packet=self.separated(program,len(b.hints))
            fees[label]=len(packet)
            require(len(packet)>=lower,'violated physical raw-acquisition lower bound')
            if best is None or len(packet)<len(best[0]):
                best=packet,label

        ends=[s.size for s in self.data.views['ordinary']]
        earliest=[bisect_left(ends,q[2]) for q in b.qs]
        candidates={'terminal':([b.last.index]*len(b.qs)),'earliest':earliest}
        for label,choices in candidates.items():
            used=defaultdict(list)
            for e,q in zip(choices,b.qs,strict=True):
                used[e].append(q)
            body=bytearray(b'PBmulti2'+pack('>Q',0)+frame(b.prelude(used))+frame(b.raw.encode(0)))
            for e in choices:
                body.extend(e.to_bytes(b.view_width,'big'))
            for e,sub in sorted(used.items()):
                path,program,_=fields(self.data,e,sub)
                body.extend(frame(path)+frame(program))
            submit(label,bytes(body))
        model=AllCutoffs(b,pair)
        if allow_replay:
            cost,h,path,_=model.bounded()
        elif model.candidates[0]==0:
            fee,path=model.static(0)
            h=0;cost=model.rawfees[h]+fee
        else:
            return best[0],best[1],lower,fees
        for ranked,label in ((False,'ordered'),(True,'ranked')):
            submit(label,model.message(cost,h,path,ranked=ranked))
        return best[0],best[1],lower,fees
