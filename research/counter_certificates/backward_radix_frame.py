"""Authorize literal births, gap repairs and cumulative posting appends from a single earlier radix head."""

import birth_predecessors as births
from batch_spine_literals import ordered_names,ordered_slots
from backward_radix_rows import LIMIT,POST_EMPTY,natural,word
from backward_radix_service import Archive,State
from backward_radix_transition import LiveWriter,verify_assignment
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from vindex_external_audit import U64


def advance_post(count,old,peaks,positions):
    heights=[h for h in reversed(range(count.bit_length())) if count>>h&1]
    require(isinstance(peaks,(list,tuple)) and len(peaks)==(len(heights) if len(heights)>1 else 0)
            and all(word(h) for h in peaks) and count+len(positions)<LIMIT,"wrong previous posting frontier")
    values=peaks if len(heights)>1 else [old] if heights else []
    stack=list(zip(heights,values,strict=True))
    def fold():
        if not stack:return POST_EMPTY
        root=stack[-1][1]
        for _,left in reversed(stack[:-1]):
            root=TreeHash.join(left,root)
        return root
    require(fold()==old,"previous positions disagree with the old slot")
    for p in positions:
        h=0
        v=TreeHash.leaf(U64.pack(p))
        while stack and stack[-1][0]==h:
            v=TreeHash.join(stack.pop()[1],v)
            h+=1
        stack.append((h,v))
    return count+len(positions),fold()


class Publisher(Archive):
    def __init__(self,profile=1,*,capture=False):
        self.current={}
        self.recording=None
        super().__init__(profile,capture=capture,writer=LiveWriter(profile))

    def emit(self,slot):
        if self.recording is not None:
            self.recording.append(self.writer.proof(slot))
        super().emit(slot)
        self.current[slot]=self.bodies[-1]

    def old_hints(self,groups):
        hints={}
        for k in sorted(groups):
            pred=births.at(self.births,k,len(self.names))
            s=self.ids[pred]
            if s not in hints:
                hints[s]=[s,self.current[s].wire(),[]]
            if pred==k and self.postings[s].count.bit_count()>1:
                hints[s][2]=[h for h in reversed(self.postings[s].peaks) if h is not None]
        return [hints[s] for s in sorted(hints)]

    def certified_frame(self,end,groups):
        hints=self.old_hints(groups)
        edits=[]
        self.recording=edits
        try:
            head=self.publish(end,groups)
        finally:
            self.recording=None
        return head,[hints,edits]


def assignments(old_slots,old_end,end,groups,entries):
    """Return each proposed slot's old and new body hashes. The caller must authenticate every old body."""
    require(natural(old_slots) and old_slots>=1 and natural(old_end) and natural(end) and old_end<=end
            and isinstance(groups,dict) and all(type(k) is bytes for k in groups)
            and isinstance(entries,(tuple,list)) and len(entries)<=len(groups),"invalid source frame or slot hints")
    old={}
    peaks={}
    keys={}
    for item in entries:
        require(isinstance(item,(list,tuple)) and len(item)==3,"invalid old slot hint")
        s,data,ps=item
        require(natural(s) and s<old_slots and s not in old and isinstance(data,(list,tuple)) and len(data)==4,
                "invalid old slot number")
        value=State(*data)
        k,q=value.name,value.successor
        require((s==0)==(k is None) and (k is None or type(k) is bytes) and (q is None or type(q) is bytes)
                and k not in keys and (q is None or k is None or k<q) and natural(value.count) and word(value.post)
                and (value.count>0 if s else value.count==0 and value.post==POST_EMPTY)
                and isinstance(ps,(list,tuple)),"bad old literal/posting state")
        old[s]=value
        peaks[s]=ps
        keys[k]=s
    old_names=ordered_names(k for k in keys if k is not None)
    old_pos=0
    pred=keys.get(None)
    used=set()
    by_pred={}
    allocation={}
    next_slot=old_slots
    new_values=dict(old)
    for k in ordered_names(groups):
        positions=groups[k]
        while old_pos<len(old_names) and old_names[old_pos]<=k:
            pred=keys[old_names[old_pos]]
            old_pos+=1
        require(type(k) is bytes and isinstance(positions,(tuple,list)) and positions
                and all(natural(p) and old_end<=p<end for p in positions)
                and all(a<b for a,b in zip(positions,positions[1:])),"bad normalized event range")
        if k in keys:
            s=keys[k]
            used.add(s)
        else:
            require(pred is not None,"no authenticated predecessor for new name")
            after=old[pred].successor
            require(after is None or k<after,"new name outside its previous gap")
            used.add(pred)
            s=next_slot
            next_slot+=1
            require(natural(next_slot),"dense slot overflow")
            allocation[k]=s
            new_values[s]=State(k,after,0,POST_EMPTY)
            by_pred.setdefault(pred,[]).append(k)
        prev=new_values[s]
        n,root=advance_post(prev.count,prev.post,peaks.get(s,()),positions)
        new_values[s]=State(k,prev.successor,n,root)
    require(used==set(old) and all(not p for s,p in peaks.items() if old[s].name not in groups),
            "unnecessary previous slot material")
    for pred,keys_in_gap in by_pred.items():
        head=new_values[pred]
        new_values[pred]=State(head.name,keys_in_gap[0],head.count,head.post)
        for k,following in zip(keys_in_gap,keys_in_gap[1:]):
            s=allocation[k]
            head=new_values[s]
            new_values[s]=State(k,following,head.count,head.post)
    return {s:(old[s].digest() if s in old else None,new_values[s].digest()) for s in ordered_slots(new_values)}


def verify_frame(old_seq,old_slots,old_root,old_end,end,groups,profile,packet):
    """groups must be the normalized genuine raw interval. No private predecessor hints are trusted."""
    require(natural(old_seq) and natural(old_slots) and 1<=old_slots<=old_seq and word(old_root)
            and isinstance(packet,(tuple,list)) and len(packet)==2,"invalid previous radix state")
    entries,edits=packet
    changes=assignments(old_slots,old_end,end,groups,entries)
    require(isinstance(edits,(tuple,list)) and len(edits)==len(changes),"incomplete radix assignment set")
    seq,slots,root=old_seq,old_slots,old_root
    for (s,(old,new)),proof in zip(changes.items(),edits,strict=True):
        row,previous=verify_assignment(seq,slots,root,s,new,profile,proof)
        require(previous==old,"unlicensed old literal hint or duplicate slot")
        seq,slots,root=row.seq,row.slots,row.root
    return seq,slots,root
