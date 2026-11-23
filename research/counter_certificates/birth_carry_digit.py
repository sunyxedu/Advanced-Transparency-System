"""Reuse a real occupied ternary root at the birth of the fourth digit until any of its three subregions changes."""

from four_slot_layout import Test
from hot_digit_portfolio import HotDigit


class BirthCarry(HotDigit):
    def __init__(self,base,*,reuse=True):
        super().__init__(base,'flat')
        self.helpers={} if reuse else None

    def node(self,i,rule,parts):
        if len(parts)<4:self.fixed+=2
        else:self.full+=1
        children=tuple(self.cache[child] for _,child in parts)
        if rule.kind==0:
            return self.store.fork(rule,children)
        if len(parts)==2:
            return self.store.local(rule,[(mask,v) for (mask,_),v in zip(parts,children,strict=True)])
        masks=tuple(mask for mask,_ in parts)
        direct=Test(1,rule.bit,masks=masks)
        if self.helpers is None:return self.store.fork(direct,children)
        point=self.base.nodes[i]
        key=rule.bit,point.address>>(self.base.layout.bits-rule.bit)
        if len(parts)==3:
            physical=self.store.fork(direct,children)
            missing=15^sum(masks)
            self.helpers[key]=missing.bit_length()-1,tuple((mask.bit_length()-1,child) for mask,child in parts),physical
            return physical
        prior=self.helpers.get(key)
        if prior is not None:
            hot,unchanged,helper=prior
            if all(parts[slot][1]==previous for slot,previous in unchanged):
                self.decision_counts['reuse']+=1
                m=1<<hot;shape=(1,14) if hot==0 else (15^m,m)
                ids=(children[0],helper) if hot==0 else (helper,children[hot])
                return self.store.fork(Test(2,rule.bit,rule.bit+1,rule.bit+1,shape),ids)
            del self.helpers[key]
        self.decision_counts['flat']+=1
        return self.store.fork(direct,children)


def encode_helpers(publisher):
    """Incremental state relative to the ordinary live source geometry, its handles and the current physical store."""
    from struct import pack
    data=publisher.helpers;gw=max(1,((len(publisher.base.nodes)-1).bit_length()+7)//8)
    pw=max(1,((len(publisher.store.nodes)-1).bit_length()+7)//8)
    output=bytearray(b'QFcarry1'+pack('>QBB',len(data),gw,pw))
    for (bit,prefix),(hot,unchanged,physical) in sorted(data.items()):
        output.extend(pack('>HB',bit,hot)+prefix.to_bytes((bit+7)//8,'big'))
        for slot,v in unchanged:output.extend(v.to_bytes(gw,'big'))
        output.extend(physical.to_bytes(pw,'big'))
    return bytes(output)


def decode_helpers(publisher,blob):
    from io import BytesIO
    from native_reorder_tape import take
    from packed_digit_runs import require
    read=BytesIO(blob);require(take(read,8)==b'QFcarry1','wrong publisher helper tag')
    num=lambda n:int.from_bytes(take(read,n),'big')
    size,gw,pw=num(8),num(1),num(1)
    require(0<gw<=8 and 0<pw<=8 and size<=len(blob)//7,'incorrect live helper extents')
    result={};prior=None
    for i in range(size):
        bit,hot=num(2),num(1);require(bit%2==0 and bit+1<publisher.base.layout.bits and hot<4,'invalid live digit')
        prefix=num((bit+7)//8);region=(bit,prefix)
        require(prefix<(1<<bit) and (prior is None or prior<region),'repeated or unordered digit region');prior=region
        slots=tuple(j for j in range(4) if j!=hot)
        ids=tuple(num(gw) for j in slots);physical=num(pw)
        require(all(0<v<len(publisher.base.nodes) for v in ids) and 0<physical<len(publisher.store.nodes),
                'unbound original or physical helper node')
        width=publisher.base.layout.bits
        for slot,v in zip(slots,ids):
            address=publisher.base.nodes[v].address
            require(address>>(width-bit)==prefix and (address>>(width-bit-2))%4==slot,'different intrinsic source region')
        spec=Test(1,bit,masks=tuple(1<<j for j in slots))
        require(publisher.store.nodes[physical]==(spec,tuple(publisher.cache[v] for v in ids)),'untrue trinary helper')
        result[region]=(hot,tuple(zip(slots,ids,strict=True)),physical)
    require(not read.read(1),'extra publisher helper state');return result


class PreviousRootCarry(BirthCarry):
    """Publish from the last source/physical root pair with just a bounded stack of child results."""
    def __init__(self,base,*,reuse=True):
        super().__init__(base,reuse=False)
        self.previous=0
        self.previous_physical=0
        self.reuse=reuse

    def digit_slot(self,address,digit):
        return (address>>(self.base.layout.bits-digit-2))&3

    def prior_children(self,old,physical,digit):
        if not old:return {},False
        prior=self.base.nodes[old]
        if prior.head is not None or (prior.split&~1)!=digit:
            return {self.digit_slot(prior.address,digit):(old,physical)},False
        _,parts=self.parts(old);spec,physical_ids=self.store.nodes[physical]
        if spec.kind==2:
            pieces={}
            for mask,handle in zip(spec.masks,physical_ids,strict=True):
                if mask.bit_count()==1:pieces[mask.bit_length()-1]=handle
                else:
                    ternary,ids=self.store.nodes[handle]
                    pieces.update((m.bit_length()-1,i) for m,i in zip(ternary.masks,ids,strict=True))
            physical_ids=tuple(pieces[k] for k in range(4))
        return {self.digit_slot(self.base.nodes[child].address,digit):(child,handle)
                for (_,child),handle in zip(parts,physical_ids,strict=True)},True

    def emit(self,v):
        if v==self.previous:return self.previous_physical
        stack=[(v,self.previous,self.previous_physical,None)]
        while stack:
            j,old,old_physical,pending=stack.pop()
            if j==old:
                self.cache[j]=old_physical;continue
            item=self.base.nodes[j]
            if item.head is not None:
                self.cache[j]=self.store.leaf(item.key,item.head,known_digest=item.digest);continue
            if pending is None:
                rule,parts=self.parts(j);digit=rule.bit&~1
                slots=tuple(self.digit_slot(self.base.nodes[child].address,digit) for _,child in parts)
                old_slots,same=self.prior_children(old,old_physical,digit)
                stack.append((j,old,old_physical,(rule,parts,slots,old_slots if same else {})))
                stack.extend((child,*old_slots.get(k,(0,0)),None) for k,(_,child) in zip(slots,parts,strict=True))
                continue
            rule,parts,slots,old_slots=pending;hot=None
            if self.reuse and len(parts)==4 and len(old_slots)>=3:
                spec,ids=self.store.nodes[old_physical]
                if len(old_slots)==3:
                    hot=6-sum(old_slots);helper=old_physical
                elif spec.kind==2:
                    for mask,handle in zip(spec.masks,ids,strict=True):
                        if mask.bit_count()==3:hot=(15^mask).bit_length()-1;helper=handle;break
            if hot is not None and all(old_slots[k][0]==child for k,(_,child) in zip(slots,parts,strict=True) if k!=hot):
                self.full+=1;self.decision_counts['reuse']+=1;mask=1<<hot
                shape=(1,14) if not hot else (15^mask,mask);direct=self.cache[parts[hot][1]]
                adapted=(direct,helper) if not hot else (helper,direct)
                self.cache[j]=self.store.fork(Test(2,rule.bit,rule.bit+1,rule.bit+1,shape),adapted)
            else:
                if len(parts)==4:self.decision_counts['flat']+=1
                self.cache[j]=self.node(j,rule,parts)
            for _,child in parts:del self.cache[child]
        self.previous=v;self.previous_physical=self.cache.pop(v)
        return self.previous_physical
