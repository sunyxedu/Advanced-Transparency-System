"""Interleave an authenticated chronological source and a sorted consumer with bounded local row storage."""

from heapq import heappop, heappush
from io import BytesIO
from secrets import randbelow

from ct_semantic_index import varint
from interleaved_replay_plan import peak
from native_reorder_tape import FIELD, Product, natural, take
from packed_digit_runs import require

MAGIC = b'TLrelay1'
END, SKIP, PUT, DIRECT, GET, WIRE = range(6)


def build(rows, order, selected):
    require(sorted(order)==list(range(len(rows))) and set(selected)<=set(order),'incorrect relay input')
    cap=peak(order,selected)
    output=BytesIO()
    output.write(MAGIC)
    free=[]
    slots={}
    next_slot=0
    pos=0
    pending=0
    def emit(op,n=0):
        nonlocal pending
        if op==DIRECT:
            pending+=1
            return
        if pending:
            output.write(varint(8*pending+DIRECT))
            pending=0
        output.write(varint(8*n+op))
    for target in order:
        if target not in selected:
            v=rows[target]
            emit(WIRE,len(v));output.write(v)
        elif target in slots:
            slot=slots.pop(target)
            emit(GET,slot);heappush(free,slot)
        else:
            require(pos<=target,'selected original was discarded')
            skipped=0
            while pos<target:
                if pos in selected:
                    if skipped:emit(SKIP,skipped);skipped=0
                    if free:slot=heappop(free)
                    else:slot=next_slot;next_slot+=1
                    slots[pos]=slot;emit(PUT,slot)
                else:skipped+=1
                pos+=1
            if skipped:emit(SKIP,skipped)
            emit(DIRECT);pos+=1
    require(not slots and next_slot<=cap,'incorrect planned buffer allocation')
    emit(END)
    return output.getvalue()


class Relay:
    def __init__(self, stream, capacity, key, *, max_row, lane=None):
        require(take(stream,len(MAGIC))==MAGIC and type(capacity) is int and capacity>=0,'incorrect relay stream')
        self.stream,self.capacity,self.key,self.max_row=stream,capacity,key,max_row
        self.lane=lane or (lambda _:0)
        # The provider's packet is fixed independently of this local challenge.
        coin=randbelow(FIELD)
        self.observed=Product(coin);self.supplied=Product(coin)
        self.local=self.high=self.remote_bytes=self.commands=0
        self.complete=False

    def ordered(self, source):
        source=iter(source)
        held={}
        previous={}
        def check_order(value):
            channel=self.lane(value)
            key=self.key(value)
            require(channel not in previous or previous[channel]<key,'external replay order is not strict')
            previous[channel]=key
        def read():
            x=next(source,None)
            require(type(x) is bytes and len(x)<=self.max_row,'unavailable original emission')
            return x
        while True:
            word=natural(self.stream)
            op,arg=word%8,word//8
            self.commands+=1
            if op==END:
                require(not arg and not held and self.stream.read(1)==b'','incomplete or trailing relay data')
                for x in source:self.observed.add(x)
                require(self.observed.seal()==self.supplied.seal(),'remote rows do not equal the approved source')
                self.complete=True
                return
            if op==SKIP:
                require(arg>0,'empty source skip')
                for _ in range(arg):self.observed.add(read())
                continue
            if op==PUT:
                require(arg<self.capacity and arg not in held,'invalid relay slot write')
                held[arg]=read();self.high=max(self.high,len(held))
                continue
            if op==DIRECT:
                require(arg>0,'empty direct relay')
                for _ in range(arg):
                    value=read();check_order(value);self.local+=1
                    yield value
                continue
            if op==GET:
                require(arg in held,'missing retained emission')
                value=held.pop(arg);self.local+=1
            else:
                require(op==WIRE and arg<=self.max_row,'invalid literal replay command')
                value=take(self.stream,arg);self.supplied.add(value);self.remote_bytes+=len(value)
            check_order(value)
            yield value

    def stats(self):
        require(self.complete,'unfinished replay audit')
        return dict(relayed=self.local,resupplied=self.supplied.count,peak_slots=self.high,
                    literal_bytes=self.remote_bytes,instructions=self.commands)
