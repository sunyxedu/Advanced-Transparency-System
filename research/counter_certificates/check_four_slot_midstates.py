"""Give every native layout the same complete-block SHA-256 prefix-state cache and verify its true archived digests."""

from collections import Counter
from hashlib import sha256
import json
from struct import pack

from check_four_slot_traffic import LINKED,LinkedReader
from check_four_slot_workloads import OUT
from four_slot_archive import reload
from packed_digit_runs import require


def hash_prefixes(expressions):
    empty=sha256();states={};uses=Counter();blocks=whole=terminals=0
    for source,expected in expressions:
        prior=empty;last=0
        for i in range(64,len(source)+1,64):
            prefix=source[:i];uses[prefix]+=1
            if prefix not in states:
                state=prior.copy();state.update(source[last:i]);states[prefix]=state;blocks+=1
            prior=states[prefix];last=i
        final=prior.copy();final.update(source[last:])
        require(final.digest()==expected,'cached SHA-256 does not reconstruct original persisted node')
        padding=(len(source)-last+9+63)//64;blocks+=padding;whole+=(len(source)+9+63)//64;terminals+=1
    repeated=[p for p in uses if uses[p]>1]
    return dict(whole_blocks=whole,prefix_cached_blocks=blocks,saved=whole-blocks,completed_nodes=terminals,
                all_prefixes=len(states),all_prefix_chaining_bytes=32*len(states),
                literal_key_plus_value_bytes=sum(len(p)+32 for p in states),repeated_prefixes=len(repeated),
                clairvoyant_repeat_only_chaining_bytes=32*len(repeated))


def named(a):
    for i in range(1,len(a.nodes)):
        key,children=a.nodes[i]
        if key is None:
            address,h=children;source=b'BMLEAF01'+address.to_bytes(32,'big')+h.encode()[1:]
        else:
            s=key;axis=a.layout.prefix
            if not s.kind:
                header=b'BMFORK01'+bytes([s.bit]) if not axis else b'BPfork01'+pack('>HH',axis,s.bit)
            elif s.kind==1:header=b'QFdigit1'+pack('>HHB',axis,s.bit,sum(s.masks))
            else:header=b'QFslots1'+pack('>HHHHB',axis,s.bit,s.left+1,s.right+1,s.arity)+bytes(s.masks)
            source=header+b''.join(a.hashes[v] for v in children)
        yield source,a.hashes[i]


def linked(a):
    for i,node in enumerate(a.nodes[1:],1):
        if a.wide:
            form,children=node
            if form<0:k,nxt,h=children
        else:
            tag,first,second=node;form=0 if tag else -1
            if tag:children=(first,second)
            else:k=first;nxt,h=second
        if form<0:source=b'\2'+k.to_bytes(32,'big')+nxt.to_bytes(32,'big')+h
        else:
            header=b'\1' if not form else b'QFjoint1'+bytes([form])
            source=header+b''.join(a.hashes[v] for v in children)
        yield source,a.hashes[i]


def main():
    out={}
    for label,epochs in (('go0',270),('sabre32',260),('argon32',768)):
        results={};area=OUT/label
        for file in sorted(area.glob('*/directory')):
            where=file.parent;cost=json.loads((where/'measured.json').read_text())
            v=hash_prefixes(named(reload(file.read_bytes())))
            require(v['whole_blocks']==cost['cached_sha_blocks'],'changed whole-digest tariff')
            results[where.name]=v
        for file in sorted(area.glob('traffic-*.json')):
            cost=json.loads(file.read_text())
            if 'method' not in cost:continue
            key=cost['method']+'-'+cost['policy'];where=LINKED/('four-'+label)/(key+'-linked')
            for wide in (False,True):
                v=hash_prefixes(linked(LinkedReader(where,epochs,wide)));results[key+('-wide' if wide else '-binary')]=v
                require(v['whole_blocks']==cost['physical_blocks' if wide else 'binary_blocks'],'changed whole traffic tariff')
        out[label]=results
    (OUT/'midstates.json').write_text(json.dumps(out,indent=2)+'\n')
    for label,values in out.items():
        axis='hash-' if label=='go0' else 'lex-'
        print(label,{name:(values[name]['whole_blocks'],values[name]['prefix_cached_blocks']) for name in
            (axis+'binary',axis+'radix4',axis+'paired',axis+'future-best','best-first-future-wide')})


if __name__=='__main__':main()
