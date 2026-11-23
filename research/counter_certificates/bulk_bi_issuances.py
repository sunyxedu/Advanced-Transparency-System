"""Recover the original source carry and the exact original BI issuance catalogue from ordered native groups."""

from hashlib import sha256
from itertools import groupby
from struct import pack,Struct

import binary_historical_control as binary
import bulk_patricia_timelines as codecs
from checkpoint_service import State
from ct_cold_disclosure import TreeHash
from fork_checkpoint import EMPTY_CHAIN,append,source_journal
from packed_digit_runs import require
import rfc_source_batch as raw_batch


FIELD=Struct('>Q32s');COUNT=Struct('>QI');HASH=Struct('>32s')


class Tiles:
    def __init__(self,start,end):
        widths=raw_batch.aligned_widths(start,end);self.widths=iter(widths);self.end=start;self.current=None
        self.h=sha256(b'CPRAWS01'+pack('>I',len(widths)));self.advance()

    def advance(self):
        self.current=next(self.widths,None)
        if self.current:self.end+=self.current

    def add(self,h):self.h.update(h);self.advance()

    def root(self):
        require(self.current is None,'incomplete original raw tile forest');return self.h.digest()


def finish(folder,scratch,epochs,trust,stats,capacity,fanin):
    profile=trust.rules()
    require(trust.parts[2]==2 and profile.initial_vm==EMPTY_CHAIN and 0<epochs<min(1<<profile.bits,1<<32),
            'unsupported original cumulative BI mode, initialization, or publication count')
    flat=scratch/'ordered-groups.bin';unsorted=scratch/'unsorted-groups.bin'
    codecs.external_sort((data for data, in codecs.variable_records(unsorted,stats)),flat,None,capacity,fanin,stats)
    with (scratch/'counts.bin').open('wb') as counts:
        for prefix,records in groupby(codecs.variable_records(flat,stats),lambda v:v[0][:8]):
            total=sum(1 for _ in records);counts.write(prefix+pack('>I',total));stats['logical_write_bytes']+=COUNT.size
    stats['scan_write_blocks']+=codecs.blocks((scratch/'counts.bin').stat().st_size)
    counts=codecs.Peek(codecs.records(scratch/'counts.bin',COUNT,stats));groups=iter(codecs.variable_records(flat,stats))
    raw=codecs.records(folder/'raw-cuts',FIELD,stats);roots=codecs.records(folder/'roots',codecs.ROOT,stats)
    forests=codecs.records(scratch/'raw-forests.bin',HASH,stats)
    require(next(raw)==(0,TreeHash.empty) and next(roots)==(0,binary.genesis(profile).state.mapping),'bad native genesis')
    initial=last=binary.genesis(profile);chain=initial.vm;peaks=[];base=0
    with (folder/'issuance-vm').open('wb') as clocks,(folder/'issuance-merkle').open('wb') as directory:
        clocks.write(chain)
        for e,(end,raw_hash) in enumerate(raw,1):
            require(0<end-base<=1<<20,'unsupported original source frame')
            num=0
            if counts.value is not None and counts.value[0]==e:_,num=counts.take()
            require(num<=1<<24,'too many original group entries')
            size=pack('>I',num);names=sha256(b'CPGRPS01'+size);before=None
            for _ in range(num):
                data,=next(groups);s=data.index(0,8);name=data[8:s];entry=data[s+1:]
                require(int.from_bytes(data[:8],'big')==e and (before is None or before<name) and len(entry) in (73,89),'invalid named source group')
                before=name;names.update(entry)
            forest,=next(forests);ptr,mapping=next(roots)
            statement=b'CPSRC001'+profile.policy+pack('>QQ',base,end-base)+size+forest+names.digest()
            chain=append(chain,statement);clocks.write(chain)
            state=State(end,raw_hash,mapping);node=binary.record(profile,e,state,chain);directory.write(node);count=e-1
            while count&1:node=TreeHash.join(peaks.pop(),node);directory.write(node);count>>=1
            peaks.append(node);base=end
            # The complete native history root need only be finalized once. Perfect subtrees serve earlier openings.
        require(counts.value is None and next(groups,None) is None and next(raw,None) is None and next(roots,None) is None
                and next(forests,None) is None,'different source/history extent')
    if peaks:
        history=peaks[-1]
        for left in reversed(peaks[:-1]):history=TreeHash.join(left,history)
        last=binary.Endpoint(epochs,state,chain,history)
    (folder/'carry.journal').write_bytes(source_journal(profile.policy,base,epochs,chain))
    claim=b'BIclaim1'+bytes([trust.parts[2],profile.bits])+profile.scope+trust.raw_image+initial.wire()+last.wire()
    (folder/'ordinary.journal').write_bytes(claim)
    for name in ('issuance-vm','issuance-merkle','carry.journal','ordinary.journal'):
        n=(folder/name).stat().st_size;stats['archive_bytes_written']+=n;stats['scan_write_blocks']+=codecs.blocks(n)
