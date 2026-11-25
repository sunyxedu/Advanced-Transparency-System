"""Give every role the same whole-message and split Brotli/XZ/Zstd choices."""

from pathlib import Path
import json
import lzma
import sys
from hashlib import sha256
from time import process_time

from compare_backward_service import unpack,receive
from compare_backward_origin import answer_hash
from compare_backward_workload import AREA,decompress,compress
from external_prefix_caps import encode,decode
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from request_dictionary_transport import brotli


def raw_pack(source):
    raw=encode(source);length=len(raw).to_bytes(4,'big')
    simple,_=compress(source)
    choices=[(simple,'normal'),(b'CB'+length+brotli(raw,b''),'brotli11'),(b'CX'+length+lzma.compress(raw,preset=9),'xz9')]
    packet,mode=min(choices,key=lambda a:len(a[0]))
    if packet[:2]==b'CB':d=brotli(packet[6:],b'',int.from_bytes(packet[2:6],'big'))
    elif packet[:2]==b'CX':d=lzma.decompress(packet[6:])
    else:d=encode(decompress(packet))
    require(d==raw,'strong compression changed originating bytes')
    return packet,mode


def checked(scope,ask,semantic,common,previous):
    whole,codec=best_transport([semantic,common])
    rows,rc=best_transport(common)
    h,hc=best_transport(semantic)
    label,pkt=min((('whole/'+codec,whole),('split/'+rc+'+'+hc,b'SD'+len(h).to_bytes(4,'big')+h+rows)),key=lambda x:len(x[1]))
    if pkt[:2]==b'SD':
        n=int.from_bytes(pkt[2:6],'big');s=transport(pkt[6:6+n]);r=transport(pkt[6+n:])
    else:s,r=transport(pkt)
    require((s,r)==(semantic,common),'strong cold demultiplexing failed')
    reduced,_=compress([s,r]);actual=receive(scope,ask,reduced)
    if len(previous)<len(pkt):
        require(receive(scope,ask,previous)==actual,'previous codec changed the actual answer')
        label,pkt='previous whole/split',previous
    return dict(bytes=len(pkt),codec=label,answers_hash=answer_hash(actual),standalone_index=len(h),standalone_index_codec=hc,
                prior_matched_whole_or_split=len(previous))


def run(case):
    f=AREA/case;qs=decode((f/'schedule').read_bytes());results=json.loads((f/'comparison.json').read_bytes())
    e=max(q[1] for q in qs);scope=decode((f/f'compile-{e}.scopes').read_bytes())[-1]
    report={};boot=None;boot_mode=None;price={}
    for i,q in enumerate(qs):
        if q[1]!=e or q[0] not in ('mixed','absence','latest-hot','multikey-window'): continue
        report[q[0]]={}
        for arm in ('rd','hyp','vi','fq','avl'):
            packet=(f/'packets'/f'{i}.{arm}').read_bytes();semantic,common=unpack(packet)
            z=checked(scope,q,semantic,common,packet)
            require(z['answers_hash']==results['prices'][i]['answers_sha256'],'different actual response under same codecs')
            report[q[0]][arm]=z
            if q[0]=='mixed':
                suffix,codec=best_transport([b'RDbt1',q,[semantic]])
                price[arm]=dict(suffix_codec=codec,suffix_bytes=len(suffix),suffix=suffix)
    source=decompress((f/f'source-{e}').read_bytes())
    direct,codec=best_transport([b'RDbt1',next(q for q in qs if q[1]==e and q[0]=='mixed'),[]])
    price['direct']=dict(suffix_codec=codec,suffix_bytes=len(direct),suffix=direct)
    begin=process_time()
    if (f/'strong-source').exists():
        boot=(f/'strong-source').read_bytes();boot_mode={b'CB':'brotli11',b'CX':'xz9'}.get(boot[:2],'normal')
        raw=encode(source)
        check=(brotli(boot[6:],b'',int.from_bytes(boot[2:6],'big')) if boot[:2]==b'CB' else
               lzma.decompress(boot[6:]) if boot[:2]==b'CX' else encode(decompress(boot)))
        require(raw==check,'retained source differs')
    else:
        boot,boot_mode=raw_pack(source);(f/'strong-source').write_bytes(boot)
    boot_s=process_time()-begin
    full=json.loads((f/'first-reader.json').read_bytes())['complete_individual_bytes']
    for arm,p in price.items():
        suffix=p.pop('suffix');pkt=b'FB'+len(boot).to_bytes(4,'big')+boot+suffix
        n=int.from_bytes(pkt[2:6],'big');require(sha256(pkt[6:6+n]).digest()==sha256(boot).digest() and transport(pkt[6+n:])[0]==b'RDbt1','wire changed')
        p.update(split_bytes=len(pkt),split_sha256=sha256(pkt).hexdigest(),whole_zstd_bytes=full[arm]['bytes'],
                 available_bytes=min(len(pkt),full[arm]['bytes']))
    (f/'strong-codecs.json').write_text(json.dumps(dict(final_held=report,bootstrap_codec=boot_mode,bootstrap_bytes=len(boot),
            bootstrap_encode_verify_cpu_s=boot_s,complete_final_mixed=price),indent=2)+'\n')
    print(case,boot_mode,len(boot),{arm:p['available_bytes'] for arm,p in price.items()},flush=True)


if __name__=='__main__':run(sys.argv[1])
