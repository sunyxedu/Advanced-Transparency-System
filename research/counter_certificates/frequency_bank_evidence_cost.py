"""Separate an already licensed old-index query from public history and original output transport."""

from contextlib import closing
from hashlib import sha256
import json

import catalog_output_conditioned
import compact_snapshot_hash
from check_frequency_bank_source import evidence,saved
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from flat_sorted_source import Material
from frequency_bank_crossover import GROUPED,ORIGINAL,OUT,frozen,verify_in_child
import frequency_bank_source as frequency
from multihead_repair_receiver import best_transport,wire
from ordered_catalog_cold_crossover import unpack
from ordered_catalog_receipt import query_packet
from original_extension_indexes import build_case
from packed_digit_runs import require
from snapshot_hash_archive import Archive
from vindex_external_audit import SourceValues


def size(data):
    packet,codec=best_transport(data)
    return dict(cbor_bytes=len(encode(data)),compressed_bytes=len(packet),codec=codec)


def price(name,proof,full):
    return dict(syntax=name,given_old_pin_and_output_bodies=size(proof),given_old_pin_only=size(full))


def main():
    job=frequency.prepare('sabre',464)
    db=build_case('sabre',464)
    archive=Archive(stride=2,top_level=3)
    material=Material(db,archive)
    result={}
    with closing(SourceValues(job.original.archive,existing=True)) as store:
        for label,prior in frozen().items():
            query=GROUPED/label/'query'
            q=decode(query.read_bytes());epoch,n,pin,key,lo,hi,last=q
            opening,answers=evidence(job,store,[*q,False])
            fq,bodies,empty=opening
            require(not empty,'comparison uses source-bound raw, without duplicate requested original membership')
            full_bh=unpack((ORIGINAL/label/'bplus.wire').read_bytes())
            signed=full_bh[2]
            _,n_signed=frequency.read_journal(job.expected,job.original.trust,signed,job.original.notes,compact=True)
            want=[n_signed,answers]
            require(sha256(encode(want)).hexdigest()==prior['answer_sha256'] and material.cuts[epoch].raw==pin,
                    'different protected source state')
            req=[(route(key),lo,hi,last)]
            snapshot=archive.snapshot(epoch)
            full=snapshot.prove(req,job.records)
            packed=compact_snapshot_hash.compact(snapshot.head,req,full)
            bplus=[]
            for name,candidate in [('full',full),('compact',packed)]:
                require(candidate[-1]==bodies,'B+ output bytes differ from original')
                verify_in_child('bplus',query,wire([*full_bh[:-1],candidate]),want)
                bplus.append(price(name,candidate[:-1],candidate))
            outer=unpack((GROUPED/label/'cut.wire').read_bytes())
            heads=job.original.history[epoch-1]
            hashes=[TreeHash.leaf(b) for b in bodies]
            direct=query_packet(heads,key,lo,hi,latest=last)
            derived=catalog_output_conditioned.query(heads,key,lo,hi,answers[-1][0] if last and answers else None,hashes)
            ordered=[]
            for tag,candidate in [(b'OCdirect',direct),(b'OCknown1',derived)]:
                verify_in_child('cut',query,wire([tag,outer[1],signed,candidate,bodies]),want)
                ordered.append(price(tag.decode(),[tag,candidate],[tag,candidate,bodies]))
            # A frequency proof carries its own native type inside the bytes.
            f=price('IncRead1/IncMiss1',fq,[fq,bodies])
            arms={'frequency':[f],'bplus':bplus,'ordered':ordered}
            minimum={arm:{scope:min(v[scope]['compressed_bytes'] for v in alternatives)
                          for scope in ('given_old_pin_and_output_bodies','given_old_pin_only')}
                     for arm,alternatives in arms.items()}
            result[label]=dict(arms=arms,minimum=minimum,returned_originals=prior['answer_rows'],
                               raw_bytes=sum(map(len,bodies)),external_signed_hash_only_link=size(signed),
                               bplus_additional_issuer_journal_and_issuance_opening=size(full_bh[3:5]),
                               frequency_extra_history_opening_bytes=0)
    saved(OUT/'old-pin-prices.json',result)
    print(json.dumps({k:v['minimum'] for k,v in result.items()}),flush=True)


if __name__=='__main__':
    main()
