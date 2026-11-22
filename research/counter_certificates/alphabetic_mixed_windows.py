"""Use a key-balanced gap proof and an occurrence-weighted membership proof in the same history session."""

import alphabetic_layout_menu as layouts
import alphabetic_source as source
from ct_balance_log import route
from packed_digit_runs import require
import rank_envelope_batch as ranks
import rank_inferred_batch as inferred
from rank_source_windows import original_queries
import shared_issuance_cover as issued
from shared_window_service import checked_requests


def edges(archive,queries,layout_index=None):
    keys=sorted(int.from_bytes(k,"big") for k in queries)
    absent=[k for k in keys if k not in archive.roots]
    present=[k for k in keys if k in archive.roots]
    require(absent and present,"both directory routes must be used")
    bitmap=bytearray((len(keys)+7)//8)
    for j,k in enumerate(keys):
        if k in archive.roots:
            bitmap[j//8]|=1<<(j%8)
    positive=archive.opening(present,weighted=True,layout_index=layout_index)
    if layout_index is not None:
        positive=[archive.menu.opening(layout_index),positive]
    return bytes(bitmap),archive.opening(absent),positive


def build(s,archive,kind,requests,tariff=ranks.Tariff(),*,layout_index=None):
    q,pins=original_queries(requests,archive.size,archive.raw)
    membership=[int.from_bytes(k,"big") in archive.roots for k in q]
    if not membership or not any(membership) or all(membership):
        present=bool(membership and all(membership))
        return source.build(s,archive,kind,requests,tariff,weighted=present,layout_index=layout_index if present else None)
    proof,price=source.history_proof(s.tree.at(archive.size),s.raw,archive,q,pins,tariff)
    branch=edges(archive,q,layout_index)
    ids=sorted({r[0] for r in requests})
    return [b"ASsplit3" if layout_index is not None else b"ASsplit2",s.catalogues[kind].prove(ids),*branch,proof],price


def read_proof(size,count,regular,weighted,q,pins,bitmap,negative,positive,body,*,verify_root=None):
    keys=sorted(int.from_bytes(k,"big") for k in q)
    require(type(bitmap) is bytes and len(bitmap)==(len(keys)+7)//8 and
            (not len(keys)%8 or bitmap[-1] < 1<<(len(keys)%8)),"invalid key route bitmap")
    absent,present=[],[]
    for j,k in enumerate(keys):
        (present if bitmap[j//8]>>(j%8)&1 else absent).append(k)
    require(absent and present,"noncanonical split root query")
    found,check=source.directory_read(count,regular,absent,negative)
    require(not found,"an allegedly absent key occurs in the certified source")
    check({})
    found,bind=source.directory_read(count,weighted,present,positive,weighted=True,verify_root=verify_root)
    require(found==set(present),"unproved positive key set")
    roots={k:([None] if int.from_bytes(k,"big") in found else []) for k in q}
    return inferred.read(size,roots,q,pins,body,bind_roots=bind)


def read(kind,verified,requests,packet):
    require(type(packet) is list and len(packet)==6 and packet[0] in (b"ASsplit2",b"ASsplit3") and
            verified.weighted is not None,"missing source or mixed key directory")
    tag,history,bitmap,absence,positive,proof=packet
    views=issued.verify(verified.native,sorted({r[0] for r in requests}),history)
    checked_requests(kind,requests,verified.native,views)
    q,pins=original_queries(requests,verified.size,verified.raw)
    check=None
    if tag==b"ASsplit3":
        require(verified.menus and type(positive) is list and len(positive)==2,"missing selected positive root")
        opening,positive=positive
        check=lambda value:layouts.check(verified.menu_root,verified.menus,opening,value)
    answers,stats=read_proof(verified.size,verified.count,verified.directory,verified.weighted,q,pins,
                             bitmap,absence,positive,proof,verify_root=check)
    return tuple(answers[route(k).to_bytes(32,"big"),n,lo,hi,last] for _,n,_,k,lo,hi,last,_ in requests),stats
