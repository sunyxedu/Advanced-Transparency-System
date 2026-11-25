"""A detached same-head reader with independently installed held map and raw pins."""

from external_prefix_caps import decode,encode
from grouped_incidence_avl import Pin as Ordered
from incidence_directory import Pin as Packed
from multikey_incidence_controls import check
from packed_digit_runs import require


def read(public,wire):
    scheme,epoch,t,raw,fields,queries=public
    require(type(epoch)is int and epoch>0 and type(t)is int and t>0 and type(raw)is bytes and len(raw)==32,
            "invalid caller checkpoint")
    if scheme=="vindex":
        from multikey_incidence_vindex import read as vindex
        return vindex(t,raw,fields,queries,wire)
    require(scheme in ("ordered","fixed","frequency"),"unknown enrolled native map")
    pin=Ordered(*fields) if scheme=="ordered" else Packed(*fields)
    return check(scheme,pin,t,raw,queries,wire)


if __name__=="__main__":
    import sys
    public,packets=decode(sys.stdin.buffer.read())
    # The same installed role reads all alternative packets afresh; no previous result is used as evidence.
    result=[read(public,blob) for blob in packets]
    sys.stdout.buffer.write(encode(result))
