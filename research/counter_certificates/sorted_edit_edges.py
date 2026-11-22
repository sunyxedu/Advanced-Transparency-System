"""Independent edit interval statements and an online prefix schedule over equal end/start states."""

from struct import pack

from monotone_graph import field
from packed_digit_runs import require
from sorted_batch_edit import generate
from sorted_edit_source import peaks


def point(material,epoch):
    return material.cuts[epoch].wire()+material.catalogue.at(epoch).root


def statement(image,material,start,stop):
    return b'ETedge01'+image+material.policy+point(material,start)+point(material,stop)


def leaf(image,source,material,archive,start,stop):
    require(0<=start<stop<len(material.cuts),'invalid historical edge')
    old=material.cuts[start]
    data=bytearray(b'ETopen01'+image+material.policy+point(material,start)+pack('>I',stop-start))
    data.extend(peaks(source.tree.at(old.size),old.size)+peaks(material.catalogue.at(start),start))
    sizes=[]
    for t in range(start,stop):
        witness=generate(archive.snapshot(t),archive.snapshot(t+1),material.records[t])
        data.extend(material.frames[t]+material.openings[t]+field(witness))
        sizes.append(len(witness))
    return bytes(data),statement(image,material,start,stop),sizes


def combine(image,policy,left,right):
    prefix=b'ETedge01'+image+policy
    point_size=4+8+32+32+8+32+32
    require(all(v.startswith(prefix) and len(v)==len(prefix)+2*point_size for v in (left,right)),
            'incorrect source edge authority or length')
    require(left[-point_size:]==right[len(prefix):len(prefix)+point_size],'different adjacent source state')
    return b'ETjoin01'+image+policy+field(left)+field(right),left[:-point_size]+right[-point_size:]


def prefix_schedule(n):
    """Binary intervals can be certified as soon as their own final release is known."""
    require(type(n) is int and n>=0,'invalid issuance count')
    joins=[]
    depths={(t,t+1):0 for t in range(n)}
    for end in range(1,n+1):
        width=1
        while end%(2*width)==0:
            a=(end-2*width,end-width); b=(end-width,end)
            joins.append((a,b))
            depths[a[0],end]=max(depths[a],depths[b])+1
            width*=2
        if end!=width:
            a=(0,end-width); b=(end-width,end)
            joins.append((a,b))
            depths[0,end]=max(depths[a],depths[b])+1
    return joins,[depths[0,t] for t in range(1,n+1)]
