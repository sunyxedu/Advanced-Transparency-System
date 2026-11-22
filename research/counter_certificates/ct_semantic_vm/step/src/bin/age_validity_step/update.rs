//! Apply chronological occurrence and gap changes against one authenticated old birth-order root.
use crate::wire::{h, hash, Hash, Input};
use std::collections::BTreeMap;

#[allow(dead_code)]
#[path = "../../age_geometry.rs"]
mod age_geometry;
#[path = "../covering_history/capacities.rs"]
mod capacities;

type Cell = (u64, Hash);

fn join(a: Cell, b: Cell) -> Cell {
    (a.0.checked_add(b.0).unwrap(),
     h(b"ASbranch", &[&a.0.to_be_bytes(), &a.1, &b.0.to_be_bytes(), &b.1]))
}

#[derive(Clone, Copy)]
enum Body {
    Event(Hash, u64, Hash),
    Gap(Option<Hash>, Option<Hash>, u64),
}

#[derive(Clone, Copy)]
struct Record {
    body: Body,
    until: u64,
}

impl Record {
    fn open(body: Body) -> Self {
        Self { body, until: 0 }
    }

    fn parse(r: &mut Input, old_size: u64) -> Self {
        let body = match r.byte() {
            1 => {
                let key = r.hash();
                let pos = r.u64();
                assert!(pos < old_size);
                Body::Event(key, pos, r.hash())
            }
            0 => {
                let bits = r.byte();
                assert!(bits < 4);
                let low = (bits & 1 != 0).then(|| r.hash());
                let high = (bits & 2 != 0).then(|| r.hash());
                let start = r.u64();
                assert!(start <= old_size && low.zip(high).is_none_or(|(a,b)| a < b));
                Body::Gap(low, high, start)
            }
            _ => panic!("unexpected old validity anchor kind"),
        };
        Self::open(body)
    }

    fn covers(&self, k: Hash) -> bool {
        match self.body {
            Body::Event(key, _, _) => key == k,
            Body::Gap(lo, hi, _) => lo.is_none_or(|v| v < k) && hi.is_none_or(|v| k < v),
        }
    }

    fn digest(&self) -> Hash {
        match self.body {
            Body::Event(key, pos, chain) => h(b"AVev01",
                &[&key, &pos.to_be_bytes(), &self.until.to_be_bytes(), &chain]),
            Body::Gap(lo, hi, start) => {
                let bits = u8::from(lo.is_some()) | (u8::from(hi.is_some()) << 1);
                h(b"AVgap1", &[&[bits], lo.as_ref().map_or(&[][..], |v| &v[..]),
                    hi.as_ref().map_or(&[][..], |v| &v[..]), &start.to_be_bytes(), &self.until.to_be_bytes()])
            }
        }
    }

    fn retire(&mut self, at: u64) -> Body {
        assert_eq!(self.until, 0);
        self.until=at;
        self.body
    }
}

struct Anchor {
    id: u64,
    original: Hash,
    now: Record,
}

#[derive(Clone, Copy)]
enum Slot {
    Old(usize),
    New(usize),
}

fn item<'a>(slot: Slot, anchors: &'a mut [Anchor], fresh: &'a mut [Record]) -> &'a mut Record {
    match slot {
        Slot::Old(i) => &mut anchors[i].now,
        Slot::New(i) => &mut fresh[i],
    }
}

struct Cut<'a> {
    shape: age_geometry::Geometry,
    old_n: u64,
    old_root: Hash,
    fresh: &'a [Record],
    hidden: Input<'a>,
}

impl Cut<'_> {
    fn visit(&mut self, a: u64, e: u64, anchors: &[Anchor]) -> (Option<Cell>,Cell) {
        if e<=self.old_n && anchors.is_empty() {
            let root = if a==0 && e==self.old_n { self.old_root } else { self.hidden.hash() };
            return (Some((e-a,root)),(e-a,root));
        }
        if e==a+1 {
            if a<self.old_n {
                assert!(anchors.len()==1 && anchors[0].id==a);
                return (Some((1,anchors[0].original)),(1,anchors[0].now.digest()));
            }
            assert!(anchors.is_empty());
            return (None,(1,self.fresh[usize::try_from(a-self.old_n).unwrap()].digest()));
        }
        let k=self.shape.split(a,e);
        let i=anchors.partition_point(|v| v.id<k);
        let (old_a,new_a)=self.visit(a,k,&anchors[..i]);
        let (old_b,new_b)=self.visit(k,e,&anchors[i..]);
        let previous=match (old_a,old_b) {
            (Some(l),Some(r))=>Some(join(l,r)),
            (l,r)=>l.or(r),
        };
        (previous,join(new_a,new_b))
    }
}

pub(crate) fn apply(r: &mut Input, old_n: u64, old_distinct: u32, old_root: Hash, old_size: u64,
                    rows: &[(Hash,u64,Hash)], order: &[usize]) -> (u32,Hash) {
    assert_eq!(rows.len(),order.len());
    assert!(old_n>=1+3*u64::from(old_distinct));
    let prior_p=old_n-1-2*u64::from(old_distinct);
    assert!(prior_p.checked_add(rows.len() as u64).unwrap()<=u64::from(u32::MAX));
    let n=r.u32() as usize;
    assert!(n<=rows.len());
    let mut anchors=Vec::with_capacity(n);
    let mut prev=None;
    let mut gaps=BTreeMap::new();
    for i in 0..n {
        let id=r.u64();
        assert!(id<old_n && prev.is_none_or(|before| before<id));
        prev=Some(id);
        let now=Record::parse(r,old_size);
        if let Body::Gap(low,_,_)=now.body {
            gaps.insert((i,low),Slot::Old(i));
        }
        anchors.push(Anchor{id,original:now.digest(),now});
    }
    if rows.is_empty() {
        assert!(r.field().is_empty());
        return (old_distinct,old_root);
    }
    let mut lookup=Vec::new();
    let mut used=vec![false;n];
    let mut which=Vec::with_capacity(rows.len());
    let mut prior=None;
    for &(key,pos,_) in rows {
        assert!(pos>=old_size && prior.is_none_or(|v| v<(key,pos)));
        if prior.is_none_or(|(p,_)| p!=key) {
            let k=r.u32() as usize;
            assert!(anchors[k].now.covers(key));
            lookup.push(k);
            used[k]=true;
        }
        which.push(lookup.len()-1);
        prior=Some((key,pos));
    }
    assert!(used.into_iter().all(|v| v));
    let mut fresh=Vec::<Record>::new();
    let mut last=vec![None;lookup.len()];
    let mut distinct=old_distinct;
    let initial=hash(b"KCh0");
    let mut previous=None;
    for &idx in order {
        let (key,pos,raw)=rows[idx];
        assert!(previous.is_none_or(|q| q<(pos,idx)));
        previous=Some((pos,idx));
        let route=which[idx];
        let anchor=lookup[route];
        let first=last[route].is_none();
        let entry=last[route].map_or(Slot::Old(anchor),Slot::New);
        let now=pos.checked_add(1).unwrap();
        let (before,state,new_key)=match item(entry,&mut anchors,&mut fresh).body {
            Body::Event(k,p,s)=>{
                assert!(k==key && p<pos);
                item(entry,&mut anchors,&mut fresh).retire(now);
                (p.checked_add(1).unwrap(),s,false)
            }
            Body::Gap(_,_,_)=>{
                assert!(first);
                (0,initial,true)
            }
        };
        let chain=h(b"KCh1",&[&before.to_be_bytes(),&state,&pos.to_be_bytes(),&raw]);
        last[route]=Some(fresh.len());
        fresh.push(Record::open(Body::Event(key,pos,chain)));
        if new_key {
            let (&(owner,low),&gap)=gaps.range(..(anchor,Some(key))).next_back().unwrap();
            assert_eq!(owner,anchor);
            let old=item(gap,&mut anchors,&mut fresh);
            assert!(old.covers(key));
            let Body::Gap(a,b,_) = old.retire(now) else {panic!("expected current split gap")};
            assert_eq!(a,low);
            gaps.insert((owner,a),Slot::New(fresh.len()));
            fresh.push(Record::open(Body::Gap(a,Some(key),now)));
            assert!(gaps.insert((owner,Some(key)),Slot::New(fresh.len())).is_none());
            fresh.push(Record::open(Body::Gap(Some(key),b,now)));
            distinct=distinct.checked_add(1).unwrap();
        }
    }
    assert!(anchors.iter().all(|a| a.now.until!=0));
    let total=old_n.checked_add(fresh.len() as u64).unwrap();
    assert_eq!(total,1+prior_p+rows.len() as u64+2*u64::from(distinct));
    let shape=age_geometry::Geometry::new(total,capacities::CAPACITY);
    let mut cut=Cut{shape,old_n,old_root,fresh:&fresh,hidden:Input(r.field())};
    let (old,new)=cut.visit(0,total,&anchors);
    assert!(old==Some((old_n,old_root)) && new.0==total);
    cut.hidden.done();
    (distinct,new.1)
}
