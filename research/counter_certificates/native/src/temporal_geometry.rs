//! Immutable prefix/suffix table births and original-count range covers.
//! u128 is only for conceptual radix parents that straddle the usize boundary.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemporalKind { Leaf, Prefix(u16), Suffix(u16) }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TemporalRef { pub height: u32, pub start: usize, pub kind: TemporalKind }

pub(crate) fn radix(a: u8) -> Option<usize> { (1..=8).contains(&a).then(|| 1usize << a) }

impl TemporalRef {
    pub fn bounds(self, a: u8) -> Option<(usize,usize)> {
        let r = radix(a)? as u128;
        if self.height == 0 {
            return (self.kind == TemporalKind::Leaf).then_some(())
                .and_then(|_| Some((self.start,self.start.checked_add(1)?)));
        }
        if self.height > usize::BITS.div_ceil(a as u32) { return None; }
        let child = 1u128.checked_shl((a as u32).checked_mul(self.height-1)?)?;
        let width = child*r; let start = self.start as u128;
        if start%width != 0 { return None; }
        let (begin,end) = match self.kind {
            TemporalKind::Prefix(i) if i > 0 && i as u128 <= r => (start,start+(i as u128)*child),
            TemporalKind::Suffix(i) if i > 0 && (i as u128) < r => (start+(i as u128)*child,start+width),
            _ => return None,
        };
        Some((usize::try_from(begin).ok()?,usize::try_from(end).ok()?))
    }
    pub fn manifest_slot(self, a: u8) -> Option<(usize,usize)> {
        let (_,end) = self.bounds(a)?;
        if self.height == 0 { return None; }
        let r = radix(a)?;
        let offset = (self.height as usize-1)*r+match self.kind { TemporalKind::Suffix(i) => i as usize,_ => 0 };
        if offset >= temporal_birth_count(a,end)? { return None; }
        Some((end-1,offset))
    }
}

pub fn temporal_birth_count(a: u8, end: usize) -> Option<usize> {
    let r = radix(a)?;
    if end == 0 { return None; }
    Some(r*(end.trailing_zeros() as usize/a as usize)+1)
}

pub fn temporal_births(a: u8, end: usize) -> Option<Vec<TemporalRef>> {
    let r = radix(a)?;
    let expected = temporal_birth_count(a,end)?;
    let mut out = Vec::with_capacity(expected);
    let complete = end.trailing_zeros()/a as u32;
    for height in 1..=complete+1 {
        let child = 1u128 << (a as u32*(height-1));
        let width = child*(r as u128);
        let start = ((end as u128-1)/width)*width;
        let index = (end as u128-start)/child;
        out.push(TemporalRef { height,start:start as usize,kind:TemporalKind::Prefix(index as u16) });
        if index == r as u128 {
            for i in 1..r { out.push(TemporalRef { height,start:start as usize,kind:TemporalKind::Suffix(i as u16) }); }
        }
    }
    (out.len() == expected).then_some(out)
}

fn whole(height: u32, start: u128, r: usize) -> Option<TemporalRef> {
    Some(TemporalRef { height,start:usize::try_from(start).ok()?,
        kind:if height == 0 { TemporalKind::Leaf } else { TemporalKind::Prefix(r as u16) } })
}
fn prefix(a: u8, r: usize, height: u32, start: u128, end: u128, out: &mut Vec<TemporalRef>) -> Option<()> {
    let width = 1u128.checked_shl(a as u32*height)?;
    if end == start+width { out.push(whole(height,start,r)?); return Some(()); }
    let child = width/(r as u128);
    if child == 0 || end <= start || end > start+width { return None; }
    let q = (end-start)/child; let tail = (end-start)%child;
    if q > 0 { out.push(TemporalRef { height,start:usize::try_from(start).ok()?,kind:TemporalKind::Prefix(q as u16) }); }
    if tail > 0 { prefix(a,r,height-1,start+q*child,end,out)?; }
    Some(())
}
fn suffix(a: u8, r: usize, height: u32, start: u128, begin: u128, out: &mut Vec<TemporalRef>) -> Option<()> {
    if begin == start { out.push(whole(height,start,r)?); return Some(()); }
    if height == 0 { return None; }
    let child = 1u128.checked_shl(a as u32*(height-1))?;
    let i = (begin-start)/child; let tail = (begin-start)%child;
    if tail == 0 {
        out.push(TemporalRef { height,start:usize::try_from(start).ok()?,kind:TemporalKind::Suffix(i as u16) });
    } else {
        suffix(a,r,height-1,start+i*child,begin,out)?;
        if i+1 < r as u128 { out.push(TemporalRef { height,start:usize::try_from(start).ok()?,kind:TemporalKind::Suffix((i+1) as u16) }); }
    }
    Some(())
}

pub fn temporal_cover(a: u8, lower: usize, upper: usize) -> Option<Vec<TemporalRef>> {
    let r = radix(a)?;
    if lower > upper { return None; }
    if lower == upper { return Some(Vec::new()); }
    let mut out = Vec::new();
    if lower == 0 {
        let height = (usize::BITS-(upper-1).leading_zeros()).div_ceil(a as u32);
        prefix(a,r,height,0,upper as u128,&mut out)?;
    } else {
        let height = (usize::BITS-(lower^(upper-1)).leading_zeros()).div_ceil(a as u32);
        if height == 0 { out.push(whole(0,lower as u128,r)?); }
        else {
            let width = 1u128 << (a as u32*height);
            let start = (lower as u128/width)*width;
            if lower as u128 == start && upper as u128 == start+width { out.push(whole(height,start,r)?); }
            else {
                let child = width/(r as u128);
                let left = (lower as u128-start)/child; let right = (upper as u128-1-start)/child;
                suffix(a,r,height-1,start+left*child,lower as u128,&mut out)?;
                for i in left+1..right { out.push(whole(height-1,start+i*child,r)?); }
                prefix(a,r,height-1,start+right*child,upper as u128,&mut out)?;
            }
        }
    }
    let mut cursor = lower;
    for &reference in &out {
        let (begin,end) = reference.bounds(a)?;
        if begin != cursor || end > upper { return None; }
        cursor = end;
    }
    (cursor == upper).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    fn id(r: TemporalRef) -> (u32,usize,u8,u16) {
        let (tag,index) = match r.kind { TemporalKind::Leaf => (0,0),TemporalKind::Prefix(i) => (1,i),TemporalKind::Suffix(i) => (2,i) };
        (r.height,r.start,tag,index)
    }
    #[test]
    fn temporal_geometry_births_and_all_original_ranges_match_literal_retention() {
        for a in 1..=5 {
            let r = 1usize << a; let mut retained = BTreeSet::new(); let mut mass = 0u128;
            for count in 1..=129 {
                for (offset,reference) in temporal_births(a,count).unwrap().into_iter().enumerate() {
                    let (begin,end) = reference.bounds(a).unwrap(); assert_eq!(end,count);
                    assert!(retained.insert(id(reference))); assert_eq!(reference.manifest_slot(a),Some((count-1,offset)));
                    mass += (end-begin) as u128;
                }
                let mut expected_k = 0; let mut expected_m = 0u128; let mut child = 1;
                while child <= count {
                    let full = count/(r*child); let q = (count/child)%r;
                    expected_k += full*(2*r-1)+q;
                    expected_m += (child as u128)*(full*r*r+q*(q+1)/2) as u128;
                    child *= r;
                }
                assert_eq!(retained.len(),expected_k); assert_eq!(mass,expected_m);
                for lower in 0..count {
                    let cover = temporal_cover(a,lower,count).unwrap();
                    let h = (usize::BITS-count.leading_zeros()).div_ceil(a as u32) as usize;
                    assert!(cover.len() <= 2*h+r);
                    if lower == 0 { assert!(cover.len() <= h); }
                    for reference in cover { assert!(reference.height == 0 || retained.contains(&id(reference))); }
                }
            }
        }
    }
    #[test]
    fn temporal_geometry_conceptual_parents_cross_the_machine_word_boundary() {
        for a in 1..=8 {
            for end in [1,2,3,usize::MAX/2,usize::MAX/2+1,usize::MAX-1,usize::MAX] {
                let births = temporal_births(a,end).unwrap();
                for (offset,reference) in births.iter().copied().enumerate() {
                    assert_eq!(reference.bounds(a).unwrap().1,end);
                    assert_eq!(reference.manifest_slot(a),Some((end-1,offset)));
                }
                for start in [0,1,end/2,end.saturating_sub(1),end] {
                    let cover = temporal_cover(a,start,end).unwrap();
                    let mut cursor = start;
                    for reference in cover {
                        let (lo,hi) = reference.bounds(a).unwrap(); assert_eq!(lo,cursor); cursor = hi;
                        if reference.height > 0 {
                            let (born,offset) = reference.manifest_slot(a).unwrap();
                            assert_eq!(temporal_births(a,born+1).unwrap()[offset],reference);
                        }
                    }
                    assert_eq!(cursor,end);
                }
            }
        }
        assert!(temporal_cover(0,0,1).is_none()); assert!(temporal_cover(9,0,1).is_none());
        assert!(temporal_cover(1,2,1).is_none()); assert!(temporal_births(1,0).is_none());
        assert!(TemporalRef { height:0,start:usize::MAX,kind:TemporalKind::Leaf }.bounds(1).is_none());
        assert!(TemporalRef { height:usize::BITS+1,start:0,kind:TemporalKind::Prefix(1) }.bounds(1).is_none());
    }
}
