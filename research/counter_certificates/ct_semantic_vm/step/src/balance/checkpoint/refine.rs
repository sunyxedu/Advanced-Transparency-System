use super::{core::Group,history::read_compact,History,Row};
use std::io::Read;

pub(super) fn packets(input:&mut impl Read,base:u64,count:u64,stride:u32,rows:&[Row])->Vec<Vec<Row>> {
    let width=u64::from(stride);
    assert!(width>0 && count>0 && count<=1<<20);
    let end=base.checked_add(count).unwrap();
    let mut groups=vec![vec![];usize::try_from(count.div_ceil(width)).unwrap()];
    let mut seen=std::collections::BTreeSet::new();
    for &(key,origin) in rows {
        assert!(seen.insert(key) && base<=origin.first && origin.last<end);
        let mut current=None;
        let mut group=Group::default();
        let mut stack=vec![origin];
        while let Some(h)=stack.pop() {
            let i=usize::try_from((h.first-base)/width).unwrap();
            if (h.last-base)/width!=i as u64 {
                let (l,r)=(read_compact(input),read_compact(input));
                assert_eq!(History::join(l,r),h);
                stack.push(r);
                stack.push(l);
            } else {
                if let Some(j)=current {
                    if i!=j {
                        assert!(j<i);
                        let packet:&mut Vec<Row>=&mut groups[j];
                        packet.push((key,group.root()));
                        group=Group::default();
                    }
                }
                group.push(h);
                current=Some(i);
            }
        }
        groups[current.unwrap()].push((key,group.root()));
    }
    groups
}
