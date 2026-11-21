use super::{index, joint_binary, Hash};
use std::collections::BTreeMap;

/// Insert only new registered labels using the same authenticated Patricia cut as the ordinary map.
pub fn insert(root: Hash, changes: &mut [(Hash, Hash)], mut proof: &[u8]) -> Hash {
    if changes.is_empty() {
        assert!(proof.is_empty());
        return root;
    }
    changes.sort_unstable_by_key(|v| v.0);
    assert!(changes.windows(2).all(|v| v[0].0 < v[1].0));
    let empty = index::hash(b"BMEMPTY1");
    let mut known = BTreeMap::new();
    let old = joint_binary::decode(&mut proof, None, &mut known);
    assert!(proof.is_empty());
    assert_eq!(old.as_ref().map_or(empty, |n| n.hash), root);
    assert!(changes.iter().all(|v| !known.contains_key(&v.0)));
    joint_binary::merge(old.as_ref(), changes, empty)
}
