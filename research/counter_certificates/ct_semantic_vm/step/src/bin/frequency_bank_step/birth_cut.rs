// Extend the exact enrolled AVL using only the prior native cut and new births.
impl Births<'_> {
    pub fn extend_cut(&mut self, r: &mut Input, keys: &[u32], old_n: u64, pin: Hash) -> Hash {
        if keys.is_empty() {
            return pin;
        }
        let mut old = None;
        let mut stops = Vec::new();
        if old_n == 0 {
            assert_eq!(pin, self.empty);
        } else {
            let count = r.u32() as usize;
            assert!(count > 0 && count as u64 <= old_n);
            let mut stack = Vec::new();
            for _ in 0..count.checked_mul(2).unwrap() - 1 {
                match r.byte() {
                    0 => {
                        let n = r.u64();
                        let height = r.u32();
                        assert!(
                            n > 0
                                && u64::from(height) < n
                                && height >= 64 - (n - 1).leading_zeros()
                        );
                        let a = r.u32();
                        let b = if n > 1 {
                            let b = r.u32();
                            assert!(a < b);
                            b
                        } else {
                            a
                        };
                        let body = r.hash();
                        let head = self.hashes.head(n, height, (a, 0), (b, 0), body);
                        stops.push((a, b));
                        stack.push(Rc::new(Branch {
                            head,
                            children: None,
                        }));
                    }
                    1 => {
                        let b = stack.pop().unwrap();
                        let a = stack.pop().unwrap();
                        stack.push(self.make(a, b));
                    }
                    _ => panic!("unknown old birth frontier instruction"),
                }
            }
            assert!(stack.len() == 1 && stops.len() == count);
            let tree = stack.pop().unwrap();
            assert_eq!((tree.head.n, tree.head.digest), (old_n, pin));
            old = Some(tree);
        }
        let mut i = 0;
        let mut j = 0;
        let mut runs: Vec<(bool, u32)> = Vec::new();
        while i < stops.len() || j < keys.len() {
            let (fresh, end) = if j == keys.len() || (i < stops.len() && stops[i].1 < keys[j]) {
                let end = stops[i].1;
                i += 1;
                (false, end)
            } else {
                assert!(
                    i == stops.len() || keys[j] < stops[i].0,
                    "birth overlaps a previously enrolled key range"
                );
                let end = keys[j];
                j += 1;
                (true, end)
            };
            match runs.last_mut() {
                Some((previous, last)) if *previous == fresh => *last = end,
                _ => runs.push((fresh, end)),
            }
        }
        let endpoints: Vec<_> = runs
            .iter()
            .filter_map(|&(fresh, k)| (!fresh).then_some(k))
            .collect();
        let mut old_parts = Vec::new();
        if let Some(tree) = old {
            self.partition(tree, &endpoints, &mut old_parts);
        }
        let mut old_parts = old_parts.into_iter();
        let mut fresh = keys;
        let mut next = Vec::new();
        for (is_fresh, end) in runs {
            if is_fresh {
                let n = fresh.partition_point(|&x| x <= end);
                next.push(self.fresh(&fresh[..n]));
                fresh = &fresh[n..];
            } else {
                next.push(old_parts.next().unwrap());
            }
        }
        assert!(fresh.is_empty() && old_parts.next().is_none());
        while next.len() > 1 {
            let mut joined = Vec::with_capacity(next.len().div_ceil(2));
            let mut parts = next.into_iter();
            while let Some(a) = parts.next() {
                joined.push(if let Some(b) = parts.next() {
                    self.join(a, b)
                } else {
                    a
                });
            }
            next = joined;
        }
        next.pop().unwrap().head.digest
    }
}
