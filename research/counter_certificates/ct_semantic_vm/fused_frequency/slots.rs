// The existing native dense array and exact survivor/promotion ordering.
include!("../step/src/bin/frequency_bank_source/banks.rs");

impl Banks {
    pub fn enroll(&mut self, id: Hash) -> usize {
        let k = self.ids.len();
        self.ids.push(id);
        self.rows.push(Row::default());
        k
    }

    pub fn from_observed(&mut self, k: usize, last: u64, added: u64, post: Hash) {
        let row = &mut self.rows[k];
        let g = row.touches;
        row.touches = g.checked_add(1).unwrap();
        row.count = row.count.checked_add(added).unwrap();
        row.digest = h(
            b"IncSlot1",
            &[
                &self.ids[k],
                &row.touches.to_be_bytes(),
                &row.count.to_be_bytes(),
                &post,
            ],
        );
        let target = row.touches.ilog2() as usize;
        self.pending
            .resize_with(self.pending.len().max(target + 1), Changes::default);
        if g == 0 {
            self.keys = self.keys.checked_add(1).unwrap();
            self.pending[target].join.push(k);
        } else {
            let old = g.ilog2() as usize;
            assert_eq!(self.banks[old].slots[row.slot], k);
            if old == target {
                self.pending[old].stay.push(row.slot);
            } else {
                self.pending[old].leave.push(row.slot);
                self.pending[target].join.push(k);
            }
        }
        self.through = self.through.max(last.checked_add(1).unwrap());
        self.occurrences = self.occurrences.checked_add(added).unwrap();
        self.incidence = self.incidence.checked_add(1).unwrap();
    }
}
