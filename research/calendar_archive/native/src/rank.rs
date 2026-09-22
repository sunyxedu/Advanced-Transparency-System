#[derive(Default)]
pub struct RankBits {
    words: Vec<u64>,
    absolute: Vec<u64>,
    relative: Vec<u16>,
    length: usize,
    ones: usize,
}
impl RankBits {
    pub fn len(&self) -> usize { self.length }
    pub fn is_empty(&self) -> bool { self.length==0 }
    pub fn ones(&self) -> usize { self.ones }
    pub fn append(&mut self, mut value:u64, mut bits:usize) {
        assert!(bits<=64 && (bits==64 || value < (1u64<<bits)));
        while bits!=0 {
            let offset=self.length%64;
            if offset==0 {
                if self.words.len()%8==0 { self.absolute.push(self.ones as u64); }
                let relative=self.ones as u64-self.absolute[self.absolute.len()-1];
                assert!(relative<=448);
                self.relative.push(relative as u16); self.words.push(0);
            }
            let take=bits.min(64-offset);
            let fragment=if take==64 { value } else { value & ((1u64<<take)-1) };
            *self.words.last_mut().unwrap() |= fragment<<offset;
            self.ones += fragment.count_ones() as usize;
            self.length += take;
            value=if take==64 { 0 } else { value>>take };
            bits -= take;
        }
    }
    pub fn get(&self,position:usize) -> bool {
        assert!(position<self.length);
        self.words[position/64]>>(position%64)&1!=0
    }
    pub fn rank(&self,position:usize) -> usize {
        assert!(position<=self.length);
        if position==self.length { return self.ones; }
        let word=position/64; let offset=position%64;
        (self.absolute[word/8]+self.relative[word] as u64
            +(self.words[word]&((1u64<<offset)-1)).count_ones() as u64) as usize
    }
    pub fn occupied_rank(&self,position:usize) -> usize {
        assert!(position<self.length);
        let word=position/64; let offset=position%64; let bits=self.words[word];
        assert!(bits>>offset&1!=0);
        (self.absolute[word/8]+self.relative[word] as u64
            +(bits&((1u64<<offset)-1)).count_ones() as u64) as usize
    }
    pub fn payload_bytes(&self) -> usize { 8*(self.words.len()+self.absolute.len())+2*self.relative.len() }
    pub fn heap_bytes(&self) -> usize { 8*(self.words.capacity()+self.absolute.capacity())+2*self.relative.capacity() }
}
