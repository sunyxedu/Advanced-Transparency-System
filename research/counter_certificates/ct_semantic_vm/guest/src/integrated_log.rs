use crate::{index::Hash,source,POLICY};
use ct_semantic_step::balance::checkpoint::{self,view};

pub struct Log(view::Log);

impl Log {
    pub fn new()->Self {Self(view::Log::new())}
    pub fn apply(&mut self,mode:u8,base:u64,count:u64,forest:&[Hash],rows:&[(Hash,source::History)],delta:&mut &[u8]) {
        let actual:Vec<_>=rows.iter().map(|(k,r)|(*k,checkpoint::History{
            first:r.first,last:r.last,count:r.count,root:r.root,
        })).collect();
        self.0.apply(mode,base,count,forest,&actual,delta,None);
    }
    pub fn journal(&self,size:u64,epoch:u32)->Vec<u8> {self.0.journal(POLICY,size,epoch)}
}
