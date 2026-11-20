use super::{balanced,repeat_tape,routing::read_row,Row};
use crate::{balance::belt::PAYLOAD,index::{hash,Hash},read};
use std::io::Read;

pub(super) struct State {
    pub(super) size:u8,
    tags:Vec<u8>,
    first:Vec<u8>,
    repeated:u32,
    tape:Hash,
    directory:Hash,
}

fn pack_ranks(first:&[u8],bits:u8)->Vec<u8> {
    let mut out=vec![0;(first.len()*usize::from(bits)).div_ceil(8)];
    for (i,&rank) in first.iter().enumerate() {
        for b in 0..bits {
            let bit=i*usize::from(bits)+usize::from(b);
            let byte=out.len()-1-bit/8;
            out[byte]|=((rank>>b)&1)<<(bit%8);
        }
    }
    out
}

impl State {
    pub(super) fn empty()->Self {
        Self {size:0,tags:vec![],first:vec![],repeated:0,tape:PAYLOAD.empty(),directory:hash(b"BALNONE1")}
    }

    pub(super) fn read(input:&mut impl Read,bits:u8,degree:usize)->Self {
        let size=read::<1>(input)[0];
        assert!(usize::from(size)<degree);
        if size==0 {return Self::empty();}
        let lanes=usize::from(read::<1>(input)[0]);
        assert!(lanes>0 && lanes<=usize::from(size) && lanes<32);
        let mut tags=vec![0;lanes];
        input.read_exact(&mut tags).unwrap();
        tags.reverse();
        let mut used=[false;128];
        for &tag in &tags {
            assert!(tag<128 && !used[usize::from(tag)]);
            used[usize::from(tag)]=true;
        }
        let mut ranks=vec![0;(lanes*usize::from(bits)).div_ceil(8)];
        input.read_exact(&mut ranks).unwrap();
        let mut first=vec![0;lanes];
        for (i,r) in first.iter_mut().enumerate() {
            for b in 0..bits {
                let bit=i*usize::from(bits)+usize::from(b);
                *r|=((ranks[ranks.len()-1-bit/8]>>(bit%8))&1)<<b;
            }
        }
        assert_eq!(pack_ranks(&first,bits),ranks);
        assert!(first[0]==0 && first[lanes-1]<size && first.windows(2).all(|v|v[0]<v[1]));
        let mut flags=[0;4];
        input.read_exact(&mut flags[4-lanes.div_ceil(8)..]).unwrap();
        let repeated=u32::from_be_bytes(flags);
        assert!(repeated>>lanes==0);
        let tape=read(input);
        let directory=if repeated==0 {hash(b"BALNONE1")} else {read(input)};
        Self{size,tags,first,repeated,tape,directory}
    }

    pub(super) fn encode(&self,bits:u8,out:&mut Vec<u8>) {
        let lanes=self.tags.len();
        out.extend_from_slice(&u16::from(self.size).to_be_bytes());
        out.extend_from_slice(&(lanes as u16).to_be_bytes());
        out.extend(self.tags.iter().rev());
        out.extend_from_slice(&pack_ranks(&self.first,bits));
        out.extend_from_slice(&self.repeated.to_be_bytes()[4-lanes.div_ceil(8)..]);
        out.extend_from_slice(&self.tape);
        out.extend_from_slice(&self.directory);
    }

    pub(super) fn advance(&mut self,input:&mut impl Read,rows:&[Row],child:&balanced::Profile) {
        let mut forwarded=Vec::new();
        for &row in rows {
            self.tape=repeat_tape::append(input,self.size,self.tape,repeat_tape::leaf(row));
            let tag=row.0[0]>>1;
            if let Some(i)=self.tags.iter().position(|&old|old==tag) {
                self.repeated|=1u32<<i;
                forwarded.push(row);
            } else {
                self.tags.push(tag);
                self.first.push(self.size);
            }
            self.size+=1;
        }
        self.directory=balanced::sorted(input,child,self.directory,&forwarded);
    }

    pub(super) fn close(&self,input:&mut impl Read,lo:Hash,hi:Option<Hash>)->Vec<Row> {
        let rows:Vec<_>=(0..self.size).map(|_|read_row(input)).collect();
        assert!(rows.iter().all(|r|lo<=r.0 && hi.is_none_or(|stop|r.0<stop)));
        assert_eq!(repeat_tape::full(&rows),self.tape);
        rows
    }
}
