use crate::*;
use crate::geometry::NONE;
use sha2::{Digest,Sha256};

fn put(h:&mut Sha256,x:u64) { h.update(x.to_be_bytes()); }
fn finish(h:Sha256) -> String { h.finalize().iter().map(|b|format!("{b:02x}")).collect() }

#[test]
fn complete_public_templates_match_frozen_python() {
    let fixtures:serde_json::Value=serde_json::from_str(include_str!("../blueprint-fixtures.json")).unwrap();
    let mut addresses=0; let mut overflows=0;
    for (mode,row) in [Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered].into_iter().zip(fixtures.as_array().unwrap()) {
        assert_eq!(mode.name(),row["mode"].as_str().unwrap());
        let mut b=Blueprint::new(mode,60,Select::available());
        assert_eq!(b.inner_stride,row["inner_stride"].as_u64().unwrap() as usize);
        assert_eq!(b.outer_stride(),row["outer_stride"].as_u64().unwrap() as usize);
        let mut h=Sha256::new();
        for x in [b.outer.code.len(),b.outer.steps.len(),b.outer.max_joins] { put(&mut h,x as u64); }
        for code in &b.outer.code {
            for x in [code.left as u64,code.right as u64,code.first as u64,code.last as u64,code.activation as u64,code.ordinal as u64] { put(&mut h,x); }
        }
        for step in &b.outer.steps { put(&mut h,step.end as u64); put(&mut h,step.root as u64); }
        assert_eq!(finish(h),row["program_sha256"].as_str().unwrap(),"outer mode={mode:?}");
        for (t,expected) in b.templates.iter().zip(row["templates"].as_array().unwrap()) {
            let mut h=Sha256::new();
            for x in [t.height as u64,t.meta.len() as u64,t.stages.len() as u64,t.calls.len() as u64,t.max_calls as u64] { put(&mut h,x); }
            for m in &t.meta {
                let has_row=m.row!=u16::MAX;
                for x in [m.left,m.right,m.size,m.stage as u64,m.ordinal as u64,u64::from(has_row)] { put(&mut h,x); }
                if has_row { for &time in &t.values[m.row as usize*128..m.row as usize*128+128] { put(&mut h,time); } }
            }
            for stage in &t.stages {
                put(&mut h,stage.root); put(&mut h,(stage.end-stage.begin) as u64);
                for c in &t.calls[stage.begin as usize..stage.end as usize] { put(&mut h,c.left); put(&mut h,c.right); put(&mut h,c.result); }
            }
            assert_eq!(finish(h),expected["sha256"].as_str().unwrap(),"mode={mode:?} height={}",t.height);
            assert_eq!(t.values.len(),expected["activation_entries"].as_u64().unwrap() as usize);
        }
        for selection in [Select::Portable,Select::available()] {
            b.select=selection;
            for query in row["addresses"].as_array().unwrap() {
                let n=query[0].as_u64().unwrap(); let pc=query[1].as_u64().unwrap() as u16;
                let wide=query[2].as_str().unwrap().parse::<u128>().unwrap();
                if wide>u64::MAX as u128 {
                    assert_eq!(b.locate_checked(n,pc),None); overflows+=1; continue;
                }
                let expected=wide as u64;
                let actual=b.locate(n,pc);
                assert_eq!(actual,expected,"mode={mode:?} n={n} pc={pc}");
                assert_eq!(b.decode(actual),(actual/b.outer_stride() as u64,pc));
                addresses+=1;
            }
        }
        assert_eq!(b.thresholds.first[0],0);
        assert_eq!(b.thresholds.first[1],2);
        assert_eq!(b.thresholds.first[2],6);
        assert_eq!(b.thresholds.first[127],NONE);
    }
    assert!(overflows>0);
    eprintln!("244 complete native inner templates; {addresses} checked outer addresses; {overflows} explicit overflow rejections");
}

#[test]
fn rank_stream_retains_all_historical_bits() {
    let mut b=RankBits::default(); let mut bits=Vec::new(); let mut prefix=vec![0usize];
    let mut rng=22092026u64;
    for i in 0..8192 {
        rng^=rng<<13; rng^=rng>>7; rng^=rng<<17;
        let length=[0,1,3,15,18,21,32,63,64][i%9];
        let value=if length==64 { rng } else { rng&((1u64<<length)-1) };
        b.append(value,length);
        for k in 0..length {
            let bit=value>>k&1!=0; bits.push(bit); prefix.push(prefix.last().unwrap()+usize::from(bit));
        }
        for p in [0,b.len(),b.len().saturating_sub(1),rng as usize%(b.len()+1)] { assert_eq!(b.rank(p),prefix[p]); }
    }
    for (i,&bit) in bits.iter().enumerate() {
        assert_eq!(b.get(i),bit); assert_eq!(b.rank(i),prefix[i]);
        if bit { assert_eq!(b.occupied_rank(i),prefix[i]); }
    }
    assert_eq!(b.ones(),*prefix.last().unwrap());
    eprintln!("{} native historical bits and ranks",bits.len());
}

#[test]
fn both_selectors_match_explicit_bit_positions() {
    let mut state=22092026u64; let mut checks=0;
    for i in 0..32768 {
        state^=state<<13; state^=state>>7; state^=state<<17;
        let value=if i<64 { 1u64<<i } else { state };
        let positions:Vec<_>=(0..64).rev().filter(|&p|value>>p&1!=0).collect();
        for (rank,&expected) in positions.iter().enumerate() {
            assert_eq!(Select::Portable.height(value,rank as u32),expected);
            assert_eq!(Select::available().height(value,rank as u32),expected);
            checks+=1;
        }
    }
    eprintln!("{checks} native select comparisons per implementation");
}
