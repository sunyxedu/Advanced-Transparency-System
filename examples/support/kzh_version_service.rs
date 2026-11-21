//! A public-parameter comparison backend for unit-version slot updates and joint Boolean openings.
use super::{encoded,Public};
use ark_bls12_381::{Bls12_381,Fr,G1Affine,G2Affine};
use ark_ec::{pairing::Pairing,AffineRepr,CurveGroup};
use ark_ff::Zero;
use ark_serialize::{CanonicalDeserialize,CanonicalSerialize};
use rand::rngs::OsRng;
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,fs,io::{self,BufRead,Write}};

#[derive(Serialize,Deserialize)]
struct File {
    format: String,
    widths: Vec<usize>,
    suffix_bases: Vec<Vec<String>>,
    verification_points: Vec<Vec<String>>,
}

fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8;16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2*data.len());
    for &v in data {
        out.push(DIGITS[(v>>4) as usize] as char);
        out.push(DIGITS[(v&15) as usize] as char);
    }
    out
}

fn bytes(s: &str) -> Result<Vec<u8>,String> {
    if s.len()%2 != 0 { return Err("odd hex input length".into()); }
    fn digit(c:u8)->Result<u8,String> {
        match c { b'0'..=b'9'=>Ok(c-b'0'), b'a'..=b'f'=>Ok(c-b'a'+10), _=>Err("noncanonical hex".into()) }
    }
    s.as_bytes().chunks_exact(2).map(|p| Ok(16*digit(p[0])?+digit(p[1])?)).collect()
}

fn decode<T:CanonicalDeserialize>(s: &str) -> Result<T,String> {
    let v=bytes(s)?;
    let mut src=v.as_slice();
    let item=T::deserialize_compressed(&mut src).map_err(|e|e.to_string())?;
    if !src.is_empty() { return Err("surplus encoded group bytes".into()); }
    Ok(item)
}

fn check_widths(widths: &[usize]) -> Result<(),String> {
    if widths.is_empty() || widths.len()>20 || widths.iter().any(|&d| d==0 || d>20)
        || widths.iter().sum::<usize>()>20 { return Err("unsupported finite digit profile".into()); }
    Ok(())
}

impl File {
    fn from_setup(p: &Public) -> Self {
        fn rows<T:CanonicalSerialize>(v:&[Vec<T>])->Vec<Vec<String>> {
            v.iter().map(|r|r.iter().map(|x|hex(&encoded(x))).collect()).collect()
        }
        Self { format:"Boolean-KZH-unsharded-v1".into(),widths:p.digits.clone(),
               suffix_bases:rows(&p.bases),verification_points:rows(&p.checks) }
    }

    fn public(self) -> Result<Public,String> {
        check_widths(&self.widths)?;
        let k=self.widths.len();
        if self.format!="Boolean-KZH-unsharded-v1" || self.suffix_bases.len()!=k || self.verification_points.len()!=k {
            return Err("wrong public parameters".into());
        }
        let mut suffix_bits=vec![0;k+1];
        for j in (0..k).rev() { suffix_bits[j]=self.widths[j]+suffix_bits[j+1]; }
        let mut bases=Vec::new();
        let mut checks=Vec::new();
        for (j,&d) in self.widths.iter().enumerate() {
            if self.suffix_bases[j].len()!=1<<suffix_bits[j] || self.verification_points[j].len()!=1<<d {
                return Err("wrong public-array size".into());
            }
            let first:Vec<G1Affine>=self.suffix_bases[j].iter().map(|s|decode(s)).collect::<Result<_,_>>()?;
            let second:Vec<G2Affine>=self.verification_points[j].iter().map(|s|decode(s)).collect::<Result<_,_>>()?;
            if first.iter().any(AffineRepr::is_zero) || second.iter().any(AffineRepr::is_zero) {
                return Err("zero setup point".into());
            }
            bases.push(first); checks.push(second);
        }
        Ok(Public{shard_bits:0,digits:self.widths,suffix_bits,bases,checks})
    }
}

#[derive(Deserialize)]
#[serde(tag="op",rename_all="snake_case",deny_unknown_fields)]
enum Request {
    Parameters,
    Empty,
    Add { root:String,slots:Vec<usize> },
    Open { values:Vec<u64>,slots:Vec<usize> },
    Read { root:String,proof:String,slots:Vec<usize> },
}

fn sorted(p:&Public,ids:&[usize])->Result<(),String> {
    if ids.iter().any(|&i|i>=p.capacity()) || ids.windows(2).any(|v|v[0]>=v[1]) {
        Err("expected ordered distinct slots".into())
    } else { Ok(()) }
}

fn groups(ids:&[usize],bits:usize)->impl Iterator<Item=(usize,&[usize])> {
    let mut rest=ids;
    std::iter::from_fn(move || {
        let prefix = *rest.first()? >> bits;
        let n=rest.partition_point(|&v|v>>bits==prefix);
        let (chosen,more)=rest.split_at(n);
        rest=more;
        Some((prefix,chosen))
    })
}

fn handle(p:&Public,fingerprint:&str,request:Request)->Result<Value,String> {
    match request {
        Request::Parameters => Ok(json!({"sha256":fingerprint,"widths":p.digits,"capacity":p.capacity()})),
        Request::Empty => Ok(json!({"root":hex(&encoded(&G1Affine::zero()))})),
        Request::Add{root,slots} => {
            let mut c=decode::<G1Affine>(&root)?.into_group();
            let mut counts=BTreeMap::<usize,u64>::new();
            for i in slots {
                if i>=p.capacity() {return Err("assignment outside PCS capacity".into());}
                *counts.entry(i).or_default()+=1;
            }
            for (i,n) in &counts {
                if *n==1 { c+=p.bases[0][*i]; } else { c+=p.bases[0][*i]*Fr::from(*n); }
            }
            Ok(json!({"root":hex(&encoded(&c.into_affine())),"changed_coordinates":counts.len()}))
        }
        Request::Open{values,slots} => {
            sorted(p,&slots)?;
            if values.len()!=p.capacity() {return Err("wrong historical version vector".into());}
            let f:Vec<_>=values.into_iter().map(Fr::from).collect();
            let root=p.cell(0,0,&f);
            let mut proof=Vec::new();
            let mut cells=0usize;
            let mut terms=0usize;
            for (j,&d) in p.digits.iter().enumerate() {
                for (prefix,_) in groups(&slots,p.suffix_bits[j]) {
                    let start=prefix<<d;
                    for i in start..start+(1<<d) {
                        if j+1==p.digits.len() {
                            f[i].serialize_compressed(&mut proof).unwrap();
                        } else {
                            p.cell(j+1,i,&f).serialize_compressed(&mut proof).unwrap();
                            terms+=1<<p.suffix_bits[j+1];
                        }
                        cells+=1;
                    }
                }
            }
            Ok(json!({"root":hex(&encoded(&root)),"proof":hex(&proof),"opened_values":cells,
                       "direct_auxiliary_terms":terms,"root_terms":p.capacity()}))
        }
        Request::Read{root,proof,slots} => {
            sorted(p,&slots)?;
            let root=decode::<G1Affine>(&root)?;
            let msg=bytes(&proof)?;
            let mut input=msg.as_slice();
            let mut parents=BTreeMap::from([(0,root)]);
            let mut results=Vec::new();
            for (j,&d) in p.digits.iter().enumerate() {
                let mut next=BTreeMap::new();
                for (prefix,needed) in groups(&slots,p.suffix_bits[j]) {
                    let parent=parents.get(&prefix).ok_or("missing parent opening")?;
                    if j+1<p.digits.len() {
                        let row:Vec<_>=(0..1<<d).map(|_|G1Affine::deserialize_compressed(&mut input))
                            .collect::<Result<_,_>>().map_err(|e|e.to_string())?;
                        let g1=row.iter().copied().chain([(-parent.into_group()).into_affine()]);
                        let g2=p.checks[j].iter().copied().chain([G2Affine::generator()]);
                        if !Bls12_381::multi_pairing(g1,g2).is_zero() {return Err("invalid suffix commitments".into());}
                        for (child,_) in groups(needed,p.suffix_bits[j+1]) {
                            next.insert(child,row[child & ((1<<d)-1)]);
                        }
                    } else {
                        let vals:Vec<_>=(0..1<<d).map(|_|Fr::deserialize_compressed(&mut input))
                            .collect::<Result<_,_>>().map_err(|e|e.to_string())?;
                        if p.cell(j,0,&vals)!=*parent {return Err("invalid terminal scalars".into());}
                        for &i in needed {
                            let scalar=encoded(&vals[i & ((1<<d)-1)]);
                            if scalar[8..].iter().any(|&v|v!=0) {return Err("slot version exceeds u64".into());}
                            results.push(u64::from_le_bytes(scalar[..8].try_into().unwrap()));
                        }
                    }
                }
                parents=next;
            }
            if !input.is_empty() {return Err("surplus PCS proof".into());}
            Ok(json!({"versions":results}))
        }
    }
}

pub(super) fn command(args:&[String])->Result<(),String> {
    match args {
        [op,path,widths] if op=="setup" => {
            let ds=widths.split(',').map(str::parse::<usize>).collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())?;
            check_widths(&ds)?;
            let params=Public::setup(0,ds,&mut OsRng);
            let out=fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e|e.to_string())?;
            serde_json::to_writer(out,&File::from_setup(&params)).map_err(|e|e.to_string())
        }
        [op,path] if op=="serve" => {
            let raw=fs::read(path).map_err(|e|e.to_string())?;
            let fingerprint=hex(&Sha256::digest(&raw));
            let f: File=serde_json::from_slice(&raw).map_err(|e|e.to_string())?;
            let p=f.public()?;
            let mut out=io::BufWriter::new(io::stdout().lock());
            for line in io::stdin().lock().lines() {
                let result=serde_json::from_str::<Request>(&line.map_err(|e|e.to_string())?).map_err(|e|e.to_string())
                    .and_then(|r|handle(&p,&fingerprint,r));
                let answer=match result {Ok(v)=>v,Err(e)=>json!({"error":e})};
                writeln!(out,"{answer}").and_then(|_|out.flush()).map_err(|e|e.to_string())?;
            }
            Ok(())
        }
        _=>Err("expected setup PATH DIGIT_WIDTHS or serve PATH".into()),
    }
}
