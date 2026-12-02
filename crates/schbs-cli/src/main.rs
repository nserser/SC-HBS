use schbs_core::{
    Hash, bch,
    domains::{Domain, Namespace},
    encoding::{hex, unhex},
    field::{F9, F256, Field},
    lms,
    params::Profile,
};
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str){
    Some("verify") if a.len()==4=>{let pk=lms::PublicKey::parse(&std::fs::read(&a[1])?)?;let m=std::fs::read(&a[2])?;let s=std::fs::read(&a[3])?;if !lms::verify(&pk,&m,&s){return Err("INVALID".into())}println!("VALID")},
    Some("vectors") if a.len()==1=>{for i in 0..64u64{let x=schbs_core::hash::sha256(&[b"fixture x",&i.to_be_bytes()]);let y=schbs_core::hash::sha256(&[b"fixture y",&i.to_be_bytes()]);let aa=F256::from_bytes(x);let bb=F256::from_bytes(y);println!("mul256 {} {} {} {}",hex(&x),hex(&y),hex(&aa.mul(bb).to_bytes()),hex(&aa.mul_portable(bb).to_bytes()));println!("bch {} {}",hex(&x),bch::encode(&x).iter().map(|b|char::from(b'0'+b)).collect::<String>());for o in [lms::Ots::W1,lms::Ots::W2,lms::Ots::W4,lms::Ots::W8]{println!("digits {} {} {}",o.w(),hex(&x),hex(&lms::digits(o,&x)))}let ns=Namespace{native_id:[3;16],sid:[4;32],profile:Profile::Coded};println!("domain {} {} {}",i,hex(&x),hex(&ns.hash(Domain::CBase,&[1,2,i as u32],&x)?));}println!("generator {}",bch::generator().iter().map(|b|char::from(b'0'+b)).collect::<String>());println!("acceleration {}",F256::acceleration());},
    Some("f9-table") if a.len()==1=>{use std::io::Write;let mut o=std::io::BufWriter::new(std::io::stdout().lock());for i in 0..512{for j in 0..512{o.write_all(&F9::new(i)?.mul(F9::new(j)?).value().to_be_bytes())?}}o.flush()?;},
    Some("rfc-root") if a.len()==1=>{let seed:Hash=unhex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439")?.try_into().unwrap();let id:lms::Identifier=unhex("d08fabd4a2091ff0a8cb4ed834e74534")?.try_into().unwrap();let p=lms::Lms::new(10,lms::Ots::W4)?;let mut keys=Vec::new();for q in 0..p.leaves(){let starts:Vec<Hash>=(0..p.ots().p()).map(|j|schbs_core::hash::sha256(&[&id,&q.to_be_bytes(),&(j as u16).to_be_bytes(),&[255],&seed])).collect();let leaf=lms::DealerLeaf::from_starts(&id,q,p.ots(),&starts)?;keys.push(lms::compress(&id,q,p.ots(),&leaf.endpoints())?)}let t=lms::Tree::from_keys(id,p,&keys)?;println!("{}",hex(&t.key.encode()));},
    Some("fixture") if a.len()==3=>{let w:u32=a[1].parse()?;let o=lms::Ots::from_code(match w{1=>1,2=>2,4=>3,8=>4,_=>return Err("width".into())})?;let p=lms::Lms::new(5,o)?;let id=[0x42;16];let q0=7u32;let m=b"SC-HBS public test fixture only";let r=[0x99;32];let mut keys=Vec::new();let mut cut=Vec::new();for q in 0..p.leaves(){let starts:Vec<Hash>=(0..o.p()).map(|j|schbs_core::hash::sha256(&[b"PUBLIC TEST START",&q.to_be_bytes(),&(j as u16).to_be_bytes()])).collect();let leaf=lms::DealerLeaf::from_starts(&id,q,o,&starts)?;keys.push(lms::compress(&id,q,o,&leaf.endpoints())?);if q==q0{for(j,l)in lms::digits(o,&lms::digest(&id,q,&r,m)).into_iter().enumerate(){cut.push(*leaf.cell(j,l)?);}}}let t=lms::Tree::from_keys(id,p,&keys)?;let sig=lms::serialize_signature(p,q0,&r,&cut,&t.path(q0)?)?;assert!(lms::verify(&t.key,m,&sig));let dir=std::path::Path::new(&a[2]);std::fs::create_dir_all(dir)?;std::fs::write(dir.join("pk.bin"),t.key.encode())?;std::fs::write(dir.join("msg.bin"),m)?;std::fs::write(dir.join("sig.bin"),sig)?;},
    _=>return Err("usage: schbs-cli verify PK MESSAGE SIG | vectors | f9-table | rfc-root | fixture WIDTH DIRECTORY".into())}
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
