//! Iroha's original canonical-key parser, identity hash, signer and verifier supply public vectors.
use iroha_crypto::{Algorithm, PublicKey, Sm2PrivateKey, Sm2PublicKey, Sm2Signature};
use std::io::{self, Write};

fn key_for(raw: &[u8]) -> Option<Sm2PublicKey> {
    PublicKey::from_bytes(Algorithm::Sm2, raw).ok()?;
    let split = 2 + usize::from(u16::from_be_bytes(raw.get(..2)?.try_into().ok()?));
    let id = std::str::from_utf8(raw.get(2..split)?).ok()?;
    let sec1 = raw.get(split..)?;
    Sm2PublicKey::from_sec1_bytes(id, sec1).ok()
}
fn case(out: &mut impl Write, key: &[u8], msg: &[u8], sig: &[u8]) -> io::Result<()> {
    let public = key_for(key);
    let z = public.as_ref().map(|p| p.compute_z(p.distid()).unwrap());
    let ok = public.as_ref().is_some_and(|k| {
        <&[u8; 64]>::try_from(sig)
            .ok()
            .and_then(|bytes| Sm2Signature::from_bytes(bytes).ok())
            .is_some_and(|s| k.verify(msg, &s).is_ok())
    });
    for data in [key, msg, sig] {
        out.write_all(&u16::try_from(data.len()).unwrap().to_be_bytes())?;
        out.write_all(data)?;
    }
    out.write_all(&[u8::from(z.is_some()), u8::from(ok)])?;
    out.write_all(&z.unwrap_or_default())
}
fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    let ids = [
        String::new(),
        "1234567812345678".into(),
        "署名者-é".into(),
        "z".repeat(8191),
    ];
    for (index, id) in ids.iter().enumerate() {
        // Disposable, reproducible conformance key, used solely for this test.
        let mut seed = [0u8; 32];
        seed[31] = (index + 1) as u8;
        let signing = Sm2PrivateKey::from_bytes(id.clone(), &seed).unwrap();
        let pubkey = signing.public_key();
        let mut key = (id.len() as u16).to_be_bytes().to_vec();
        key.extend(id.as_bytes());
        key.extend(pubkey.to_sec1_bytes(false));
        for n in [0, 1, 32, 55, 56, 64, 65, 512] {
            let msg = (0..n).map(|b| (b * 19 + index) as u8).collect::<Vec<_>>();
            let sig = signing.try_sign(&msg).unwrap().to_bytes();
            case(&mut out, &key, &msg, &sig)?;
            let mut foreign = msg.clone();
            foreign.push(0x7c);
            case(&mut out, &key, &foreign, &sig)?;
            for at in [0, 31, 32, 63] {
                let mut damaged = sig;
                damaged[at] ^= 1;
                case(&mut out, &key, &msg, &damaged)?;
            }
        }
        let msg = b"public conformance";
        let good = signing.try_sign(msg).unwrap().to_bytes();
        for sig in [&good[..0], &good[..63], &[0; 64], &[0xff; 64], &[1; 65]] {
            case(&mut out, &key, msg, sig)?;
        }
        for at in [0, 1, 2 + id.len(), key.len() - 1] {
            let mut bad = key.clone();
            bad[at] ^= 128;
            case(&mut out, &bad, msg, &good)?;
        }
        let mut extra = key.clone();
        extra.push(0);
        case(&mut out, &extra, msg, &good)?;
        case(&mut out, &key[..key.len() - 1], msg, &good)?;
        if !id.is_empty() {
            let mut bad = key.clone();
            bad[2] = 0xff;
            case(&mut out, &bad, msg, &good)?;
        }
    }
    Ok(())
}
