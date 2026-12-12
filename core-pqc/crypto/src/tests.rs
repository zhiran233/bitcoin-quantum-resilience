use super::*;
use fips204::{
    ml_dsa_65 as f,
    traits::{KeyGen, SerDes, Signer, Verifier},
};

const PK_LEN: usize = 1952;
const SIG_LEN: usize = 3309;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn keypair() -> ([u8; PK_LEN], f::PrivateKey) {
    let (pk, sk) = f::KG::try_keygen().unwrap();
    (pk.into_bytes(), sk)
}

fn sign(sk: &f::PrivateKey, msg: &[u8]) -> [u8; SIG_LEN] {
    sk.try_sign(msg, CONTEXT).unwrap()
}

fn fips204_verify(pk: &[u8; PK_LEN], msg: &[u8], sig: &[u8; SIG_LEN], ctx: &[u8]) -> bool {
    f::PublicKey::try_from_bytes(*pk)
        .map(|p| p.verify(msg, sig, ctx))
        .unwrap_or(false)
}

fn portable_verify(pk: &[u8; PK_LEN], msg: &[u8], sig: &[u8; SIG_LEN], ctx: &[u8]) -> bool {
    ml_dsa_65::portable::verify(
        &MLDSA65VerificationKey::new(*pk),
        msg,
        ctx,
        &MLDSA65Signature::new(*sig),
    )
    .is_ok()
}

fn abi_verify(pk: &[u8], sig: &[u8], msg: &[u8]) -> i32 {
    unsafe {
        p2mr_mldsa65_verify(
            pk.as_ptr(),
            pk.len(),
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
        )
    }
}

/// Valid and mutated signatures, keys and messages: the libcrux verifier (run-time
/// dispatched and portable) must agree with fips204 0.4.6 in every case.
#[test]
fn differential_against_fips204() {
    let mut rng = Rng(0x2026_1212);
    let keys: Vec<_> = (0..4).map(|_| keypair()).collect();
    let (mut cases, mut accepted) = (0, 0);
    for round in 0..3_000 {
        let (pk0, sk) = &keys[round % keys.len()];
        let len = rng.below(513);
        let msg = rng.bytes(len);
        let mut sig = sign(sk, &msg);
        let mut pk = *pk0;
        let mut m = msg.clone();
        match rng.below(8) {
            0 => {}
            1 => sig[rng.below(SIG_LEN)] ^= 1 << rng.below(8),
            // commitment hash
            2 => sig[rng.below(48)] ^= 1 << rng.below(8),
            // hint encoding
            3 => sig[SIG_LEN - 61 + rng.below(61)] = rng.next() as u8,
            4 => {
                for b in &mut sig[SIG_LEN - 61..] {
                    *b = rng.next() as u8;
                }
            }
            5 => pk[rng.below(PK_LEN)] ^= 1 << rng.below(8),
            6 => {
                if m.is_empty() {
                    m.push(0);
                } else {
                    let i = rng.below(m.len());
                    m[i] ^= 1;
                }
            }
            _ => sig = rng.bytes(SIG_LEN).try_into().unwrap(),
        }
        let expected = fips204_verify(&pk, &m, &sig, CONTEXT);
        assert_eq!(verify(pk, &m, sig), expected, "round {round}");
        assert_eq!(portable_verify(&pk, &m, &sig, CONTEXT), expected, "round {round} portable");
        assert_eq!(abi_verify(&pk, &sig, &m), i32::from(expected), "round {round} abi");
        cases += 1;
        accepted += usize::from(expected);
    }
    assert_eq!(cases, 3_000);
    // Mutation class 0 always verifies; the others almost never do.
    assert!(accepted > 300 && accepted < 600, "accepted {accepted}");
}

#[test]
fn signature_from_another_context_or_key_is_rejected() {
    let (pk, sk) = keypair();
    let (other, _) = keypair();
    let msg = b"p2mr";
    let foreign: [u8; SIG_LEN] = sk.try_sign(msg, b"other-context").unwrap();
    assert!(fips204_verify(&pk, msg, &foreign, b"other-context"));
    assert!(!verify(pk, msg, foreign));
    let sig = sign(&sk, msg);
    assert!(verify(pk, msg, sig));
    assert!(!verify(other, msg, sig));
}

#[test]
fn c_abi_rejects_bad_arguments() {
    let (pk, sk) = keypair();
    let msg = [0x5a; 512];
    let sig = sign(&sk, &msg);
    assert_eq!(abi_verify(&pk, &sig, &msg), 1);
    assert_eq!(abi_verify(&pk[..PK_LEN - 1], &sig, &msg), 0);
    assert_eq!(abi_verify(&pk, &sig[..SIG_LEN - 1], &msg), 0);
    let mut long = msg.to_vec();
    long.push(0);
    let long_sig = sign(&sk, &long);
    assert!(verify(pk, &long, long_sig));
    assert_eq!(abi_verify(&pk, &long_sig, &long), 0);
    let null = std::ptr::null::<u8>();
    unsafe {
        assert_eq!(p2mr_mldsa65_verify(null, PK_LEN, sig.as_ptr(), SIG_LEN, msg.as_ptr(), 512), 0);
        assert_eq!(p2mr_mldsa65_verify(pk.as_ptr(), PK_LEN, null, SIG_LEN, msg.as_ptr(), 512), 0);
        assert_eq!(p2mr_mldsa65_verify(pk.as_ptr(), PK_LEN, sig.as_ptr(), SIG_LEN, null, 0), 0);
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// C2SP Wycheproof ML-DSA-65 verification vectors on the dispatched and portable
/// libcrux backends and on fips204.
#[test]
fn wycheproof_verify_vectors() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../tests/data/wycheproof_mldsa65_verify.json")).unwrap();
    let mut n = 0;
    for g in data["groups"].as_array().unwrap() {
        let pk = unhex(g["pk"].as_str().unwrap());
        for t in g["tests"].as_array().unwrap() {
            let id = t["id"].as_u64().unwrap();
            let msg = unhex(t["msg"].as_str().unwrap());
            let ctx = unhex(t["ctx"].as_str().unwrap());
            let sig = unhex(t["sig"].as_str().unwrap());
            let valid = t["valid"].as_bool().unwrap();
            n += 1;
            let (Ok(pk), Ok(sig)) = (
                <[u8; PK_LEN]>::try_from(&pk[..]),
                <[u8; SIG_LEN]>::try_from(&sig[..]),
            ) else {
                assert!(!valid, "tc {id}: malformed lengths marked valid");
                continue;
            };
            let dispatched = ml_dsa_65::verify(
                &MLDSA65VerificationKey::new(pk),
                &msg,
                &ctx,
                &MLDSA65Signature::new(sig),
            )
            .is_ok();
            assert_eq!(dispatched, valid, "tc {id} dispatched");
            assert_eq!(portable_verify(&pk, &msg, &sig, &ctx), valid, "tc {id} portable");
            assert_eq!(fips204_verify(&pk, &msg, &sig, &ctx), valid, "tc {id} fips204");
        }
    }
    assert_eq!(n, 210);
}
