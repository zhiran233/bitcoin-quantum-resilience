use fips204::{
    ml_dsa_65,
    traits::{SerDes, Signer},
};
use libcrux_ml_dsa::ml_dsa_65::{
    verify as mldsa65_verify, MLDSA65Signature, MLDSA65VerificationKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};

pub type Hash = [u8; 32];

pub type Result<T> = std::result::Result<T, String>;

pub const MONEY: u64 = 2_100_000_000_000_000;
pub const MESSAGE_LIMIT: usize = 16_777_216;
pub const WEIGHT_LIMIT: usize = 4_000_000;
pub const CONTEXT: &[u8] = b"Bitcoin-P2MR-MLDSA65";

pub fn hash(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

pub fn hash2(data: &[u8]) -> Hash {
    hash(&hash(data))
}

fn transcript_hash(tag: &[u8], data: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(b"Bitcoin-P2MR-MLDSA65/");
    h.update(tag);
    h.update([0]);
    h.update(data);
    h.finalize().into()
}

pub fn tagged(tag: &[u8], data: &[u8]) -> Hash {
    let t = hash(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(data);
    h.finalize().into()
}

pub fn compact(n: usize, out: &mut Vec<u8>) {
    match n {
        0..=252 => out.push(n as u8),
        253..=65535 => {
            out.push(253);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        65536..=4294967295 => {
            out.push(254);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(255);
            out.extend_from_slice(&(n as u64).to_le_bytes());
        }
    }
}

pub fn bytes(data: &[u8], out: &mut Vec<u8>) {
    compact(data.len(), out);
    out.extend_from_slice(data);
}

pub fn leaf(pk: &[u8]) -> Hash {
    let mut data = [0u8; 34];
    data[0] = 0xc4;
    data[1] = 32;
    data[2..].copy_from_slice(&hash(pk));
    tagged(b"TapLeaf", &data)
}

pub fn branch(a: Hash, b: Hash) -> Hash {
    let mut data = [0u8; 64];
    let (a, b) = if a < b { (a, b) } else { (b, a) };
    data[..32].copy_from_slice(&a);
    data[32..].copy_from_slice(&b);
    tagged(b"TapBranch", &data)
}

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash,
    pub index: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Input {
    pub prev: OutPoint,
    pub sequence: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Output {
    pub value: u64,
    pub script: Vec<u8>,
}

impl Output {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.value.to_le_bytes());
        bytes(&self.script, out);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tx {
    pub version: i32,
    pub lock_time: u32,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub witnesses: Vec<Vec<Vec<u8>>>,
}

impl Tx {
    pub fn encode(&self, witness: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + if witness { self.inputs.len() * 5350 } else { 0 });
        out.extend_from_slice(&self.version.to_le_bytes());
        if witness {
            out.extend_from_slice(&[0, 1]);
        }
        compact(self.inputs.len(), &mut out);
        for i in &self.inputs {
            out.extend_from_slice(&i.prev.txid);
            out.extend_from_slice(&i.prev.index.to_le_bytes());
            out.push(0);
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        compact(self.outputs.len(), &mut out);
        for o in &self.outputs {
            o.encode(&mut out);
        }
        if witness {
            for w in &self.witnesses {
                compact(w.len(), &mut out);
                for x in w {
                    bytes(x, &mut out);
                }
            }
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    pub fn id(&self) -> Hash {
        hash2(&self.encode(false))
    }

    pub fn weight(&self) -> usize {
        self.encode(false).len() * 3 + self.encode(true).len()
    }

    pub fn transcript(&self, spent: &[Output]) -> Result<Vec<u8>> {
        if spent.len() != self.inputs.len() || spent.is_empty() {
            return Err("spent output count".into());
        }
        let mut prevouts = Vec::new();
        let mut amounts = Vec::new();
        let mut script_pubkeys = Vec::new();
        let mut sequences = Vec::new();
        compact(self.inputs.len(), &mut prevouts);
        compact(self.inputs.len(), &mut amounts);
        compact(self.inputs.len(), &mut script_pubkeys);
        compact(self.inputs.len(), &mut sequences);
        for (input, output) in self.inputs.iter().zip(spent) {
            prevouts.extend_from_slice(&input.prev.txid);
            prevouts.extend_from_slice(&input.prev.index.to_le_bytes());
            amounts.extend_from_slice(&output.value.to_le_bytes());
            bytes(&output.script, &mut script_pubkeys);
            sequences.extend_from_slice(&input.sequence.to_le_bytes());
        }
        let mut outputs = Vec::new();
        compact(self.outputs.len(), &mut outputs);
        for output in &self.outputs {
            output.encode(&mut outputs);
        }

        let mut out = Vec::with_capacity(320);
        out.extend_from_slice(b"Bitcoin-P2MR-MLDSA65-TX\0");
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        compact(self.inputs.len(), &mut out);
        out.extend_from_slice(&transcript_hash(b"prevouts", &prevouts));
        out.extend_from_slice(&transcript_hash(b"amounts", &amounts));
        out.extend_from_slice(&transcript_hash(b"scriptPubKeys", &script_pubkeys));
        out.extend_from_slice(&transcript_hash(b"sequences", &sequences));
        compact(self.outputs.len(), &mut out);
        out.extend_from_slice(&transcript_hash(b"outputs", &outputs));
        Ok(out)
    }
}

pub struct Wallet {
    pub pk: Vec<u8>,
    sk: ml_dsa_65::PrivateKey,
    pub recovery: Vec<u8>,
    recovery_sk: ml_dsa_65::PrivateKey,
}

impl Wallet {
    pub fn new() -> Result<Self> {
        let (pk, sk) = ml_dsa_65::try_keygen().map_err(str::to_owned)?;
        let (rp, rs) = ml_dsa_65::try_keygen().map_err(str::to_owned)?;
        Ok(Self {
            pk: pk.into_bytes().to_vec(),
            sk,
            recovery: rp.into_bytes().to_vec(),
            recovery_sk: rs,
        })
    }

    pub fn output(&self, value: u64) -> Output {
        let mut script = vec![0x52, 32];
        script.extend_from_slice(&branch(leaf(&self.pk), leaf(&self.recovery)));
        Output { value, script }
    }

    pub fn sign(&self, tx: &mut Tx, spent: &[Output], recovery: bool) -> Result<()> {
        self.sign_context(tx, spent, recovery, CONTEXT)
    }

    pub fn sign_context(
        &self,
        tx: &mut Tx,
        spent: &[Output],
        recovery: bool,
        context: &[u8],
    ) -> Result<()> {
        let (pk, sk, sibling) = if recovery {
            (&self.recovery, &self.recovery_sk, &self.pk)
        } else {
            (&self.pk, &self.sk, &self.recovery)
        };
        let base = tx.transcript(spent)?;
        tx.witnesses.clear();
        for j in 0..tx.inputs.len() {
            let mut m = base.clone();
            m.extend_from_slice(&(j as u32).to_le_bytes());
            m.extend_from_slice(&leaf(pk));
            let sig = sk.try_sign(&m, context).map_err(str::to_owned)?;
            let mut control = vec![0xc5];
            control.extend_from_slice(&leaf(sibling));
            tx.witnesses
                .push(vec![sig.to_vec(), pk.clone(), hash(pk).to_vec(), control]);
        }
        Ok(())
    }
}

pub fn message(base: &[u8], j: usize, pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(base.len() + 36);
    out.extend_from_slice(base);
    out.extend_from_slice(&(j as u32).to_le_bytes());
    out.extend_from_slice(&leaf(pk));
    out
}

pub fn check_leaf(tx: &Tx, spent: &[Output], j: usize, base: &[u8]) -> Result<()> {
    let w = tx.witnesses.get(j).ok_or("missing witness")?;
    if w.len() != 4 || w[0].len() != 3309 || w[1].len() != 1952 || w[2].len() != 32 {
        return Err("witness shape".into());
    }
    let c = &w[3];
    if c.len() < 33
        || c.len() > 4097
        || (c.len() - 1) % 32 != 0
        || c[0] != 0xc5
        || hash(&w[1]).as_slice() != w[2]
    {
        return Err("commitment shape".into());
    }
    let mut root = leaf(&w[1]);
    for p in c[1..].as_chunks::<32>().0 {
        root = branch(root, *p);
    }
    if spent[j].script.len() != 34
        || spent[j].script[..2] != [0x52, 32]
        || spent[j].script[2..] != root
    {
        return Err("merkle root".into());
    }
    let pk = MLDSA65VerificationKey::new(w[1].as_slice().try_into().unwrap());
    let sig = MLDSA65Signature::new(w[0].as_slice().try_into().unwrap());
    if mldsa65_verify(&pk, &message(base, j, &w[1]), CONTEXT, &sig).is_err() {
        return Err("ML-DSA signature".into());
    }
    Ok(())
}

pub trait Authorization: Send + Sync {
    fn verify(&self, tx: &Tx, spent: &[Output], input: usize, transcript: &[u8]) -> Result<()>;
}

pub struct P2mrMlDsa65;

impl Authorization for P2mrMlDsa65 {
    fn verify(&self, tx: &Tx, spent: &[Output], input: usize, transcript: &[u8]) -> Result<()> {
        check_leaf(tx, spent, input, transcript)
    }
}
