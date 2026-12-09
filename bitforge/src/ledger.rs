use crate::protocol::*;
use im::HashMap;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap as Map, HashSet},
    sync::Arc,
};

pub type Utxos = HashMap<OutPoint, Output>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub parent: Hash,
    pub height: u32,
    pub nonce: u32,
    pub txs: Vec<Arc<Tx>>,
}

impl Block {
    pub fn root(&self) -> Hash {
        let mut hashes: Vec<Hash> = self.txs.iter().map(|t| hash2(&t.encode(true))).collect();
        if hashes.is_empty() {
            return [0; 32];
        }
        while hashes.len() > 1 {
            if hashes.len() % 2 == 1 {
                hashes.push(*hashes.last().unwrap());
            }
            hashes = hashes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| {
                    let mut b = [0; 64];
                    b[..32].copy_from_slice(&p[0]);
                    b[32..].copy_from_slice(&p[1]);
                    hash2(&b)
                })
                .collect();
        }
        hashes[0]
    }

    pub fn header(&self, root: Hash) -> [u8; 80] {
        let mut h = [0u8; 80];
        h[..4].copy_from_slice(&1u32.to_le_bytes());
        h[4..36].copy_from_slice(&self.parent);
        h[36..68].copy_from_slice(&root);
        h[68..72].copy_from_slice(&(1_700_000_000u32.saturating_add(self.height)).to_le_bytes());
        h[72..76].copy_from_slice(&0x207fffffu32.to_le_bytes());
        h[76..].copy_from_slice(&self.nonce.to_le_bytes());
        h
    }

    pub fn id(&self) -> Hash {
        hash2(&self.header(self.root()))
    }

    pub fn mine(parent: Hash, height: u32, txs: Vec<Arc<Tx>>) -> Self {
        let mut b = Self {
            parent,
            height,
            nonce: 0,
            txs,
        };
        let root = b.root();
        while !valid_pow(hash2(&b.header(root))) {
            b.nonce = b.nonce.wrapping_add(1);
        }
        b
    }
}

pub fn valid_pow(h: Hash) -> bool {
    let mut target = [0u8; 32];
    target[29] = 0xff;
    target[30] = 0xff;
    target[31] = 0x7f;
    h.iter().rev().cmp(target.iter().rev()).is_le()
}

struct State {
    height: u32,
    utxos: Utxos,
    block: Option<Arc<Block>>,
}

pub struct Chain {
    states: Map<Hash, State>,
    pub tip: Hash,
    pool: Vec<Arc<Tx>>,
    reserved: HashSet<OutPoint>,
    pub reorgs: u64,
    pub pool_threads: rayon::ThreadPool,
    authorization: Arc<dyn Authorization>,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Stats {
    pub tip: Hash,
    pub height: u32,
    pub utxos: usize,
    pub mempool: usize,
    pub reorgs: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Cost {
    pub inputs: usize,
    pub weight: usize,
    pub message_bytes: usize,
    pub fee: u64,
}

pub fn prepare(tx: &Tx, utxos: &mut Utxos, height: u32) -> Result<(Vec<Output>, Vec<u8>, Cost)> {
    if tx.inputs.is_empty() || tx.outputs.is_empty() || tx.inputs.len() != tx.witnesses.len() {
        return Err("transaction shape".into());
    }
    if tx.inputs.len() > 4096 || tx.outputs.len() > 10000 {
        return Err("transaction bounds".into());
    }
    if tx.lock_time > 0 && tx.inputs.iter().any(|i| i.sequence != u32::MAX) {
        let limit = if tx.lock_time < 500_000_000 {
            height
        } else {
            1_700_000_000u32.saturating_add(height)
        };
        if tx.lock_time >= limit {
            return Err("non-final transaction".into());
        }
    }
    let weight = tx.weight();
    if weight > WEIGHT_LIMIT {
        return Err("transaction weight".into());
    }
    let mut seen = HashSet::with_capacity(tx.inputs.len());
    let mut spent = Vec::with_capacity(tx.inputs.len());
    let mut incoming = 0u64;
    for i in &tx.inputs {
        if !seen.insert(i.prev) {
            return Err("duplicate input".into());
        }
        let o = utxos.get(&i.prev).ok_or("missing input")?;
        incoming = incoming
            .checked_add(o.value)
            .filter(|v| *v <= MONEY)
            .ok_or("input value".to_owned())?;
        spent.push(o.clone());
    }
    let mut outgoing = 0u64;
    for o in &tx.outputs {
        if o.script.len() != 34 || o.script[..2] != [0x52, 32] {
            return Err("unsupported output".into());
        }
        outgoing = outgoing
            .checked_add(o.value)
            .filter(|v| *v <= MONEY)
            .ok_or("output value".to_owned())?;
    }
    let fee = incoming.checked_sub(outgoing).ok_or("overspend")?;
    let base = tx.transcript(&spent)?;
    let message_bytes = (base.len() + 36)
        .checked_mul(tx.inputs.len())
        .ok_or("message size overflow")?;
    if message_bytes > MESSAGE_LIMIT {
        return Err("message budget".into());
    }
    let id = tx.id();
    for (index, _) in tx.outputs.iter().enumerate() {
        if utxos.contains_key(&OutPoint {
            txid: id,
            index: index as u32,
        }) {
            return Err("output overwrite".into());
        }
    }
    for i in &tx.inputs {
        utxos.remove(&i.prev);
    }
    for (index, o) in tx.outputs.iter().enumerate() {
        utxos.insert(
            OutPoint {
                txid: id,
                index: index as u32,
            },
            o.clone(),
        );
    }
    Ok((
        spent,
        base,
        Cost {
            inputs: tx.inputs.len(),
            weight,
            message_bytes,
            fee,
        },
    ))
}

impl Chain {
    pub fn new(utxos: Utxos, threads: usize) -> Result<Self> {
        Self::with_authorization(utxos, threads, Arc::new(P2mrMlDsa65))
    }

    pub fn with_authorization(
        utxos: Utxos,
        threads: usize,
        authorization: Arc<dyn Authorization>,
    ) -> Result<Self> {
        let mut states = Map::new();
        states.insert(
            [0; 32],
            State {
                height: 0,
                utxos,
                block: None,
            },
        );
        Ok(Self {
            states,
            tip: [0; 32],
            pool: Vec::new(),
            reserved: HashSet::new(),
            reorgs: 0,
            pool_threads: rayon::ThreadPoolBuilder::new()
                .num_threads(threads.max(1))
                .build()
                .map_err(|e| e.to_string())?,
            authorization,
        })
    }

    pub fn stats(&self) -> Stats {
        let s = &self.states[&self.tip];
        Stats {
            tip: self.tip,
            height: s.height,
            utxos: s.utxos.len(),
            mempool: self.pool.len(),
            reorgs: self.reorgs,
        }
    }

    pub fn submit(&mut self, tx: Arc<Tx>) -> Result<Cost> {
        if tx.inputs.iter().any(|i| self.reserved.contains(&i.prev)) {
            return Err("mempool conflict".into());
        }
        let mut view = self.states[&self.tip].utxos.clone();
        let (spent, base, cost) = prepare(&tx, &mut view, self.stats().height + 1)?;
        self.pool_threads.install(|| {
            (0..tx.inputs.len())
                .into_par_iter()
                .try_for_each(|j| self.authorization.verify(&tx, &spent, j, &base))
        })?;
        self.reserved.extend(tx.inputs.iter().map(|i| i.prev));
        self.pool.push(tx);
        Ok(cost)
    }

    pub fn mine(&mut self) -> Result<Arc<Block>> {
        let b = Arc::new(Block::mine(
            self.tip,
            self.stats().height + 1,
            self.pool.clone(),
        ));
        self.accept(b.clone())?;
        Ok(b)
    }

    pub fn accept(&mut self, b: Arc<Block>) -> Result<Cost> {
        let parent = self.states.get(&b.parent).ok_or("unknown parent")?;
        if b.height != parent.height + 1 {
            return Err("block header".into());
        }
        if b.txs.len() > 10000 {
            return Err("block transaction count".into());
        }
        let id = b.id();
        if !valid_pow(id) {
            return Err("block proof of work".into());
        }
        let mut view = parent.utxos.clone();
        let mut jobs = Vec::with_capacity(b.txs.len());
        let mut count = Vec::with_capacity(9);
        compact(b.txs.len(), &mut count);
        let mut cost = Cost {
            inputs: 0,
            weight: 320 + 4 * count.len(),
            message_bytes: 0,
            fee: 0,
        };
        for tx in &b.txs {
            let (spent, base, c) = prepare(tx, &mut view, b.height)?;
            cost.weight += c.weight;
            cost.inputs += c.inputs;
            cost.message_bytes += c.message_bytes;
            cost.fee += c.fee;
            if cost.weight > WEIGHT_LIMIT || cost.message_bytes > MESSAGE_LIMIT {
                return Err("block budget".into());
            }
            jobs.push((tx, spent, base));
        }
        self.pool_threads.install(|| {
            jobs.par_iter().try_for_each(|(tx, spent, base)| {
                (0..tx.inputs.len())
                    .into_par_iter()
                    .try_for_each(|j| self.authorization.verify(tx, spent, j, base))
            })
        })?;
        self.states.insert(
            id,
            State {
                height: b.height,
                utxos: view,
                block: Some(b.clone()),
            },
        );
        if b.height > self.stats().height {
            if b.parent != self.tip {
                self.reorgs += 1;
            }
            self.tip = id;
            let old = std::mem::take(&mut self.pool);
            self.reserved.clear();
            for tx in old {
                let _ = self.submit(tx);
            }
        }
        Ok(cost)
    }

    pub fn block(&self, id: &Hash) -> Option<Arc<Block>> {
        self.states.get(id)?.block.clone()
    }

    pub fn snapshot(&self) -> Utxos {
        self.states[&self.tip].utxos.clone()
    }
}
