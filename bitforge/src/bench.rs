use crate::{ledger::*, net::*, protocol::*};
use serde::Serialize;
use std::{hint::black_box, sync::Arc, time::Instant};

#[derive(Serialize)]
pub struct Demo {
    pub nodes: Vec<Stats>,
    pub transport: &'static str,
    pub signature: &'static str,
    pub double_spend_rejected: bool,
    pub recovery_after_reorg: bool,
    pub converged: bool,
}

#[derive(Serialize)]
pub struct BenchmarkRow {
    pub inputs: usize,
    pub threads: usize,
    pub repeats: usize,
    pub block_weight: usize,
    pub message_bytes: usize,
    pub sign_ns: u128,
    pub verify_median_ns: u64,
    pub verify_p95_ns: u64,
    pub samples_ns: Vec<u64>,
    pub inputs_per_second: f64,
    pub base_message_bytes: usize,
}

#[derive(Serialize)]
pub struct Benchmark {
    pub implementation: &'static str,
    pub profile: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub available_parallelism: usize,
    pub rows: Vec<BenchmarkRow>,
    pub includes: &'static [&'static str],
    pub excludes: &'static [&'static str],
}

pub fn fixture(wallet: &Wallet, n: usize) -> (Utxos, Tx, Vec<Output>) {
    let mut utxos = Utxos::new();
    let mut inputs = Vec::with_capacity(n);
    let mut spent = Vec::with_capacity(n);
    for j in 0..n {
        let prev = OutPoint {
            txid: hash(&(j as u64).to_le_bytes()),
            index: 0,
        };
        let out = wallet.output(100_000);
        utxos.insert(prev, out.clone());
        inputs.push(Input {
            prev,
            sequence: 0xffff_fffd,
        });
        spent.push(out);
    }
    (
        utxos,
        Tx {
            version: 2,
            lock_time: 0,
            inputs,
            outputs: vec![wallet.output(n as u64 * 100_000 - 1000)],
            witnesses: vec![],
        },
        spent,
    )
}

pub fn demo() -> Result<Demo> {
    let wallet = Wallet::new()?;
    let (funding, mut tx, spent) = fixture(&wallet, 4);
    wallet.sign(&mut tx, &spent, false)?;
    let mut nodes = Vec::new();
    for _ in 0..3 {
        nodes.push(start(Chain::new(funding.clone(), 2)?)?);
    }
    let result = (|| {
        for (a, _) in &nodes {
            if !matches!(
                call(*a, Request::Submit(Arc::new(tx.clone())))?,
                Response::Cost(_)
            ) {
                return Err("transaction propagation".into());
            }
        }
        let b = match call(nodes[0].0, Request::Mine)? {
            Response::Block(b) => b,
            r => return Err(format!("mine {r:?}")),
        };
        for (a, _) in &nodes[1..] {
            if !matches!(call(*a, Request::Block(b.clone()))?, Response::Cost(_)) {
                return Err("block propagation".into());
            }
        }
        for (a, _) in &nodes {
            if !matches!(
                call(*a, Request::Submit(Arc::new(tx.clone())))?,
                Response::Error(_)
            ) {
                return Err("double spend accepted".into());
            }
        }
        let alternative = Arc::new(Block::mine([0; 32], 1, vec![]));
        let longer = Arc::new(Block::mine(alternative.id(), 2, vec![]));
        for (a, _) in &nodes {
            if !matches!(
                call(*a, Request::Block(alternative.clone()))?,
                Response::Cost(_)
            ) || !matches!(call(*a, Request::Block(longer.clone()))?, Response::Cost(_))
            {
                return Err("fork propagation".into());
            }
        }
        wallet.sign(&mut tx, &spent, true)?;
        for (a, _) in &nodes {
            if !matches!(
                call(*a, Request::Submit(Arc::new(tx.clone())))?,
                Response::Cost(_)
            ) {
                return Err("recovery after reorg".into());
            }
        }
        let recovered = match call(nodes[1].0, Request::Mine)? {
            Response::Block(b) => b,
            r => return Err(format!("recovery mine {r:?}")),
        };
        for i in [0, 2] {
            if !matches!(
                call(nodes[i].0, Request::Block(recovered.clone()))?,
                Response::Cost(_)
            ) {
                return Err("recovery propagation".into());
            }
        }
        let stats: Vec<Stats> = nodes
            .iter()
            .map(|(a, _)| match call(*a, Request::Stats) {
                Ok(Response::Stats(s)) => Ok(s),
                r => Err(format!("stats {r:?}")),
            })
            .collect::<Result<_>>()?;
        if stats
            .iter()
            .any(|s| s.tip != recovered.id() || s.height != 3 || s.utxos != 1 || s.reorgs != 1)
        {
            return Err("node convergence".into());
        }
        Ok(Demo {
            nodes: stats,
            transport: "loopback TCP, length-delimited bincode",
            signature: "FIPS 204 ML-DSA-65",
            double_spend_rejected: true,
            recovery_after_reorg: true,
            converged: true,
        })
    })();
    for (addr, handle) in nodes {
        let _ = call(addr, Request::Stop);
        let _ = handle.join();
    }
    result
}

pub fn benchmark(repeats: usize) -> Result<Benchmark> {
    let wallet = Wallet::new()?;
    let mut rows = Vec::new();
    for n in [1, 8, 64, 256, 448] {
        let (utxos, mut tx, spent) = fixture(&wallet, n);
        let start = Instant::now();
        wallet.sign(&mut tx, &spent, false)?;
        let sign_ns = start.elapsed().as_nanos();
        let base = tx.transcript(&spent)?;
        for threads in [1, 2, 4] {
            let mut samples = Vec::with_capacity(repeats);
            let block = Arc::new(Block::mine([0; 32], 1, vec![Arc::new(tx.clone())]));
            let mut warm = Chain::new(utxos.clone(), threads)?;
            warm.accept(block.clone())?;
            let mut cost = None;
            for _ in 0..repeats {
                let mut chain = Chain::new(utxos.clone(), threads)?;
                let start = Instant::now();
                cost = Some(chain.accept(black_box(block.clone()))?);
                samples.push(start.elapsed().as_nanos() as u64);
            }
            samples.sort_unstable();
            let c = cost.unwrap();
            let median = samples[samples.len() / 2];
            rows.push(BenchmarkRow {
                inputs: n,
                threads,
                repeats,
                block_weight: c.weight,
                message_bytes: c.message_bytes,
                sign_ns,
                verify_median_ns: median,
                verify_p95_ns: samples[(95 * samples.len()).div_ceil(100) - 1],
                samples_ns: samples,
                inputs_per_second: n as f64 * 1e9 / median as f64,
                base_message_bytes: base.len(),
            });
        }
    }
    Ok(Benchmark {
        implementation: "Bitforge, libcrux-ml-dsa 0.0.13 verifier, fips204 0.4.6 signer",
        profile: if cfg!(debug_assertions) { "debug" } else { "release" },
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        available_parallelism: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        rows,
        includes: &[
            "UTXO lookup and persistent updates",
            "serialization",
            "weight and budget accounting",
            "SHA256 commitments",
            "ML-DSA key decoding and verification",
            "rayon dispatch",
        ],
        excludes: &[
            "thread-pool construction",
            "key generation and signing",
            "TCP transport",
            "Bitcoin Core validation",
        ],
    })
}
