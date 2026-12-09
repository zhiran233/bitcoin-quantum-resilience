use bitforge::{bench, ledger::Chain, net, protocol::*};
use serde::Serialize;
use std::{path::PathBuf, sync::Arc};

#[derive(Serialize)]
struct Export {
    inputs: usize,
    raw: String,
    signature: &'static str,
    txid: String,
    weight: usize,
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str).unwrap_or("demo") {
        "core-wallet" => bitforge::core::wallet_pipe()?,
        "core-check" => {
            let report = bitforge::core::check(
                args.get(2)
                    .ok_or("core-check requires isolated regtest datadir")?,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        }
        "demo" => {
            let report = bench::demo()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        }
        "bench" => {
            let report = bench::benchmark(
                args.get(2)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(9)
                    .clamp(1, 100),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        }
        "serve" => {
            let path = args.get(2).ok_or("serve requires a funding JSON file")?;
            let records: Vec<(OutPoint, Output)> =
                serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let (addr, handle) = net::start(Chain::new(records.into_iter().collect(), 4)?)?;
            println!("{addr}");
            handle.join().map_err(|_| "server panicked")?;
        }
        "export" => {
            let wallet = bitforge::protocol::Wallet::new()?;
            let (utxos, mut tx, spent) = bench::fixture(&wallet, 1);
            wallet.sign(&mut tx, &spent, false)?;
            let dir = PathBuf::from(args.get(2).map(String::as_str).unwrap_or("results"));
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let records: Vec<_> = utxos.into_iter().collect();
            std::fs::write(
                dir.join("funding.json"),
                serde_json::to_vec_pretty(&records).unwrap(),
            )
            .map_err(|e| e.to_string())?;
            std::fs::write(
                dir.join("transaction.json"),
                serde_json::to_vec_pretty(&tx).unwrap(),
            )
            .map_err(|e| e.to_string())?;
            let report = Export {
                inputs: tx.inputs.len(),
                raw: hex::encode(tx.encode(true)),
                signature: "ML-DSA-65",
                txid: hex::encode(tx.id().iter().rev().copied().collect::<Vec<_>>()),
                weight: tx.weight(),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
        }
        "submit" => {
            let addr = args
                .get(2)
                .ok_or("submit requires address and transaction JSON")?
                .parse()
                .map_err(|_| "address")?;
            let tx: Tx = serde_json::from_slice(
                &std::fs::read(args.get(3).ok_or("transaction JSON")?)
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let response = net::call(addr, net::Request::Submit(Arc::new(tx)))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?
            );
        }
        "stats" | "mine" | "stop" => {
            let addr = args
                .get(2)
                .ok_or("node address")?
                .parse()
                .map_err(|_| "address")?;
            let r = match args[1].as_str() {
                "stats" => net::Request::Stats,
                "mine" => net::Request::Mine,
                _ => net::Request::Stop,
            };
            let response = net::call(addr, r)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?
            );
        }
        _ => {
            eprintln!("usage: bitforge <command> [args]");
            eprintln!();
            eprintln!("commands:");
            eprintln!("  demo                          run the three-node demo");
            eprintln!("  bench [repeats]               benchmark ML-DSA-65 verification");
            eprintln!("  export [directory]            write funding and transaction fixtures");
            eprintln!("  serve <funding.json>          start a node server");
            eprintln!("  submit <address> <tx.json>    submit a transaction");
            eprintln!("  stats|mine|stop <address>     query, mine or stop a node");
            std::process::exit(1);
        }
    }
    Ok(())
}
