use bitforge::{bench, ledger::Chain, net, protocol::*};
use std::{path::PathBuf, sync::Arc};

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str).unwrap_or("demo") {
        "core-wallet" => {
            bitforge::core::wallet_pipe()?;
            return Ok(());
        }
        "core-check" => bitforge::core::check(
            args.get(2)
                .ok_or("core-check requires isolated regtest datadir")?,
        )?,
        "demo" => bench::demo()?,
        "bench" => bench::benchmark(
            args.get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(9)
                .clamp(1, 100),
        )?,
        "serve" => {
            let path = args.get(2).ok_or("serve requires a funding JSON file")?;
            let records: Vec<(OutPoint, Output)> =
                serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let (addr, handle) = net::start(Chain::new(records.into_iter().collect(), 4)?)?;
            println!("{addr}");
            handle.join().map_err(|_| "server panicked")?;
            return Ok(());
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
            serde_json::json!({
                "raw": hex::encode(tx.encode(true)),
                "txid": hex::encode(tx.id().iter().rev().copied().collect::<Vec<_>>()),
                "weight": tx.weight(),
                "inputs": tx.inputs.len(),
                "signature": "ML-DSA-65"
            })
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
            serde_json::to_value(net::call(addr, net::Request::Submit(Arc::new(tx)))?).unwrap()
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
            serde_json::to_value(net::call(addr, r)?).unwrap()
        }
        _ => {
            return Err("commands: demo | bench [repeats] | export [directory] | serve funding.json | submit address transaction.json | stats/mine/stop address".into())
        }
    };
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
    Ok(())
}
