use crate::{ledger::*, protocol::*};
use bech32::{u5, ToBase32, Variant};
use serde_json::{json, Value};
use std::{process::Command, sync::Arc, time::Instant};

fn rpc(datadir: &str, method: &str, args: &[String]) -> Result<Value> {
    let cli = std::env::var("BITCOIN_CLI").unwrap_or_else(|_| "bitcoin-cli".into());
    let output = Command::new(cli)
        .arg("-regtest")
        .arg(format!("-datadir={datadir}"))
        .arg(method)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&text).or_else(|_| Ok(Value::String(text.trim().into())))
}

pub fn check(datadir: &str) -> Result<Value> {
    let info = rpc(datadir, "getblockchaininfo", &[])?;
    if info["chain"] != "regtest" || info["blocks"] != 0 {
        return Err("core-check requires fresh regtest at height zero".into());
    }
    let wallet = Wallet::new()?;
    let destination = wallet.output(0);
    let mut payload = vec![u5::try_from_u8(2).unwrap()];
    payload.extend((&destination.script[2..]).to_base32());
    let address = bech32::encode("bcrt", payload, Variant::Bech32m).map_err(|e| e.to_string())?;
    let hashes = rpc(
        datadir,
        "generatetoaddress",
        &["102".into(), address.clone()],
    )?;
    let first = hashes[0].as_str().ok_or("block hash")?;
    let block = rpc(datadir, "getblock", &[first.into(), "2".into()])?;
    let coinbase = &block["tx"][0];
    let id = coinbase["txid"].as_str().ok_or("coinbase id")?;
    let mut wire = hex::decode(id).map_err(|e| e.to_string())?;
    wire.reverse();
    let prev = OutPoint {
        txid: wire.try_into().map_err(|_| "coinbase hash size")?,
        index: 0,
    };
    let spent = wallet.output(5_000_000_000);
    if coinbase["vout"][0]["scriptPubKey"]["hex"] != hex::encode(&spent.script) {
        return Err("coinbase output mismatch".into());
    }
    let mut tx = Tx {
        version: 2,
        lock_time: 0,
        inputs: vec![Input {
            prev,
            sequence: 0xffff_fffd,
        }],
        outputs: vec![wallet.output(4_999_990_000)],
        witnesses: vec![],
    };
    wallet.sign(&mut tx, std::slice::from_ref(&spent), false)?;
    let raw = hex::encode(tx.encode(true));
    let decoded = rpc(datadir, "decoderawtransaction", std::slice::from_ref(&raw))?;
    let txid = hex::encode(tx.id().iter().rev().copied().collect::<Vec<_>>());
    if decoded["txid"] != txid || decoded["weight"] != tx.weight() {
        return Err("Core serialization disagreement".into());
    }
    let mut funding = Utxos::new();
    funding.insert(prev, spent);
    let mut chain = Chain::new(funding.clone(), 1)?;
    let start = Instant::now();
    chain.submit(Arc::new(tx.clone()))?;
    let sidecar_ns = start.elapsed().as_nanos();
    let mut invalid = tx.clone();
    invalid.witnesses[0][0][200] ^= 1;
    let mut negative = Chain::new(funding, 1)?;
    if negative.submit(Arc::new(invalid.clone())).is_ok() {
        return Err("sidecar accepted invalid signature".into());
    }
    let generated = rpc(
        datadir,
        "generateblock",
        &[
            address,
            json!([hex::encode(invalid.encode(true))]).to_string(),
        ],
    )?;
    Ok(json!({
        "core": rpc(datadir, "getnetworkinfo", &[])?["subversion"],
        "chain": "regtest",
        "funding_height": 1,
        "matured_at": 102,
        "decoded_txid_matches": true,
        "decoded_weight_matches": true,
        "weight": tx.weight(),
        "valid_pqc_sidecar_accepted": true,
        "invalid_pqc_sidecar_rejected": true,
        "sidecar_verify_ns": sidecar_ns,
        "unmodified_core_mined_invalid_pqc_signature": generated.get("hash").is_some(),
        "core_signature_enforcement": false,
        "integration": "Bitcoin Core transaction/UTXO interoperability plus Rust authorization sidecar; not a patched Core consensus implementation"
    }))
}

pub fn wallet_pipe() -> crate::protocol::Result<()> {
    use crate::protocol::*;
    use std::io::{BufRead, Write};
    let wallet = Wallet::new()?;
    let script = wallet.output(0).script;
    let mut stdout = std::io::stdout().lock();
    let hello = serde_json::json!({
        "script": hex::encode(&script),
        "pk": hex::encode(&wallet.pk),
        "recovery": hex::encode(&wallet.recovery)
    });
    writeln!(stdout, "{}", hello).map_err(|e| e.to_string())?;
    stdout.flush().map_err(|e| e.to_string())?;
    for line in std::io::stdin().lock().lines() {
        let value: serde_json::Value =
            serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let mut tx: Tx = serde_json::from_value(value["tx"].clone()).map_err(|e| e.to_string())?;
        let spent: Vec<Output> =
            serde_json::from_value(value["spent"].clone()).map_err(|e| e.to_string())?;
        let recovery = value["recovery"].as_bool().unwrap_or(false);
        let context = value["context"]
            .as_str()
            .map(str::as_bytes)
            .unwrap_or(CONTEXT);
        wallet.sign_context(&mut tx, &spent, recovery, context)?;
        let bytes = (tx.transcript(&spent)?.len() + 36) * tx.inputs.len();
        let signed = serde_json::json!({
            "raw": hex::encode(tx.encode(true)),
            "message_bytes": bytes,
            "weight": tx.weight()
        });
        writeln!(stdout, "{}", signed).map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}
