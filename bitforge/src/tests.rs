use crate::{bench::fixture, ledger::*, protocol::*};
use std::sync::Arc;

fn check_authorization_vector(v: &serde_json::Value, signing_input: usize) -> (Tx, Vec<Output>) {
    let t = &v["tx"];
    let inputs = t["inputs"].as_array().unwrap();
    let mut tx = Tx {
        version: t["version"].as_i64().unwrap() as i32,
        lock_time: t["lock_time"].as_u64().unwrap() as u32,
        inputs: inputs
            .iter()
            .map(|i| Input {
                prev: OutPoint {
                    txid: hex::decode(i[0].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    index: i[1].as_u64().unwrap() as u32,
                },
                sequence: i[2].as_u64().unwrap() as u32,
            })
            .collect(),
        outputs: t["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| Output {
                value: o[0].as_u64().unwrap(),
                script: hex::decode(o[1].as_str().unwrap()).unwrap(),
            })
            .collect(),
        witnesses: vec![Vec::new(); inputs.len()],
    };
    tx.witnesses[signing_input] = v["witness"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| hex::decode(x.as_str().unwrap()).unwrap())
        .collect();
    let spent: Vec<_> = v["spent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| Output {
            value: o[0].as_u64().unwrap(),
            script: hex::decode(o[1].as_str().unwrap()).unwrap(),
        })
        .collect();
    let base = tx.transcript(&spent).unwrap();
    let pk = &tx.witnesses[signing_input][1];
    assert_eq!(hex::encode(CONTEXT), v["context"].as_str().unwrap());
    assert_eq!(
        hex::encode(message(&base, signing_input, pk)),
        v["message"].as_str().unwrap()
    );
    check_leaf(&tx, &spent, signing_input, &base).unwrap();
    (tx, spent)
}

#[test]
fn python_authorization_vector() {
    let v = serde_json::from_str(include_str!("../tests/vectors/authorization.json")).unwrap();
    let (mut bad, spent) = check_authorization_vector(&v, 0);
    bad.outputs[0].value -= 1;
    assert!(check_leaf(&bad, &spent, 0, &bad.transcript(&spent).unwrap()).is_err());
}

#[test]
fn two_input_authorization_vector() {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/vectors/authorization_two_inputs.json"
    ))
    .unwrap();
    let index = v["signing_input"].as_u64().unwrap() as usize;
    assert_eq!(index, 1);
    let (tx, mut spent) = check_authorization_vector(&v, index);
    assert_eq!(
        hex::encode(tx.encode(false)),
        v["unsigned_tx"].as_str().unwrap()
    );
    let display_txids = v["display_txids"].as_array().unwrap();
    assert_eq!(tx.inputs.len(), display_txids.len());
    for (input, expected) in tx.inputs.iter().zip(display_txids) {
        let mut display = input.prev.txid;
        display.reverse();
        assert_eq!(hex::encode(display), expected.as_str().unwrap());
    }
    spent[0].value += 1;
    assert!(check_leaf(&tx, &spent, index, &tx.transcript(&spent).unwrap()).is_err());
}

#[test]
fn primary_and_recovery() {
    let w = Wallet::new().unwrap();
    let (u, mut tx, spent) = fixture(&w, 2);
    for recovery in [false, true] {
        w.sign(&mut tx, &spent, recovery).unwrap();
        let mut c = Chain::new(u.clone(), 2).unwrap();
        c.submit(Arc::new(tx.clone())).unwrap();
        c.mine().unwrap();
        assert_eq!(c.stats().utxos, 1);
    }
}

#[test]
fn invalid_block_is_atomic() {
    let w = Wallet::new().unwrap();
    let (u, mut tx, spent) = fixture(&w, 2);
    w.sign(&mut tx, &spent, false).unwrap();
    tx.witnesses[1][0][200] ^= 1;
    let mut c = Chain::new(u.clone(), 2).unwrap();
    assert!(c
        .accept(Arc::new(Block::mine([0; 32], 1, vec![Arc::new(tx)])))
        .is_err());
    assert_eq!(c.stats().height, 0);
    assert_eq!(c.snapshot(), u);
}

#[test]
fn duplicate_and_overspend() {
    let w = Wallet::new().unwrap();
    let (u, mut tx, spent) = fixture(&w, 1);
    w.sign(&mut tx, &spent, false).unwrap();
    let mut duplicate = tx.clone();
    duplicate.inputs.push(duplicate.inputs[0].clone());
    duplicate.witnesses.push(duplicate.witnesses[0].clone());
    assert!(prepare(&duplicate, &mut u.clone(), 1).is_err());
    tx.outputs[0].value = 100_001;
    assert!(prepare(&tx, &mut u.clone(), 1).is_err());
}

#[test]
fn conflict_and_reorg() {
    let w = Wallet::new().unwrap();
    let (u, mut tx, spent) = fixture(&w, 1);
    w.sign(&mut tx, &spent, false).unwrap();
    let mut c = Chain::new(u, 2).unwrap();
    c.submit(Arc::new(tx.clone())).unwrap();
    assert!(c.submit(Arc::new(tx.clone())).is_err());
    c.mine().unwrap();
    let fork = Arc::new(Block::mine([0; 32], 1, vec![]));
    c.accept(fork.clone()).unwrap();
    c.accept(Arc::new(Block::mine(fork.id(), 2, vec![])))
        .unwrap();
    assert_eq!(c.stats().reorgs, 1);
    c.submit(Arc::new(tx)).unwrap();
}

#[test]
fn malformed_paths_and_context() {
    let w = Wallet::new().unwrap();
    let (_, mut tx, spent) = fixture(&w, 1);
    w.sign(&mut tx, &spent, false).unwrap();
    let base = tx.transcript(&spent).unwrap();
    for mode in 0..5 {
        let mut bad = tx.clone();
        match mode {
            0 => bad.witnesses[0][3].truncate(1),
            1 => bad.witnesses[0][3][0] = 0xc1,
            2 => bad.witnesses[0].push(vec![0x50]),
            3 => bad.witnesses[0][1][0] ^= 1,
            _ => bad.witnesses[0][0].truncate(3308),
        };
        assert!(check_leaf(&bad, &spent, 0, &base).is_err());
    }
}

#[test]
fn tcp_three_node_scenario() {
    assert_eq!(crate::bench::demo().unwrap()["converged"], true);
}

#[test]
fn proof_of_work_is_checked() {
    let mut b = Block::mine([0; 32], 1, vec![]);
    while valid_pow(b.id()) {
        b.nonce = b.nonce.wrapping_add(1);
    }
    let mut c = Chain::new(Utxos::new(), 1).unwrap();
    assert!(c.accept(Arc::new(b)).is_err());
}

#[test]
fn large_input_transaction_has_linear_message_size() {
    let w = Wallet::new().unwrap();
    let (u, mut tx, spent) = fixture(&w, 450);
    w.sign(&mut tx, &spent, false).unwrap();
    let (_, _, cost) = prepare(&tx, &mut u.clone(), 1).unwrap();
    let base = tx.transcript(&spent).unwrap();
    assert!(cost.weight < WEIGHT_LIMIT);
    assert_eq!(cost.message_bytes, (base.len() + 36) * tx.inputs.len());
    assert!(cost.message_bytes < 16_777_216);
}

#[test]
fn transaction_amount_and_header_fields_are_bound() {
    let w = Wallet::new().unwrap();
    let (_, mut tx, spent) = fixture(&w, 1);
    w.sign(&mut tx, &spent, false).unwrap();
    for mode in 0..4 {
        let mut bad = tx.clone();
        match mode {
            0 => bad.outputs[0].value -= 1,
            1 => bad.version += 1,
            2 => bad.lock_time = 1,
            _ => bad.inputs[0].sequence = 1,
        };
        assert!(check_leaf(&bad, &spent, 0, &bad.transcript(&spent).unwrap()).is_err());
    }
}

#[test]
fn authorization_strategy_is_applied() {
    struct Reject;

    impl Authorization for Reject {
        fn verify(&self, _: &Tx, _: &[Output], _: usize, _: &[u8]) -> Result<()> {
            Err("strategy rejected".into())
        }
    }
    let w = Wallet::new().unwrap();
    let (u, mut tx, spent) = fixture(&w, 1);
    w.sign(&mut tx, &spent, false).unwrap();
    let mut c = Chain::with_authorization(u, 1, Arc::new(Reject)).unwrap();
    assert_eq!(c.submit(Arc::new(tx)).unwrap_err(), "strategy rejected");
}

#[test]
fn cumulative_block_weight_limit_is_atomic() {
    let w = Wallet::new().unwrap();
    let (u, template, spent) = fixture(&w, 256);
    let mut sample = template.clone();
    sample.inputs.truncate(1);
    w.sign(&mut sample, &spent[..1], false).unwrap();
    let mut a = template.clone();
    a.inputs = template.inputs[..128].to_vec();
    a.outputs = vec![w.output(1); 8000];
    a.witnesses = vec![sample.witnesses[0].clone(); 128];
    let mut b = template;
    b.inputs = b.inputs[128..].to_vec();
    b.outputs = vec![w.output(1); 8000];
    b.witnesses = vec![sample.witnesses[0].clone(); 128];
    assert!(prepare(&a, &mut u.clone(), 1).is_ok());
    assert!(prepare(&b, &mut u.clone(), 1).is_ok());
    let mut c = Chain::new(u.clone(), 2).unwrap();
    let block = Arc::new(Block::mine([0; 32], 1, vec![Arc::new(a), Arc::new(b)]));
    assert_eq!(c.accept(block).unwrap_err(), "block budget");
    assert_eq!(c.snapshot(), u);
}
