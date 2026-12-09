# Bitforge

**A Rust laboratory for Bitcoin transaction authorization, local chains and validation costs.**

Bitforge separates chain state, block validation, loopback transport and authorization strategies. P2MR ML-DSA-65 is its first authorization module. It runs without a wallet service or external network and includes a Bitcoin Core regtest bridge for transaction interoperability.

## Run

Rust 1.88 or later is required. From this directory:

```bash
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
./target/release/bitforge demo
./target/release/bitforge bench 11
```

`demo` starts three independent chain states behind real loopback TCP listeners, propagates a signed transaction and a block, rejects double spending, constructs a longer competing branch, rolls back the funded outputs and spends them with the recovery key. It checks all tips and UTXO counts before shutting down the listeners. `serve` runs the same node as a separate process.

## Separate processes

```bash
./target/release/bitforge export /tmp/bitforge-fixture
./target/release/bitforge serve /tmp/bitforge-fixture/funding.json
```

The server prints its `127.0.0.1:port`. Start additional servers with the same funding file. Replace `PORT` below with a printed port:

```bash
./target/release/bitforge submit 127.0.0.1:PORT /tmp/bitforge-fixture/transaction.json
./target/release/bitforge stats 127.0.0.1:PORT
./target/release/bitforge mine 127.0.0.1:PORT
./target/release/bitforge stop 127.0.0.1:PORT
```

Peers exchange length-delimited bincode requests and responses over TCP. The public `net::call` interface supports block delivery; `demo` drives the broadcast and fork scenario explicitly. There is no autonomous peer discovery. Exported fixtures contain public transactions and funding records, not signing secrets.

## Validation and performance

- Persistent UTXO maps share unchanged structure between branch states.
- Block validation builds a provisional state and publishes it only after every signature verifies.
- Five domain-separated SHA-384 commitments make each input's signed transcript fixed-size; the field data is hashed once per transaction.
- Input verification runs on a dedicated Rayon pool, including inputs within the same transaction.
- Structural and weight checks run before signature verification.
- PoW search caches the block Merkle root outside the nonce loop.
- Blocks and transactions share `Arc` storage across validation jobs.
- `Chain::with_authorization` accepts a `Send + Sync` authorization strategy. Transaction preparation currently enforces the P2MR output format and the proposal's resource rules.

The costs benchmark measures complete simulator block acceptance, including UTXO work, serialization, weight accounting, key decoding and ML-DSA verification. It excludes key generation, signing, thread-pool creation, TCP transport and Bitcoin Core execution. It uses warm-up validation and records every timed sample, median and nearest-rank p95. Every repetition creates a fresh chain with the same funded fixture; it does not use a signature-validity cache.

## Bitcoin Core bridge

Install Bitcoin Core with `bitcoind` and `bitcoin-cli` available, then run:

```bash
python3 tools/core_regtest.py
```

The script starts a fresh isolated regtest in a temporary directory, disables external network activity, mines 102 blocks to the Rust-generated P2MR address and invokes `bitforge core-check`. The Rust bridge signs a spend of the actual mature Core coinbase output. It compares Core's decoded txid and weight, accepts the valid authorization in the Rust sidecar and rejects a corrupted signature there. It then tests the same corruption against unmodified Core using `generateblock` and stops the daemon.

Core 32.1 accepts that corrupted-signature spend because witness-v2 P2MR authorization is not deployed there. This check exposes the integration boundary: the bridge is a Core UTXO/serialization prototype with a Rust authorization sidecar. It is not a patch enabling P2MR consensus rules inside `bitcoind`. The installed Core implementation remains unchanged. For native consensus enforcement, build and run the separate [Core P2MR/PQC prototype](../core-pqc/README.md).

## Chain model

The simulator uses an explicitly supplied funding UTXO set, no coinbase issuance, fee removal, fixed `0x207fffff` PoW and longest-height selection at equal work per block. Its 80-byte headers commit directly to witness transaction hashes. Bitcoin Core uses a different witness-commitment construction. Consequently Bitforge blocks and P2P messages are simulator formats; individual exported transactions use Bitcoin wire serialization.

Absolute locktime uses simulated block height or simulated header time. Relative sequence locks, median-time-past, difficulty retargeting, subsidy, coinbase maturity, full Script, persistence, orphan pools and reorg resurrection of disconnected transactions are outside this chain model. Reorgs switch to already-validated persistent branch state; remaining mempool transactions are revalidated against the selected tip. Core handles actual coinbase maturity in the bridge test.

## Evidence

- [Network result](results/network.json)
- [Validation costs](results/costs.json)
- [Initial transaction-only dispatch costs](results/costs-initial-dispatch.json)
- [Bitcoin Core regtest result](results/core-regtest.json)
- [Measured report](results/REPORT.md)
- [Python interoperability vector](tests/vectors/authorization.json)

The tests cover Python/Rust signature-message interoperability, primary and recovery signing, malformed witnesses, amount and header binding, atomic failure, linear message sizing, mempool conflicts, PoW, forks and three-node TCP convergence. The interoperability vector contains public fixture data.

## Modules

| Module | Responsibility |
| --- | --- |
| `protocol` | Transaction types, Bitcoin wire encoding, P2MR and ML-DSA authorization |
| `ledger` | Persistent UTXO state, mempool, block validation and branch selection |
| `net` | Bounded loopback TCP transport and node commands |
| `bench` | Network scenarios and measured block-validation workloads |
| `core` | Core transaction/UTXO interoperability and an ephemeral signing pipe for native tests |

The library and CLI use the BSD 3-Clause license.
