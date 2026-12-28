# Native P2MR/PQC in Bitcoin Core

This prototype makes `bitcoind` enforce P2MR ML-DSA-65 authorization in its own mempool and block validation paths. It applies to Bitcoin Core v32.1, commit `f0de87f040621468b956f01f526a43a010310501`. The new consensus flag is active from genesis on regtest and disabled on other networks.

The C++ patch implements native witness-v2 Merkle commitment checks and dispatches leaf `0xc4` to pure ML-DSA-65 with context `Bitcoin-P2MR-MLDSA65`. C++ constructs the complete transaction message, including every spent output, and calls a statically linked Rust FIPS 204 verifier ([libcrux-ml-dsa](https://crates.io/crates/libcrux-ml-dsa) 0.0.13, unmodified; it selects its AVX2, NEON or portable backend at run time) through a bounded C ABI. Verification runs in Core's script execution path. No separate verifier service or Rust simulator decides whether Core accepts a transaction or block.

The patch reuses TapLeaf, TapBranch and tapscript for the BIP 360 container. The PQC leaf requires exactly four witness elements, 1–128 Merkle siblings and control byte `0xc5`. It rejects annexes and dispatches `0xc4` before the generic depth-zero success rule. Primary and recovery leaves both use ML-DSA-65.

The signed message uses five domain-separated SHA-384 commitments for prevouts, amounts, scriptPubKeys, sequences and outputs, avoiding quadratic message growth with transaction input count. Core precomputes the fixed-size message prefix once per transaction (including `force=true` precomputation, tracked via `m_p2mr_pqc_ready`) and reuses it across input checks. The 16 MiB block-wide message ceiling remains as a defensive bound, deferring block script checks for PQC-bearing transactions (`tx_pqc_bytes > 0`) until cumulative block budgets pass while keeping non-PQC transactions on Core's parallel check queue; with fixed-size messages and the 4 MWU block limit it cannot bind for a weight-valid block. Verified `0xc4` inputs populate Core's `SignatureCache` over a 64-byte `CSHA512` prefix digest, input index and leaf hash (preserving ≥192-bit Category 3 classical collision resistance without copying full transcripts), so mempool policy-to-consensus rechecks do not repeat ML-DSA verification.

## Build

Requirements: a C++20 toolchain, CMake, Ninja, Boost, Python 3.10 or newer and Rust 1.88 or newer. On macOS:

```bash
brew install cmake ninja boost python@3.13
python3.13 core-pqc/tools/build.py
```

On Debian or Ubuntu, install `build-essential cmake ninja-build libboost-dev python3 git` and Rust, then run the build script with Python 3.10 or newer.

The source checkout and Core binaries go into `../.core-work/`, outside this repository. Rust build products are ignored by Git. `--workdir` selects another external build directory. `--jobs` sets build parallelism.

## Native tests and costs

From the repository root, after building:

```bash
../.core-work/build/bin/test_bitcoin --run_test=p2mr_pqc_tests,txvalidationcache_tests,miner_tests,script_tests,coins_tests --report_level=short
python3.13 core-pqc/tools/regtest.py \
  --core-source ../.core-work/bitcoin \
  --bitcoind ../.core-work/build/bin/bitcoind \
  --repeats 7
python3.13 core-pqc/tools/report.py
```

The native C++ tests verify the single-input and two-input non-palindromic FIPS 204 vectors, exact signed message bytes, `SignatureCache` short-circuit hits, oversized/empty-prefix rejection and soft-fork flag monotonicity. The integration runner starts three independent patched nodes, mines actual P2MR coinbases and tests mempool and block acceptance, invalid signatures, malformed witnesses, transaction binding, matching-root depth-zero rejection, recovery spending, reorgs and multi-input message construction. Nodes exchange transactions and blocks over loopback P2P. The runner uses nonstandard transaction relay on regtest to exercise the proposed witness version and large test transactions. `cargo test --release --manifest-path core-pqc/crypto/Cargo.toml` checks the Rust verifier against fips204 0.4.6 on 3,000 valid and mutated signatures and against the 210 C2SP Wycheproof ML-DSA-65 verification vectors, on both the run-time-selected and the portable libcrux backend.

The benchmark submits fresh, valid PQC blocks to nodes configured with `-par=1` and `-par=4` (including the calling thread). Each row discards a warmup and records individual RPC wall times. Signing, block construction and the chain reset are outside the measured interval. It measures complete local Core block connection, including RPC transport, rather than just the cryptographic primitive.

- [Consensus patch](bitcoin-core-v32.1-p2mr-pqc.patch)
- [Verifier source](crypto/src/lib.rs)
- [Native results](results/native-regtest.json)
- [Core unit test results](results/unit-tests.json)
- [Cost report](results/REPORT.md)
- [Cost CSV](results/costs.csv)

This is a regtest implementation of the proposed consensus rules. Mainnet deployment, wallet integration, production relay policy, independent cryptographic review and broad cross-platform consensus testing remain separate work.
