# Bitcoin Quantum Resilience

[English](README.md) | [中文](README_zh.md)

*Post-quantum transaction authorization for BTC using P2MR and ML-DSA-65.*

Discussion: https://groups.google.com/g/bitcoindev/c/grlb67pHBzc

Pull requests: https://github.com/bitcoin/bips/pull/2398

Bitcoin Quantum Resilience proposes a Bitcoin protocol extension that lets owners move BTC into outputs authorized by post-quantum signatures. It combines the script trees of [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) with ML-DSA-65, the NIST Category 3 signature scheme standardized in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

The repository contains the [BIP specification](bip-p2mr-mldsa65.md), Python authorization code, executable test vectors, and local attack experiments. The implementation includes Python and Rust authorization code and a native Bitcoin Core consensus prototype for regtest. Network activation remains a deployment decision.

## Native Bitcoin Core regtest

[The Core consensus prototype](core-pqc/README.md) makes patched `bitcoind` validate P2MR/PQC signatures directly. It includes three-node P2P tests, native C++ interoperability checks, linear SHA-384 transaction commitments and [measured Core costs](core-pqc/results/REPORT.md).

```bash
python3.13 core-pqc/tools/build.py
python3.13 core-pqc/tools/regtest.py --core-source ../.core-work/bitcoin --bitcoind ../.core-work/build/bin/bitcoind
python3.13 core-pqc/tools/report.py
```

## Bitforge: local blockchain simulator

[Bitforge](bitforge/README.md) is the Rust protocol laboratory in this repository. It includes persistent UTXO branch state, atomic block validation, loopback TCP nodes, mempool conflicts, fork/reorg scenarios, parallel authorization and validation-cost benchmarks. P2MR ML-DSA-65 is its first authorization strategy.

```bash
cargo test --manifest-path bitforge/Cargo.toml --locked
cargo run --release --manifest-path bitforge/Cargo.toml --locked -- demo
cargo run --release --manifest-path bitforge/Cargo.toml --locked -- bench 11
```

The original Core bridge records serialization and UTXO interoperability with an unmodified node. The [native Core prototype](core-pqc/README.md) adds P2MR/PQC consensus enforcement inside `bitcoind`, a three-node regtest runner and [Core cost measurements](core-pqc/results/REPORT.md). See the [Bitforge results](bitforge/results/REPORT.md) for simulator costs.

## Design

A P2MR output commits to a tree of spending paths. This proposal assigns leaf version `0xc4` to a fixed ML-DSA-65 authorization rule. Primary and recovery paths can use separate post-quantum keys.

| Component | Definition |
| --- | --- |
| Output | P2MR, witness version 2 |
| Authorization leaf | `0xc4`, control byte `0xc5` |
| Signature | FIPS 204 ML-DSA-65, 3,309 bytes |
| Public key | 1,952 bytes |
| Leaf contents | `SHA256(public_key)` |
| Signature message | Fixed-size canonical transaction commitments, signed with pure ML-DSA |
| Context | `Bitcoin-P2MR-MLDSA65` |
| Transaction commitments | All inputs, spent amounts and scripts, sequences, outputs, input index, and leaf hash |
| Spending mode | ALL only, no annex |
| Merkle depth | 1–128 |

The witness is:

```text
[signature, public_key, leaf_script, control_block]
```

The verifier checks witness structure, the public-key commitment, the Merkle path, and the ML-DSA signature. The message is signed directly rather than first compressed into a 32-byte transaction digest. Every spendable path must use post-quantum authorization for the complete output to have that protection.

## Security target

The authorization layer targets NIST Category 3 using ML-DSA-65. Its 192-bit classical security benchmark is distinct from a claim of 192-bit quantum attack cost. The cryptographic argument depends on ML-DSA's underlying assumptions, SHA-256 commitments, and correct protocol implementation.

The specification distinguishes attacks on a fixed funded output from finding an arbitrary pair of colliding commitments. It also explains the transaction-digest strength limitation in the earlier witness-v3 ML-DSA-65 proposal. The full argument and protocol rules are in the [BIP](bip-p2mr-mldsa65.md).

## Run

Create an environment with Python 3.10 or 3.11 and install the pinned experiment dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r experiment/requirements.txt
```

Run these commands from the repository root:

```bash
python -m unittest -v test_p2mr_mldsa65_reference.py
python p2mr_mldsa65_reference.py
python experiment/run.py
python experiment/pqc_attack.py
python experiment/plot.py
```

`run.py` starts and stops two HTTP validators on dynamically assigned loopback ports. It tests real ML-DSA signatures and independent UTXO state, and checks signature interoperability between `dilithium-py` and `pqcrypto`. `pqc_attack.py` runs the candidate-search experiments locally. No quantum service account is required.

## Experiments

The recorded run used seed `20261203` and Python 3.9.6. The installation instructions above use newer Python versions supported by Qiskit.

| Experiment | Recorded result |
| --- | --- |
| Local authorization network | 356 checks, 0 mismatches |
| Invalid authorizations accepted | 0 |
| Signatures with the protocol context | Verified between two ML-DSA implementations in both directions |
| Attacker-owned key and path substitutions | All 64 node checks rejected |
| Gate simulation | 8 circuits, 4,096 shots each, 0 target matches |
| Simulated quantum annealing | 288 reads, 0 target matches |

The gate experiment searches a fixed set of 256 attacker-owned keys using an ideal eight-qubit candidate-index circuit. IBM Heron r2 and Microsoft's announced Majorana 1 supply the capacity references. The annealing experiment embeds a candidate-selection QUBO in an ideal Zephyr subgraph capped at 4,400 sites, using D-Wave Advantage2 capacity and connectivity as references. It samples with Suzuki-Trotter Monte Carlo.

See [methods](experiment/README.md), [results](experiment/RESULTS.md), and [raw attack metadata](experiment/results_pqc/attack.json).

## Figures

Figures use mathematical axis labels and are exported as 600-dpi PNG, PDF, and SVG. The authorization figure shows verification time for valid signatures, mutated signatures, random signatures, and substituted public keys; horizontal bars mark medians.

![Authorization verification time](experiment/figures/authorization.png)

- [Authorization timing, PDF](experiment/figures/authorization.pdf)
- [Candidate gate search, PDF](experiment/figures/pqc_gate.pdf)
- [Simulated annealing, PDF](experiment/figures/pqc_sqa.pdf)

## Repository

| Path | Contents |
| --- | --- |
| [`bip-p2mr-mldsa65.md`](bip-p2mr-mldsa65.md) | Protocol specification and security analysis |
| [`p2mr_mldsa65_reference.py`](p2mr_mldsa65_reference.py) | Transaction serialization and P2MR commitments |
| [`p2mr_mldsa65_verify.py`](p2mr_mldsa65_verify.py) | ML-DSA leaf and transaction validation |
| [`test_p2mr_mldsa65_reference.py`](test_p2mr_mldsa65_reference.py) | Serialization and binding tests |
| [`experiment/`](experiment/) | Local network, attack simulations, data, and plotting code |

## Author

Zhi ran — [imbue2025@outlook.com](mailto:imbue2025@outlook.com)

The BIP specifies the BSD 3-Clause license.

## Contributors

<!-- readme: collaborators,contributors -start -->
<table>
<tr>
    <td align="center">
        <a href="https://github.com/AntiLeave">
            <img src="https://avatars.githubusercontent.com/u/354727156?v=4" width="100;" alt="AntiLeave"/>
            <br />
            <sub><b>AntiLeave</b></sub>
        </a>
    </td>
    <td align="center">
        <a href="https://github.com/zhiran233">
            <img src="https://avatars.githubusercontent.com/u/364407992?v=4" width="100;" alt="zhiran233"/>
            <br />
            <sub><b>Zhiran@Crypto</b></sub>
        </a>
    </td>
    <td align="center">
        <a href="https://github.com/mjamiv">
            <img src="https://avatars.githubusercontent.com/u/142179942?v=4" width="100;" alt="mjamiv"/>
            <br />
            <sub><b>Mjamiv</b></sub>
        </a>
    </td>
    <td align="center">
        <a href="https://github.com/weisssschnee">
            <img src="https://avatars.githubusercontent.com/u/125790657?v=4" width="100;" alt="weisssschnee"/>
            <br />
            <sub><b>Weisssschnee</b></sub>
        </a>
    </td>
    <td align="center">
        <a href="https://github.com/Cerynitius">
            <img src="https://avatars.githubusercontent.com/u/233547861?v=4" width="100;" alt="Cerynitius"/>
            <br />
            <sub><b>Cerynitius</b></sub>
        </a>
    </td>
    <td align="center">
        <a href="https://github.com/zjb0711">
            <img src="https://avatars.githubusercontent.com/u/141310580?v=4" width="100;" alt="zjb0711"/>
            <br />
            <sub><b>Zjb0711</b></sub>
        </a>
    </td></tr>
<tr>
    <td align="center">
        <a href="https://github.com/cao-awa">
            <img src="https://avatars.githubusercontent.com/u/103882054?v=4" width="100;" alt="cao-awa"/>
            <br />
            <sub><b>Kusa233</b></sub>
        </a>
    </td></tr>
</table>
<!-- readme: collaborators,contributors -end -->
