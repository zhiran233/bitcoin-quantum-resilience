BIP: ?
Layer: Consensus (soft fork)
Title: P2MR ML-DSA-65 Transaction Authorization
Authors: Zhi ran <imbue2025@outlook.com>
Status: Draft
Type: Specification
Assigned: ?
License: BSD-3-Clause
Discussion: 2026-12-03: https://groups.google.com/g/bitcoindev/c/grlb67pHBzc
Requires: 360

## Abstract

This BIP enables quantum-resistant BTC transaction authorization with FIPS 204 ML-DSA-65, a NIST Category 3 signature scheme. The reference implementation signs and verifies a canonical transaction message, checks P2MR commitments, and supports independent primary and recovery keys. Owners transfer existing BTC to outputs with post-quantum spending paths. Bitcoin's currency and supply rules are preserved.

## Motivation

Bitcoin transaction authorization currently relies on ECDSA or Schnorr over secp256k1. A cryptographically relevant quantum computer could recover a private key from an exposed public key. BIP 360 removes the Taproot key path from a script-tree output, but still requires a post-quantum authorization rule to protect a public key revealed during spending.

An earlier ML-DSA-65 witness-v3 proposal signs a 32-byte `PQSighash` digest. FIPS 204 §5.4 says that application-level hashing preserves the full classical collision strength of ML-DSA-65 only if the signed digest has at least 192 bits of classical collision strength, requiring an output of at least 384 bits. A 256-bit digest has at most 128-bit generic classical collision strength. The present BIP avoids that extra 256-bit prehash by signing a canonical transaction message with pure ML-DSA-65.

The security target is NIST Category 3 transaction authorization, corresponding to ML-DSA-65's 192-bit classical strength benchmark. P2MR's 256-bit root has 128-bit generic collision resistance, but stealing a particular, already-funded output by substituting another spend path requires a target second preimage for its fixed root. That attack has a different bound. Pure ML-DSA signs the full transaction message, so the authorization layer does not add a 256-bit digest collision bottleneck. The security analysis below treats these attacks separately.

## Specification

### Constants

| Name | Value |
| --- | --- |
| P2MR leaf version | `0xc4` |
| P2MR control byte | `0xc5` |
| ML-DSA parameter set | ML-DSA-65, FIPS 204 |
| ML-DSA context | ASCII `Bitcoin-P2MR-MLDSA65` |
| Public key size | 1,952 bytes |
| Signature size | 3,309 bytes |
| Signature-message prefix | ASCII `Bitcoin-P2MR-MLDSA65-TX` followed by `0x00` |
| Sighash mode | ALL only |

All integer encodings below are unsigned little-endian unless stated otherwise. `tx.version` is an int32 serialized as its four wire bytes. `CompactSize` and `CTxOut` serialization have the meanings given by the Bitcoin transaction serialization rules. Byte strings written with `||` are concatenated without separators except where lengths are explicitly included.

### Output and leaf

This leaf is valid only inside a BIP 360 P2MR output, whose `scriptPubKey` is `OP_2 OP_PUSHBYTES_32 <root>`. The leaf script `s` is exactly `SHA256(pk)`, where `pk` is the encoded ML-DSA-65 public key. The leaf hash and Merkle path are computed exactly as in BIP 360, using leaf version `0xc4`; the P2MR control byte is `0xc5`.

The Merkle depth `m` MUST be at least 1. BIP 360 accepts a depth-zero path without running its leaf rule. A wallet producing this output MUST use at least two distinct leaves. To describe the entire output as post-quantum protected, every spendable leaf must use post-quantum authorization. A Schnorr recovery leaf would make that claim false.

### Witness and validation

After BIP 360 verifies the P2MR Merkle commitment, dispatch leaf version `0xc4` to the following rule before the generic depth-zero success case. The leaf has exactly this witness stack, in serialized order:

`[signature, public_key, leaf_script, control_block]`

An annex is not permitted for this leaf. The verifier MUST reject any other witness item count, a leaf script length other than 32 bytes, a public key length other than 1,952 bytes, a signature length other than 3,309 bytes, a Merkle depth of zero, or a public key for which `SHA256(public_key) != leaf_script`. The leaf script is data interpreted by this rule, not Tapscript bytecode. The Tapscript 520-byte stack-item limit does not apply. The verifier MUST perform one FIPS 204 ML-DSA-65 verification over the message below with the stated context and reject if it fails. No `SIGHASH_NONE`, `SIGHASH_SINGLE`, or `ANYONECANPAY` semantics are assigned to this leaf.

### Signature message

For transaction `tx` spending input `j`, let `spent[i]` be the full `CTxOut` referenced by input `i`. The verifier must have every `spent[i]` from the UTXO set. Define five 48-byte digests:

```
  H_prevouts = SHA384(
      ASCII("Bitcoin-P2MR-MLDSA65/prevouts") || 0x00
      || CompactSize(len(tx.vin))
      || for each input i: tx.vin[i].prevout.hash || uint32_le(tx.vin[i].prevout.n))

  H_amounts = SHA384(
      ASCII("Bitcoin-P2MR-MLDSA65/amounts") || 0x00
      || CompactSize(len(tx.vin))
      || for each input i: uint64_le(spent[i].nValue))

  H_scriptPubKeys = SHA384(
      ASCII("Bitcoin-P2MR-MLDSA65/scriptPubKeys") || 0x00
      || CompactSize(len(tx.vin))
      || for each input i:
           CompactSize(len(spent[i].scriptPubKey)) || spent[i].scriptPubKey)

  H_sequences = SHA384(
      ASCII("Bitcoin-P2MR-MLDSA65/sequences") || 0x00
      || CompactSize(len(tx.vin))
      || for each input i: uint32_le(tx.vin[i].nSequence))

  H_outputs = SHA384(
      ASCII("Bitcoin-P2MR-MLDSA65/outputs") || 0x00
      || CompactSize(len(tx.vout))
      || for each output o: CTxOut(o))

  M =
      ASCII("Bitcoin-P2MR-MLDSA65-TX") || 0x00
      || uint32_le(tx.version)
      || uint32_le(tx.nLockTime)
      || CompactSize(len(tx.vin))
      || H_prevouts || H_amounts || H_scriptPubKeys || H_sequences
      || CompactSize(len(tx.vout))
      || H_outputs
      || uint32_le(j)
      || tapleaf_hash
```

Each digest uses the 48-byte SHA-384 output without truncation. The tag strings shown above are followed by one `0x00` byte; each digest commits to its field's ordered list and count. `tapleaf_hash` is the 32-byte BIP 360 `TapLeaf` hash of version `0xc4` and the 32-byte leaf script. The spending input's script witness, all other witnesses, and transaction marker and flag are not serialized into `M`. The five digests bind all prevouts, spent amounts, spent scripts, sequences, and outputs. The input index and tapleaf hash bind the signature to this particular input and leaf. Every `M` is fixed-size apart from the one- or three-byte CompactSize encodings of the input and output counts, so hashing messages for all inputs in a transaction is O(n), rather than O(n²).

The signer computes `ML-DSA.Sign(sk, M, ctx)` and places the 3,309-byte signature in the witness. The verifier computes `ML-DSA.Verify(pk, M, signature, ctx)`. This is the pure FIPS 204 interface; the message is not first reduced to a 32-byte Bitcoin sighash. The context is exactly the ASCII bytes in the constants table.

### Resource bounds

Each valid `0xc4` input contains one ML-DSA-65 signature and one public key. Existing block-weight accounting charges their serialized witness bytes. A single valid signature and public key require at least 5,261 witness bytes before the script, control block and length prefixes, so block weight limits the number of verifications. Implementations MUST perform all structural checks and the SHA-256 public-key commitment check before the ML-DSA verification. Merkle depth is at most 128. No additional signature opcodes execute in this leaf.

The total length of messages `M` verified for all `0xc4` inputs in a block MUST NOT exceed 16,777,216 bytes, independently of signature caching. Count the fixed message length once for every such input and reject a block exceeding the limit before performing its ML-DSA verifications. With the fixed-size message and existing 4,000,000 WU block-weight limit, this ceiling cannot bind for a weight-valid block; it is retained as a defensive resource bound. The five field hashes and per-input messages together require O(n) hashing for a transaction, so no additional per-transaction input bound or standardness rule is required.

## Rationale

Pure ML-DSA signs a canonical transaction message and avoids an application-level 256-bit transaction digest. The five SHA-384 field commitments preserve at least 192 bits of generic classical collision strength per committed list while making the signed message constant-size per input. The full input and output commitments yield one simple ALL-only signature mode, including all spent amounts and scripts needed by offline signers. This intentionally excludes `SIGHASH_NONE`, `SIGHASH_SINGLE`, `ANYONECANPAY` PSBT marketplaces, interactive CoinJoins that add inputs after signing, and other flows that need to modify the transaction after a signature is created; such modes require a future leaf version.

The fixed witness makes this leaf expensive in block space: a 1-input, 2-output spend is about 5,885 WU, compared with about 616 WU for a P2TR key-path spend (about 9.6 times the weight). If a block contained only transactions of either type, this corresponds to roughly 680 versus 6,500 transactions per block. ML-DSA-65 is selected over Category 2 ML-DSA-44 to provide a more conservative, approximately 192-bit classical security benchmark for long-lived UTXOs without ML-DSA-87's larger footprint. The fixed `0xc4` rule does not preclude lighter schemes in a future leaf version.

ML-DSA is stateless: signing does not consume or update per-key state. Consequently, pre-signed transactions such as Lightning commitments, vault transactions, and offline PSBTs do not carry the key-reuse risks associated with stateful hash-based signature schemes.

## Backward Compatibility

This BIP restricts a previously undefined P2MR leaf version and is a soft fork relative to BIP 360. It requires BIP 360 to activate first. Older nodes that implement P2MR but do not implement this BIP treat the `0xc4` leaf as an unknown leaf version; upgraded nodes accept only spends satisfying this rule. Wallets MUST NOT fund these leaves before activation. Activation parameters belong to the deployment proposal.

The ALL-only commitment prevents transaction mutation after signing. In particular, wallets cannot use this leaf for `SIGHASH_NONE`, `SIGHASH_SINGLE`, `ANYONECANPAY` PSBT marketplace flows, or interactive CoinJoins and input addition after signatures are produced. Support for those workflows would require a separately specified future leaf version.

## Security Considerations

The leaf requires ML-DSA-65 authorization for the transaction message. It protects BTC transferred to a P2MR output whose *every* spendable path is post-quantum secure. A fixed 256-bit P2MR root and a fixed 256-bit `SHA256(pk)` commitment require target second-preimage attacks to substitute a different spendable path or public key. Generic SHA-256 preimage search has 256-bit classical and approximately 128-bit quantum query complexity under standard idealized assumptions; these exceed the Category 3 benchmarks. The 128-bit classical generic collision bound concerns finding *some pair* of roots or key commitments before an output is fixed, and is relevant to malicious address construction and multi-target analyses. The transaction authorization is pure ML-DSA-65 over the full serialized message, with no application-level 256-bit prehash. This is a Category 3 design target, subject to the security of ML-DSA, SHA-256, the exact commitment construction, and implementation review.

Migration spends from old ECC outputs remain exposed to their existing authorization rules until confirmed in a protected output. Wallet implementations must encrypt private keys in encrypted wallets, enforce wallet locking for signing, and avoid process-global plaintext key stores.

## Reference Implementation and Test Vectors

The [reference implementation](https://github.com/zhiran233/bitcoin-quantum-resilience/blob/main/p2mr_mldsa65_reference.py) implements canonical serialization and P2MR commitments. The [Python verifier](https://github.com/zhiran233/bitcoin-quantum-resilience/blob/main/p2mr_mldsa65_verify.py) implements the leaf authorization checks and FIPS 204 verification with the specified context. The [valid authorization vector](https://github.com/zhiran233/bitcoin-quantum-resilience/blob/main/experiment/results/authorization_vector.json) contains a complete transaction and signature fixture. Additional [Rust protocol tests](https://github.com/zhiran233/bitcoin-quantum-resilience/tree/main/bitforge) check interoperability, primary and recovery paths, and message accounting.

A [Bitcoin Core v32.1 prototype](https://github.com/zhiran233/bitcoin-quantum-resilience/tree/main/core-pqc) implements the proposed rules in native regtest mempool and block validation, with an in-process statically linked FIPS 204 verifier. Its [three-node regtest results](https://github.com/zhiran233/bitcoin-quantum-resilience/blob/main/core-pqc/results/native-regtest.json) and [Core test results](https://github.com/zhiran233/bitcoin-quantum-resilience/blob/main/core-pqc/results/unit-tests.json) are reproducible implementation evidence. This prototype is not part of the Bitcoin Core codebase.

The [Python protocol experiment](https://github.com/zhiran233/bitcoin-quantum-resilience/tree/main/experiment) cross-verifies ML-DSA signatures with the specified context and exercises authorization and bounded commitment-search behavior. The cryptographic security argument relies on the security of FIPS 204 ML-DSA-65 and the commitment analysis above.

### Serialization vector

This vector checks serialization and commitments; the repeated-byte public keys are synthetic bytes, not valid ML-DSA keys. The [reference code](https://github.com/zhiran233/bitcoin-quantum-resilience/blob/main/p2mr_mldsa65_reference.py) produces it.

```
primary_public_key = 0x22 repeated 1952 times
recovery_public_key = 0x33 repeated 1952 times
leaf_script = ba118867d8dae627389f32117ee64b1515713965e5694250971804293345354d
p2mr_scriptPubKey = 522045a33df03d18916ea6038d703340e39244cae904130f7af3b5b1e0f73af95db1
message = 426974636f696e2d50324d522d4d4c44534136352d545800020000000000000001059a6030597e16f0cabc99a0571ec8c5536bf36dec6778125ec71a17b4532ae6b8249034b3ad8955ddc4b9e4a56a17e7073cf62603712f97a26998b857bc9d431e3607a5780bb0250f90e306d8737bb3ab16e109c103eaee4eb1ad99a942e90fc937355312cdd68f01dc5aaea50b242b34eb65472f26da3e465f92d30c722eb0cb30854d073c407d52db66eb4a33718dff9e55ff65aaaf6e765b0969ed2dc5ff298b407ab70a3b4d4a5da04be1a94ca96fd8f614e07aebcc71dd5f027ef04b8001ff2c1a2c352ba2adb62ad305b0e4a661de6aab125cf84479564ca6ae76c9c9e0699000b4a71b39e67c554f2bbcdaf2f600000000987520056e153766fd78b2ad9e7bbe642f5ce77e1d6a80fd33f72b5e283d8161
```

## Copyright

This document is licensed under the BSD 3-Clause License.

## References

- [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)
- [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)
- [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
- [Witness-v3 ML-DSA-65 proposal](https://github.com/echelonlabsresearch/bip-pq-witness-v3/blob/7bbfb294337201eb7273692110b1d137e07d3e40/bip-pq-witness-v3.mediawiki)
