# Native Bitcoin Core P2MR/PQC measurements

These checked-in measurements predate SHA-384 transcript linearization and are historical. Rebuild the current patch and rerun the integration benchmark before using them to estimate current validation costs.

Core v32.1 `f0de87f040621468b956f01f526a43a010310501` plus patch SHA-256 `020b7a8b854443132545ee090a22b68e955e2d21628c17a3f1e485aba5cdfaaf`.

32 integration checks passed on three independent bitcoind processes connected over loopback P2P. ML-DSA-65 verification ran inside each process through the statically linked fips204 0.4.6 verifier.

The selected native Core suites passed 38 test cases and 1,994,434 assertions. See [unit-tests.json](unit-tests.json).

submitblock RPC wall time, full uncached block connection, fresh tx per sample, one warmup excluded; signing and block construction excluded.

Hardware: Apple A18 Pro; macOS-26.4-arm64-arm-64bit-Mach-O. 7 measured samples per row.

| Inputs | Script threads | Transaction WU | Signed message bytes | Median ms | Min–max ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 5,713 | 196 | 1.056 | 0.800–1.112 |
| 1 | 4 | 5,713 | 196 | 0.828 | 0.784–1.487 |
| 8 | 1 | 44,206 | 6,216 | 2.792 | 2.328–4.135 |
| 8 | 4 | 44,206 | 6,216 | 2.080 | 1.605–2.801 |
| 64 | 1 | 352,150 | 347,200 | 23.544 | 19.404–34.699 |
| 64 | 4 | 352,150 | 347,200 | 15.256 | 12.395–37.020 |
| 256 | 1 | 1,407,966 | 5,468,928 | 80.004 | 69.644–83.444 |
| 256 | 4 | 1,407,966 | 5,468,928 | 53.732 | 46.979–68.008 |
| 448 | 1 | 2,463,774 | 16,709,952 | 179.157 | 138.543–250.686 |
| 448 | 4 | 2,463,774 | 16,709,952 | 116.401 | 96.843–148.480 |

The measured interval includes RPC transport, decoding, consensus checks, script work, UTXO connection and local block handling. It is a local end-to-end block connection cost, not an isolated ML-DSA instruction timing. Timing rows exclude signing, proof-of-work construction and the invalidateblock reset.

The 450-input transaction and the pair of 320-input transactions previously exceeded the message-byte budget due to quadratic raw transcript growth. The current SHA-384 commitments reduce message hashing to linear growth; those old rejection results do not describe the current protocol.

Checks:

- native_mempool_valid
- native_mempool_reject_signature
- reject_signature
- reject_signature_encoding
- reject_public_key
- reject_merkle_path
- reject_control_parity
- reject_annex
- reject_signature_size
- reject_extra_item
- reject_outputs
- reject_sequence
- reject_version
- reject_locktime
- reject_context
- reject_spent_amount
- p2p_mempool_relay
- native_block_valid
- p2p_block_relay
- reject_c4_depth_zero_matching_root
- recovery_leaf_valid
- reorg_restores_utxo
- reorg_reconnects_pqc
- post_reorg_block
- reject_input_index_swap
- mempool_message_budget
- transaction_message_budget
- aggregate_message_budget
- cache_transaction_a
- cache_transaction_b
- cached_aggregate_budget
- block_assembler_message_budget

Raw per-sample timings and rejection reasons are in [native-regtest.json](native-regtest.json). The reproducible runner is [regtest.py](../tools/regtest.py).
