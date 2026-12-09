# Bitforge measurements

These checked-in cost datasets predate SHA-384 transcript linearization and are historical. Rerun the benchmark before using them to estimate current validation costs.

Apple A18 Pro; rustc 1.100.1 (20ddd0171 2026-11-25); release profile.

Each case contains one transaction with the stated number of inputs. Times cover complete simulator block acceptance. Every configuration records eleven repetitions after warm-up.

| Inputs | Threads | Median (ms) | p95 (ms) | Weight (WU) | Signed-message bytes |
| --- | --- | --- | --- | --- | --- |
| 1 | 1 | 0.147 | 0.184 | 6037 | 196 |
| 1 | 2 | 0.137 | 0.159 | 6037 | 196 |
| 1 | 4 | 0.207 | 0.505 | 6037 | 196 |
| 8 | 1 | 1.338 | 2.234 | 44530 | 6216 |
| 8 | 2 | 0.722 | 1.097 | 44530 | 6216 |
| 8 | 4 | 0.662 | 1.491 | 44530 | 6216 |
| 64 | 1 | 8.502 | 10.713 | 352474 | 347200 |
| 64 | 2 | 6.025 | 6.665 | 352474 | 347200 |
| 64 | 4 | 4.109 | 4.550 | 352474 | 347200 |
| 256 | 1 | 42.655 | 54.030 | 1408290 | 5468928 |
| 256 | 2 | 28.241 | 29.448 | 1408290 | 5468928 |
| 256 | 4 | 19.767 | 21.631 | 1408290 | 5468928 |
| 448 | 1 | 76.464 | 92.296 | 2464098 | 16709952 |
| 448 | 2 | 56.425 | 60.259 | 2464098 | 16709952 |
| 448 | 4 | 37.804 | 40.331 | 2464098 | 16709952 |

## Network

Three loopback TCP nodes converged: `True`. Double-spend rejection: `True`. Recovery-key spending after branch replacement: `True`.

## Bitcoin Core

Core version: `/Satoshi:32.1.0/`. Rust-generated transaction txid and weight match Core decoding. A valid PQC authorization passes the Rust sidecar; a corrupted signature is rejected by that sidecar. Unmodified Core mined the corrupted-signature spend because it has no deployed rule for this witness-v2 authorization. This is measured Core interoperability with a Rust prototype sidecar, not PQC enforcement by a patched Core node.

## Interpretation

The current message size is fixed per input (apart from CompactSize count encoding), so the former 448-input budget observation no longer applies. These measurements are not an exhaustive adversarial worst-case bound. Cache behavior, processor load and signature inputs affect timings. Raw samples are in costs.json; the initial transaction-only dispatch measurements are retained in costs-initial-dispatch.json. Neither dataset includes TCP latency or Core validation inside the timed section.

![Validation cost](figures/validation.png)
