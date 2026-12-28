"""Render the native Core measurements as CSV and a reviewable report."""

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
v = json.loads((ROOT / 'results/native-regtest.json').read_text())
rows = v['benchmarks']
u = json.loads((ROOT / 'results/unit-tests.json').read_text())
with (ROOT / 'results/costs.csv').open('w', newline='') as f:
    fields = ['inputs', 'script_threads', 'tx_weight', 'message_bytes', 'median_ms', 'min_ms', 'max_ms']
    writer = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore', lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
text = ['# Native Bitcoin Core P2MR/PQC measurements', '', f"Core v32.1 `{v['core_commit']}` plus patch SHA-256 `{v['patch_sha256']}`.", '', f"{len(v['checks'])} integration checks passed on three independent bitcoind processes connected over loopback P2P. ML-DSA-65 verification ran inside each process through the {v['ffi'].removeprefix('in-process ')} verifier.", '', f"The selected native Core suites passed {u['passed_test_cases']} test cases and {u['passed_assertions']:,} assertions. See [unit-tests.json](unit-tests.json).", '', v['measurement'] + '.', '', f"Hardware: {v['hardware']['cpu']}; {v['hardware']['os']}. {v['repeats']} measured samples per row.", '', '| Inputs | Script threads | Transaction WU | Signed message bytes | Median ms | Min–max ms |', '| ---: | ---: | ---: | ---: | ---: | ---: |']
for row in rows:
    text.append(f"| {row['inputs']} | {row['script_threads']} | {row['tx_weight']:,} | {row['message_bytes']:,} | {row['median_ms']:.3f} | {row['min_ms']:.3f}–{row['max_ms']:.3f} |")
text += ['', 'The measured interval includes RPC transport, decoding, consensus checks, script work, UTXO connection and local block handling. It is a local end-to-end block connection cost, not an isolated ML-DSA instruction timing. Timing rows exclude signing, proof-of-work construction and the invalidateblock reset.', '', 'The checked-in measurements predate the SHA-384 transcript linearization and are historical; rebuild the current patch and rerun the integration benchmark before using them to estimate current validation costs.', '', 'Checks:', '']
text += ['- ' + item['name'] for item in v['checks']]
text += ['', 'Raw per-sample timings and rejection reasons are in [native-regtest.json](native-regtest.json). The reproducible runner is [regtest.py](../tools/regtest.py).', '']
(ROOT / 'results/REPORT.md').write_text('\n'.join(text))
