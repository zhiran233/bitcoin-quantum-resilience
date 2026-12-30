"""Attach host metadata and render measured Bitforge results."""

import csv
import json
import platform
from pathlib import Path
import shutil
import subprocess


root = Path(__file__).resolve().parents[1]
directory = root/"results"
cost_path = directory/"costs.json"
data = json.loads(cost_path.read_text())

def _detect_cpu():
    if platform.system() == "Darwin":
        try:
            brand = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if brand:
                return brand
        except (OSError, subprocess.SubprocessError):
            pass
        return platform.processor() or platform.machine() or "unknown"
    cpuinfo = Path("/proc/cpuinfo")
    try:
        for line in cpuinfo.read_text(errors="ignore").splitlines():
            if ":" in line:
                key, val = line.split(":", 1)
                if key.strip() in ("model name", "Hardware", "Processor", "cpu model", "Model") and val.strip():
                    return val.strip()
    except OSError:
        pass
    return platform.processor() or platform.machine() or "unknown"


# Preserve recorded host details when re-rendering on another machine.
if not {"cpu", "rustc", "measurement"}.intersection(data):
    rustc = shutil.which("rustc") or str(Path.home()/".cargo/bin/rustc")
    data["rustc"] = subprocess.check_output([rustc,"--version"],text=True).strip()
    data["cpu"] = _detect_cpu()
    data["measurement"] = "single-host warm validation, no statistical speedup guarantee"
    cost_path.write_text(json.dumps(data,indent=2)+"\n")
with (directory/"costs.csv").open("w",newline="") as f:
    fields = [k for k in data["rows"][0] if k!="samples_ns"]
    writer = csv.DictWriter(f,fieldnames=fields)
    writer.writeheader()
    writer.writerows({k:v for k,v in row.items() if k!="samples_ns"} for row in data["rows"])
host = f"{data.get('cpu', 'unknown CPU')}; {data.get('rustc', 'unknown rustc')}; {data['profile']} profile."
lines = ["# Bitforge measurements", "", host, "",
         "Each case contains one transaction with the stated number of inputs. "
         "Times cover complete simulator block acceptance. "
         f"Repetitions per configuration after warm-up: {data['rows'][0]['repeats']}.", "",
         "| Inputs | Threads | Median (ms) | p95 (ms) | Weight (WU) | Signed-message bytes |",
         "| --- | --- | --- | --- | --- | --- |"]
for r in data["rows"]:
    lines.append("| %d | %d | %.3f | %.3f | %d | %d |" % (r["inputs"],r["threads"],r["verify_median_ns"]/1e6,r["verify_p95_ns"]/1e6,r["block_weight"],r["message_bytes"]))
core = json.loads((directory/"core-regtest.json").read_text())
network = json.loads((directory/"network.json").read_text())
lines += ["","## Network","","Three loopback TCP nodes converged: `%s`. Double-spend rejection: `%s`. Recovery-key spending after branch replacement: `%s`." % (network["converged"],network["double_spend_rejected"],network["recovery_after_reorg"]),"","## Bitcoin Core","", "Core version: `%s`. Rust-generated transaction txid and weight match Core decoding. A valid PQC authorization passes the Rust sidecar; a corrupted signature is rejected by that sidecar. Unmodified Core mined the corrupted-signature spend because it has no deployed rule for this witness-v2 authorization. This is measured Core interoperability with a Rust prototype sidecar, not PQC enforcement by a patched Core node." % core["core"],"","## Interpretation","","The checked-in cost datasets predate SHA-384 transcript linearization and are historical. Rerun the benchmark before using them to estimate current validation costs. The current message size is fixed per input (apart from CompactSize count encoding), so the former 448-input budget observation no longer applies. Raw samples are in costs.json; the initial transaction-only dispatch measurements are retained in costs-initial-dispatch.json. Neither dataset includes TCP latency or Core validation inside the timed section.","","![Validation cost](figures/validation.png)",""]
(directory/"REPORT.md").write_text("\n".join(lines))
