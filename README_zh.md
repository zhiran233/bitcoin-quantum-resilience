# Bitcoin 抗量子攻击

[English](README.md) | [中文](README_zh.md)

*使用 P2MR 与 ML-DSA-65 实现 BTC 的后量子交易授权。*

讨论：https://groups.google.com/g/bitcoindev/c/grlb67pHBzc

PR：https://github.com/bitcoin/bips/pull/2398

Bitcoin Quantum Resilience 提出了一个 Bitcoin 协议扩展，允许所有者将 BTC 转入由后量子签名授权的输出。它将 [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) 的脚本树与 ML-DSA-65（[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) 标准化的 NIST 类别 3 签名方案）相结合。

本仓库包含 [BIP 规范](bip-p2mr-mldsa65.md)、Python 授权代码、可执行的测试向量，以及本地攻击实验。实现包括 Python 与 Rust 授权代码，以及用于 regtest 的 Bitcoin Core 原生共识原型。网络激活仍属于部署层面的决策。

## Bitcoin Core原生regtest

[Core 共识原型](core-pqc/README.md) 让打过补丁的 `bitcoind` 直接验证 P2MR/PQC 签名。它包括三节点 P2P 测试、原生 C++ 互操作性检查、线性的 SHA-384 交易承诺以及[实测的 Core 成本](core-pqc/results/REPORT.md)。

```bash
python3.13 core-pqc/tools/build.py
python3.13 core-pqc/tools/regtest.py --core-source ../.core-work/bitcoin --bitcoind ../.core-work/build/bin/bitcoind
python3.13 core-pqc/tools/report.py
```

## Bitforge：本地区块链模拟器

[Bitforge](bitforge/README.md) 是本仓库中的 Rust 协议实验室。它包括持久化的 UTXO 分支状态、原子化区块验证、环回 TCP 节点、内存池冲突、分叉/重组场景、并行授权以及验证成本基准测试。P2MR ML-DSA-65 是其第一个授权策略。

```bash
cargo test --manifest-path bitforge/Cargo.toml --locked
cargo run --release --manifest-path bitforge/Cargo.toml --locked -- demo
cargo run --release --manifest-path bitforge/Cargo.toml --locked -- bench 11
```

最初的 Core 桥接记录了与未修改节点之间的序列化和 UTXO 互操作性。[原生 Core 原型](core-pqc/README.md) 在 `bitcoind` 内部加入了 P2MR/PQC 共识强制执行、三节点 regtest 运行器以及 [Core 成本测量](core-pqc/results/REPORT.md)。模拟器成本见：[Bitforge 结果](bitforge/results/REPORT.md)。

## 设计

P2MR 输出对一个花费路径树进行承诺。本提案将叶子版本 `0xc4` 分配给固定的 ML-DSA-65 授权规则。主路径和恢复路径可以使用相互独立的后量子密钥。

| 组件 | 定义 |
| --- | --- |
| 输出 | P2MR，witness 版本 2 |
| 授权叶子 | `0xc4`，控制字节 `0xc5` |
| 签名 | FIPS 204 ML-DSA-65，3,309 字节 |
| 公钥 | 1,952 字节 |
| 叶子内容 | `SHA256(public_key)` |
| 签名消息 | 固定大小的规范化交易承诺，使用纯 ML-DSA 签名 |
| 上下文 | `Bitcoin-P2MR-MLDSA65` |
| 交易承诺 | 所有输入、花费金额与脚本、序列号、输出、输入索引以及叶子哈希 |
| 花费模式 | 仅 ALL，无 annex |
| Merkle 深度 | 1–128 |

witness 为：

```text
[signature, public_key, leaf_script, control_block]
```

验证器检查 witness 结构、公钥承诺、Merkle 路径以及 ML-DSA 签名。消息被直接签名，而不是先压缩为 32 字节的交易摘要。只有当每一个可花费路径都使用后量子授权时，整个输出才具备相应的保护。

## 安全目标

授权层以 ML-DSA-65 达到 NIST 类别 3 为目标。其 192 位经典安全基准并不等同于声称具备 192 位量子攻击成本。密码学论证依赖 ML-DSA 的底层假设、SHA-256 承诺以及正确的协议实现。

规范区分了对一个已固化的已注资输出的攻击与寻找任意一对相互冲突的承诺。它还解释了早期 witness-v3 ML-DSA-65 提案中交易摘要强度的局限性。完整论证与协议规则见 [BIP](bip-p2mr-mldsa65.md)。

## 运行

创建一个装有 Python 3.10 或 3.11 的环境，并安装锁定的实验依赖：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r experiment/requirements.txt
```

在仓库根目录下运行以下命令：

```bash
python -m unittest -v test_p2mr_mldsa65_reference.py
python p2mr_mldsa65_reference.py
python experiment/run.py
python experiment/pqc_attack.py
python experiment/plot.py
```

`run.py` 在动态分配的环回端口上启动并停止两个 HTTP 验证器。它测试真实的 ML-DSA 签名和独立的 UTXO 状态，并检查 `dilithium-py` 与 `pqcrypto` 之间的签名互操作性。`pqc_attack.py` 在本地运行候选搜索实验。无需量子服务账户。

## 实验

记录在案的运行使用种子 `20261203` 和 Python 3.9.6。上面的安装说明使用 Qiskit 支持的较新 Python 版本。

| 实验 | 记录结果 |
| --- | --- |
| 本地授权网络 | 356 项检查，0 次不匹配 |
| 被接受的无效授权 | 0 |
| 带协议上下文的签名 | 在两个 ML-DSA 实现之间双向验证通过 |
| 攻击者密钥与路径替换 | 全部 64 项节点检查均被拒绝 |
| 门电路模拟 | 8 个电路，各 4,096 次采样，0 次命中目标 |
| 模拟量子退火 | 288 次读取，0 次命中目标 |

门电路实验使用一个理想的八量子位候选索引电路搜索一组固定的 256 个攻击者密钥。以 IBM Heron r2 和微软公布的 Majorana 1 作为容量参考。退火实验将候选选择 QUBO 嵌入一个上限 4,400 个站点的理想 Zephyr 子图，以 D-Wave Advantage2 的容量与连接性作为参考。采样使用 Suzuki-Trotter 蒙特卡罗方法。

参见：[方法](experiment/README.md)、[结果](experiment/RESULTS.md)以及[原始攻击元数据](experiment/results_pqc/attack.json)。

## 图表

图表使用数学坐标轴标签，并以 600-dpi 的 PNG、PDF 和 SVG 导出。授权图展示了有效签名、被篡改签名、随机签名以及被替换公钥的验证时间；横条标记中位数。

![授权验证时间](experiment/figures/authorization.png)

- [授权耗时](experiment/figures/authorization.pdf)
- [候选门搜索](experiment/figures/pqc_gate.pdf)
- [模拟退火](experiment/figures/pqc_sqa.pdf)

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| [`bip-p2mr-mldsa65.md`](bip-p2mr-mldsa65.md) | 协议规范与安全分析 |
| [`p2mr_mldsa65_reference.py`](p2mr_mldsa65_reference.py) | 交易序列化与 P2MR 承诺 |
| [`p2mr_mldsa65_verify.py`](p2mr_mldsa65_verify.py) | ML-DSA 叶子与交易验证 |
| [`test_p2mr_mldsa65_reference.py`](test_p2mr_mldsa65_reference.py) | 序列化与绑定测试 |
| [`experiment/`](experiment/) | 本地网络、攻击模拟、数据与绘图代码 |

## 作者

Zhi ran — [imbue2025@outlook.com](mailto:imbue2025@outlook.com)

BIP 采用 BSD 3-Clause 许可证。

## Star历史

<a href="https://www.star-history.com/?repos=zhiran233%2Fbitcoin-quantum-resilience&type=date&legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=zhiran233/bitcoin-quantum-resilience&type=date&theme=dark&legend=top-left" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=zhiran233/bitcoin-quantum-resilience&type=date&legend=top-left" />
    <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=zhiran233/bitcoin-quantum-resilience&type=date&legend=top-left" />
  </picture>
</a>
