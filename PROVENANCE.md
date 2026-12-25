# 出处与指纹 / Provenance

著作权人：Yunchao Ma。本文件记录可供核对的指纹，不是许可条款；许可条款见 `LICENSE`。

## 代数核心（十一个定义）

`MERSENNE_61`、`PRIMITIVES`、`_inv_mod_p`、`MirrorMonoidElem`、`_rotor_pow`、`KeyedPathMonoid`、`adaptive_path_gate_45`、`route_verdict_via_gate`、`_odd_drift_int`、`PurePythonIntegerMirrorLearner`、`run_unlearning_demo`。

核心指纹（SHA-256）：

    411d9aa52465fd7e71da1d5bb2f345d8e23fe67edb410891ab8cd0a144800533

算法：对 `mimi.py` 顶层的这十一个定义，各取 `ast.dump(节点, include_attributes=False)` 的 SHA-256；按上面的顺序拼成 `名字:哈希` 每行一条、以换行连接，再取 SHA-256。它只随这十一个定义的内容变化，与注释、空行、文件其余部分无关。

v1.1.2-rc2、rc5、rc6 dev3 和本候选版（rc6）的核心指纹相同。写这份文件的脚本在写入前重新算过一遍，不等于上面这个值就不会写。rc6 冻结前的独立复查也按这段算法另写程序算过，结果一致。

## `mimi.py` 的文件指纹

| 版本 | SHA-256 |
|---|---|
| v1.1.2-rc2（标签 `v1.1.2-rc2`） | `26190e64df323d27d52122984923e546a7837b41bddcf153f55d64dffa25a179` |
| v1.1.2-rc5 | `72edc424cb7644a1e7ded63cd126fbc91e7a31c9c73ffae520c3c4066f044115` |
| rc6 dev3（2026-12-24 夜定版的开发版，rc6 主判定的出处） | `02e9eace54e44e2fe01223bccc2eda8e3e64ba792dc0863ffd7dc35557ec85ca` |
| **v1.1.2-rc6（标签 `v1.1.2-rc6`，2026-12-25 冻结，盲测跑的就是这一份）** | `089ae1c40a2a8a6f858f6fa3e5ed17f46e0662bd001617b807ddbe00f1981df4` |

## `main` 分支当前每个文件的指纹（不含 `evidence/` 与本文件自身）

冻结时刻的原始树已永久固定在签名标签 `v1.1.2-rc6`（提交 `d7a6c53943b8f6b183d86fd997ee91cefff7c055`，对应原始总包 `mimi-king-v1.1.2-rc6.zip` SHA-256 `119a962ccf27a79b87d3393d53ea39560854c43b06b27df10e4772aa537ab1d0`）。下表为 `main` 分支文档整理后的实时重算哈希：

| 文件 | SHA-256 |
|---|---|
| `.github/workflows/mimi-scan.yml` | `dfcc9d9b05b369649430ae30fd87dab95a69947c25a06aa6889fb3af76aa495a` |
| `.gitignore` | `b04313294e11ed0598f607e022ea70fc84c840a41d58c7e2e8836c03a38d6e94` |
| `LEDGER.md` | `2140b5801ede558feb61fdd58c373a4e158389ed067eae8fe7e881859ea4cd53` |
| `LICENSE` | `d7455f755156c31cf3c5367c855ca4c93faccd810df5a2169d512feff983679f` |
| `PROMOTION_GATE.md` | `050d68979ae9f0e47941fe2393b4a2a992aa573eacd530cccb5bdf17c598f637` |
| `RC5_NOTES.md` | `b349e8ca72f4b25c1b4ca19690d89d015fa0194456d5807c45671ba0d875137d` |
| `RC6_NOTES.md` | `2d28158897699b82bd596f4d5d4551a2c2360f989ff5430efe855143da4fc9c2` |
| `README.md` | `631b3a2f5c16cb948446656f8fc10e7a01bf7d108e43eaa0861dfc14c7ec61ba` |
| `README.zh-CN.md` | `a0fdb98b3dd67fcd865373c586fc100494d5b055e338b7adba8abbfb57db4164` |
| `SEMANTICS.md` | `ff3038655b375e999c8be0d709b517ccbaee913940e48bd3f5789ef01cde2d51` |
| `ai.txt` | `4d2253cbef40b1177bc9ea5408cb974ee948798b215d90c10bfc2e5e3cd7debd` |
| `assets/mimi_benchmark_en.png` | `5a336363814ad17912ac189680cf89eef00e5a64d3c515f4214b8aee69421c4c` |
| `assets/mimi_benchmark_zh.png` | `b62b7d87fe1145e715b2ea62d017eb21c42bd599c6ec010df660cf68ac1ed572` |
| `bin/mimi.js` | `d1206b346541d4d598b5b92035d165d082e464820c9b28156d3e5dff6ca32741` |
| `mimi.py` | `089ae1c40a2a8a6f858f6fa3e5ed17f46e0662bd001617b807ddbe00f1981df4` |
| `package.json` | `39428fe9903f61603db393deb631f3cd07abc909c1955646cca8346066d8604a` |
| `pyproject.toml` | `85e21339e5bff2174df045758bed9e8eb7966ab34ae156ec46a1d3b5332086fc` |
| `tests/test_coverage.py` | `421c1fb4f37618162e0738bf050bb0a0b116de0e6983c846e1d3e13ca2db9cf0` |
| `tests/test_strict_semantics.py` | `43c350ea4a1d29d9d8a21d6f305a14443c808480e51716c57c5d3b4a7759a71a` |
| `timestamps/mimi-king-v1.1.2-rc6.zip.ots` | `7f0e83b00b88e50a4abc1cae232d2342482a0bb7725bda03f55f6cb5878bf2c6` |
| `timestamps/mimi-king-v1.1.2-rc6.zip.tsq` | `c73602570848eac9ba24690a6f821eb0a76a0f7df5a917ceb69f6698b2a29bf2` |
| `timestamps/mimi-king-v1.1.2-rc6.zip.tsr` | `9d8de988045422c5ce1bc8f09ae5da3636a2406a5fa4f41bfaa72d34a58c828d` |
| `tools/PROTOCOL_blind_test.md` | `1dcbb6684fb8924cdbfdc7fa07ad3af8929d4a783756b65bdab6d6dcbeb31f4d` |
| `tools/consistency_fingerprint.py` | `69f731a8790774881263fd3ac2872516580e31ecd76f2a23b17a7ff9de54716e` |
| `tools/differential_equiv.py` | `027a39e74b23ce0301c9897d1aaaa514f7727d9e341d3213c297e2fce22b0a36` |
| `tools/fixtures.py` | `14896507854236ea5d322b842211d20d3540c4d273750ed4c39315d4ddc8c186` |
| `tools/replay_archives.py` | `1c6f6bba71ac36be3887fa280e056c354d7fb62a7a2af277ca626476a047229d` |

## 标签 `v1.1.2-rc6` 之后的文档变更记录

- **`2026-12-26`（`main` 分支文档、过时表述修正与外部时间戳补充）**：更新英文版 `README.md` 并拆出互链中文版 `README.zh-CN.md`；修正 `SEMANTICS.md` 第 7 行与第 347 行两处未随盲测收官同步的旧文字（旧文字保留于 `v1.1.2-rc6` 标签树中备查）；新增外部时间戳凭证目录 `timestamps/` 并重算本表。**`mimi.py`、`tests/`、`tools/`、`evidence/`、`assets/`、`LICENSE`、`LEDGER.md`、`RC6_NOTES.md`、`PROMOTION_GATE.md` 与冻结标签 `v1.1.2-rc6` 逐字节完全相同（0 改动）。**

## 盲测的指纹

| 项 | SHA-256 |
|---|---|
| 预注册 `PREREG_E.md`（锁定于下载之前） | 见 `LEDGER.md`（`b154b4a6abfaaac7ae9e9bcd175cdf550fee4890901c36a0a34ab4eea88e30e9`） |
| 良性新批名单、恶意 E 组名单、两份结果文件 | 见 `LEDGER.md` |

## 这些指纹能证明什么（签名与外部可信时间戳）

指纹本身证明"某份文件与这里登记的是同一份"；Git 的 SSH 签名标签（`v1.1.2-rc1`、`v1.1.2-rc2`、`v1.1.2-rc6`，签名公钥：`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOyaySDjkYVz7AHmx9bQfjsTM76M04GaDTMhkJ9pHwz9 2468686928myc@gmail.com`）证明持有该私钥者签署了对应提交，但提交日期由提交者自行填写，单独靠签名不能证明绝对时间。

为了由**不受作者控制的第三方时间源**证明冻结总包的时间在先，已于 `2026-12-25 16:46:47 UTC` 对原始冻结总包 `mimi-king-v1.1.2-rc6.zip`（SHA-256 `119a962ccf27a79b87d3393d53ea39560854c43b06b27df10e4772aa537ab1d0`）生成两份外部时间戳凭证并存于 `timestamps/`（同时附于 GitHub `v1.1.2-rc6` Pre-release 附件）：

1. **RFC 3161 权威时间戳（DigiCert Time Stamping Authority）**：`timestamps/mimi-king-v1.1.2-rc6.zip.tsq` 与 `timestamps/mimi-king-v1.1.2-rc6.zip.tsr`（可用 `openssl ts -reply -in timestamps/mimi-king-v1.1.2-rc6.zip.tsr -text` 独立查验哈希与签发时间）；
2. **OpenTimestamps 日历承诺凭证**：`timestamps/mimi-king-v1.1.2-rc6.zip.ots`。
