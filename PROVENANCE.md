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
| v1.1.2-rc2 | `26190e64df323d27d52122984923e546a7837b41bddcf153f55d64dffa25a179` |
| v1.1.2-rc5 | `72edc424cb7644a1e7ded63cd126fbc91e7a31c9c73ffae520c3c4066f044115` |
| rc6 dev3（2026-12-24 夜定版的开发版，rc6 主判定的出处） | `02e9eace54e44e2fe01223bccc2eda8e3e64ba792dc0863ffd7dc35557ec85ca` |
| **v1.1.2-rc6（本候选版，2026-12-25 冻结，盲测跑的就是这一份）** | `089ae1c40a2a8a6f858f6fa3e5ed17f46e0662bd001617b807ddbe00f1981df4` |

## 本候选版每个文件的指纹

不含本文件自身。

| 文件 | SHA-256 |
|---|---|
| `.github/workflows/mimi-scan.yml` | `dfcc9d9b05b369649430ae30fd87dab95a69947c25a06aa6889fb3af76aa495a` |
| `.gitignore` | `b04313294e11ed0598f607e022ea70fc84c840a41d58c7e2e8836c03a38d6e94` |
| `LEDGER.md` | `2140b5801ede558feb61fdd58c373a4e158389ed067eae8fe7e881859ea4cd53` |
| `LICENSE` | `d7455f755156c31cf3c5367c855ca4c93faccd810df5a2169d512feff983679f` |
| `PROMOTION_GATE.md` | `050d68979ae9f0e47941fe2393b4a2a992aa573eacd530cccb5bdf17c598f637` |
| `RC5_NOTES.md` | `b349e8ca72f4b25c1b4ca19690d89d015fa0194456d5807c45671ba0d875137d` |
| `RC6_NOTES.md` | `2d28158897699b82bd596f4d5d4551a2c2360f989ff5430efe855143da4fc9c2` |
| `README.md` | `2f05147ae03f67a8d230487681090479237687b12a998c27ded4da51e040dc52` |
| `SEMANTICS.md` | `26af2e8e37d5c6dfe68707986c1bbedf74c67f5a1463d75051ab11b4ac06e402` |
| `ai.txt` | `4d2253cbef40b1177bc9ea5408cb974ee948798b215d90c10bfc2e5e3cd7debd` |
| `assets/mimi_benchmark_en.png` | `5a336363814ad17912ac189680cf89eef00e5a64d3c515f4214b8aee69421c4c` |
| `assets/mimi_benchmark_zh.png` | `b62b7d87fe1145e715b2ea62d017eb21c42bd599c6ec010df660cf68ac1ed572` |
| `bin/mimi.js` | `d1206b346541d4d598b5b92035d165d082e464820c9b28156d3e5dff6ca32741` |
| `mimi.py` | `089ae1c40a2a8a6f858f6fa3e5ed17f46e0662bd001617b807ddbe00f1981df4` |
| `package.json` | `39428fe9903f61603db393deb631f3cd07abc909c1955646cca8346066d8604a` |
| `pyproject.toml` | `85e21339e5bff2174df045758bed9e8eb7966ab34ae156ec46a1d3b5332086fc` |
| `tests/test_coverage.py` | `421c1fb4f37618162e0738bf050bb0a0b116de0e6983c846e1d3e13ca2db9cf0` |
| `tests/test_strict_semantics.py` | `43c350ea4a1d29d9d8a21d6f305a14443c808480e51716c57c5d3b4a7759a71a` |
| `tools/PROTOCOL_blind_test.md` | `1dcbb6684fb8924cdbfdc7fa07ad3af8929d4a783756b65bdab6d6dcbeb31f4d` |
| `tools/consistency_fingerprint.py` | `69f731a8790774881263fd3ac2872516580e31ecd76f2a23b17a7ff9de54716e` |
| `tools/differential_equiv.py` | `027a39e74b23ce0301c9897d1aaaa514f7727d9e341d3213c297e2fce22b0a36` |
| `tools/fixtures.py` | `14896507854236ea5d322b842211d20d3540c4d273750ed4c39315d4ddc8c186` |
| `tools/replay_archives.py` | `1c6f6bba71ac36be3887fa280e056c354d7fb62a7a2af277ca626476a047229d` |

## 盲测的指纹

| 项 | SHA-256 |
|---|---|
| 预注册 `PREREG_E.md`（锁定于下载之前） | 见 `LEDGER.md` |
| 良性新批名单、恶意 E 组名单、两份结果文件 | 见 `LEDGER.md` |

## 这些指纹能证明什么

指纹能证明"某份文件与这里登记的是同一份"。它本身不能证明"这份文件在某一天已经存在"，因为写下指纹的人也可以改这份文件。要证明时间在先，需要一个不受作者控制的时间来源，例如可信时间戳服务出具的时间戳、著作权登记，或带签名并公开过的提交记录。这几样目前都还没有做。
