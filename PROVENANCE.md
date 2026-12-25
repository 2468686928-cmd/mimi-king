# 出处与指纹 / Provenance

著作权人：Yunchao Ma。本文件记录可供核对的指纹，不是许可条款；许可条款见 `LICENSE`。

## 代数核心（十一个定义）

`MERSENNE_61`、`PRIMITIVES`、`_inv_mod_p`、`MirrorMonoidElem`、`_rotor_pow`、`KeyedPathMonoid`、`adaptive_path_gate_45`、`route_verdict_via_gate`、`_odd_drift_int`、`PurePythonIntegerMirrorLearner`、`run_unlearning_demo`。

核心指纹（SHA-256）：

    411d9aa52465fd7e71da1d5bb2f345d8e23fe67edb410891ab8cd0a144800533

算法：对 `mimi.py` 顶层的这十一个定义，各取 `ast.dump(节点, include_attributes=False)` 的 SHA-256；按上面的顺序拼成 `名字:哈希` 每行一条、以换行连接，再取 SHA-256。它只随这十一个定义的内容变化，与注释、空行、文件其余部分无关。

v1.1.2-rc2、rc5、rc6 dev3、rc6 和本候选版（rc7）的核心指纹相同。写这份文件的脚本在写入前重新算过一遍，不等于上面这个值就不会写。rc6 冻结前的独立复查也按这段算法另写程序算过，结果一致。

## `mimi.py` 的文件指纹

| 版本 | SHA-256 |
|---|---|
| v1.1.2-rc2 | `26190e64df323d27d52122984923e546a7837b41bddcf153f55d64dffa25a179` |
| v1.1.2-rc5 | `72edc424cb7644a1e7ded63cd126fbc91e7a31c9c73ffae520c3c4066f044115` |
| rc6 dev3（2026-12-24 夜定版的开发版，rc6 主判定的出处） | `02e9eace54e44e2fe01223bccc2eda8e3e64ba792dc0863ffd7dc35557ec85ca` |
| v1.1.2-rc6（2026-12-25 冻结，盲测跑的就是这一份） | `089ae1c40a2a8a6f858f6fa3e5ed17f46e0662bd001617b807ddbe00f1981df4` |
| **v1.1.2-rc7（本候选版，2026-12-26；只改进程启动与报告输出，没有另做盲测）** | `996cc26f5f3413b0467d7c1be6833a0676b8cede3fc66d186f1cf0d81e056ca5` |

## 本候选版每个文件的指纹

不含本文件自身。

| 文件 | SHA-256 |
|---|---|
| `.github/workflows/mimi-scan.yml` | `491010276e6a52b80a41a3250e954d0a20b9a2c975120c0a593e53b98af04820` |
| `.gitignore` | `b04313294e11ed0598f607e022ea70fc84c840a41d58c7e2e8836c03a38d6e94` |
| `LEDGER.md` | `0c9180f1356a85f0296e40439cd0cd28b14641f50ced27ff730d97ca1ca01055` |
| `LICENSE` | `d7455f755156c31cf3c5367c855ca4c93faccd810df5a2169d512feff983679f` |
| `PROMOTION_GATE.md` | `050d68979ae9f0e47941fe2393b4a2a992aa573eacd530cccb5bdf17c598f637` |
| `RC5_NOTES.md` | `b349e8ca72f4b25c1b4ca19690d89d015fa0194456d5807c45671ba0d875137d` |
| `RC6_NOTES.md` | `2d28158897699b82bd596f4d5d4551a2c2360f989ff5430efe855143da4fc9c2` |
| `RC7_NOTES.md` | `e7729fabf334def39760044b57ff4cd92277931a1b7cbc32adb90cdeb1bedf59` |
| `README.md` | `387cb33badaa139fe7e62be5847a96ceeb907192ade2e181df791a6310f58057` |
| `README.zh-CN.md` | `1974e8ee97938eef4ab9a8c32a1372e46abb1ee7f9746d1026f7b30675e8c310` |
| `SEMANTICS.md` | `e14319a33571a87f7f9f2f4bb268cf76c6dc3a6674ceaff3d2e3986591c12467` |
| `ai.txt` | `4d2253cbef40b1177bc9ea5408cb974ee948798b215d90c10bfc2e5e3cd7debd` |
| `assets/mimi_benchmark_en.png` | `5a336363814ad17912ac189680cf89eef00e5a64d3c515f4214b8aee69421c4c` |
| `assets/mimi_benchmark_zh.png` | `b62b7d87fe1145e715b2ea62d017eb21c42bd599c6ec010df660cf68ac1ed572` |
| `bin/mimi.js` | `b709b55f3fa727806f3132d105ec0245c7b52deede34502a6f2a28f9c2d29dbd` |
| `evidence/E_results.tgz` | `bead33d620a6a1098a2e8104205c534bc19df08c066ed2f15ffbfa8ecbc9498e` |
| `evidence/FROZEN_rc6_files.sha256` | `386aa2f4afbe913c1d05b9ef75635bb5b84aaf9d52417dc8847433146d66b9fc` |
| `evidence/PREREG_E.md` | `b154b4a6abfaaac7ae9e9bcd175cdf550fee4890901c36a0a34ab4eea88e30e9` |
| `evidence/benign_SELECTION_RULE.md` | `7acb022300bb142db5e5113f53f928aba0f99784aa6e16e456f011792e67b8fe` |
| `evidence/benign_fetch.py` | `bfac6f128b617f1bca4e0d244da12093019b1e3e9e90584f20eb4e25347ed9d0` |
| `evidence/benign_manifest.json` | `6fe5920617843a2d4c50e37ba927caef09a6562400b8e7a64706188df8465eef` |
| `evidence/benign_selection.json` | `a755821bad54d414b39bcbd06c3a642c0c6a6f69cd242691d864fbe75b3395db` |
| `evidence/blind_benign.json` | `bf0b698852580c511dc09e510bd33a26df53e1f2273ae8ae1f995114b20348ba` |
| `evidence/blind_run.py` | `d313712411cdf939edd32e2835e62f7ad3d7ead224e1367c2ceda5dcf2371132` |
| `evidence/recount_independent.py` | `90381725d92d0951db595dbf3eb96e5e925b99c2dfada81d2cd76e26f854a2e9` |
| `evidence/tally.py` | `950997eeedd21e057c7033c605eb2fa0c30e0c448a081acc7cbef1f0384aa56e` |
| `mimi.py` | `996cc26f5f3413b0467d7c1be6833a0676b8cede3fc66d186f1cf0d81e056ca5` |
| `package.json` | `863fd00979d4a2f8a168fea0bc2dc0912ac8929429b18a030e25115ce1d5c28d` |
| `pyproject.toml` | `18a6271ce936dace7ce13f9a3669dbcfb367cdb0d4c9cf45b23cce2223a952fc` |
| `tests/test_coverage.py` | `421c1fb4f37618162e0738bf050bb0a0b116de0e6983c846e1d3e13ca2db9cf0` |
| `tests/test_rc7_platform.py` | `076401b84d1da1e00a158ec5ec229700e9152d8de0db71272df41bd32791666b` |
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

指纹能证明"某份文件与这里登记的是同一份"。它本身不能证明"这份文件在某一天已经存在"，因为写下指纹的人也可以改这份文件。要证明时间在先，需要一个不受作者控制的时间来源，例如可信时间戳服务出具的时间戳、著作权登记，或带签名并公开过的提交记录。这几样在本文件写下时是否已经做了，以仓库里带签名的 tag 和发布页为准；本文件的作者没有核对过线上仓库。

## 变更记录

- 2026-12-26：rc7。`mimi.py`、`bin/mimi.js`、`tests/test_rc7_platform.py`（新增）、`README.md`（重写）、`README.zh-CN.md`（新增）、`SEMANTICS.md`、`LEDGER.md`（追加第八节）、`RC7_NOTES.md`（新增）、`pyproject.toml`、`package.json`、`.github/workflows/mimi-scan.yml` 与 rc6 不同；`tests/` 里原有的两个测试文件、`evidence/`、`LICENSE`、`ai.txt`、`tools/`、`assets/`、`RC5_NOTES.md`、`RC6_NOTES.md`、`PROMOTION_GATE.md` 与 rc6 相同。rc6 的逐文件指纹见 `evidence/FROZEN_rc6_files.sha256` 和 rc6 tag 里的本文件。
