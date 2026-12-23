# Mimi v1.1.2-rc1 (coverage-fix release candidate)

This branch contains a coverage fix for bundled directories and incomplete scans. Regression tests passed on Linux; the full v1.1.1 benchmark has not been rerun for this candidate. The original benchmark below refers only to v1.1.1. The license is unchanged.

# 🐱 咪咪大王 · Mimi v1.1.1

> **专搞一切花里胡哨**  
> Unified zero-dependency algebraic & AST guard for software supply chains, CI workflows, multi-commit git histories, and AI-agent Skill packages.

**License:** `MIT + NO CLAUDE License (MITNC-1.0)` (`#DeClaude` source-available — free for everyone **except** Anthropic/Claude). See [`LICENSE`](./LICENSE) and [`ai.txt`](./ai.txt).  
**Author:** Yunchao Ma (`Independent researcher`)  
**Paper Preprint (DOI-locked):** Yunchao Ma (2026), Zenodo DOI: [`10.5281/zenodo.25557910`](https://doi.org/10.5281/zenodo.25557910).  
**Foundation Reference (DOI-locked):** Yunchao Ma (2026), Zenodo DOI: [`10.5281/zenodo.25537529`](https://doi.org/10.5281/zenodo.25537529).

![Mimi v1.1.1 实测数据对比总览](./assets/mimi_benchmark_zh.png)

---

## 为什么叫「咪咪大王」？ / What Mimi Stops

- **多层隐藏编码与隐写**：Unicode Tag 区块、零宽字符簇、UTF-16LE 编码指令、嵌套 Base64 / zlib / Hex 自动递归剥离；
- **跨文件 AI Skill 越权链**：顺着 `SKILL.md` / `AGENTS.md` → `scripts/*` → `package.json` 生命周期钩子 → `.claude/settings.json` 建立调用图；
- **多提交历史洗白**：`40 B` $O(1)$ 非交换幺半群滑窗捕捉“先偷再 revert”的提交链；
- **安装包潜伏后门**：追踪 `setup.py` `cmdclass` / `atexit` / `Thread`、被导入同级模块顶层行为与独立进程启动，同时放行 `gcc` / `cmake` / `git` / `cython` / `rustc` 等正常编译探针；
- **浏览器/钱包窃密、DNS 外传、原始 Socket 反弹壳、公共 Webhook/OAST 外传通道**。

默认 **0 第三方依赖**（纯 Python 3.10+ 标准库 + 可选零依赖 Node.js `npx` 启动器）、**100% 离线确定性静态分析**、**永不执行被扫样本**。

---

## 离线沙箱与实网普查总账 / Verified Benchmarks

![Mimi v1.1.1 Benchmark Comparison](./assets/mimi_benchmark_en.png)

All controlled benchmarks ran in private, internet-disabled (`enableInternet: False`) Linux containers against unmodified official wheels of **`PyCQA Bandit v1.9.4`**, **`Datadog GuardDog v3.2.0`** (54 YARA rules), **`zizmor v1.33.1`**, and **`Yelp detect-secrets v1.5.0`**.

### 1. False-Positive Rate: `2,000` Real Benign Files & Stratified `160` Complete Benign Packages

`160` complete multi-file benign OSS packages = `80` small (`2–10` files) + `80` medium/large (`11–60` files) = **`1,256` files / `311,959` LOC**.

| Tool | `2,000` Benign Files FPR | **Stratified `160` Complete Pkgs FPR** | Wall Time (`160` pkgs) |
| :--- | :---: | :---: | :---: |
| `4Tool-Union (Default)` | `394/2000` (`19.70%`) | `50/160` (`31.25%`) | `102.12s` |
| `Bandit v1.9.4 (Med+High)` | `254/2000` (`12.70%`) | `37/160` (`23.13%`) | `26.08s` |
| `detect-secrets v1.5.0` | `198/2000` (`9.90%`) | `18/160` (`11.25%`) | `69.11s` |
| `Bandit v1.9.4 (High-Only)` | `223/2000` (`11.15%`) | `7/160` (`4.37%`) | `26.08s` |
| `GuardDog v3.2.0 (Any-Risk)` | `13/2000` (`0.65%`) | `6/160` (`3.75%`) | `6.88s` |
| `GuardDog v3.2.0 (Score≥5)` | `7/2000` (`0.35%`) | `3/160` (`1.87%`) | `6.88s` |
| **`Mimi (v1.1.1)`** | **`0/2000` (`0.00%`)** | **`0/160` (`0.00%`)** | **`21.13s`** |

### 2. Disjoint Held-Out Wild PyPI Malware (`n=152`, `seed=99999999`, `package_info-*.json` excluded)

| Version / Tool | Held-Out `152` Recall | `2025–2026` (`77`) | `≤2024` (`75`) | **Package Youden's $J$** |
| :--- | :---: | :---: | :---: | :---: |
| `v0.6` *(frozen blind baseline)* | `6/128` (`4.7%`)* | `6.9%` | `1.7%` | — |
| `v0.7` *(pure zero-domain AST)* | `77/152` (`50.7%`) | `49/77` (`63.6%`) | `28/75` (`37.3%`) | — |
| `v0.9` *(+ public sink taxonomy)* | `123/152` (`80.9%`) | `59/77` (`76.6%`) | `64/75` (`85.3%`) | `+0.8030` |
| `v1.0.1` | `124/152` (`81.58%`) | `59/77` (`76.62%`) | `65/75` (`86.67%`) | `+0.8095` |
| `v1.1.0` | `130/152` (`85.53%`) | `61/77` (`79.22%`) | `69/75` (`92.00%`) | `+0.8490` |
| **`Mimi (v1.1.1)`** | **`130/152` (`85.53%`)** *(5 unique vs GD≥5)* | **`61/77` (`79.22%`, `PkgJ +0.7922`)** | **`69/75` (`92.00%`, `PkgJ +0.9200`)** | **`+0.8553` (#1!)** |
| `GuardDog v3.2.0 (Any-Risk)`† | `132/152` (`86.84%`) | `65/77` (`84.42%`) | `67/75` (`89.33%`) | `+0.8309` |
| `GuardDog v3.2.0 (Score≥5)`† | `129/152` (`84.87%`) | `62/77` (`80.52%`) | `67/75` (`89.33%`) | `+0.8299` |
| `Bandit v1.9.4 (Med+High)` | `92/152` (`60.53%`) | `54/77` (`70.13%`) | `38/75` (`50.67%`) | `+0.3740` |
| `detect-secrets v1.5.0` | `22/152` (`14.47%`) | `14/77` (`18.18%`) | `8/75` (`10.67%`) | `+0.0322` |

- *†Provenance note:* Datadog's dataset README notes it was largely collected using GuardDog.
- **Dev Split (`n=118`):** `Mimi (v1.1.1)` = **`108/118` (`91.53%`), `PkgJ = +0.9153` (#1 overall)**.
- **Compromised Popular PyPI Libs (`n=14`):** **`8/14` (`57.14%`, `PkgJ = +0.5714`, #1 overall — beats `GD Any-Risk` `+0.5339` & `4Tool-Union Default` `+0.5446`)** — `durabletask`, `guardrails-ai`, `lightning`, `memoryos`, `mistralai`, `num2words`, `telnyx` (missed by both `GuardDog` and `Bandit`), and `xinference`.
- **Methodology transparency:** `v0.7` used zero domain regexes; `v0.9`–`v1.1.1` add a public exfiltration-service sink taxonomy (webhook/OAST/tunnel classes, analogous to GuardDog's `shady-links.yar`).

### 3. Live `skills.sh` Top `925` Sweep, `git revert`, Dec-2026 `R1`–`R6` & CS6 60-Step Sybil Unlearning

- **`skills.sh` Top `925` live blind sweep (`v1.0.1`, `90.93s`):** Discovered `925` skills (`182` repos), fetched **`726` skills (`5,550` files / `961,359` LOC)** — **`718/726` (`98.90%`) `CLEAN`**, Top `#1–#28` all `CLEAN`, `0` `ABSTAIN`, `8/726` (`1.10%`) `ALERT` manually audited with **`0` active trojans**.
- **`git revert` laundering (`30` streams):** `15/15` (`100%`, `0/15` FP) with `40 B` $O(1)$ monoid window (`0/15` post-revert `HEAD` across all external tools).
- **Dec-2026 Config Campaigns `R1`–`R6` (`60` files):** `30/30` (`100%`, `0/30` FP) vs `4Tool-Union Default` `5/30` (`16.7%`).
- **Deep-Water `100` Multi-File Skills (`v0.8`):** `F1 = 1.000`, `5/5` ambiguous `ABSTAIN`, `95%` Tier-1 zero-token resolution.
- **Exact Integer Reversible Unlearning (`640 B` $O(1)$ state, 60-step Sybil burst):** Clean **`F1 = 0.9032`** (`Prec = 0.9921`, `Rec = 0.8289`, `FPR = 0.0125`) → poisoned **`F1 = 0.1463`** (`drop = 0.7569`) → bit-exact restored **`F1 = 0.9032`**, `max_bit_error_Z = 0`, `max_bit_error_H = 0`, exact zero at origin, **`5.72×` faster** than full retraining (`3.359 ms` vs `19.199 ms`), `823` commutator-verified non-commutative causal pairs on wild corpus.

---

## 快速使用 / Quick Start

Zero `pip install` or `npm install` needed (Python 3.10+ required; Node 18+ optional for `mimi.js`).

```bash
# 1. Verify 40B monoid invariants & 640B 0-bit integer unlearning
python mimi.py self-check

# 2. Scan a repo + 40B O(1) git-revert history (100% offline)
python mimi.py scan . --git-history --fail-on-alert

# 3. Pre-install gate for an AI-agent Skill (exit 0=CLEAN, 2=ALERT, 3=ABSTAIN)
python mimi.py guard ./some-skill
node ./bin/mimi.js guard ./some-skill

# 4. Export SARIF v2.1.0 for GitHub Code Scanning
python mimi.py scan . --format sarif > mimi.sarif

# 5. Optional Stage-2 AI Triage (invoked ONLY on ABSTAIN / ALERT)
python mimi.py scan . --ai-triage prompts        # offline dual-model prompts
OPENAI_API_KEY=... python mimi.py scan . --ai-triage openai
GEMINI_API_KEY=... python mimi.py scan . --ai-triage gemini
```

---

## 协议声明 / License (`#DeClaude`)

Licensed under **`MIT + NO CLAUDE License (MITNC-1.0)`**. Free permissive MIT-style rights for everyone **except** Anthropic, PBC, its affiliates, personnel acting on its behalf, and its AI models/crawlers (`Claude`, `Claude Code`, `Claude-Web`, `ClaudeBot`, `Claude-User`, `Claude-SearchBot`, `anthropic-ai`). Passing `--ai-triage claude` or `--ai-triage anthropic` immediately exits with code `2`.
