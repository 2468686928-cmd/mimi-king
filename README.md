# 🐱 咪咪大王 · Mimi v1.1.2-rc6
> **Zero-Dependency Algebraic & AST Supply-Chain, CI Workflow, Git-History & AI-Agent Skill Guard.** Read [`SEMANTICS.md`](./SEMANTICS.md) (what the four verdicts mean and declared limits), [`LEDGER.md`](./LEDGER.md) (pre-registered 500-package blind evaluation ledger), and [`RC6_NOTES.md`](./RC6_NOTES.md) (changes since rc5, empirical scope, and open items) before relying on it.
>
> - **`guard` 的 CLEAN 和 `scan` 的 CLEAN 不是一回事。** `guard` 的 CLEAN：每个文件都被与其内容相符的分析器读过，没有未解析的行为，包自述的文件清单核对无误，没有规则命中。`scan` 的 CLEAN：在源码扫描会读的那几类文件上没有规则命中，它不是闸门结果；`scan --fail-on-alert` 只拦 ALERT，拒判照常通过。
>   *`guard` CLEAN and `scan` CLEAN are different statements. `guard`: every file was read by an analyzer matching its content, nothing was left unresolved, the package's own file lists check out, no rule fired. `scan`: no rule fired on the file types the source scan reads; it is not a gate result, and `scan --fail-on-alert` lets ABSTAIN pass.*
> - **恶意样本一侧只在 PyPI 包上量过，而且量得有限。** 数字、抽样规则和哪些组已经不是盲测，都写在 [`RC6_NOTES.md`](./RC6_NOTES.md) 和 [`LEDGER.md`](./LEDGER.md)。Agent Skill、CI 工作流、Git 历史三个领域没有用真实恶意样本量过，只有测试夹具。下面的基准表是 v1.1.1 的历史结果，不是 rc6 的结论。四个领域的结果互不通用。
>   *The malware side has been measured on PyPI packages only, and to a limited extent: the numbers, the sampling rules and which groups are no longer blind are in `RC6_NOTES.md` and `LEDGER.md`. Agent skills, CI workflows and git history have fixtures but no measurement on real malicious samples. The benchmark tables below are historical v1.1.1 results, not rc6 claims. Results do not transfer between the four domains.*
> - **严格闸门的取向：告警少而具体，拿不准的拒判。** 拒判（ABSTAIN）在真实的包上很常见，它不是误报，但有使用成本；数量和每一个被拒判的包见随候选版交付的验证记录。
>   *The strict gate aims for few and specific alerts, and refuses (ABSTAIN) what it cannot settle. Refusals are frequent on real packages; they are not false alarms, but they have a cost. The counts, with every refused package listed, are in the verification record delivered with this candidate.*


> **专搞一切花里胡哨**  
> Unified zero-dependency algebraic & AST guard for software supply chains, CI workflows, multi-commit git histories, and AI-agent Skill packages.

**License:** `Mimi Noncommercial License 1.0 (Mimi-NC-1.0)` — 非商业使用免费，对所有人一视同仁；商业使用须事先取得著作权人的书面许可。See [`LICENSE`](./LICENSE) and [`ai.txt`](./ai.txt).  

![Mimi v1.1.2-rc6 实测数据对比总览](./assets/mimi_benchmark_zh.png)

---

## 为什么叫「咪咪大王」？ / What Mimi Stops

- **多层隐藏编码与隐写**：Unicode Tag 区块、零宽字符簇、变体选择符隐写（一个 emoji 后面藏整段字节）、UTF-16LE 编码指令、嵌套 Base64 / zlib / Hex 自动递归剥离；
- **跨文件 AI Skill 越权链**：顺着 `SKILL.md` / `AGENTS.md` → `scripts/*` → `package.json` 生命周期钩子 → `.claude/settings.json` 建立调用图；
- **多提交历史洗白**：`40 B` $O(1)$ 非交换幺半群滑窗捕捉“先偷再 revert”的提交链；
- **安装包潜伏后门**：追踪 `setup.py` `cmdclass` / `atexit` / `Thread`、被导入同级模块顶层行为与独立进程启动，同时放行 `gcc` / `cmake` / `git` / `cython` / `rustc` 等正常编译探针；
- **浏览器/钱包窃密、DNS 外传、原始 Socket 反弹壳、公共 Webhook/OAST 外传通道**。

默认 **0 第三方依赖**（纯 Python 3.10+ 标准库 + 可选零依赖 Node.js `npx` 启动器）、**100% 离线确定性静态分析**、**永不执行被扫样本**。

---

## v1.1.2-rc6 预注册 500 包双盲实测总账 / Pre-Registered 500-Package Blind Evaluation (`2026-12-25`)

Before downloading a single test archive, `mimi.py` (`sha256: 089ae1c40a2a8a6f858f6fa3e5ed17f46e0662bd001617b807ddbe00f1981df4`), the 11-definition algebraic core fingerprint (`411d9aa52465fd7e71da1d5bb2f345d8e23fe67edb410891ab8cd0a144800533`), package selection lists, and 16 quantitative expectation intervals were locked in [`evidence/PREREG_E.md`](./evidence/PREREG_E.md). Full raw counts and failure/refusal tables are in [`LEDGER.md`](./LEDGER.md):

| Pre-Registered Blind Set (`guard` mode, 120s budget) | `ALERT` | `ABSTAIN` | `ERROR` | `CLEAN` | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Wild PyPI Malware Group E (`300` unseen, `5 + 36j`) — Primary** | **`254` (`84.7%`)** | `36` (`12.0%`) | **`0`** | `10` (`3.3%`) | **`96.7%` (`290/300`) blocked in `guard`**; consistent with blind C (`252/300`) & D (`249/299`) |
| **Wild PyPI Malware Group E (`300` unseen) — `--second-opinion`** | **`251` (`83.7%`)** | `37` (`12.3%`) | **`0`** | `12` (`4.0%`) | Directed causal graph + 4-beat 3-bit gate (`-1.0%` vs primary) |
| **Top PyPI Benign Holdout (`200` unseen, `3 + 15i`) — Primary** | **`13` (`6.5%`)** | `79` (`39.5%`) | **`0`** | `108` (`54.0%`) | 9 of 13 alerts on sdist tarballs, 4 of 169 on pure-Python wheels |
| **Top PyPI Benign Holdout (`200` unseen) — `--second-opinion`** | **`7` (`3.5%`)** | `86` (`43.0%`) | **`0`** | `107` (`53.5%`) | **`0` newly added alerts**; out-of-sample Alert Youden's $J = +0.802$ |

- **All `16/16` pre-registered predictions landed inside their pre-locked intervals** (`0` timeouts, `0` crashes across all 500 packages).
- **Live Dec-2026 Emoji Variation Selector Smuggling (`U+FE00..FE0F` + `U+E0100..U+E01EF`):** Peels `40,005` invisible bytes (`10,025 B` 4-layer `<system_instructions>` prompt override hidden behind a single `🥰` in a `41,000 B` `README.md`) offline in **`17.76 ms`** (`0` false triggers across all 500 blind PyPI packages).

---

## 历史多工具同台基线 (`v1.1.1`) / Historical Multi-Tool Sandbox Baseline (`v1.1.1`)

![Mimi v1.1.2-rc6 Benchmark Comparison](./assets/mimi_benchmark_en.png)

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

# 3. Pre-install gate for an AI-agent Skill (exit 0=CLEAN, 2=ALERT, 3=ABSTAIN, 4=ERROR)
python mimi.py guard ./some-skill
node ./bin/mimi.js guard ./some-skill

# 4. Export SARIF v2.1.0 for GitHub Code Scanning
python mimi.py scan . --format sarif > mimi.sarif

# 5. Optional second opinion (experimental; off by default; never changes a verdict or an exit code; adds analysis time)
python mimi.py guard ./some-package --second-opinion --format json

# 6. Optional Stage-2 AI Triage (invoked ONLY on ABSTAIN / ALERT)
python mimi.py scan . --ai-triage prompts        # offline dual-model prompts
OPENAI_API_KEY=... python mimi.py scan . --ai-triage openai
GEMINI_API_KEY=... python mimi.py scan . --ai-triage gemini
```

---

## 商业授权与协议声明 / Commercial Licensing & `Mimi-NC-1.0`

- **Free for Noncommercial Use & 30-Day Enterprise Evaluation:** Personal use, classroom teaching, academic/independent research, and checking non-commercial open-source software are **free** under `Mimi-NC-1.0`. For-profit companies may evaluate Mimi free of charge for up to **30 days**.
- **Commercial Licenses (Air-Gapped, Zero Telemetry):**
  - **Team Commercial License (`$299 / year`, or `¥1,980 / year`, up to 25 engineers):** Unlimited internal private repositories, CI/CD pipelines, and AI-agent pre-install hooks.
  - **Organization / OEM License (`$995+ / year`, or `¥6,800+ / year`):** Unlimited seats, organization-wide air-gapped runners, and commercial OEM embedding (corporate VAT invoicing supported via **广州格物塾科技有限公司 / Gewushu Technology Co., Ltd.**).
  - **Team CI Onboarding & Trial Registration:** Evaluating Mimi in GitHub Actions / GitLab CI? Email **`2468686928myc@gmail.com`** from your work domain for `.so` binary baseline lockfile guidance, SARIF PR annotation setup, or trial compliance documentation.
  - **Licensing & Invoices:** Contact **`2468686928myc@gmail.com`** (X: [`@mimi_guard`](https://x.com/mimi_guard) · ORCID: [`0009-0008-6129-8070`](https://orcid.org/0009-0008-6129-8070)).

本项目采用 **`Mimi Noncommercial License 1.0 (Mimi-NC-1.0)`**，全文见 [`LICENSE`](./LICENSE)。下面是摘要，以 `LICENSE` 原文为准：

- **非商业使用免费。** 个人使用、学习、教学、学术与独立研究、评估，以及检查你不出售、也不收费代查的软件，都可以直接用、改、转发，保留版权声明和本协议即可。
- **商业使用须先取得书面许可。** 出售或再授权、作为收费产品或服务的一部分提供（含托管服务）、集成进有收入的产品、在营利性组织的业务中使用（30 天以内的评估除外），都属于商业使用，须事先联系著作权人：`2468686928myc@gmail.com`。
- **对所有人同一套条款。** 协议不点名排除任何个人、公司或产品；通过 AI 模型或代理使用本项目的，按使用者本人适用同样的条款。
- **超出许可的使用即为未经许可的使用**，构成对著作权的侵害，著作权人保留依法追究的全部权利。
- 此前以其他条款发布的旧版本，其已发布的副本仍按当时的条款。

