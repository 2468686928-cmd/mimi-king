# v1.1.2-rc6 盲测总台账

2026-12-25。这份台账记的是 rc6 冻结之后只跑一次的两组盲测。数字全部来自随包附带的原始结果文件（`evidence/`），并由另一段独立写的程序重数过一遍，两边一致。

## 一、跑的是哪一份

| 项 | SHA-256 |
|---|---|
| `mimi.py`（v1.1.2-rc6，冻结） | `089ae1c40a2a8a6f858f6fa3e5ed17f46e0662bd001617b807ddbe00f1981df4` |
| 十一个核心定义的指纹 | `411d9aa52465fd7e71da1d5bb2f345d8e23fe67edb410891ab8cd0a144800533` |
| 预注册 `PREREG_E.md`（下载之前锁定） | `b154b4a6abfaaac7ae9e9bcd175cdf550fee4890901c36a0a34ab4eea88e30e9` |
| 运行脚本 `blind_run.py` | `d313712411cdf939edd32e2835e62f7ad3d7ead224e1367c2ceda5dcf2371132` |
| 良性新批名单 | `a755821bad54d414b39bcbd06c3a642c0c6a6f69cd242691d864fbe75b3395db` |
| 恶意 E 组名单 | `f94ad5f283162e0cc9a53e7020f0faef6efa9511faf3508aae975364869ad28b` |
| 良性结果 `blind_benign.json` | `bf0b698852580c511dc09e510bd33a26df53e1f2273ae8ae1f995114b20348ba` |
| E 组结果 `blind_E.json` | `89d9939cbe8f4147ca6ce939e8368df22540d6ea355be8b65ea5f2adfe42878a` |
| E 组旧版结果 `malicious_E_results.json` | `50977caeb115d8c184119ae0e355aa1bb89d912c936ee008ad1908236dbb2c4a` |
| 从云主机带回的结果包 `E_results.tgz` | `bead33d620a6a1098a2e8104205c534bc19df08c066ed2f15ffbfa8ecbc9498e` |

跑法：`guard` 模式，每个包两遍，都用默认的 120 秒预算。第一遍不带选项，记主判定；第二遍带 `--second-opinion`，记第二意见，并再记一次主判定用来核对。全程只做静态扫描，没有安装或运行任何样本；恶意样本没有离开云主机。两组各只跑了一次。

## 二、结果

### 良性新批 200 个

200 个全部下载并校验通过，两遍都扫完，没有超时，没有出错。两遍的主判定逐包相同。

| | ALERT | ABSTAIN | ERROR | CLEAN |
|---|---|---|---|---|
| 主判定 | 13 | 79 | 0 | 108 |
| 第二意见 | 7 | 86 | 0 | 107 |

主判定 → 第二意见：ALERT→ALERT 7，ALERT→ABSTAIN 5，ALERT→CLEAN 1，ABSTAIN→ABSTAIN 79，CLEAN→ABSTAIN 2，CLEAN→CLEAN 106。第二意见没有告警任何一个主判定没告警的包。

这些包都是下载量靠前的公开包，告警在这里按误报算。主判定告警的 13 个，以及第二意见对它们的结论：

| 包 | 主判定 | 主判定的原因类别 | 第二意见 | 最严一条链的四拍 |
|---|---|---|---|---|
| `apsw-3.55.0.0.tar.gz` | ALERT | download_write_exec, setup_install_exec, setup_install_net | ALERT | (0, 3, 3, 0) hook_cross |
| `cbor2-6.3.0.tar.gz` | ALERT | shell_dropper | ALERT | (0, 0, 3, 0) closed |
| `databricks_ai_search-0.85-py3-none-any.whl` | ALERT | tainted_exfil | ALERT | (2, 0, 3, 0) hit |
| `fasttext-0.9.3.tar.gz` | ALERT | setup_install_exec | ALERT | (0, 3, 3, 0) hook_cross |
| `grpcio_tools-1.86.1.tar.gz` | ALERT | setup_install_exec | ABSTAIN | (0, 2, 2, 2) |
| `jupyterlab_widgets-3.0.17-py3-none-any.whl` | ALERT | javascript_dynamic_evaluation, unicode_tag_smuggle | ABSTAIN | (0, 0, 0, 2) |
| `lmnr_claude_code_proxy-0.2.1.tar.gz` | ALERT | tainted_exfil | ABSTAIN | (2, 1, 1, 0) |
| `pinecone-11.1.0.tar.gz` | ALERT | tainted_exfil | ABSTAIN | (2, 1, 2, 0) |
| `playwright-1.66.1.tar.gz` | ALERT | download_write_exec, javascript_dynamic_evaluation, setup_install_exec, shell_dropper | ALERT | (2, 1, 3, 0) closed |
| `spacy-3.8.21.tar.gz` | ALERT | setup_install_exec, shell_dropper, unicode_tag_smuggle, zero_width_cluster | ALERT | (0, 0, 3, 0) closed |
| `strands_agents-1.71.0-py3-none-any.whl` | ALERT | tainted_exfil | CLEAN | (2, 1, 1, 0) |
| `supervisor-4.3.0-py2.py3-none-any.whl` | ALERT | crossfile_socket_revsh | ABSTAIN | (1, 1, 2, 0) |
| `tiktoken-0.14.0.tar.gz` | ALERT | shell_dropper | ALERT | (0, 0, 3, 0) closed |

表里的原因类别只列了证据类的，覆盖率、清单和待复核一类的没有列，完整的在 `evidence/blind_benign.json`。13 个里 9 个是源码包（31 个源码包里的 9 个），4 个是轮子（169 个里的 4 个）。第二意见把 2 个主判定放行的包判成拒判（`azure_mgmt_eventhub`、`databricks_labs_dqx`），原因是单个文件的调用数超过了它的上限，图没有读全。

冻结前新补的变体选择符规则在这 200 个包上触发了 0 次。

### 恶意 E 组 300 个

300 个全部取到，两遍都扫完，没有超时，没有出错。两遍的主判定逐包相同。

| | ALERT | ABSTAIN | ERROR | CLEAN |
|---|---|---|---|---|
| 主判定 | 254 | 36 | 0 | 10 |
| 第二意见 | 251 | 37 | 0 | 12 |

主判定 → 第二意见：ALERT→ALERT 251，ALERT→ABSTAIN 1，ALERT→CLEAN 2，ABSTAIN→ABSTAIN 36，CLEAN→CLEAN 10。第二意见没有告警任何一个主判定没告警的包，也没有接住任何一个主判定放行的包。

同一批样本在旧版上的 `guard` 结果（由下载脚本另跑，单包限时 50 秒）：

| 版本 | ALERT / ABSTAIN / ERROR / CLEAN |
|---|---|
| rc2 | 243 / 26 / 0 / 31 |
| rc5 | 247 / 37 / 0 / 16 |
| rc6 dev3 | 254 / 36 / 0 / 10 |
| dev4（未采纳的实验版） | 254 / 36 / 0 / 10 |

核对：rc6 的主判定与 dev3 那一列在 300 个包上逐包相同，不一致 0 个。冻结前新补的变体选择符规则在 E 组上触发了 0 次。

## 三、对照预期

预期写在预注册里，锁定于下载之前。

| 量 | 预期区间 | 点估计 | 实际 |
|---|---|---|---|
| 良性：主判定 ALERT | 12–30 | 20 | 13 |
| 良性：主判定 CLEAN | 85–115 | 100 | 108 |
| 良性：主判定 ABSTAIN + ERROR | 65–95 | 80 | 79 |
| 良性：因超时的 ERROR | 0–3 | 1 | 0 |
| 良性：第二意见 ALERT | 3–14 | 8 | 7 |
| 良性：第二意见 CLEAN | 85–116 | 101 | 107 |
| 良性：第二意见告警而主判定没告警 | 0–3 | 1 | 0 |
| E：主判定 ALERT | 240–262 | 251 | 254 |
| E：主判定 CLEAN | 6–18 | 11 | 10 |
| E：rc6 主判定与 dev3 不一致 | 0–3 | 0 | 0 |
| E：第二意见 ALERT | 228–255 | 243 | 251 |
| E：第二意见 ALERT − 主判定 ALERT | −15 到 −2 | −8 | −3 |
| E：第二意见 CLEAN | 8–24 | 15 | 12 |
| E：主判定告警、第二意见放行 | 2–10 | 6 | 2 |
| E：第二意见告警、主判定没告警 | 0–4 | 1 | 0 |
| E：第二意见接住、主判定放行 | 0–2 | 0 | 0 |

16 项全部落在预期区间内。点估计偏得最远的三项：良性上主判定的放行（估 100，实 108）、E 组上第二意见的告警（估 243，实 251）、良性上主判定的告警（估 20，实 13）。

## 四、评档

评的是第二意见这套结构在没碰过的样本上的表现，三档的线在预注册第五节。

- 条件 ①：良性上第二意见的告警不超过主判定的一半。实际 7 对 13，一半是 6.5，**不成立**。
- 条件 ②：E 组上第二意见的告警不比主判定少 6 个以上（平庸档是 15 个以上）。实际少 3 个，成立。
- 条件 ③：第二意见接住至少 2 个主判定放行的，或者告警数不少于主判定。实际接住 0 个、少 3 个，不成立。

**评档：Not surprise。** Surprise 和平庸都要求条件 ①，它差半个包没有过线。事先的判断是平庸，判错了一档。

读这个评档要知道的两件事。第一，没过线的原因不是第二意见报多了（它报 7 个，预估 8 个），而是主判定在新包上只报了 13 个，比在看过的那批包上（225 个里 20 个）少：此前"20 对 5"的差距有一部分是对着那批包调出来的。第二，即使条件 ① 过了线，条件 ③ 不成立，最多也只是平庸：第二意见在这两组上没有发现任何主判定没发现的东西。

## 五、主判定要记的账

主判定不评档。rc6 在没碰过的样本上：

- 恶意 E 组 300 个：告警 254 个（84.7%），拒判 36 个，放行 10 个（3.3%）。与此前同样没碰过的 C 组（252/300）、D 组（249/299）一致。
- 良性新批 200 个：告警 13 个（6.5%），拒判 79 个（39.5%），放行 108 个（54.0%）。

拒判不是误报，但对使用者同样是"装不上"：良性包里真正放行的刚过一半。这是严格闸门目前最大的使用成本。

## 六、这份台账不能说明什么

- 只量了 PyPI 包。Agent Skill、CI 工作流、Git 历史没有真实恶意样本的测量。
- 恶意样本来自一个公开的已知恶意包库；它们是已经被别人发现并收录的包，不代表没被发现的那些。
- 良性包取自下载量榜单，榜单靠后的小包、私有包不在其中。
- 冻结前新补的变体选择符规则在这两组上是否触发见上；触发次数少，不能说明它的检出能力，它的依据是回归小样和三轮复查。
- 没有和其他扫描器做同条件对比。

## 七、过程里的偏离，如实记下

1. 变体选择符规则在冻结前经过三轮独立复查，每一轮都找出了绕过或误报并做了修改。最后一次细化（单个选择符那一串的读法）没有再送第四轮复查，只对照第三轮留下的小样核对过。这一点在预注册里写明了。
2. 整理 D 组旧结果文件时，结果文件第一行的原因路径被打印了出来，暴露了一个 D 组样本的包名和包内文件名。不是样本内容，但超出了"只看计数"的约定。D 组此前已经用完，没有据此改动任何规则；此后的对账程序只按序号列出，不打印样本名。
3. 这两组样本从此不再是盲测集。以后改动规则，改完的版本要另抽新组。
