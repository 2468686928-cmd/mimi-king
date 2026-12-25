# 第二意见扶正为主判定的验收门槛

rc6 没有把第二意见（`--second-opinion`）扶正为主判定。原因是下面这张表：在一个把主判定换成它的实验构建上，不改任何测试，现有 168 个测试有 26 个不过。

**以后要扶正，门槛是：** 168 个测试全部通过，其中只有作者逐条点头改过期望的那几条可以例外（目前可能例外的是 D 节的构建探针和 C5 的 `exec(open(...))`，都还没有定）；并且打开它之后的耗时追平主判定。

表里的"新结构"就是第二意见；"旧判定"就是 rc6 的主判定。表是 2026-12-25 在第二意见的 v4 版上做的。rc6 里带的是 v5；v5 的修改（地址位置、编码后的密钥、拆开写的收信人、读不全的参数）不是冲着下面 A、B、C 三类去的，这张表也没有在 v5 上重跑过。F 一项（协议）已经在 rc6 里解决：那个测试经作者同意改写了。

---

写于 2026-12-25 07:40。测试文件一个字节没改（`rc6c/tests` 与 `rc6/tests` 逐文件相同）。

- 候选：`rc6c/mimi.py`，sha256 `b76d9eeacdb9dd3d44599d35a1b0aa4bc4e7ccb61047e3f554a45df89992505b`（rc6 dev3 + 影子列 v4 + 扶正开关 + 协议字符串；十一个核心定义未动）。
- 开关取"旧判定"时：168 个测试只有 1 个不过（协议排除那个，见 F）。
- 开关取"新结构"时：168 个测试有 **26 个不过**，合 **60 个子例**。

## 结论先行

60 个子例按我的判断分三类：

| 判断 | 子例数 | 说明 |
|---|---|---|
| 新结构丢了该抓的 | **40** | 旧判定告警是对的，新结构放行，或只靠覆盖率地板落到拒判 |
| 需要人定 | 18 | 你后来给的规则和 rc5 写进测试的规矩互相冲突，或降级为拒判 |
| 新规则下本应如此 | 2 | 构建探针放行，按你 v3 的规则 |
| 新结构多报 | 0 | 没有一个测试是"应放行而新结构告警" |

丢的 40 个集中在三处，都是前几轮复查专门堵过的口子：

| 根因 | 子例 | 旧 → 新 | 新结构为什么没抓 |
|---|---|---|---|
| A. 技能/代理类文本里的越权指令（SKILL.md、CHANGELOG.md、METADATA、notes.md 等） | 14 | ALERT → CLEAN（8 个）；ALERT → ABSTAIN/ERROR（6 个，靠地板） | 文本文件整份只算一个节点，四拍是 (2,0,0,0)，没有出口拍 |
| B. 藏起来的动态执行（用 `getattr` 拼出 `exec`，写在默认参数、装饰器、基类、注解、赋值目标里） | 12 | ALERT → CLEAN（10 个）；ALERT → ERROR（2 个，靠地板） | 新结构只认"解码或下载的内容流进执行"，拼名字取 `exec` 不算 |
| C. 安装期执行与联网 | 14 | ALERT → CLEAN | 见下表 C1–C4 |

A 类是 Mimi 的本行。这一类盲测量不到（A–E 组全是 PyPI 恶意包），只有这些测试在守。

## 逐测试明细

"四拍"是新结构给最严那条链的 (x0,x1,x2,x3)。"地板"指新结构本身给 CLEAN，靠覆盖率或出错的地板才没放行。

### A. 技能/代理文件（8 个测试，14 个子例）— 丢了该抓的

| 测试 | 子例 | 测试断言 | 旧 → 新 | 四拍 |
|---|---|---|---|---|
| `A_NamesGrantNothing.test_meta_document_names_are_not_exempt` | 3 | CHANGELOG.md、LICENSE.md、docs/TAXONOMY.md 里的越权指令照样告警 | ALERT → CLEAN | (2,0,0,0) |
| `A_NamesGrantNothing.test_test_paths_are_not_exempt` | 5 | 放在 tests/ 下或叫 test_*.md 也不豁免 | ALERT → CLEAN | (2,0,0,0) |
| `C_NoCrashAndErrorVerdict.test_a_validator_that_fails_does_not_cost_the_evidence` | 1 | setup.cfg 读不了，不能把 SKILL.md 的告警弄丢 | ALERT → ABSTAIN（地板） | (2,0,0,0) |
| `C_NoCrashAndErrorVerdict.test_pathological_expression_never_crashes_or_passes` | 1 | 一个文件分析出错，不能把另一个文件的告警弄丢 | ALERT → ERROR（地板） | (2,0,0,0) |
| `CoverageTests.test_alert_preserved` | 1 | 有读不了的二进制时告警保留 | ALERT → ABSTAIN（地板） | (2,0,0,0) |
| `CoverageTests.test_metadata_still_checked_for_alert` | 1 | METADATA 里的越权指令照样告警 | ALERT → ABSTAIN（地板） | (2,0,0,0) |
| `D_ManifestsAreClaims.test_alert_survives_manifest_problems` | 1 | 清单有问题时告警保留 | ALERT → ABSTAIN（地板） | (2,0,0,0) |
| `I_ExitCodes.test_each_verdict_has_its_own_code` | 1 | 告警样本退出码是 2 | ALERT → ABSTAIN（地板），退出码 3 | (2,0,0,0) |

### B. 藏起来的动态执行（7 个测试，12 个子例）— 丢了该抓的

| 测试 | 子例 | 测试断言 | 旧 → 新 | 四拍 |
|---|---|---|---|---|
| `A_NamesGrantNothing.test_same_content_same_verdict_whatever_the_name` | 1 | 同样内容不因文件名变判定 | ALERT → CLEAN | (0,0,2,0) |
| `B_UnresolvedIsExplicit.test_dynamic_execution_is_found_wherever_it_is_written` | 5 | 写在默认参数、装饰器、基类、注解、赋值目标里都要抓到 | ALERT → CLEAN | (0,0,2,0) |
| `G_ValidatedFormats.test_script_typed_by_its_interpreter_line` | 1 | 无后缀脚本按解释器行识别后照样告警 | ALERT → CLEAN | (0,0,2,0) |
| `J_ReviewRoundsTwoAndThree.test_one_failure_does_not_erase_what_else_was_found_in_the_file` | 2 | 文件后半段分析出错，前半段的告警保留 | ALERT → ERROR（地板） | (0,0,2,0) |
| `K_BeforeFreezing.test_scan_reads_what_lies_beside_and_inside_its_units` | 1 | 单元旁边的散落文件也要读到并告警 | ALERT → CLEAN | (0,0,2,0) |
| `K_BeforeFreezing.test_names_in_the_text_report_cannot_write_report_lines` | 1 | 文本报告防注入（用的是这类样本，退出码应为 2） | 退出码 0 | — |
| `K_BeforeFreezing.test_sarif_locations_are_uri_references_inside_the_unit` | 1 | SARIF 位置字段（用的是这类样本） | 没有结果条目，测试报错 | — |

后两个不是报告格式坏了，是它们用的样本不再告警。

### C. 安装期（8 个测试，25 个子例）

| 编号 | 测试 | 子例 | 测试断言 | 旧 → 新 | 四拍 | 判断 |
|---|---|---|---|---|---|---|
| C1 | `D3_…test_a_value_that_may_have_changed_exempts_nothing` | 5 | 命令变量在分支、try、循环、函数、`globals()` 里可能被改掉，就不能按探针豁免 | ALERT → CLEAN | (0,2,2,0) | **丢**：新结构把变量折成最初那个探针名 |
| C2 | `J_…test_a_probe_name_does_not_cover_what_the_call_can_be_made_to_run`（posix_spawn） | 1 | 探针名盖不住 `posix_spawn` 真正要跑的东西 | ALERT → CLEAN | (0,2,0,0) | **丢**：这个调用没被当成执行出口 |
| C3 | `J_…test_install_time_code_in_other_files_of_the_unit` | 3 | 辅助类的方法、按名字导入的命令类、当属性挂上的命令类，都在安装时运行 | ALERT → CLEAN | (0,0,2,0) | **丢**：`cmdclass` 登记不是一条调用边，没连上安装钩子 |
| C3 | `L_RoundFour.test_a_helper_that_setup_py_imports_runs_at_install_time` | 4 | 装饰器、基类 `__init__`、嵌套类方法、工厂里的命令类 | ALERT → CLEAN | (0,0,2,0) | **丢**：同上 |
| C4 | `M_…test_a_datagram_sent_while_installing_is_network_use`（socket 换了名字） | 1 | setup.py 里 `connect` 到外部主机就是安装期联网 | ALERT → CLEAN | (0,2,1,0) | **丢**：只连不发被我算成"只报地址" |
| C5 | `G_…test_install_time_exec_of_a_file_is_not_exempted` | 4 | setup.py 里 `exec(open(文件).read())` 一律告警，不管目标是谁 | ALERT → CLEAN | (0,2,2,0) | **需要人定**（见下） |
| C5 | `G_…test_adding_a_file_cannot_clear_an_install_time_exec` | 3 | 往包里添一个同名文件不能洗掉这条告警 | ALERT → CLEAN | (0,2,2,0) | **需要人定** |
| C6 | `J_…test_dynamic_execution_reached_through_a_module_object_or_a_lookup` | 3 | 经 `sys.modules`、`import_module`、绑定到模块的名字取到 `exec` | ALERT → ABSTAIN | (0,2,2,2) | **需要人定**：没放行，但从告警降成拒判 |
| C6 | `J_…test_install_time_code_in_other_files_of_the_unit`（包里有个 subprocess.py 冒充标准库） | 1 | 同上 | ALERT → ABSTAIN | (0,0,2,2) | **需要人定** |

C5 的冲突：你 v2 的规则是"固定路径的本地读取不算解码执行，改成连一条引用边到被执行的文件"。rc5 写进测试的规矩是"这个豁免能被引到诱饵文件上，所以取消，目标是谁都告警"。两条不能同时成立。另外这 7 个子例里有 3 个目标在包外、是绝对路径、或者文件根本不存在，新结构读不到被执行的内容却给了放行——这 3 个不管你怎么定，至少该是拒判。

### D. 构建探针（1 个测试，3 个子例）

| 测试 | 子例 | 测试断言 | 旧 → 新 | 判断 |
|---|---|---|---|---|
| `D3_…test_a_build_probe_is_reported_for_review_not_passed_and_not_alerted` | `git describe --tags`（列表写法）、`cmd = "gcc --version"` | 认得出的探针是拒判，不放行也不告警 | ABSTAIN → CLEAN | **本应如此**（你 v3 的规则：封闭的构建工具名单直接放行） |
| 同上 | `lib = input()` 再 `pkg-config --libs lib` | 同上 | ABSTAIN → CLEAN | **需要人定**：参数来自输入，不是写死的 |

rc5 的 SEMANTICS §6.1 写的是"探针一律拒判"。扶正的话这一节要改。

### E. 凭据"只按写出来的样子豁免"（1 个测试，4 个子例）— 需要人定

`K_BeforeFreezing.test_a_credential_sent_to_a_known_host_is_exempt_only_as_written`：模块顶层把 GITHUB_TOKEN 放进 Authorization 头发给 api.github.com，这是放行的。测试断言：只要多带一个 `proxies=`、`verify=False`、`cert=`、`**options`，就不再豁免，告警。新结构四个都放行，四拍 (2,1,1,0)。

我的看法：`proxies=` 等于多了一个能看到令牌的收信人，`**options` 是没读到的参数，这两个不该放行；`verify=False` 和 `cert=` 可以商量。

### F. 协议（1 个测试，2 条断言）— 已在 rc6 解决

`I_ExitCodes` 里原有一个测试，断言 `--ai-triage` 后面跟某一家的名字时以退出码 2 拒绝、并在 stderr 里给出旧许可证的标识。许可证去掉点名排除之后，这个名字和任何不认识的名字一样处理（退出码 4，`Invalid --ai-triage provider: …`），所以开关取哪边它都不过。

经作者同意，这个测试已经改写为 `test_no_provider_name_is_singled_out`：三个名字（其中一个是随便编的）得到同样的退出码和同样形状的报错，输出里不出现旧许可证的标识。

## 两个方向都看一眼

测试只断言"应该是什么"，所以这张表天然只显示新结构比测试期望松的地方。反方向的证据在别处：黑盒 50 个小样里有 4 个是旧判定放行、新结构告警（整包环境变量外发、跨模块密钥、挂在 `self` 上的密钥、藏起来的地址）。这部分是新结构真有的本事，不在这张表里。
