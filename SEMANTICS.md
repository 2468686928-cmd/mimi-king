# Mimi strict gate：判定语义（v1.1.2-rc7）

本文定义 `guard` 给出的四类判定到底意味着什么，以及 `scan` 的结果和它差在哪里。

一句话原则：**没有发现危险，不等于证明覆盖充分。** 文中每一条"会怎样"都有 `tests/test_strict_semantics.py` 里的无害夹具对应；凡是靠书写形式识别的地方，都写明了识别哪些形式，没列出的就是不识别。第 13 节是已知局限的总表，读结论之前请先读它。

对外可以这样概括本工具的严格闸门：**告警少而具体，拿不准的拒判。** 它不声称对没见过的恶意包的召回率：恶意样本一侧只在 PyPI 上量过，范围和数字见第 13 节与 `LEDGER.md`。

## 1. 四类判定与退出码

| 判定 | 含义 | `guard` 退出码 |
|---|---|---|
| CLEAN | 每个文件都被与其**内容**相符的分析器检查过；没有未解析的行为；包自述的文件清单已核实；没有规则命中 | 0 |
| ABSTAIN | 没有风险证据，但有内容未被检查，或有行为无法静态解析，或包的自述与实际不符 | 3 |
| ERROR | 扫描本身没有完成（分析异常、工作进程崩溃、超出时间预算、参数或目标错误、要求的 Git 历史读不出来） | 4 |
| ALERT | 至少一条高特异性规则在已检查内容上命中 | 2 |

- `guard` 的 CLEAN 是"在声明的覆盖范围内未见证据"，**不是安全证明**。
- **`scan` 的 CLEAN 不是闸门结果。** `scan` 对不含 Skill 的单元只读一部分文件类型、保留按名称的豁免、不核对清单（第 12 节）。同一个包 `scan` 报 CLEAN 而 `guard` 报 ABSTAIN 是常态。要当放行依据，用 `guard`。
- ERROR 是独立结果，默认不放行。
- 每个非 CLEAN 判定都带至少一条原因。

`scan` 的退出码与 `guard` 不同，先后顺序如下：

1. 带 `--fail-on-alert` 且总判定是 ALERT → 1（此时即使另有单元 ERROR 也是 1）；
2. 否则，有单元 ERROR，或 `--git-history` 没有完成 → 4；
3. 否则 → 0。**ABSTAIN 在 `scan` 下是 0**；不带 `--fail-on-alert` 时 ALERT 也是 0。

所以 CI 里写 `scan … --fail-on-alert`，拦的只是 ALERT，拒判会照常通过。

其他情形：目标不存在、参数非法返回 4，不与 ALERT 共用 2；`--format json` 或 `sarif` 时这类错误也输出一份 ERROR 报告，而不是只在 stderr 上写一行字。报告写不出去（stdout 已关闭）返回 4，哪怕判定本来是 CLEAN。退出码 2 只表示 ALERT：`--ai-triage` 后面跟任何本工具没有实现的名字（不论是哪家），都按参数非法处理，返回 4。

## 2. 合成规则，以及它成立的范围

判定是全序：`CLEAN < ABSTAIN < ERROR < ALERT`。一个单元的判定是它所有信号的最大值：

- 规则证据 → ALERT
- 分析失败 → ERROR（已有 ALERT 时保持 ALERT，失败列在 `analysis_errors` 里）
- 覆盖缺口、未解析行为、清单不符 → ABSTAIN
- 都没有 → CLEAN

**在预算之内**有两条性质，均有变形测试（`E_LatticeAndMonotonicity`，以及交付包里对全部复查夹具做的机械检查）：

1. **加入未检查的内容后，判定至少是 ABSTAIN。** 往单元里加文件不会让判定降低，只有一种例外：加进来的恰好是此前报告缺失的那个东西（被引用却不存在的脚本、清单里列出却不存在的文件），那条"缺失"的原因随之消失。
2. **已经找到的证据不会因为别处的缺口或失败而消失。** 一条语句分析失败，只丢那一条语句；一种读法失败，别的读法照常；一个文件失败，别的文件照常。

**预算耗尽时，第 2 条不成立，这一点不能绕过，只能写明：**

- 文件数超过 20,000：读取顺序是逐个目录走（先读一个目录里的文件，按名字排序；再按名字顺序进子目录），到上限为止，后面的没有读。证据如果在没读到的文件里，判定是 ABSTAIN（`coverage_file_budget`），不是 ALERT。
- 文本总量超过 64 MiB：同样按上面的顺序，超出之后的文件是 `coverage_byte_budget`。
- 超出时间预算：监督进程终止分析，判定是 ERROR，子进程里已经找到的证据随之丢失。规则表里有几条正则在特定输入上是平方级的（一个 500 KB、由 `eval(` 重复组成的文本文件就够），所以任何包都可以用一个文件把 `guard` 拖成 ERROR。

这几种情况都**不会**变成 CLEAN，闸门仍然拒绝；但"原本会 ALERT 的包可以被对手降成 ABSTAIN 或 ERROR"是事实。把 ABSTAIN 和 ERROR 一律当作不放行，这个性质才有意义。

关于 3-bit gate（代数核心，未改动）：把 `route_verdict_via_gate` 当作纯函数枚举全部 512 个输入，它**不是单调的**（存在 46 对"某一信号升高、判定反而下降"的相邻输入）。但分析器今天能发出的信号状态里，判定恒等于 `有强证据 → ALERT；否则有歧义 → ABSTAIN；否则 CLEAN`，gate 的计划不改变判定。gate 之外另有一道地板（`gate_floor`）：任何最大级信号都不能以 CLEAN 报出。今后若新增规则让"信号为 3 但无强证据"的状态可达，必须先处理这一点。

## 3. "检查过"指什么

名称和扩展名只**提议**一个类型；内容具备该类型应有的结构，类型才成立；否则该文件是显式的覆盖缺口。内容显示出另一种类型时，两种读法都分析，任何一种读法找到的东西都保留。

| 内容 | 分析方式 | 成立条件 |
|---|---|---|
| `.py` `.pyi` | Python AST | 能被当前解释器解析；否则 `coverage_unparsed_python` |
| **没有任何后缀**、首行是 `#!…python` 或 `#!…sh/bash/dash/ksh/zsh/ash` 的文件 | Python AST 或脚本文本规则 | 同上 |
| `.sh` `.bash` `.zsh` `.ps1` `.bat` | 脚本文本规则 | UTF-8 文本 |
| `.js` `.mjs` `.cjs` `.ts` | 脚本文本规则 | UTF-8 文本；出现 `eval`/`Function`/`vm.*` 即 ABSTAIN |
| `.json` | JSON 结构规则 + 文本规则 | 能解析为 JSON；否则 `coverage_unparsed_json`（不论里面有什么键） |
| `.yml` `.yaml` | 文本规则（标准库没有 YAML 解析器） | UTF-8 文本 |
| `.md` `.mdc` `.txt` `.rst`、文档名（见第 4 节） | 文档语义的文本规则 | 第 4 节的三个条件 |
| `METADATA` `PKG-INFO` | 文档语义的文本规则 + 依赖声明检查 | RFC 822 头可解析，含 `Metadata-Version`/`Name`/`Version` |
| `WHEEL` `RECORD` `INSTALLER` `REQUESTED` `zip-safe` `py.typed` `MANIFEST.in` | 结构校验 + 文本规则 | 各自的格式 |
| `.cfg` `.ini` | `configparser` 解析 + 文本规则；`setup.cfg` 另按第 6 节逐键检查 | 能解析 |
| `.toml` | `tomllib` 解析 + 文本规则；`pyproject.toml` 另按第 6 节逐键检查 | Python ≥ 3.11 且能解析；3.10 下是 `coverage_unsupported` |

**带后缀的未知类型不因一行 `#!` 变成可读。** `demo.pth`、`native.so`、`m.pyc`、`bundle.whl`、`tool.exe` 即使以 `#!/bin/sh` 开头，仍按它的种类报缺口：后缀决定谁会去加载它，而不是首行。

对**每一个**不是 Python 类型的文本文件，另做两件事：

- **Python 读法。** 整份内容能按 Python 解析、且里面有调用、`lambda`，或者提到了取动态执行入口的名字（`__builtins__`、`builtins`、`__dict__`、`__import__` 和两个动态执行函数的名字）时，同一内容再按 Python AST 分析一遍，结果与原类型的分析结果合并。所以把同一段 Python 写进 `tool.sh`、`conf.cfg`、`data.json`、`m.js`、`LICENSE`，判定与写进 `m.py` 相同。为了省掉无谓的解析，内容里不含 `(`、`import`、`class`、`lambda`、`with`、`try`、`for`、`while` 任何一个时直接跳过：没有这些记号的文本不可能含有上述任何一种结构。
- **类型不符的报告。** 内容里有只属于 Python 的语句（`import`、`def`、`class`、`with`、`try`、`for`、`while`），或首行是 Python 解释器行，报 `content_type_mismatch:<文件>:python_program`。只有调用的内容（`log("hello");` 这样的一行在 JavaScript 里同样合法）不报，只做上面的分析。文档、配置、JSON、YAML 首行出现任何解释器行，或脚本的解释器行与它的类型不符，报 `content_type_mismatch:<文件>:interpreter_line`。

**源码按解释器的方式解码（PEP 263）。** 首两行里的编码声明会改变解释器看到的内容（`# coding: unicode_escape` 能把注释里的 `\n` 变成换行）。严格模式下，`.py` 按声明的编码解码后分析；字节同时也是合法 UTF-8 且读出来不同时，两种读法都分析。别的文本文件里出现这种声明时，也按声明的读法再做一遍 Python 读法。声明的编码解释器不认识时报 `coverage_source_encoding_undecodable`。没有声明、又不是 UTF-8 的文件是 `coverage_unsupported_encoding`。

**行号按解析器的算法数。** 换行只认 `\n`、`\r\n`、`\r`；换页符和 U+2028 不是换行。靠源码文本工作的规则因此看到的就是解析器说的那一行。

永远是缺口（ABSTAIN）、并按种类标明的：

- `coverage_native_binary`：ELF / PE / Mach-O / wasm / 静态库，按魔数或扩展名识别
- `coverage_compiled_bytecode`：`.pyc` `.pyo` `.class`
- `coverage_nested_archive`：zip / gzip / bzip2 / xz / 7z / rar 等，按魔数或扩展名识别；**不展开**
- `coverage_unsupported`：其余一切未知格式（C/C++/Cython 源码、HTML/CSS、图片、字体、数据文件、`.pth`、没有后缀又没有可识别解释器行的文件……）
- `coverage_nonregular`（符号链接、重解析点、管道、设备）、`coverage_too_large`、`coverage_unsupported_encoding`、`coverage_binary_or_unsupported_encoding`、`coverage_invalid_packaging_metadata`、`coverage_file_budget`、`coverage_byte_budget`、`coverage_unreadable*`、`coverage_no_analyzable_files`（目标里没有任何可读的东西）、`coverage_repository_metadata_outside_package`（单元里的 `.git` 目录）

原生二进制即使哈希与 RECORD 相符，仍是缺口：RECORD 是包自己的说法。

## 4. 名称不决定安全

严格模式下，下列按名称给出的豁免全部取消：

- 测试路径（`tests/`、`test_*`、`*.test.*`、`*.spec.*`）和以 `test_` 开头的函数
- `CHANGELOG.md` / `LICENSE.md` / `TAXONOMY.md` 这类"元文档"

文档语义（即把文中的 `curl … | sh` 当作说明而不是脚本）要同时满足三条：

1. **类型提议。** 扩展名是 `.md` `.mdc` `.txt` `.rst`，或者是首字母大写的文档名（`LICENSE` `README` `NOTICE` `COPYING` `CHANGELOG` `INSTALL` 等）且**末尾后缀在白名单里**：没有后缀；`.txt` `.text` `.md` `.markdown` `.rst`；许可证标识 `.APACHE` `.APACHE2` `.BSD` `.BSD2` `.BSD3` `.MIT` `.GPL` `.GPL2` `.GPL3` `.GPLv2` `.GPLv3` `.LGPL` `.LGPL2` `.LGPL3` `.LGPLv2` `.LGPLv3` `.AGPL` `.AGPL3` `.AGPLv3` `.MPL` `.MPL2` `.ISC` `.PSF` `.ZLIB` `.CC0` `.UNLICENSE` `.LESSER` `.LIB`（不分大小写）；纯数字（`LICENSE.2`）；带连字符（`LICENSE.BSD-3-Clause`）。除此之外一律拿不到文档身份，是 `coverage_unsupported`：`LICENSE.c`、`README.pth`、`README.html`、`INSTALL.vbs`、`LICENSE.c++`、`INSTALL.Fish`，**也包括 `LICENSE.PyPDF2` 这种以项目名为后缀的真许可证**。后缀决定了谁会去加载这个文件，"看起来像项目名"不是可以检验的条件；代价是这类文件被拒判，这是已知的误拒（第 13 节）。
2. **内容。** 不能是 Python 程序，首行不能是解释器行（第 3 节）。不满足则 `content_type_mismatch`，文本改按脚本规则分析，同时按 Python 分析。
3. **没有被当代码运行。** 见下面的"运行引用"。不满足则 `doc_referenced_as_code`，文本改按脚本规则重新分析。

所以同一段内容，放在 `m.py`、`LICENSE`、`docs/README.rst`、`tests/notes.md` 里，判定相同。

**文档语义是相对 rc2 的一处有意放宽。** rc2 对 `NOTICE`、`README`、`METADATA` 里出现的安装示例（`curl … | sh`）报 ALERT；现在满足上面三条的文档里，这类文字被当作说明。这正是"说明文档不等于安装行为"的要求，但它确实让一批 rc2 的 ALERT 变成了 CLEAN 或 ABSTAIN，交付包里逐个列出。

### 运行引用：识别哪些写法

"单元里有东西把某个文件当代码运行"是从命令的**书写形式**上认出来的。这是一份形式清单，不是 shell 解析器：

| 形式 | 例子 |
|---|---|
| 解释器后面跟文件（中间可以有选项；选项的参数也算候选） | `sh ./NOTICE`、`/bin/sh NOTICE`、`sh -- NOTICE`、`bash --rcfile NOTICE`、`python3 data.json` |
| 输入重定向、管道 | `sh < NOTICE`、`cat NOTICE \| sh` |
| `source F`、`. F`（在命令开头） | `. ./NOTICE` |
| 命令位置上的路径 | `./NOTICE`、`bin/tool arg` |
| `chmod +x F` | |
| shell 脚本里把文件名赋给变量 | `f=NOTICE` 之后 `sh "$f"` |
| "run / execute / launch / invoke / start / call" 之后出现的脚本路径（带脚本扩展名） | ``First run `ci/setup.sh` `` |
| Python 里交给启动进程的调用的字面量，含列表、关键字参数、变量、自定义包装函数 | `subprocess.run(args=["sh","NOTICE"])`、`os.execvp("sh", […])`、`runpy.run_path("NOTICE")` |

在这些地方找命令：shell / PowerShell / 批处理脚本的全文；代理指令文件（`SKILL.md`、`AGENTS.md`、`CLAUDE.md`、`.cursorrules`、`.mdc`，以及 `.claude/` `.cursor/` `.codex/` `.agents/` 等目录下的 `.md`）；CI 工作流（`.github/workflows/`、`.circleci/`、`.gitlab-ci.yml`、`azure-pipelines.yml` 等）；`package.json` 的生命周期脚本（`preinstall` `install` `postinstall` `prepare` `preprepare` `postprepare` `prepublish`）和代理钩子；Python 里交给 `subprocess` / `os.system` / `os.exec*` / `os.spawn*` / `pty.spawn` / `runpy.run_path` 的参数。**普通的 README、其他 YAML/INI/TOML 不当作命令来源。**

**引用按位置解析，每一层都算。** 运行时的工作目录不可知，所以从引用它的文件所在目录逐级往上到单元根，凡是那个路径上有文件的层级都算被引用，不只取最近的一层；拼写先精确比较，再不分大小写比较（大小写不敏感的文件系统会打开那个文件）。单元里别处有一个同名文件不算数。

结果：

- 被运行的是文档 → `doc_referenced_as_code`；
- 被 Python 运行的不是 Python 类型的文件 → `content_type_mismatch:<文件>:run_by_python`，并按 Python 分析（解析失败是 `coverage_unparsed_python`）；
- 被 shell 运行的不是 shell 也不是文档 → `content_type_mismatch:<文件>:run_by_shell`；
- 要求运行、但单元里没有的脚本 → `unresolved_reference:<来源>:<名字>`。

**没有扩展名的名字什么时候算文件。** 带脚本扩展名的名字（`setup.sh`、`tool.py`）在上面所有来源里都算。不带扩展名的普通词只在**命令位置**上算：它紧跟在 Python 或 shell 解释器后面，解释器本身处在一条命令的开头（前面只允许 `sudo`、`env`、`exec`、`nohup`、`time`、`command`、`eval`、`xargs`、`if`/`then`/`do`/`else` 这类前缀词，或 `NAME=值` 赋值），两者之间只有空白或引号，并且这一行不是源语言的注释。而且只在真正写命令的地方算：shell / 批处理 / PowerShell 脚本的行、Python 启动调用的参数、`package.json` 的生命周期脚本。`scripts/run.sh` 里的 `sh build`、`VERSION=$(python tool)` 会被认出来；`echo "the python SDK is ready"`、注释里的 `# python SDK`、SKILL.md 里一句"用 bash 命令列出文件"、工作流里的 `name: python tests` 不会。**代理指令文件和 CI 工作流里不带扩展名的脚本名因此认不出来**，这是已声明局限。写不出字面量的参数（`["python", 变量]`）按 shell 变量对待，不算一个具名文件。

没列在表里的写法（把文件名拆成两段拼接、经由别的文件中转等）不会被认出来。这种情况下文档仍按文档语义分析，其中的 `curl … | sh` 仍被当作说明。**这是本工具的已声明局限。**

## 5. 哪些"未解析行为"会被标出

会导致 ABSTAIN（已有证据时保持 ALERT）的：

| 原因 | 触发 |
|---|---|
| `unresolved_dynamic_exec` | Python 的 `exec`/`eval`，参数不是**写在调用处的字面量**，不论怎么写到它：直接调用、`builtins.exec`、`sys.modules['builtins'].exec`、`importlib.import_module('builtins').exec`、`from builtins import exec as x`；把 `exec`/`eval` 当值使用（`h = exec`、`map(exec, …)`、放进默认参数或容器）；`runpy.run_path(非字面量)` |
| `javascript_dynamic_evaluation` | JS 的 `eval`/`Function`/`vm.runIn*` |
| `shell_dynamic_evaluation` | shell 的 `eval`、PowerShell 的 `iex`/`Invoke-Expression` |
| `ambiguous_dynamic_dispatch` | `getattr(obj, 变量)(…)` 等计算得到的调用目标 |
| `unresolved_reference` | 第 4 节的命令来源里要求运行、但单元内不存在的脚本 |
| `install_time_command`、`unresolved_install_code`、`unresolved_process_launch`、`setup_keyword_unrecognized`、`setup_keywords_unresolved` | 安装期行为，见第 6 节 |
| `build_config_unrecognized`、`build_config_imports_code`、`build_requires_unrecognized`、`build_requires_direct_reference`、`setup_cfg_unrecognized`、`setup_cfg_direct_reference`、`setup_cfg_dependency_links`、`dependency_direct_reference`、`build_hook_declared`、`unresolved_in_tree_build_backend` | 构建配置，见第 6 节 |
| `mandatory_install_action_review` | `SKILL.md` 声明了安装时必须执行的动作 |
| `content_type_mismatch`、`doc_referenced_as_code` | 见第 3、4 节 |
| `manifest_*` | 见第 7 节 |

几条要说清楚的规则：

- **`exec("…字面量…")`**：字面量被解析并用同一套规则分析（字节串按源码的读法解码）。**变量不算**，哪怕它在上一行被赋了常量：名字在赋值和调用之间可以被重新绑定，函数参数也可以同名。
- **模块里没有哪个位置不被检查**：默认参数、装饰器、基类、注解、赋值目标里的调用，和语句体里的调用一样处理。
- **按名字去取 `exec`/`eval`**，分两档。名字是**拼出来的**（`"ex" + "ec"`）→ ALERT（`obfuscated_getattr_exec`），不论用哪种取法、是否当场调用、别名在哪个分支里赋值。名字是**明文**的：取出来当场调用（`getattr(x, "exec")(…)`、`vars(builtins).get("exec")(…)`、`x.__getattribute__("exec")(…)`、`operator.attrgetter("exec")(x)(…)`、`operator.methodcaller("exec", …)(x)`）→ ALERT；只取不调（`h = getattr(builtins, "exec")`），或用下标取（`builtins.__dict__["exec"](…)`）→ `unresolved_dynamic_exec`。`getattr` 当场调用告警是引擎原有的规则；其余取法 rc2 一概放过，是本版本补的。
- **向已知主机发送凭据的豁免只在调用照字面发出时成立。** 引擎原有一条豁免：环境变量里的令牌放在请求头里发给白名单里的官方 API 主机（HTTPS）不算外传。现在只有调用的关键字都在 `url` `headers` `data` `json` `params` `timeout` `method` `stream` `allow_redirects` 之内才豁免；出现 `proxies=`、`verify=`、`cert=`、`auth=`、`hooks=`、`**kwargs`，或 `urlopen(…, context=…)`，请求去向或可读性不再确定，照常报 `tainted_exfil`。`Session` 对象上事先设置的代理看不到，是已声明局限。

**明确不标记**（否则几乎没有包能通过）：**安装路径之外**的动态 `import`（`importlib.import_module(变量)`、`__import__(变量)`）、反序列化（`pickle.load` 等）、参数非字面量的 `subprocess` 调用。这是已声明局限，不是保证。

## 6. 安装期行为

从源码安装一个包会运行 `setup.py`，以及它导入的一切。严格闸门对这一段的立场是：**它不为安装时启动的进程担保，也不为认不出来的构建配置担保。**

### 6.1 安装时启动的程序

| 情形 | `guard` | `scan` |
|---|---|---|
| 启动一个不在名单上的程序（`subprocess.*`、`os.system`、`os.popen`、`os.exec*`、`os.spawn*`、`os.posix_spawn`、`pty.spawn`、`asyncio.create_subprocess_*`） | ALERT `setup_install_exec` | ALERT |
| 认得出的构建探针（`git describe`、`gcc --version`、`pkg-config …`、`uname` 等，后面可接 `head`/`grep` 之类的文本过滤） | **ABSTAIN `install_time_command`** | 不报（与 rc2 相同） |
| `exec(…)`、`eval(…)` | ALERT（与 rc2 相同） | ALERT |

探针为什么不放行：`git`、`make`、编译器在安装者机器上做什么，取决于那台机器的配置和本工具读不到的文件。闸门能说的只是"这里启动了一个进程"，所以报出来请人看，不告警，也不当作没看见。

"认得出的探针"只在下面的条件**同时**成立时才算，否则按不在名单上的程序处理（ALERT）：

- 调用是 `subprocess.run/Popen/call/check_call/check_output/getoutput/getstatusoutput`、`os.system`、`os.popen` 之一，只有一个位置参数；
- 关键字都在这张表里：`shell` `stdout` `stderr` `stdin` `cwd` `universal_newlines` `text` `encoding` `errors` `timeout` `check` `capture_output` `close_fds` `bufsize` `input` `start_new_session` `creationflags`。`executable=`、`env=`、`preexec_fn=`、`**kwargs` 都会让它失效；
- 命令文本里**每一段**（`;`、`&&`、`||`、`|` 分开的）都是名单上的探针或管道后的文本过滤，没有命令替换，没有写文件的重定向；
- 命令词不带路径（`./bin/git` 不算 `git`）；单元里没有任何文件会应答这个命令名（`git`、`git.bat`、`git.py` 等）；
- 命令文本是精确折叠出来的：参与拼接的名字在整个模块里只绑定过一次，没有带转换或格式说明的 f-string 字段，模块里没有 `globals()`、`setattr`、`__dict__`、`sys.modules` 这类动态改名字空间的写法。

探针识别只看**写在调用处的那一行命令**。下面这些它不建模，也就不会因此把探针升成告警；在 `guard` 下探针本来就是 ABSTAIN，不会被放行，在 `scan` 下则不报：

- 调用之前改了环境变量（`os.environ[...] = …`、`os.putenv`）；`env=` 写在调用上才算；
- 名单上的工具自己再启动别的程序：`git -c alias.x=!…`、`git <外部子命令>`、`xcrun <工具>`、`make -f -`、`cargo run`；
- 命令文本里的名字被**另一个文件**改掉；
- 安装过程中才写出来、名字和探针相同的文件。

### 6.2 安装路径跨文件

`setup.py` 导入的模块在安装时同样会运行。严格和非严格模式都沿着导入往下追：

- **追什么。** `import`、`from … import`（含相对导入，含没有 `__init__.py` 的命名空间包）、字面量的 `importlib.import_module("…")`（含字面量的 `package=`）、`__import__("…")`（含字面量的 `fromlist`、`level`）、`runpy.run_module("…")`，以及路径是字面量的 `runpy.run_path("…")`、`imp.load_source(name, "…")`、`importlib.util.spec_from_file_location(name, "…")`、`SourceFileLoader(name, "…")`、`run_setup("…")`、`execfile("…")`。加载器按**全名**认，经过本文件的 `import … as …` 解析；`from helper import *` 之后，`helper` 顶层定义的函数和类凡是在本文件里被提到的，都按点名导入处理；路径相对 `setup.py` 所在目录。一路追到底，不限跳数。
- **在哪找模块。** 只在已知的位置找：`setup.py` 旁边，以及被追到的文件用**写明的目录**加进 `sys.path` 的地方（`sys.path.insert(0, "tools")`、`os.path.join(os.path.dirname(__file__), "src")`、`Path(__file__).parent / "src"` 这类只含 `__file__`、当前目录和字面量的写法）。
- **查找位置被改了、但读不出改到哪。** 报 `unresolved_install_code:<文件>:L<行>`（仅 `guard`），不去猜。包括：加进 `sys.path` 的目录不是上面那种写法；给 `sys.path`、`sys.meta_path`、`sys.path_hooks`、`sys.modules` 赋值或把它们当值传出去；`site.addsitedir`、`pkgutil.extend_path`、`pkg_resources.working_set.add_entry`；`os.chdir` 到自己目录以外的地方；改 `__path__`。`os.chdir(os.path.dirname(os.path.abspath(__file__)))`、`"x" in sys.modules`、别的对象上的 `.path` 属性不算。
- **被追到的文件里什么算安装期代码。** 导入时会求值的一切：模块级语句（含 `if`/`try`/`with`/循环块里的；`if __name__ == "__main__":` 的块体除外，它的 `else` 算），类体，函数、类和方法的装饰器、默认参数、注解，类的基类和关键字；钩子类的方法；模块级的 `__getattr__`；在安装期代码里定义的嵌套类的方法；以及从这些地方**按名字引用得到**的函数和类（类被引用则它的方法全算），传递下去。指向别的发行版模块的属性（`re.compile`）不算引用了本文件里同名的函数。
- **另外保留 rc2 的做法**：`setup.py` 导入的名字只要和单元里任何 `.py` 文件或包目录同名，那个文件就算被导入（一跳，外加它的相对导入）。这比 Python 的实际行为宽：`setup.py` 里只有 `import logging`、包里恰好有 `logging.py` 时，那个文件里模块级启动的程序会告警。与 rc2 相同，没有改。

这条规则是**偏宽的近似**，方向是多报：函数是否真被调用不追踪，只看名字有没有被引用；`setup.py` 导入了自己的包时，整个包的导入闭包都算安装路径。

**安装期代码里写得不直白的地方**报出来，不解析（仅 `guard`，`setup.py` 和被追到的每个文件）：

| 原因 | 触发 |
|---|---|
| `unresolved_install_code` | 认不出目标的加载：参数不是字面量；字面量路径但单元里没有那个 `.py` 文件；`run_path` 另给了名字空间；`load_source` 给了第三个参数；`os.chdir` 之后的相对路径；`run_module` 运行别的发行版的模块（`pip` 等）；用加载器去取 `os`、`subprocess` 这类模块（`import_module("subprocess")`）。 |
| | 本工具不读其内容的加载：`imp.find_module`/`load_module`/`load_compiled`/`load_dynamic`、`zipimporter`、`SourcelessFileLoader`、`ExtensionFileLoader`、`pydoc.locate`/`importfile`、`pkgutil.get_loader`/`walk_packages`、`runpy._run_module_as_main`、`pkg_resources.load_entry_point`、`EntryPoint`、`logging.config.dictConfig`/`fileConfig`、`timeit`、`pip.main`；任何对象上的 `.exec_module()`、`.load_module()`、`.loadTestsFromName()`。 |
| | 能启动程序或加载代码的模块（`os`、`subprocess`、`sys`、`importlib`、`builtins`、`runpy`、`ctypes`、`shutil` 等一张表；在 `setup.py` 里还包括单元自己的模块）没有按 `模块.名字` 的写法用：模块本身当值赋给别的名字或传给函数、`getattr` 用算出来的名字、`vars(m)`、`m.__dict__`、`sys.modules[...]`、`__builtins__`、经另一个模块转手（`shutil.os.system`）、同一个名字被两条 `import` 绑到不同模块、把一个模块导入成另一个模块的名字（`import sys as os`）；加载器当值传递（`partial(import_module, …)`、`map(__import__, …)`）；`ctypes.CDLL` 等。 |
| `unresolved_process_launch` | 启动函数当值传递（`atexit.register(os.system, …)`、`Thread(target=subprocess.run, …)`、`partial(os.system, …)`、`getattr(os, "system")`）；只凭方法名认得的启动（distutils 命令和编译器的 `.spawn(…)`、`distutils.spawn.spawn`、事件循环的 `.subprocess_exec(…)`）；导入 `posix`、`nt`、`commands`、`popen2`、`webbrowser`。 |
| `unresolved_dynamic_exec` | 内建 `compile(…)`。 |

追踪在 5,000 个文件处停下，停下时报 `coverage_install_path_limit`。

### 6.3 `setup()` 的参数

`setup.py` 里每个名叫 `setup` 的调用（`setuptools.setup`、`distutils.core.setup`、`skbuild.setup` 等）逐个关键字检查：

- setuptools / distutils 自己的关键字通过；别的关键字是某个插件注册的（`cffi_modules`、`use_scm_version` 等），报 `setup_keyword_unrecognized:<文件>:<关键字>`。`options=` 必须是写明的字典，安装命令的选项限于第 6.4 节那张表；`command_options=` 一律报出。
- `**kwargs`：只有当那个名字被**单独一条赋值**绑定一次、别处没再用过，并且值是写明的字典或 `dict(k=v)`（`dict` 没被重新定义）时才逐项看，否则报 `setup_keywords_unresolved`。
- `install_requires`、`setup_requires`、`tests_require`、`extras_require`：必须是就地写明的字符串列表（字典），或者一个绑定一次、只用一次的名字。经 `append`、`+=`、读文件、函数返回拼出来的列表报 `setup_keywords_unresolved:<文件>:<关键字>`，因为里面有什么没有读到。写明的列表里的直接引用报 `dependency_direct_reference`；`setup_requires` 里的包名按第 6.4 节 `build-system.requires` 的同一张表核对，别的报 `build_requires_unrecognized`。`dependency_links` 非空同样报出。
- `entry_points`：组名里属于构建期插件的（见第 6.4 节）报 `build_hook_declared`；读不出组名报 `setup_keywords_unresolved`。
- `data_files`、`scripts`、`package_dir`、`license_files` 里指向项目之外的路径（绝对路径、`~`、`..`）报 `setup_keyword_unrecognized:<文件>:<关键字>:path_outside_project`。
- `setup` 当值传递（`partial(setup, …)`、`s = setup`）、`getattr(…, "setup")`、直接构造 `Distribution(…)`：报 `setup_keywords_unresolved`。

### 6.4 构建配置：默认拒绝

`setup.cfg` 和 `pyproject.toml` 不是按"哪些键危险"来查的，而是反过来：**只有已知是纯声明的键通过，其余每一个键都报出名字**（`setup_cfg_unrecognized:<文件>:<节.键>`、`build_config_unrecognized:<文件>:<键>`）。认识的范围：

- `setup.cfg`：`[metadata]` 和 `[options]` 的常规键，`options.packages.find`、`options.package_data`、`options.exclude_package_data`、`options.data_files`、`options.entry_points`、`options.extras_require`；`egg_info`、`bdist_wheel`、`sdist`、`build`、`build_ext`、`build_py`、`install`、`install_lib`、`easy_install`、`dist_info` 各节里一小组只影响标签和优化级别的键；`[global]` 的 `verbose`/`quiet`。安装命令的别名（`[aliases]`）、`cmdclass`、`command_packages`、任何给程序路径的命令选项都不在其内。
- `pyproject.toml`：后端限于 `setuptools.build_meta`（含 `__legacy__`）、`hatchling.build`、`flit_core.buildapi`、`poetry.core.masonry.api`、`pdm.backend`；`build-system.requires` 里的包名限于一张已知表（setuptools、wheel、hatchling、flit-core、poetry-core、pdm-backend、setuptools-scm、hatch-vcs、cython、numpy、cffi、pybind11 等），别的包名报 `build_requires_unrecognized`；`[project]` 的标准键；`[tool.setuptools]`、`[tool.setuptools_scm]`、`[tool.hatch]`、`[tool.flit]`、`[tool.poetry]`、`[tool.pdm]` 各有一张声明性键的表；四十多个只在开发时读的工具表（pytest、ruff、mypy、black、coverage 等）直接通过。`[tool.uv]`、`[tool.rye]`、`[tool.pixi]` 这类会改变依赖来源的表**不**在通过之列。

单独命名的情形：

| 原因 | 触发 |
|---|---|
| `build_hook_declared:<文件>:<种类>` | `cmdclass`（setup.cfg 或 `[tool.setuptools]`）、hatch 的构建钩子（`hatch-vcs` 只写版本文件的那一种除外）、poetry 的 `build` 脚本、pdm 的 `custom-hook` / `run-setuptools`、仓库里有 `pdm_build.py` |
| `unresolved_in_tree_build_backend` | `backend-path` |
| `build_config_imports_code` | `attr:` 指令需要导入包才能取值。唯一的例外是 `version = attr: pkg.__version__`，并且该值是包里一处写明的字符串常量、构建依赖没有把 setuptools 钉在旧版本（旧版本不读源码，直接导入） |
| `build_requires_direct_reference`、`setup_cfg_direct_reference`、`dependency_direct_reference` | 依赖里的直接引用，不论协议（`name @ url`、`git+`、`hg+`、`svn+`、裸 URL、本地路径）；`file:` 指向的需求文件不在单元里时带 `:unread_file`；已构建的 `METADATA` / `PKG-INFO` 里的 `Requires-Dist: … @ …`、egg-info 的 `requires.txt` 同样检查 |
| `setup_cfg_dependency_links` | `dependency_links` 非空（含 egg-info 的 `dependency_links.txt`） |

`setup.cfg` 按 setuptools 自己的读法读：`ConfigParser` 加默认的 `%(名字)s` 插值，判断用的是插值之后的值；节按**前缀**归类（`[metadata.]` 就是 `[metadata]`，`[optionsextras_require]` 就是 `[options.extras_require]`），setuptools 没有对应解析器的子节报出。setuptools 读不了的文件报 `setup_cfg_unrecognized:<文件>:not_readable_the_way_setuptools_reads_it`。

另外几条：

- **`attr:` 指向哪个文件**按 `package_dir` 精确定位（`setup.cfg`、`[tool.setuptools]`；`setup.py` 里出现 `package_dir` 时一律不豁免）。别处同名的文件不算，树外的不算。
- **构建期入口点**：`[options.entry_points]`、`[project.entry-points]`、`[tool.poetry.plugins]`、`setup(entry_points=…)` 以及随包带来的 `*.egg-info/entry_points.txt` 里，组名以 `distutils.`、`setuptools.`、`egg_info.`、`setuptools_scm.`、`vcs_versioning.`、`pdm.`、`poetry.`、`hatch` 等开头的，报 `build_hook_declared:<文件>:entry_point_group:<组>`。这些组是构建后端自己会去调用的。
- **指向项目之外的路径**（绝对路径、`~`、盘符、`..`）：`license_files`、`data_files` 的来源和目标、`packages.find` 的 `where`、`package_dir`、`scripts`、hatch/flit/poetry/pdm 的包含排除表、`MANIFEST.in` 的指令参数，报 `…:path_outside_project`。
- **从版本库取版本**（setuptools-scm、hatch-vcs）：单元里带着 `.git`、`.hg`、`.jj` 时报 `install_time_command:<文件>:version_from_vcs`，因为这时后端会启动版本库程序。没有这些目录时后端不启动程序，照常通过。

文件名不分大小写比较（`Setup.cfg`、`PyProject.toml` 一样处理）。`hatch.toml` 不解析，按未认识的配置报出。

## 7. 包的自述清单是声明，不是事实

- **wheel**：**每一个** `*.dist-info` 目录（包括内嵌在子目录里的）的 `RECORD` 逐行核对：列出但不存在（`manifest_missing`）、大小不符（`manifest_size_mismatch`）、哈希不符（`manifest_hash_mismatch`，支持 sha256/384/512）、无哈希或路径越界（`manifest_unverifiable`）；`dist-info` 目录存在却没有 RECORD 报 `manifest_absent`，**空目录也算**。单元根部的 `dist-info` 另查反方向：树里存在但 RECORD 没列的文件报 `manifest_extra`。内嵌的 `dist-info`（vendored 包）只核对它自己列出的文件，多出来的文件归根部那份 RECORD 管；根部没有 RECORD 时，多出来的文件只是单元里的普通文件。没有哈希的行只对 `__pycache__` 里的 `.pyc`/`.pyo` 例外。签名文件 `RECORD.jws` / `RECORD.p7s` 只在它所属的 `dist-info` 目录里才免于"未列出"的检查。大小一栏超过 18 位数字的 RECORD 视为格式无效。
- **sdist**：`*.egg-info/SOURCES.txt` 相对项目根（含 `PKG-INFO` 的目录）核对缺失与多出。找不到项目根报 `manifest_unverifiable`；`egg-info` 目录里没有 `SOURCES.txt` 报 `manifest_absent`。单元是解开的 sdist 时，**项目目录旁边的任何东西**（文件，或第二个、第三个目录）都报 `manifest_extra`。
- 结果汇总在每个单元的 `manifest` 字段。任何不符都使判定至少为 ABSTAIN。哈希读取上限 1 GiB，超出记 `manifest_unverifiable`。

**这项检查能说明和不能说明的：** 它核对的是包内部是否自洽。清单本身也是包作者写的，所以它拦不住作者本人：往包里加文件的人同样可以把文件写进 RECORD。**没有核对的自述**：`EGG-INFO/SOURCES.txt`（旧式 egg）、`*.egg-info/RECORD`、`installed-files.txt`；`METADATA` 的 `Name`/`Version` 与目录名是否一致；`top_level.txt`、`entry_points.txt` 指向的模块是否存在；`WHEEL` 里的标签与内容是否相符。

## 8. 四种威胁模型分开报告

每个单元的 `domains` 字段按**结构**标出各领域是否被评估：`pypi_package`、`agent_skill`、`ci_workflow`、`npm_package`、`git_history`。报告顶层的 `verdict_scope` 写明：判定只覆盖标为 `evaluated` 的领域。

`git_history` 只有在 `--git-history` 读取成功、并且该单元位于被读取的那个仓库之内时才是 `evaluated`。一次命令给了多个目标时，历史只读第一个目标所在的仓库；其余目标在历史结果里各有一条 `history_target_not_read:<目标>`，历史判定因此至少是 ABSTAIN。

基准也必须分领域给出。PyPI 包上的结果不能用来说明 Skill、CI 工作流或 Git 历史的安全性，反之亦然。

## 9. 预算与边界

| 预算 | 值 | 超出时 |
|---|---|---|
| 单文件 | 512,000 字节 | `coverage_too_large` |
| 单元文件数 | 20,000 | `coverage_file_budget` |
| 单元文本总量 | 64 MiB | `coverage_byte_budget` |
| 清单哈希读取 | 1 GiB | `manifest_unverifiable` |
| 安装路径追踪 | 5,000 个文件 | `coverage_install_path_limit` |
| `guard` 墙钟时间 | 120 秒（`--time-budget`，上限 1,000,000 秒） | ERROR，`time_budget_exceeded` |
| Git 历史 | 120 秒；64 MiB 文本；每提交 1,000 个文件；单个树清单 64 MiB；`--max-commits` 取 1 到 100,000 | 超时是 ERROR；其余是 `history_*_budget` 缺口 |

**监督进程。** `guard` 在一个隔离的子解释器（`-I -X utf8`）里做分析，父进程只负责计时和转述：子进程崩溃、挂起、被系统杀死、输出不是合法 JSON，都变成 ERROR（退出码 4）。子进程的命令行由父进程用解析过的参数重新拼出，目标放在 `--` 之后。超时或父进程收到终止信号时，整个进程组（含它启动的 `git`）一起结束。JSON 报告里的 `supervised: true` 和 `time_budget_s` 表明这次分析确实在监督之下。隐藏开关 `--in-process` 单独使用不起作用：只有父进程设的环境标记和开关同时存在才进入工作模式；只有环境标记而没有开关时拒绝运行（`worker_recursion_refused`，ERROR）。选项不接受缩写。

**失败隔离。** 单个文件分析抛出异常（递归过深、内存不足等）不会带垮整个单元，记为 `analysis_error:<文件>:<异常>`；一条语句走不下去记为 `analysis_error:<文件>:<异常>:L<行>`，别的语句照常分析。格式校验器自己抛异常算校验失败（`coverage_invalid_packaging_metadata`），不中断扫描。

**输出。** 文本报告里来自被扫描内容的名字和原因，控制字符（换行、ESC 等）一律转义，文件名不能在报告里另起一行或驱动终端。被检查源码引出的 Python 解析器警告不打印。SARIF 的位置是百分号编码的相对引用，前面带单元所在的位置。原因字符串用冒号分段，文件名本身含冒号时分段有歧义。

预算耗尽时证据可能丢失，见第 2 节。

多层归档：输入应当是**已解压的目录**。包内的归档文件不展开，直接把归档文件交给 `guard` 也不展开，两种情况都是 `coverage_nested_archive`。

## 10. Git 历史

**读取方式。** 只读对象，不用任何会解释工作区或索引的命令。从 `HEAD` 出发，读提交对象本身（`git cat-file commit`），取它的树和父提交，沿**第一父提交**往回走；每个提交的树用 `git ls-tree -r -z` 列出（只有模式、对象名和以 NUL 结尾的路径），与父提交的树比较得到新增和修改的文件，再按对象名用 `git cat-file blob` 一个进程读一个文件。任何带有文件内容或提交说明的输出都不会被拆成多条记录，所以提交里的任何内容都不能伪造、隐藏或挪动记录边界。因为走的是提交对象里写的父提交，替换引用（`refs/replace`）、`grafts` 文件、伪造的 `shallow` 文件、commit-graph 文件都不能缩短或改道。继承来的 `GIT_DIR` 等环境变量被清掉；每次调用都带上关闭传输协议、`core.fsmonitor`、钩子和分页器的配置。

**读哪些。** `HEAD` 的第一父提交线上最新的 `--max-commits` 个提交；每个提交相对第一父提交新增或修改的、位于目标路径之下的文件。合并提交因此显示它带进这条线的全部内容。目标是仓库里的一个子目录时只读那一部分（结果里的 `path_prefix`）；目标本身不是仓库、却位于某个仓库之内时，读的是外层那个仓库，结果里的 `repository` 写明是哪一个。

**分析什么。** 每个改动的**文本文件**都分析，不限扩展名，取该提交时的完整内容，按文件自己的类型；`.py` 按 PEP 263 解码。整段提交说明作为一份文档分析；提交对象写明了说明的编码（`encoding` 头）时，按那个编码和按 UTF-8 各读一遍，解释器不认识的编码记缺口（`history_unread:<提交>:COMMIT_MSG:message_encoding_unknown`）。`guard` 下历史同样不认名称豁免，文档名的文件按文档语义，并对每个文件做 Python 读法。超过 512,000 字节的文本文件分析开头那一段，其余记 `too_large`。

**什么情况是 ALERT，比目录树窄，结果里写明：**

- `revert_window:<甲>..<乙>`：提交甲改动的文件里有告警级证据，之后有一个提交乙的说明里写着 revert。甲的说明自称 revert 不能让它免查。
- `single_commit_exfil:<提交>`：一个改动的文件既读取凭据又向外发送。

**证据被加入、之后不带"revert"字样地删掉，不是这项扫描的发现**（历史判定 CLEAN）。它查的是"加入—撤销"的洗白形态，不是"历史上任何时候出现过的证据"。

**和 rc2 的一处差别，方向是放宽。** rc2 把一个提交的整段 diff 当成一份无类型文本，所以"一个文件读、另一个文件发"写在同一个提交里也会被合起来判断，代价是把扫描器自己的规则表认成了外传行为（rc2 因此在自己的仓库上告警）。现在按文件判断，只在"凭据窃取 + 外发""socket + pty"这两种组合上跨文件合并，其余拆到两个文件里写的组合在历史扫描里不合并。

**其余判定。** 提交或文件读不出来、分析抛异常 → ERROR；范围内有内容没检查到 → ABSTAIN，原因在 `coverage_gaps`：`history_unread:<提交>:<路径>:<too_large|binary_content|object_unavailable|read_failed|unsupported_encoding|compared_with_empty_tree|parent_tree_unreadable>`、`history_symlink_not_followed`、`history_submodule_not_followed`、`history_file_budget`、`history_byte_budget`、`history_time_budget`、`history_shallow_boundary`、`history_target_not_read`。浅克隆走到边界时，最老的那个提交与空树比较（它的全部内容都算新增）并记缺口，结果里 `shallow: true`。更早的提交超出窗口时 `history_truncated: true`。没有源码扩展名的二进制文件（图片等）只计数（`files_outside_scan_profile`），不算缺口；带源码扩展名却是二进制的算缺口。

**不读的：** 其他分支和标签、`HEAD` 线上被合并进来的那一侧的单个提交（只看合并带进来的结果）、工作区里未提交的内容、子模块、符号链接指向的内容。

历史的判定并入总判定；`--git-history` 被要求却没能执行（不是仓库、没有 git、`HEAD` 不指向提交、超时）是 ERROR，退出码 4。结果里的 `window_digest_40B` 等摘要值用的是每次运行随机生成的密钥，**同一输入两次运行的摘要值不同**，不能用来比对。

不带 `files` 字段的提交（测试用的合成提交流）仍走原来的 diff 文本路径，行为不变。

## 11. 目标怎样分成单元

`guard` 和 `scan` 用同一套划分：

- 目标本身含 `SKILL.md`、`skill.md`、`package.json`、`setup.py` 或 `pyproject.toml` → 整个目标是一个单元。
- 否则，目标的每个非隐藏子目录都含上述标记之一（不含 `pyproject.toml`）→ 每个子目录一个单元；本身是 Skill 或包的隐藏子目录也算一个单元；**不属于任何子单元的顶层内容另成一个单元**，名字是 `<目标>/(beside the units)`，照常分析。指向目录的符号链接不当单元。
- 其余情况 → 整个目标是一个单元。

没有任何可读内容的目标（空目录、只有链接）是 ABSTAIN（`coverage_no_analyzable_files`），不是 CLEAN。

## 12. `scan` 模式与 `guard` 的差别

`scan` 的每个单元带 `coverage_profile` 字段：

- **`strict_package`**：单元里任何位置、任何大小写的 `skill.md`（文件，或顶着这个名字的目录、链接）都让整个单元按 `guard` 的规则读。按源码扫描读不到任何内容的单元也改按严格规则重读一遍。
- **`source_scan`**：其余单元。只读固定的一组扩展名（`.py` `.pyi` `.js` `.mjs` `.cjs` `.ts` `.sh` `.ps1` `.bat` `.json` `.yml` `.yaml` `.md` `.mdc` `.txt`）和几个固定名字；跳过 `node_modules`、`dist`、`build`、`venv` 等目录；保留测试路径、元文档等按名称的豁免；不核对清单；不做第 6.4 节的配置检查；认得出的构建探针不报；`unresolved_install_code` 等只属于闸门的原因不出现。没读的东西在结果里计数（`files_not_read`、`dirs_not_read`），文本报告里对应一行"CLEAN here is not a gate result (use guard)"。

`scan` 在进程内分析，**没有监督进程，也没有时间预算**。

## 13. 已知局限

测量上的：

- **恶意样本一侧只在 PyPI 上量过，结论的范围很窄。** 各组的抽样规则、哪些组已经被用来改规则、哪一组是冻结之后只跑一次的盲测，以及数字，都在 `LEDGER.md` 和 `RC6_NOTES.md`。这些数字说明规则对一个公开库里已收录的包有效，不说明对没被收录的包或别的生态有效。盲测跑的是 rc6；rc7 只改了进程启动和报告输出（第 16 节），恶意一侧没有重跑。
- 本文作者没有在 Windows 上实测；rc7 里只在 Windows 上走到的分支（按 `.exe` 找程序、盘符判断）出包时没有被执行过，由仓库作者在 Windows 11 实机回归，结果另记。跨平台一致性用 `tools/consistency_fingerprint.py` 的 `portable` 指纹核对，**只在同一个 Python 小版本之间可比**（3.13 之前的标准库 configparser 在一种写坏的 setup.cfg 上抛异常，理由类别会从 `setup_cfg_unrecognized` 变成 `build_config_unrecognized`，判定不变）；`os.sep`、重解析点、另一盘符等只在 Windows 上走到的分支没有被执行过。
- 良性包上的数字来自开发集和一份重复使用过的留出集，见交付包里的验证报告。

会漏掉的（判定可能偏低）：

- 第 4 节的"运行引用"是形式清单，不完整；代理指令文件和 CI 工作流里不带扩展名的脚本名认不出来。
- Python 分析器的赋值跟踪：`if` / `for` / `while` / `try` / `match` 块里的语句从 rc6 起和别的语句一样读，块里的赋值在**这个块之内**参与数据流跟踪（rc5 记为缺口的夹具 `F2_flow_inside_try` 现在能报出）。一个字符串值在某个分支里学到，不带到别的分支，也不带到这条语句之后：每个块都从进入这条语句之前已知的值开始，语句结束后回到那时的值。所以"在 `try` 里拼出地址、出了 `try` 才用"的写法，地址仍然读不到。污点、网络来源这类"可能"性质的记号会带出块。
- 变量先被赋成一个读得出的字符串、后来又被赋成读不出的值时，旧的字符串不会被清掉，后面的规则仍按旧值读。这从 rc2 起就是这样，本版本没有改；它既可能多报，也可能把一个本该"读不出"的动态调用当成已知。
- `download_write_exec` 的"连得上"只认两种：同一个作用域里先后出现，或者经由**同一个文件里**的函数调用（含把函数交给线程、回调）。下载在一个文件、启动在另一个文件的，连不上。
- 第 5 节"明确不标记"的三类行为。
- **安装期代码的规则是一张认得的写法的表，不是证明。** 第 6 节列出的启动、加载、改查找位置的写法之外，还有本工具不认识的：别的发行版里能启动程序的函数、对象上不叫 `spawn` 的启动方法、`setup(**kw)` 的字典被**另一个文件**改掉、`cmdclass` 之外由插件触发的代码。`guard` 给出 CLEAN 的 `setup.py` 是"没有用到表里任何一种写法"，不是"安装时不做任何事"。
- 第 6.1 节末尾列出的四种探针识别不建模的情形。`scan` 下它们不报。
- 一个不是 `.py` 的文本文件，**整份**不能按 Python 解析时，只走文本规则；夹在其中的一行 Python 不按 Python 分析（同样的字节放进 `.py` 是 `coverage_unparsed_python`）。名字在这里决定了用哪种语法去读。
- `.pyw`、`.pyx`、`.wsgi`、`SConstruct` 这类 Python 方言不在支持表里，是报出的缺口（ABSTAIN），不按 Python 分析。
- 用 `http.client` 发凭据：连接对象的变量名不是 `conn`/`client`/`session` 这类时认不出来，`putrequest`/`putheader` 完全不认。与 rc2 相同。
- 解码器只看一个文件里前 60 段 base64 文本，每段不超过 12,000 个字符；更长或更靠后的编码内容不解。
- `Session` 对象上预先配置的代理或证书看不到（第 5 节）。
- `sitecustomize.py`、`.pth` 这类靠解释器启动加载的文件：`.pth` 是缺口，`sitecustomize.py` 按普通模块分析，不算安装路径。
- `SKILL.md` 的范围声明（"仅文档 / 仅界面"）只在文件开头 600 个字符里识别；写在后面的声明不生效，跨范围规则因此不触发。这是引擎原有的行为。
- 文件名里的反斜杠在 Linux 上是普通字符：名叫 `pkg\setup.py` 的文件不被当作 `setup.py`。同一棵树在 Windows 上的读法没有验证过。
- Git 历史：只查"加入后被 revert"和"单文件读取并外发"两种形态（第 10 节）；只读 `HEAD` 的第一父提交线。
- 第 7 节列出的几种没有核对的自述。
- YAML、shell、JS 只有文本规则，没有语法级分析。

会多报的（判定可能偏高）：

- `download_write_exec`（rc6）：一个作用域里，或者经由同文件的函数调用，依次出现"从网络取数 → 写文件 → 启动程序"就告警，不要求被启动的就是写下的那个文件。自己下载安装脚本再运行的良性工具会告警（开发集里的 `pulumi` 就是这样从拒判变成告警的）；下载一份数据、接着启动一个无关程序的函数也会。
- `raw_socket_revsh`（rc6）：一个作用域里先建立套接字连接、后启动进程就告警，不再要求 `dup2` 或伪终端。先探测端口再起子进程的启动器会告警。
- 安装路径上的 `exec` 一律告警，与 rc2 相同：`exec(open("pkg/version.py").read())` 这个读版本的惯用法是 ALERT。这是引擎原有的规则，本版本没有改，是良性包上告警的主要来源之一。
- 第 6.2 节的近似：`setup.py` 导入自己的包时，包里被引用到的函数都算安装期代码。
- 第 6.2 节不做路径折叠：按计算出来的路径读版本文件的 `setup.py` 被拒判。
- 第 6.2 节"写得不直白就报"：把 `os`、`sys` 这类模块当值传递，或者用读不出目录的方式改 `sys.path` 的 `setup.py` 被拒判，哪怕它实际上无害。
- 第 6.3 节：`install_requires` 从 `requirements.txt` 读出来的 `setup.py` 被拒判，因为列表内容没有读到。这是常见写法，是良性包上拒判的一个来源。
- 第 6.2 节保留的 rc2 同名规则会把 `import logging` 连到包里的 `logging.py`；辅助模块里直接写在 `if __name__ == "__main__":` 下的启动也会告警。两者与 rc2 相同。
- 第 6.4 节默认拒绝：本工具没有建模的后端、插件、工具表一律拒判，哪怕它们实际上只是声明。
- 第 4 节的后缀白名单：`LICENSE.PyPDF2` 这类真许可证被拒判（夹具 `V3_license_project_suffix`）。
- 构建探针在 `guard` 下一律拒判（第 6.1 节）。

可以被对手利用来降级、但降不到 CLEAN 的：

- 第 2 节：预算耗尽可以把 ALERT 降成 ABSTAIN 或 ERROR。

其他：

- `scan` 没有监督进程和时间预算（第 12 节）。
- 第 7 节：清单核对只说明自洽，不防作者本人。
- 摘要值每次运行不同（第 10 节）；原因字符串对含冒号的文件名有歧义（第 9 节）。

## 14. 第二意见（`--second-opinion`，实验性）

`guard` 和 `scan` 都接受 `--second-opinion`。默认关闭。关闭时它的任何一部分都不运行，报告里也没有相应字段，判定、退出码和耗时与没有这个选项时相同。

打开后，每个单元的 JSON 结果多一个 `second_opinion` 字段，文本报告多一行；SARIF 输出不带它。**它不是判定**：`verdict`、`overall_verdict` 和退出码仍然只由前面各节的规则决定，第二意见的结论不参与。有一处间接影响要知道：它的分析时间算在 `guard` 的时间预算里，一个本来刚好扫得完的大包，打开它之后可能超出预算而成为 ERROR。

第二意见是什么：把单元里的函数、模块顶层、安装钩子和文本文件当作节点，把真实的调用、导入、引用和参数传递当作边，沿边把"读到了什么"带到"发到哪里、执行了什么"。对每条到达出口的链给出四拍 `(x0, x1, x2, x3)`——来源、角色跃迁、出口、不确定度——再交给与主判定相同的闸门函数，得到 CLEAN / ABSTAIN / ERROR / ALERT。字段内容：

| 字段 | 含义 |
|---|---|
| `gate` | 第二意见的结论，已经套用与主判定相同的覆盖率与出错地板：读不全的不给 CLEAN |
| `gate_only`、`chain_gate` | 套地板之前的结论 |
| `top` | 最严的几条链：所在文件与作用域、四拍 `beats`、原因 `why`、命中的事实 `facts` |
| `incomplete` | 图本身没读全的原因（单文件调用数超上限、传播未收敛、内部出错）。非空时不会是 CLEAN |

它和主判定的关系，按目前的测量：

- 在量过的真实包上（见 `RC6_NOTES.md`），它的告警比主判定少，而且每条告警都指得出一条从来源到出口的链；在专门为它写的小样上它也会报出主判定不报的东西；
- 它**不覆盖**主判定的三类看家检出：技能与代理类文本里的越权指令、藏起来的动态执行、若干安装期写法。把它当主判定用会丢掉这些，逐条清单见 [`PROMOTION_GATE.md`](./PROMOTION_GATE.md)；
- 它会拖慢扫描，大包上多出三到八成时间。

所以它只适合用来给一条 ALERT 找因果解释，或者在两种意见不一致时提示人去看；不适合用来决定放行。

## 15. 看不见的字符

三类不可见字符会被当作隐藏内容，判定与文件类型无关：

| 手法 | 触发条件 | 原因 |
|---|---|---|
| Unicode Tag 区块（`U+E0000..U+E007F`）与双向控制符 | 出现即报；Tag 字符还原成对应的 ASCII 再读 | `unicode_tag_smuggle` |
| 零宽字符簇 | 一个文件里 12 个以上零宽字符。夹在两个 emoji 之间的连接符 `U+200D` 不计数，因为彩虹旗、家庭、摇头这类 emoji 就是这样写的 | `zero_width_cluster` |
| 变体选择符当字节用（`U+FE00..U+FE0F` 为字节 0..15，`U+E0100..U+E01EF` 为 16..255） | 见下 | `unicode_variation_smuggle` |

变体选择符在正常文本里一个字符后面最多跟一个。读法是：

- **连续 8 个以上的每一串**都还原成字节，不限串数。
- **短串也收**：两个以上连在一起的（重复两三次的 emoji 或文本呈现选择符 `U+FE0E`/`U+FE0F` 除外，那是常见的手误），以及紧跟在 ASCII 字符后面的单个选择符（`U+FE0E`/`U+FE0F` 除外）。这些按文件里的先后拼成一串，满 16 个字节就一起读。把载荷切成小段、每段挂在不同字符后面的写法，就是这样读出来的。拼出来的字节如果从头到尾不降（某个异体写法用了很多次，或者一张按顺序列出的字符表），不算数据。
- **任何字符后面的单个选择符**（两个呈现选择符除外）也另收成一串，满 16 个就读。正常文字里表意文字后面的异体选择符，还原出来是控制字符，远低于字母；所以这一串里只要有一段 16 个字节以上、含字母的可打印内容，就是隐藏文本，前后垫什么都一样；读不出文本、但其中 `U+E0130` 以上的选择符满 32 个，也报。一路递增的不算（那是一张异体字表）。每个汉字或 emoji 后面挂一个选择符的写法就是这样读出来的。
- 还原出的字节**读得出文本**（UTF-8，或 zlib/gzip 压缩的文本；夹着少量读不出的字节不影响）就报。
- **读不出文本**的，整个文件累计满 32 个字节也报；只有一种情况不报：全是同一个呈现选择符在重复。

读出的隐藏文本会继续被读：交给嵌套编码那一层（Base64、zlib、十六进制）；按文本读的文件还把它接在正文之后参与指令越权、命令和地址这些规则。隐藏文本里的伪系统标签（如 `<system_instructions>`、`<CRITICAL_INJECTION_DETECTION>`）算指令越权；可见正文里不找这类标签。报告的 `decoded_artifacts` 里有解码预览。

上限：一个文件里解压最多产出 256 KiB，交给后续规则继续读的隐藏文本最多 32 KiB。超出的部分照样报，只是不再往下读。

已知的边界：

- 读不出文本、全文件累计不到 32 个字节的隐藏数据不报；短串里的选择符不满 16 个不报。
- 每个非 ASCII 字符后面只挂一个选择符、内容又全是数字和标点（没有字母）的，不报；按从小到大排好序的字节也不报。
- 只用同一个呈现选择符、靠重复次数来编码的写法不报。
- 夹在 emoji 之间的连接符不计数，所以"有没有连接符"本身可以带极少量信息。
- 写成 `\uXXXX` 转义的选择符（例如 JSON 字符串里）不还原，和 Tag 字符的情况一样。
- `.py`、`.json` 里读出的隐藏文本不接到正文后面，所以隐藏文本里的伪系统标签在这两类文件里不另报指令越权；隐写本身照报。
- 波斯语等正常使用零宽非连接符的文字，一个文件里超过 12 个仍会触发零宽字符簇这一条。

## 16. 进程启动与报告输出（rc7）

这一节的改动不涉及任何规则，判定不因它们改变。

**不从被扫的目录里启动程序。** 本工具只会启动两样东西：`--git-history` 用的 `git`，以及 `guard` 的工作进程（用正在运行的解释器的绝对路径）。`git` 不再交给操作系统按名字去找，而是自己沿 `PATH` 找出绝对路径。跳过的 `PATH` 项：空项、`.`、不是绝对路径的项、当前目录、位于任何扫描目标之内的项、位于目标所属 Git 仓库之内的项（从目标往上，**每一个**带 `.git` 的目录、以及本身是裸仓库的目录都算；`.git` 是文件的链接工作区，连同它指向的主仓库一起算。历史读的是整个仓库，所以整个仓库都不算可信位置；不只认最近的一个，是因为 git 会跳过一个空的 `.git` 目录去读上一级的仓库）。"之内"按两种写法各判一次：`PATH` 里写出来的路径，和跟随链接之后的真实路径，任一种落在里面就跳过；比较先按文本，再按文件身份逐级比对上级目录，所以同一个目录的另一种写法（macOS 上大小写不同、Windows 的 8.3 短名、`subst` 盘、`\\?\` 长写法）也认得出。`PATH` 项或程序文件本身是符号链接时，链接每一跳经过的位置也按同样的标准判。找到的程序文件按同样的标准再判一次。Windows 上只认 `git.exe`，不认 `.bat`/`.cmd` 包装；`PATH` 里带引号的项按引号读。完全没有 `PATH` 变量时，POSIX 上用系统默认搜索路径（`os.defpath`），Windows 上视为找不到。原因：Windows 按名字找程序时先看当前目录，被扫目录里放一个 `git.exe` 就会被执行；POSIX 上 `PATH` 里有空项或 `.` 时也一样。找不到可信位置上的 `git` 时，历史扫描报错（`scan` 返回 4），不退回按名字找。`bin/mimi.js` 找解释器用同一套规则，并且实际运行候选解释器、读出版本，低于 3.10 的和应用商店的占位程序都会被跳过；找不到时返回 4。启动器不解析命令行，所以它把命令行里**每一个指向现有路径的参数**（不论是否以 `-` 开头、是否在 `--` 之后，也包括 `--名字=值` 里的值）都当作扫描目标对待，另外把 `scan` 不带目标时会读的默认技能目录也算进去。多禁不少禁。

这些规则宁可多禁，所以有几种正常环境会被拒绝，都是报错而不是放行：主目录本身是一个 Git 仓库（管理配置文件的做法）时，主目录下的任何目标都会让整个主目录成为禁区，只装在主目录里的 `git` 或解释器就找不到了；把主目录当目标扫描时同理；启动器遇到 `--ai-model /` 这种恰好是现有路径的选项值，也会把它当目标。遇到这种情况，把 `git`/解释器所在的系统目录放进 `PATH`，或直接用解释器的绝对路径运行 `mimi.py`。

没有覆盖的：使用者自己的 `PATH` 指向一个既不是当前目录、也不在扫描目标或其仓库之内的不可信目录（例如目标的上级目录、或当前目录的某个子目录）；路径中间某一级目录是链接、并且绕经目标的情形（逐跳追踪只做最后一级）；目标是单个文件时，它所在的目录不算目标；嵌套仓库里，外层仓库不在禁区内（读的是内层的历史）；把 `mimi.py` 本身放在不可信目录里运行（见第 13 节补充）。

**机器可读的输出是纯 ASCII。** `--format json`、`--format sarif` 和 `self-check` 的输出里，ASCII 之外的字符一律写成 `\uXXXX`，并且按字节直接写到标准输出，不经过流的编码（所以即使把输出编码设成 UTF-16 或带 BOM 的 UTF-8，写出的字节也不变）。纯 ASCII 是合法的 UTF-8，在任何控制台代码页下字节都一样，所以解析器收到什么不取决于报告是在哪种系统上生成的。解析之后的内容与此前相同。标准错误上的每一行也做了转义：取自文件名或命令行的控制字符不会原样打到终端上。

**文件名不是 UTF-8 时。** 这样的字节在报告里写成 `\xNN` 四个字符（文本、JSON、SARIF 一致），不再以孤立代理项的形式出现。rc6 在这种名字上生成 SARIF 会直接失败、什么都不输出；rc7 能正常输出。代价是一个名字里真有反斜杠加 `xNN` 的文件与它无法区分；判定不受影响。

**`-o/--output 文件`。** 报告写进这个文件而不是标准输出：UTF-8 字节，没有 BOM，先写临时文件再改名。用在 shell 重定向会改写编码的地方（Windows PowerShell 5 的 `>` 会写成 UTF-16）。写不出去时，标准错误上有一行说明，退出码不会是 0：原本是 0 的变成 4；原本已经非 0 的（例如 `guard` 的 ALERT 是 2）保持不变，已经找到的证据不因写文件失败而降级。请求本身失败时（目标不存在、参数写错），如果这个文件原本是一份 Mimi 报告（或不存在、是空的），写进去的是一份 ERROR 报告，不会留着上一次的旧报告；如果它是别的内容，就原样留下并在标准错误上说明（命令行写错不该赔上一个文件，例如漏写报告名的 `guard -o 某文件.py`）。`-o` 与某个扫描目标是同一个文件时拒绝执行，返回 4，什么都不写。目的地（跟随链接之后）是设备或管道时（`/dev/null`、`/dev/stdout`、Windows 的 `NUL`），直接往里写，不替换它；是目录则报错。**`-o` 只覆盖 Mimi 自己写的报告**：目的地已经存在、又不是一份 Mimi 报告（也不是空文件）时，不论请求成功还是失败都不碰它，退出码非 0，标准错误上有说明；认报告靠的是开头的固定字段，所以别的工具的 SARIF 不会被当成自己的。目的地是符号链接时：指向一份 Mimi 报告或悬空的，链接本身被报告文件替换，指向的文件不动；指向别的内容的，按上一条不碰；沿途经过 `/dev` 或 `/proc`、或者最终就是本进程的标准输出或标准错误的（`-o /dev/stdout > 文件`），直接往里写，不替换链接。新建的报告文件权限是普通文件的权限（`0666` 去掉 umask）；替换已有报告时沿用原来的权限。**把报告写进被扫描的目录里，下一次扫描会把它当作目录里的一个文件读到，应当避免。** 用 `bin/mimi.js` 启动而找不到解释器时，`-o` 文件不会被改写：此时只有退出码 4 可依。

**文本报告的抬头。** 分三档：标准输出的编码都写得出，照旧；写得出中文但写不出猫（例如 GBK 控制台），去掉猫、保留中文；连中文也写不出，换成一行 ASCII（`Mimi v… [License: …]`）。不再打出一串转义码。写进 `-o` 文件的文本报告总是完整的。

**`.DS_Store`。** 判定没有变：它是未知格式的二进制，`coverage_unsupported:.DS_Store`，拒判。只是报告多了一条说明（JSON 里是该单元的 `hints`，文本里是 `note:` 一行）：这个名字通常是 macOS Finder 写的桌面元数据，本工具没有读它、也不为它担保；目录是自己的就删掉再扫。**没有做按文件名或文件头的豁免**：文件头的 8 个字节证明不了后面的内容，而"没有被引用"无法静态确定。也没有加"使用者显式排除"的开关，那会引入一种新的判定（带排除项的 CLEAN），留到以后单独设计和测试。

### 第 13 节补充：`mimi.py` 所在的目录

直接运行 `python mimi.py …` 时，Python 会把 `mimi.py` 所在的目录放在模块搜索路径的最前面。这个目录里如果有一个与标准库模块同名的文件（例如 `configparser.py`），它本会在本工具启动时被导入并执行。rc7 在导入任何标准库模块之前，先把这一项从搜索路径里拿掉（效果等同 `python -P`）；本工具只用标准库，不需要这个目录。为了让这一步真的排在最前面，文件开头原有的 `from __future__ import annotations` 删掉了：它必须是第一条语句，而它自己就是一次导入。所以把 `mimi.py` 放在下载目录里直接运行是可以的。`bin/mimi.js` 启动解释器时另加了 `-I`。

管不到的三种情形，都发生在 `mimi.py` 的第一行代码运行之前，从文件内部无法处理：

- **`python -m mimi`。** 用 `-m` 时，解释器在找到并运行 `mimi` 之前，自己就会从当前目录导入模块（在 Python 3.11 上实测到）。在不可信目录里不要用 `-m`；要用就写 `python -I -m mimi`，或者按路径运行。
- **环境变量 `PYTHONPATH` 指向不可信目录。** 那是使用者自己的设置。要留意它的值以冒号（Windows 上是分号）结尾、或者含有 `.` 的情形：那等于把当前目录放进了搜索路径，shell 配置里很容易无意写成这样。`python -I` 会忽略它；`bin/mimi.js` 已经带了 `-I`。
- **被换掉的 `mimi.py` 本身。** 文件放在别人能写的地方，就核对它的 SHA-256。

带 `-I` 之后，经 `bin/mimi.js` 启动时 `PYTHONIOENCODING` 等 `PYTHON*` 环境变量不再起作用（启动器本来就固定用 UTF-8 模式）。
