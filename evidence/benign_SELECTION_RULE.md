# 盲测良性集 E:选样规则

目标:200 个项目,与开发集(`../final/dev_manifest_list.json`,126 个文件)和留出集(`../final/heldout_manifest_list.json`,100 个文件)没有任何同名项目。
本阶段只取了索引元数据和排行榜,没有下载、打开任何包,也没有运行扫描器。

## 来源
- URL: https://raw.githubusercontent.com/hugovk/top-pypi-packages/main/top-pypi-packages.min.json
- 取回时间(UTC): 2026-12-24T21:27:50Z;榜单自带 last_update: 2026-12-01 06:58:41;共 15000 行
- 本地副本: `top_list.json`,sha256 `d502e930718526669932733ad284d921e2bcd6b315148c810382a9d20113c9e0`

## 规则
1. 名称按 PEP 503 归一化(小写,连续的 `-` `_` `.` 合为一个 `-`)。
2. 排除名单:取两个 manifest 中每个文件名的项目部分(wheel 取第一个 `-` 之前;`.tar.gz` 取最后一个 `-` 之前),归一化后共 226 个。
3. 按榜单行序(名次 = 行号,从 1 起)去掉排除名单和重复名,得“剩余列表”(14778 个,位置从 1 起)。
4. 系统抽样:**起点 3,步长 k = 15,取 200 个**。第 i 个样本(i = 0…199)的位置是 3 + 15·i(末位 2988,对应原榜名次 3175)。
5. 版本:按 PEP 440(`packaging` 库)在“至少有一个未 yank 文件、且不是 pre-release/dev”的版本中取最大者;不合 PEP 440 的版本号忽略。
6. 文件(只在该版本的未 yank 文件里选):有文件名以 `-py3-none-any.whl` 或 `-py2.py3-none-any.whl` 结尾的 wheel,就取按文件名排序的第一个;否则取 `.tar.gz` sdist。
7. 跳过条件:没有符合第 5 条的版本;两类文件都没有;选中的文件大于 30,000,000 字节(不回退到旧版本或另一类文件)。
   跳过后在剩余列表中顺延到下一个位置,直到可用;下一个样本仍从自己的 3 + 15·i 开始。
   元数据请求遇到 404 以外的错误时重试,仍失败就整体中止,不当作跳过。

第 6、7 条沿用留出集事先登记的选法(`../heldout_manifest.json` 的 `rule` 字段),没有采用“奇偶交替”:交替会让 sdist 占到一半左右,和旧集合差得远。

## 格式比例
| 集合 | wheel | sdist | sdist 占比 | 其中平台相关 wheel |
|---|---|---|---|---|
| 开发集 | 111 | 15 | 11.9% | 7 |
| 留出集 | 83 | 17 | 17.0% | 0 |
| 本集 E | 169 | 31 | 15.5% | 0 |

注:开发集含有少量平台相关(manylinux 等)wheel;本规则和留出集一样不取它们,编译型项目以 sdist 出现。这是本集与开发集的一处差别。

## 复现
`python3 -I select_E.py`(需要 `packaging`,本次版本 26.3)。目录里有 `metadata_snapshot.json`(选样时各项目的版本/文件元数据)时直接复用,结果逐字节一致(已验证);
删掉它再跑会查当前索引,新发布的版本会使结果不同。

## 跳过记录(9 个)
| 样本 i | 剩余列表位置 | 原榜名次 | 项目 | 版本 | 原因 |
|---|---|---|---|---|---|
| 17 | 258 | 368 | opentelemetry-instrumentation-requests | — | no_final_non_yanked_release |
| 74 | 1113 | 1250 | tensorflow | 2.22.1 | no_pure_wheel_and_no_tar_gz_sdist |
| 99 | 1488 | 1639 | opentelemetry-instrumentation-asyncio | — | no_final_non_yanked_release |
| 108 | 1623 | 1782 | shiboken6 | 6.12.1 | no_pure_wheel_and_no_tar_gz_sdist |
| 123 | 1848 | 2009 | opentelemetry-instrumentation-tortoiseorm | — | no_final_non_yanked_release |
| 128 | 1923 | 2084 | nvidia-cuda-crt | 13.5.79 | no_pure_wheel_and_no_tar_gz_sdist |
| 132 | 1983 | 2146 | chdb-core | 26.12.0 | no_pure_wheel_and_no_tar_gz_sdist |
| 138 | 2073 | 2241 | cuda-tile | 1.9.0 | no_pure_wheel_and_no_tar_gz_sdist |
| 172 | 2583 | 2757 | microsoft-security-utilities-secret-masker | — | no_final_non_yanked_release |

`no_final_non_yanked_release` 指该项目没有任何未 yank 的正式版(只有预发布版等)。

## 结果
- `selection_E.json`: 200 项,合计 72,090,174 字节,sha256 `a755821bad54d414b39bcbd06c3a642c0c6a6f69cd242691d864fbe75b3395db`(同时记在 `selection_E.sha256`)
- 下载脚本: `fetch_E.py`(尚未运行;将来用 `python3 -I fetch_E.py`)
