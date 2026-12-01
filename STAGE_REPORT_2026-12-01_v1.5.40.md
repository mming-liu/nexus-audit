# STAGE REPORT · v1.5.40（M507–M508：Linux/Python 3.11+ 与干净克隆加固）

> 基线 `origin/main`：`b1261a6`（v1.5.39）
> 结论：smoke **PASS**（3.14 / 3.11 均为 2,028 项）、
> triage **16/16**、doctor **PASS**、OWASP 回归零漂移（A 15 / B 新增 0 /
> 合计 1,355）、repro **PASS**（`284ec8c3217b5720`）、portfolio 一致；
> **无 `reference_repos` 的干净克隆** smoke 也 PASS（2,004 项，跳过靶场断言）。
> 纪律：不改任何检测规则、0 外部提交。

## 一、总览

| 里程碑 | 交付 | 文件 |
|---|---|---|
| M507 | Python 3.11/3.12 兼容 + 跨平台路径哈希/SARIF 归一 | `cli.py`、`benchmarks/verify_reproducibility.py`、`benchmarks/smoke_test_chains.py` |
| M508 | 干净克隆（无 `reference_repos`）优雅 SKIP | `benchmarks/smoke_test_chains.py`、本报告 |

## 二、M507：Python 3.11/3.12 兼容

- `Path.read_text(..., newline="")` 是 **Python 3.13 新增**参数；在 3.11/3.12
  抛 `TypeError`。全仓 5 处已改为 `open(..., newline="").read()`：
  - `cli.py` 的 `_fastjson_pom_patches`（Java `pom.xml` 补丁器）；
  - `smoke_test_chains.py` 的 xss 字节级还原（2 处）与 deserial `pom.xml`
    字节级还原（2 处）。
- 全仓 grep 确认无 `read_text(...newline` 残留；3.11/3.12 `py_compile` 通过，
  并在 3.11 上直接验证 `_fastjson_pom_patches` 命中 1 个 pom。

## 三、M507：跨平台路径与哈希

- `benchmarks/verify_reproducibility.py`：`Path(file).name` 在 Linux 上
  不按 `\` 切分，导致 `wild_hunt.json` 的 canonical digest 跨平台不一致。
  改为 `str(file).replace("\\", "/").rsplit("/", 1)[-1]`；
  Windows / Linux 都得到 `284ec8c3217b5720`，doctor `[12/12]` 不再 FAIL。
- `cli.py::_sarif_rel`：先把反斜杠显式换成 `/` 再交给 `Path`，避免
  `PosixPath("src\\a.java").as_posix()` 在 Linux 保留反斜杠；SARIF
  `artifactLocation.uri` 在两类系统上一致。
- 冒烟「Windows 反斜杠路径归一为 POSIX」在 Linux 语义下同样成立。

## 四、M508：干净克隆优雅跳过

无 `reference_repos/` 时，以下断言不再抛 `FileNotFoundError` / 误判：

| 位置 | 处理 |
|---|---|
| `[138]-[139]` `cli.py matrix` | JSON 未产出 → `SKIP`，不读文件 |
| `[184]` 矩阵派生覆盖断言 | `matrix_smoke.json` 缺失 → `SKIP`（其余门禁断言照跑） |
| M95 smartbugs decided | `smartbugs-curated-main` 缺失 → `SKIP` |
| `[183]` 供应链判别力（Django/jeecg） | 逐仓 `_ref()` 判断，缺失单独 `SKIP` |
| `M233 matrix --check` | exit 2（探针语料不可用）→ `SKIP`；exit 1（check 失败）仍判红 |

干净克隆实测：`CHAIN SMOKE TEST PASS ✔（已执行 2,004 项断言）`，
所有 SKIP 均显式打印原因，无静默假绿。

## 五、验证矩阵

| 环境 | 结果 |
|---|---|
| Python 3.14（本机） | smoke **2,028 PASS** |
| Python 3.11.15（uv 基础解释器 + PYTHONPATH 依赖） | smoke **2,028 PASS** |
| Python 3.11/3.12 `py_compile`（cli/verify/smoke） | 通过 |
| 无 `reference_repos` 干净克隆 | smoke **2,004 PASS** |
| `verify_reproducibility.py --check`（3.14 / 3.11） | **PASS**，`284ec8c3217b5720` |
| `triage_fallbacks.py --check-floor` | **16/16** |
| `cli.py doctor` | **PASS** |
| `regress_owasp_rules.py` | A 15 / B 新增 0 / 合计 **1,355** |
| `build_case_portfolio.py --check` | 通过（8 单） |
| `pre-push` | 见推送记录 |

> 注：本机用 `py -3.11 -m venv` 创建的 venv 存在一个**环境级**异常（该 venv
> 拉起 `git init` 会失败，同一 git 从 3.14 或 uv 基础 3.11 均正常），与本次
> 代码无关；因此 3.11 全量冒烟改用 uv 基础解释器 + `PYTHONPATH` 依赖运行。

## 六、遗留与风险（如实记录）

- 本次只做便携性/跳过逻辑，不改检测规则与判据；OWASP 1,355 零漂移。
- 跳过分支只对**夹具缺失**生效；矩阵 check 自身失败（exit 1）仍会红。
- 3.11 与 3.14 全量断言数一致（2,028）；干净克隆少 24 项均为显式 SKIP
  （M95/矩阵/供应链靶场），不是代码分支差异。

## 七、文件清单

修改：
`cli.py`、`benchmarks/verify_reproducibility.py`、
`benchmarks/smoke_test_chains.py`

新增：本报告

（工作区 `LIVE_HUNT_REPORT.md` 的既有未提交改动不纳入本提交。）
