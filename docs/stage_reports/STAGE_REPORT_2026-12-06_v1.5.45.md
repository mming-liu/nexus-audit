# 阶段报告 2026-12-06（v1.5.45 · M525–M528）

> 主题：轻量函数 IR 试点、`rule_detectors.py` / `cli.py` 零破坏模块化拆分，
> 本轮 4 个版本升级收官。基线 `origin/main` @ `0743250`（v1.5.44）。
> 纪律：不改任何漏洞判据真假口径（OWASP 1,355 逐字零漂移、triage 16/16、
> 40 类 verdict 路由与 35 类补丁器计数不变）、零新增强制依赖、doctor 12 段与
> 外部 import 路径 100% 向后兼容、0 外部提交、`git status` 零污染。

## 1. M525：轻量函数 IR + 3 处结构化替换

`core/slicer/ir.py`（513 行）：

| 字段 | 说明 |
|---|---|
| `language` | python / java / solidity / unknown（确定性特征判断） |
| `name` / `params` / `return_type` | 声明头事实 |
| `annotations` | **仅声明头**注解（含跨行参数；类注解不会误当方法注解） |
| `calls` | 真实调用点（先屏蔽字符串/字符字面量再提取，注释天然不在） |
| `string_literals` | 字符串常量（转义保留） |
| `body_no_comments` | 剥注释 + 注解行后的正文（与旧 `_hash_body_view` 逐字等价） |

- Python：`ast.parse`；语法不完整时降级词法。
- Java：可选 tree-sitter（`tree_sitter` + `tree_sitter_java` 都可用才启用），
  否则确定性词法状态机（`//`、`/* */`、字符串/转义、括号配对）。
- 接入点（均为等价替换）：
  1. `detectors/common.py::_weak_hash_is_non_security` → `ir.body_no_comments`；
  2. `detectors/web_misc.py::regex_dos_verdict` → 先由 `ir.calls` 确认存在
     真实正则调用点（仅在单函数切片上启用，避免多函数漏报）；
  3. `detectors/python_rules.py::authz_verdict` → `_authz_declared_guard(ir)`
     读声明头注解，正文仍由旧 `_AUTHZ_ROLE_RE` 兜底（覆盖类级/多函数切片）。

## 2. M526：`rule_detectors.py` 安全拆包

原 13,905 行 → `core/agents/detectors/` 8 个内聚模块（纯搬迁，函数体零改动）：

| 模块 | 行数 | 内容 |
|---|---:|---|
| `common.py` | 766 | 共享常量/正则/通用辅助（哈希、CORS、反序列化、SpEL…） |
| `java_web.py` | 1,545 | Java SQLi 与污点传播辅助 |
| `web_output.py` | 1,618 | XSS 回显/模板/DB 写出辅助 |
| `java_frameworks.py` | 2,252 | 诊断/密钥/XSS/重定向/SSRF/命令注入 |
| `java_authz.py` | 1,140 | 路径穿越/XPATH/授权 |
| `python_rules.py` | 1,480 | Python 专属 + `authz_verdict` 总调度 |
| `solidity.py` | 2,741 | 重入/访问控制/算术/未检查调用 |
| `web_misc.py` | 2,530 | 其余类目 + `verdict` 总调度 |
| `rule_detectors.py`（facade） | 66 | 兼容外观层 |

兼容机制：

- facade 逐名 re-export（含私有符号），并把每个函数/类方法的 `__globals__`
  重绑定到 facade 命名空间 —— `rule_detectors._looks_python = …` 这类猴子
  补丁对拆分后的实现**同样生效**（实测补丁常量后判据立即变化）；
- 只重绑定**本模块定义**的函数，从 `text_utils` 导入的函数原样复制（避免
  给外部函数换 globals 导致其内部引用丢失）；
- 正则卫生扫描新增"共享命名空间分组"：同包内跨文件引用合法，doctor 扫描
  66→67 模块 / 489→494 个顶层正则，零死正则。

## 3. M527：`cli.py` 瘦身

| 文件 | 拆前 | 拆后 |
|---|---:|---:|
| `cli.py` | 7,233 | **3,372** |
| `core/doctor.py` | — | 626 |
| `core/fixers/__init__.py` | — | 3,311 |

- doctor 12 段（`_doctor_*` 7 个函数 + `cmd_doctor`）迁至 `core/doctor.py`，
  入口 `run_doctor(args)`；`cli.cmd_doctor` 直接委托。doctor 仍能读
  `cli.MATRIX_FIX_MAP` / `CATEGORIES`（入口处一次性注入，避免导入环）。
- 35 类补丁器 + `DOCTOR_PATCHERS` + `_verify_fixes_any` + PR 切片辅助迁至
  `core/fixers/`；`cli.py` 用别名合并回本模块，`globals().get(...)` 自检、
  `from cli import _fix_*`、`--fix` 全链路兼容。
- `core/fixers/` 保持单一实现模块（3,311 行，低于 4,000 行阈值），后续若要
  再按语言拆分，可沿用 facade/adoption 机制，不影响外部契约。

## 4. M528：回归锁与门禁

`[366]` 17 条正反例：Python/Java IR 的注解、跨行 `@PreAuthorize`、注释与
字符串里的 `hashlib.md5` / `Pattern.compile` / `re.compile` 不进 `calls`、
`body_no_comments` 与旧视图逐字等价、`regex_dos` 三态、10 个子模块独立
导入、`cli`/`rule_detectors` 兼容 re-export、猴子补丁生效、行数阈值、
正则审计覆盖 detectors 且零问题、doctor 委托。

```
smoke_test_chains.py ×2        → PASS 2,270 项断言（Tier1 基线 2,268）
triage_fallbacks --check-floor → 16/16
cli.py doctor                  → PASS（[12/12] sha256 284ec8c3217b5720）
regress_owasp_rules.py         → 1,355 条零漂移
verify_reproducibility --check → PASS（284ec8c3217b5720）
build_case_portfolio --check   → 一致（8 单）
git status --porcelain         → 仅本次源文件（无测试副产物）
```
