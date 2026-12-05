# STAGE REPORT · v1.5.39（M503–M506：双态负对照验证器 / A1 门控 / reachability 联动）

> 基线 `origin/main`：`3e5be9a`（v1.5.38）
> 结论：smoke **PASS**（2,029 项断言，v1.5.38 为 2,005；`[362]` +24）/
> triage **16/16** / doctor **PASS** / OWASP 回归零漂移
> （A 15、B 新增 0、合计 1,355）/ portfolio / disputes / pre-push 全绿。
> 纪律：纯离线本地夹具（不依赖 Docker、不发外部请求）、**0 外部提交**。

## 一、总览

| 里程碑 | 交付 | 文件 |
|---|---|---|
| M503 | 清除 `simulate_delete` 假桩 + 双态负对照状态机 | `core/sandbox/web_docker_verifier.py` |
| M504 | A1 + A 板门控、结构化证据落盘、`finding_events` 事件 | `core/sandbox/web_docker_verifier.py`、`tools/finding_events.py` |
| M505 | `reachability_status="verified"` 严格门控 + Playbook 双态摘要 | `core/context/live_hunt_report.py` |
| M506 | `[362]` 离线回归 + 全门禁 | `benchmarks/smoke_test_chains.py`、本报告 |

## 二、M503：清除假桩 + 双态负对照契约

### 2.1 删除的假验证洞

旧 `default_llm_poc_generator` 内置：

```python
def simulate_delete(resource_id, user):
    # 离线演示桩：无归属校验的实现 => 返回 ok
    return {"ok": True}
```

测试因此**必然**断言失败，旧 `verify_finding()` 把 `is_assertion_failure`
直接当"漏洞复现" → `verified=True`。这条捷径已删除：

- 模板不再生成 `simulate_delete` / `{"ok": True}`；改为显式
  `pytest.skip("offline PoC template is not a two-state verification")`。
- 旧 `WebDockerVerifier.verify_finding()` 保留签名但**不再执行任何 PoC**，
  固定返回 `verified=False / sandbox_ran=False`，摘要写明
  `verification_status=unverified_single_state`。
- 新增 `TwoStateVerifier`：唯一允许 `verified=True` 的入口。

### 2.2 状态机（严格互斥）

同一份测试脚本在 `pre_patch` / `post_patch` 两个工作目录各跑一次：

| pre_patch | post_patch | verification_status | verified |
|---|---|---|---|
| FAIL | PASS | `verified` | **True** |
| FAIL | FAIL | `patch_ineffective` | False |
| PASS | 任意 | `inconclusive` | False |
| 缺 post / 检出假桩 | — | `unverified_single_state` | False |
| 目录/测试缺失、执行错误、超时 | — | `env_error` | False |
| 非 A1 / 非 A 板 | — | `skipped_non_a1` | False |

退出码映射：0/5 → PASS（5="未收集到测试"，仍落 inconclusive，不伪造通过）；
1 → FAIL；2/3/4/124/127 或 `EXEC_ERROR` → ERROR → `env_error`。

假桩标记：`simulate_delete`、`离线演示桩`、`always_pass`、`fake_pass`、
`return {"ok": true}` / `return {'ok': true}`；命中即 `unverified_single_state`，
**0 执行**。

## 三、M504：A1 门控 + 证据落盘 + 事件审计

- 门控：`value_tier` 取显式入参 / `record["value_tier"]` / 现场按
  M497 公式推导；**且**若记录带 `status` 必须先过 A 板（`_board == "A"`）。
  非 A1 或 B 板 → `skipped_non_a1`，**executor 0 调用**（不消耗巡猎时间）。
  `force_tier=True` 仅用于单测/人工显式放行。
- 证据：每次调用（含 skipped）原子写
  `benchmarks/results/verification_evidence/<digest>_<status>.json`
  （可用 `NEXUS_VERIFICATION_EVIDENCE_DIR` 或显式 `evidence_dir` 沙箱化），
  字段：`finding_key`、`pre_patch_exit_code`、`post_patch_exit_code`、
  `patch_diff_sha256`、`test_command`、`duration_ms`、
  `verification_status`、`pre_patch`/`post_patch`、`stub_detected`、
  `reason`、`ts`、`value_tier`。
- 事件：每次验证向 `benchmarks/results/finding_events.jsonl` 追加
  `actor="verifier"` 的状态流转（`from_status="unverified"`、
  `to_status=<verification_status>`），`note` 带 pre/post 与 patch sha 前 16 位。
  `tools/finding_events.py` 的 `ACTORS` 已加入 `verifier`。

## 四、M505：`reachability_status="verified"` 严格门控

- `verification_evidence_ok(rec)`：`verification_status == "verified"`
  **且** `verification_evidence.pre_patch == FAIL`、`post_patch == PASS`、
  `patch_diff_sha256` 非空，缺一不可。
- `reachability()` 优先级改为：显式 `reachability_status` > 双态证据 >
  有入口面 → `static_route_only` > 无法分类 → `uncertain`。
  - 只有双态证据成立才**自动升级**为 `verified`；
  - 记录里已有非 verified 的 `verification_status` 时，即使显式写了
    `reachability_status="verified"` 也会被降回静态口径；
  - 只有 `verification_status=verified` 但没有证据摘要 → 不升级；
  - 旧 JSON 无 `verification_*` 字段 → 行为与 v1.5.38 一致。
- Playbook：
  - verified 时页头附
    `> 双态验证：pre_patch: FAIL -> post_patch: PASS ｜ patch_diff_sha256=...`；
  - 非 verified 但有 verification_status 时附
    `> 双态验证：<status>（未通过双态负对照，禁止宣称可达）`；
  - Description 中的可达性句同步输出双态摘要。
- `attach_verification(record, result)`：把 `verification_status` /
  `verification_evidence`（仅 verified 时写）挂到 live-hunt 记录上。

## 五、M506：回归与门禁

### 5.1 `benchmarks/smoke_test_chains.py` → `[362]`（24 项）

纯离线临时目录夹具，真实子进程执行（不依赖 Docker / pytest）：

- 正例：`pre/impl.py` 无校验 → 同一测试 FAIL；`post/impl.py` 修好 → PASS；
  `verification_status=verified`、`verified=True`、退出码 1/0。
- 证据：文件落盘、7 个必需字段齐全、`patch_diff_sha256` 为 64 位 sha256；
  事件表最后一行 `actor=verifier`、`to_status=verified`。
- 反例①：补丁前后皆 FAIL → `patch_ineffective`、`verified=False`。
- 反例②：补丁前后皆 PASS（空/恒通测试）→ `inconclusive`、`verified=False`。
- 反例③：缺 `post_patch` 单态调用 → `unverified_single_state`、`verified=False`。
- 反例④：A2 / A3 / B 板记录 → `skipped_non_a1`、executor **0 调用**。
- 反例⑤：`reachability` 联动——verified 升级；`patch_ineffective` /
  缺证据 / 显式 verified 但结论非 verified 全部保持 `static_route_only`；
  旧记录无新字段仍按静态口径渲染。
- 假桩：测试脚本含 `simulate_delete` → `unverified_single_state` 且 0 执行；
  离线模板不含 `def simulate_delete` / `{"ok": True}`，显式 `pytest.skip`；
  旧单态入口 `verified=False / sandbox_ran=False`。

### 5.2 门禁数字（本机实测）

| 门禁 | 结果 |
|---|---|
| `benchmarks/smoke_test_chains.py` | **PASS，2,029 项**（v1.5.38：2,005；`[362]` +24） |
| `benchmarks/triage_fallbacks.py --check-floor` | **16/16** |
| `python cli.py doctor` | **PASS（全部就绪）** |
| `benchmarks/regress_owasp_rules.py` | A **15** / B 新增 **0** / 合计 **1,355**（逐字一致） |
| `tools/build_case_portfolio.py --check` | 通过（8 单一致） |
| `benchmarks/export_disputes.py --check` | 通过（JavaSecLab 未克隆跳过） |
| `pre-push` | 见推送记录 |

## 六、遗留与风险（如实记录）

- `TwoStateVerifier` 需要调用方提供 `pre_patch_dir` / `post_patch_dir`
  两套夹具；**没有自动为每个 A1 生成补丁前/后工作区**——这需要目标仓的
  可复现构建与补丁应用链路，本轮不伪造。CLI `hunt` 因此固定返回
  `unverified_single_state`（宁可不判，也不假判）。
- 假桩检测是**保守关键词**匹配：可能误伤在测试里提到 `simulate_delete`
  的正常脚本，但只会让结论更严格（`unverified_single_state`），不会
  产生假通过。
- 证据目录默认写仓库本地；Docker 通道未启用，本轮全部为本地子进程。
- 未改任何检测规则；未回写历史 `daily_hunt.json` / `wild_hunt.json`；未外发。

## 七、文件清单

修改：
`core/sandbox/web_docker_verifier.py`、`core/context/live_hunt_report.py`、
`tools/finding_events.py`、`benchmarks/smoke_test_chains.py`

新增：本报告

（工作区 `LIVE_HUNT_REPORT.md` 的 11-30 巡猎改动为既有未提交产物，
本次不纳入 v1.5.39 提交。）
