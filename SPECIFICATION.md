# Agent Authorization Tiering (AAT) 规范

## 1. 概述

### 1.1 定义

**Agent授权分级（AAT）** 是一个基于 Harness Engineering 的AI Agent授权框架。其核心原则是：**Scaffold信任Agent，Harness验证Agent**——每个Agent行为意图必须穿透拦截→评估→闸门才能执行，未经验证的行为永远不会被执行。

### 1.2 设计原则

| 原则 | 含义 |
|---|---|
| 验证优于信任 | Harness不假设Agent会自觉遵守规则，而是在运行时主动检查和强制执行 |
| 授权是光谱而非开关 | 从"完全不给"到"完全信任"之间有足够多的刻度 |
| 三层优先级不可逾越 | Values > Hard > Soft，下层永远不能推翻上层 |
| 委托只降不升 | 权限在委托链中单调递减，不可恢复 |
| 确认底线不可降低 | L3/L4的确认要求是硬性底线，即使软边界判定为allow也必须确认 |

### 1.3 与相关概念的关系

```
Harness（整体控制架构）
  ├── Policy Engine（定义规则）
  ├── Permission System（运行时评估规则）
  ├── Guardrails（具体行为约束）
  ├── Monitoring & Audit（可观测性）
  ├── Override Mechanisms（熔断和撤销）
  └── Hooks（拦截点，自定义执行）
```

## 2. 五层Harness Stack

```
┌─────────────────────────────────────────┐
│  ⑤ Audit & Feedback（审计与反馈）         │
├─────────────────────────────────────────┤
│  ④ Action Execution（行动执行）           │
├─────────────────────────────────────────┤
│  ③ Enforcement Gate（执行闸门）           │
├─────────────────────────────────────────┤
│  ② Policy Evaluation（策略评估）          │
├─────────────────────────────────────────┤
│  ① Interception Point（拦截点）           │
├─────────────────────────────────────────┤
│  Agent Behavior（Agent行为层）            │
└─────────────────────────────────────────┘
```

### 2.1 拦截点（Interception Points）

| 拦截点 | 触发时机 | 用途 |
|---|---|---|
| Tool Call Intercept | Agent调用任何工具之前 | 验证工具使用是否在授权范围内 |
| Resource Allocate | Agent请求消耗资源之前 | 检查资源是否超限 |
| Data Access Intercept | Agent读写数据之前 | 检查数据敏感度是否在允许级别 |
| Delegate Intercept | Agent向子Agent委派任务之前 | 计算衰减后的子Agent权限 |
| Commit Intercept | Agent意图做不可逆操作之前 | 强制确认 |

## 3. 三层授权表达

### 3.1 Values层（价值观约束）

**性质**：最高层，不可被下层覆盖，组织级锁定。

```yaml
values:
  principles:
    - no_unauthenticated_deletion
    - human_review_required_for_payment
    - privacy_over_convenience
  inviolable_floors:
    l0_floor: silent
    l1_floor: notify
    l2_floor: confirm
    l3_floor: confirm
    l4_floor: confirm_mfa
```

**实现映射**：Managed Settings（组织级配置，不可覆写）。

### 3.2 Hard Bounds层（硬边界）

**性质**：形式化，绝对不可逾越，机器可精确判定。

```yaml
hard:
  constraints:
    - dimension: scope
      scope_names: ["read", "execute"]
    - dimension: depth
      max_depth: 3
    - dimension: data
      data_access_level: 3
  confirmation_floors:
    L2_NEGOTIATION: confirm
  max_risk_tier: L3_COMMITMENT
```

**实现映射**：Permission Rules（allow/ask/deny数组）。

### 3.3 Soft Bounds层（软边界）

**性质**：语义约束，违反时触发确认，弹性可调。

```yaml
soft:
  constraints:
    - dimension: resource
      resource_pattern: "src/deploy/production/*"
      conditions:
        requires_ci_pass: "true"
  confirm_escalation:
    L3_COMMITMENT: confirm_mfa
  description: "部署代理，需CI通过"
```

**实现映射**：PreToolUse Hooks（LLM判断 + 规则引擎）。

### 3.4 合并算法

| 类型 | 合并规则 | 示例 |
|---|---|---|
| 数值限制 | 取min（最严） | depth: min(5,3) = 3 |
| 集合限制 | 取intersection | scope: {r,w,e} ∩ {r,a} = {r} |
| 确认底线 | 取max（最高） | floor: max(notify, confirm) = confirm |

## 4. 六维度授权

| 维度 | 含义 | 类型 | 示例 |
|---|---|---|---|
| Resource | 可消耗的资源量 | 模式匹配 | `resource_pattern: "src/*"` |
| Scope | 作用的领域范围 | 集合 | `scope_names: ["read", "execute"]` |
| Depth | 决策的影响深度 | 数值 | `max_depth: 3` |
| Data | 可访问的数据敏感度 | 枚举(0-5) | `data_access_level: AGGREGATE(3)` |
| Time | 决策的时间跨度 | 数值(秒) | `time_window_seconds: 3600` |
| Identity | 可代表的身份范围 | 枚举 | `identity_trust_min: L1` |

Data访问级别：NONE(0) → METADATA(1) → ANONYMIZED(2) → AGGREGATE(3) → IDENTIFIABLE(4) → RAW(5)

## 5. 风险分级

```
L0 信息型 — 只读/查询/建议        默认：静默执行
L1 执行型 — 可逆/低影响/规则明确   默认：事后通知
L2 协商型 — 需判断力/影响中等     默认：事前确认
L3 承诺型 — 不可逆/高影响/长期约束 默认：必须人工批准
L4 身份型 — 代表本人做出法律行为   默认：人工确认+多因素验证
```

**风险评估函数**：

```
risk_level(action) = max(
  resource_risk, scope_risk, depth_risk,
  data_risk, time_risk, identity_risk
)
```

最终风险等级 = 六维度中的最高值（取最保守）。

## 6. 确认梯度

| 风险等级 | 默认确认策略 | 可调 |
|---|---|---|
| L0 | 静默执行 | — |
| L1 | 静默执行 + 事后通知 | 可升级 |
| L2 | 事前确认 | 可升级 |
| L3 | 必须人工批准 | **不可降低** |
| L4 | 人工确认 + MFA | **不可降低** |

**不可降低规则**：L3/L4的确认要求是硬性底线，即使Soft Bound判定为allow，确认梯度仍按L3/L4执行。

## 7. 委托衰减协议

### 7.1 衰减规则

```
衰减规则：
  - Resource: 子Agent的资源上限 ≤ 父Agent剩余额度
  - Scope:    子Agent的scope ⊆ 父Agent的scope（取intersection）
  - Depth:    子Agent的Depth ≤ 父Agent的Depth（取min）
  - Data:     子Agent的Data ≤ 父Agent的Data（取min）
  - Time:     子Agent的Time ≤ 父Agent的Time（取min）
  - Identity: 子Agent不可获得父Agent没有的身份代表权

核心原则：
  - 权限只降不升（Monotonic Decrease）
  - 至少一个维度必须衰减（Minimum Attenuation）
  - 委托链中的衰减不可恢复（Irreversible）
  - 子Agent不可获得父Agent没有的身份代表权
```

### 7.2 确认底线衰减

确认底线只升不降：

```
attenuate_confirmation_floor(parent, child):
  for each risk_tier:
    result[tier] = max(parent_floor[tier], child_floor[tier])
```

## 8. 熔断与撤销

### 8.1 三级熔断

| 级别 | 触发条件 | 效果 |
|---|---|---|
| GREEN | 正常运行 | 无限制 |
| YELLOW | 累计N次违规 | 速率限制 + 额外确认 |
| RED | 累计M次严重违规 | 暂停 + 强制人工审查 |

### 8.2 撤销窗口

| 风险等级 | 撤销窗口 |
|---|---|
| L0/L1 | 无（影响已消散） |
| L2 | 5分钟 |
| L3/L4 | 30分钟 + 人工审核 |

### 8.3 定期衰减

- 30天未使用的scope权限自动降级
- 90天未使用的depth≥L2权限自动过期
- 过期权限需重新激活 + 人工确认

## 9. API参考

### 9.1 核心类

| 类 | 模块 | 用途 |
|---|---|---|
| `PolicyEvaluator` | `aat.engine.evaluator` | 核心策略评估引擎 |
| `HarnessStack` | `aat.engine.harness` | 五层拦截管线 |
| `PolicyLoader` | `aat.schema.loader` | YAML/JSON策略加载器 |

### 9.2 核心函数

| 函数 | 模块 | 用途 |
|---|---|---|
| `attenuate_policy()` | `aat.engine.attenuation` | 计算委托衰减后的子策略 |
| `attenuate_dimensions()` | `aat.engine.attenuation` | 维度约束交集 |
| `attenuate_confirmation_floor()` | `aat.engine.attenuation` | 确认底线只升不降 |

### 9.3 CLI

```bash
# 验证策略文档
aat validate --policy policy.yaml

# 评估行动
aat evaluate --policy policy.yaml --action '{"action_id":"a1",...}'

# 计算委托衰减
aat attenuate --parent parent.yaml --child child.yaml
```