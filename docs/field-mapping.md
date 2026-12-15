# 字段映射：审计证据包 ↔ dsh-ee 审计日志 / DSH approval 事件

> 对应 schema：[audit-evidence-pack.schema.json](../schema/audit-evidence-pack.schema.json)（v0.1.0）
> 机器可读映射：[source-field-mapping.yaml](../schema/source-field-mapping.yaml)（`validate.mjs` 会校验其覆盖度与字段路径）
> 事实来源：2026-12-14 取数；2026-12-15 复核 dsh-ee main @ `8036b15`（2026-11-25）：`docs/architecture.md` §6、`docs/operations.md` §7/§12、`server/internal/store/audit.go`、`server/internal/api/{audit,local_ext,routes,auth,connections}.go`；DSH `dsh-v0.3.0-rc.2` 的 `approval.md`、`user-approval/README.md`、`session.md`、`persistence.md`、`session-log-export/README.md`。
> **边界**：模板与方法学，不是认证结论；示例为合成数据。

## 1. 总览：两条源记录 → 一个规范化事件

```
dsh-ee audit_logs 行 ──┐
                       ├──▶ normalized event（schema $defs.event）──▶ SHA-256 哈希链 ──▶ Ed25519 签名
DSH session event   ───┘        ▲                                        ▲
（approval/asked、decided、tool/result）  │                              │
                        collector 补全（chain/signature/retention/export）┘
```

- **dsh-ee side**：`audit_logs` 是数据库行，字段见 §2；`GET /api/admin/audit` 只读分页查询（`prm` = 网页会话 + `audit.view`，详见 §2.5），limit 上限 200（<=0 或 >200 回落 50），按 `id` 倒序、`before` 翻页，`since`/`until` 用 RFC 3339（since 闭、until 开）；响应 `{"logs":[…]}`，无总数与 next cursor。
- **DSH side**：审批是会话日志中的 log-only 事件对 `approval/asked` + `approval/decided`，按 `ApprovalRequestId`（`data.id`）配对；事件形如 `{type, seq, time, data}`；参数不在审批事件中，需按 `callId` 关联会话里的工具调用/结果。
- **规范化**：统一成 `eventId / occurredAt / principal / action / tool / parameters / result / approval / source / integrity / retention`，由采集器补全 `integrity`、`retention`、`export` 等字段并在 `limitations` 披露来源限制。

## 2. dsh-ee `audit_logs` → 证据事件

### 2.1 源字段（`store.AuditLog`）

```go
type AuditLog struct {
    ID        int64          `json:"id"`
    ActorID   *int64         `json:"actor_id"`
    ActorName string         `json:"actor_name"`
    Action    string         `json:"action"`
    Target    string         `json:"target"`
    Detail    map[string]any `json:"detail"`
    IP        string         `json:"ip"`
    Via       string         `json:"via"`      // web（默认）| token | agent | system | cli | client_credentials；旧别名 user
    TokenID   *int64         `json:"token_id"`
    Client    string         `json:"client"`
    CreatedAt time.Time      `json:"created_at"`
    // 查询时联表填充（当前值，非事件时点快照）：
    ActorDisplayName string `json:"actor_display_name"`
    ActorDepartment  string `json:"actor_department"`
}
```

写入时的截断：`actor_name` 64、`target` 255、`ip` 64、`client` 128（rune）。超长内容不保留 —— 评估"审计记录完整性"时需把这一点写入限制。

### 2.2 映射表

| 源字段 | 证据事件落点 | 规则 / 注意 |
|---|---|---|
| `id` | `source.recordId`、`eventId` | `eventId = ev_ee_audit_<id>`（如 `ev_ee_audit_10231`）；稳定、可复算 |
| `created_at` | `occurredAt`、`recordedAt` | `occurredAt` = 源时间转 UTC RFC 3339（毫秒精度，丢弃亚毫秒）；`recordedAt` = 导出时间 `generatedAt`；缺失/非法严格失败 |
| `actor_id` | `principal.id` | 非空 → `user:<actor_id>`（type 由 via 决定：web/token→user、agent→agent、system→system、cli/client_credentials→service）；为空 → 文档化占位（`anonymous`、`system`、`service:token:<id>`、`service:cli`、`agent:anonymous` 等），计入 limitations |
| `actor_name` | `principal.username` | 原始用户名；为空不臆造 |
| `actor_display_name` | `principal.displayName` | 查询联表值（当前显示名），仅展示/核对 |
| `actor_department` | `principal.department` | 同上（当前部门） |
| `action` | `action.verb`、`action.category` | `verb` 原值（须匹配 schema pattern，否则严格失败）；`category` 按 `actionCategories` override > 最长前缀，未命中 `other` 并计数；`review.*` 与 `access/connection.request_(approve|reject)` 同时映射 approval |
| `target` | `resource.id`（+ `resource.type`） | `resource.type` 按 action 前缀派生（见 §2.6）；为空省略 resource 并计数；`local.call` 的 `target` 形如 `local:<extension>`，拆出 `tool.extension` 与 `tool.name=local:<extension>/<tool>` |
| `detail` | `parameters.values`、`tool.name`、`result.*`、`parameters.summary` | **仅 allowlist**：`tool, ok, duration_ms, code, version, harness, reported, package, role, roles, enabled, status, via, source, provider, mode, op, count, size, rows`；其余（`note/reason/title/args/before/after/ids/...`）全部丢弃，只回填 kept/dropped 计数，不回显 key/value；`parameters.redacted=true`、`source=platform_record` |
| `ip` | `principal.sourceIp` | 仅当直连对端是回环/内网时取 XFF 最后一跳；反代错配会记成代理 IP |
| `via` | `principal.type`、`principal.authMethod`、`tool.name` | 实际值：`web`（及旧别名 `user`）→user（无 actor_id 则 unknown/anonymous）；`token`→user/service + `authMethod=token`；`agent`→agent + `authMethod=token`（`detail.tool`→`tool.name`）；`system`→system；`cli`→service + `authMethod=cli`；`client_credentials`→service；未知/缺失→仅按 actor_id/token_id 回退并计数。仅 `auth.*` 可用 `detail.source`/`detail.via` 推导 `authMethod` |
| `token_id` | `principal.tokenId` | 仅数字 ID 字符串（无 `tok_` 前缀），不含令牌明文/哈希；为空省略 |
| `client` | `principal.client` | `X-DshEE-Client` 或 Agent 工具名；客户端可伪造，不能单独作强归属 |
| `outcome`（源不存在） | `result.status` | **推导**（见 §2.7）：`local.call` 取 `detail.ok`；名含 `failed/failure`→failure；含 `deny/denied/reject/rejected`→denied；显式成功动作→success；`unavailable`/`cancel*` 对应枚举；其余一律 `unknown`（禁止默认 success，unknown 计数并披露） |

### 2.3 `via` 与特殊动作

| `via` / 动作 | 证据里的处理 | 来源证据 |
|---|---|---|
| `via=agent` | `principal.type=agent`；`detail.tool` → `tool.name`；`client` 保留；`principal.authMethod=token`（经令牌代操作） | `audit.go`：`a.Via="agent"; a.Client=info.Principal.Client; a.Detail={"tool": info.Tool}` |
| `via=web`（含旧 `user`） | 正常网页会话（`InsertAudit` 默认 `via=web`）；actor_id 存在 → type=user；失败登录等 actor_id 为空 → type=unknown/id=anonymous，保留 username | `store/audit.go:InsertAudit`、`audit.go:auditAs` |
| `via=token` / `client_credentials` | token：actor_id 存在 → user，否则 service；`authMethod=token`；`client_credentials`：service（如 `client.issue`），不臆造 authMethod | `audit.go:auditAs/auditToken`、`clients.go:205` |
| `local.call` | `action.category=tool_execution`、`verb=local.call`；`tool.name=local:<ext>/<tool>`、`tool.extension/version/target`；`parameters.values` 来自 allowlist；`result.status` 来自 `ok`、`durationMs` 来自 `duration_ms`、`errorCode` 来自 `code`；**弱保证**：本机进程可不问/不报 | `local_ext.go:135-157`、`audit.go:auditAs` |
| `admin.recover` | `action.category=admin_recovery`；`via=cli` → type=service + `authMethod=cli`（id 仍为 `user:<actor_id>`，因为审计记录带新账号 ID）；`detail` 通常为空；审计写入失败时账号仍创建（须人工记录） | `admin_policy.go:631`、`cli.md`、`operations.md` §10、`access-control.md` §6 |
| `review.approve` / `review.reject` | `category=change_control`；`approval.required=true`、`decision=approved/rejected`、`approvalId=audit:<id>`、`decidedBy=主体现有 id`、`decidedAt=occurredAt`；`resource` = 目标（`review-target`）；`result.status` 为 success/denied；自由文本 `note` 不入包 | `catalog.go:522-524`、`hub.go:1363-1365/1428-1430`、`audit.go` 动作常量 |
| `access.request_approve/reject`、`connection.request_approve/reject` | 同审批决定映射（approved/rejected；result success/denied）；`access.*` 归 change_control、`connection.*` 归 data_access | `access.go:412-414`、`feishu_notify.go:774` |
| `auth.login` / `auth.login_failed` | `category=authentication`；`auth.login`→success、`auth.login_failed`→failure；成功/失败均写审计；5 次失败锁 15 分钟；`authMethod` 由 `detail.source`/`detail.via` 推导（local→password、ldap、oidc） | `auth.go:280-298`、`oidc.go:725`、`architecture.md` §5.1 |
| `connection.tool` | 源码记录的是启用/停用连接器工具及角色范围（`detail={enabled,roles}`），**不是工具调用**；映射 `category=configuration`、`tool=null`、`resource={type:'connection-tool', id:target}`。如某部署确有以该动作记调用，请在 SoA 单列并更新映射 | `connections.go:769` |
| `dsh_release.mirror_failed` 等失败动作 | 名含 `failed` → `result.status=failure`；`category` 按前缀（如 configuration） | `audit.go` 动作常量、`dsh_release.*` 调用 |

> 完整前缀表与 override 见 [source-field-mapping.yaml](../schema/source-field-mapping.yaml) 的 `actionCategories`。`review.approve/reject`、`access/connection.request_(approve|reject)`、`connection.tool`、`app_data.export`、`app.import` 有 override。

### 2.4 dsh-ee 侧缺口（不得用证据包掩盖）

1. **无成功/失败列**：结果需推导；`result.status` 是派生值，不是源事实。
2. **无 `request_id` / `trace_id`**：一次请求多个动作无法因果串联；跨系统只能按时间+主体对齐。
3. **无源端哈希链 / HMAC / WORM / 外部锚定**：DB 管理员可改；本包在导出时加链，只证明"导出后未改"。
4. **无导出 API / syslog / webhook / 保留期**：只有 `/admin/audit` 查询；`audit/deliver` 扩展点"有人要才做"（`docs/access-control.md` §6.4）；保留期在 `docs/roadmap.md` 待办。
5. **审计写入失败 fail-open**：只写 Warn 日志、不阻断业务（`audit.go` 的 `auditAs`）；可能漏记，需监控"写审计日志失败"并保留 DB 备份/补偿。
6. **查询本身不留痕**：无"谁查看了审计"记录；审计员独立性靠 RBAC 与组织流程。
7. **截断**：`actor_name` 64 / `target` 255 / `client` 128 runes。
8. **联表字段是当前值**：`actor_display_name`、`actor_department` 可能晚于事件时点。
9. **认证缺口**：`GET /api/admin/audit` 在 main 上是网页会话 + `audit.view` 专属（`routes.go:464` 的 `prm`），**该路由不接受 Bearer**；纯令牌自动化不可用。cookie 用法与 Bearer 假设见 §2.5 与 [audit-export.md](audit-export.md) §2.1。
10. **`via` 与动作目录漂移**：旧文档/示例写 `via=user`，源码实际默认 `web`，另有 `client_credentials`；`actionCategories` 是版本快照，新动作会落入 `other`。本仓已在 `source-field-mapping.yaml` 修正并披露。
11. **`connection.tool` 语义**：实际是工具开关/角色范围配置，不是执行；旧映射的可选 `tool_execution` 口径已在 2026-12-15 修正为 `configuration`。
12. **自由文本不入包**：`note/reason` 等审计文本可含敏感信息，默认完全丢弃（仅计数）；需要时按取证授权单独留存 restricted 原件，不要放宽默认 allowlist。

### 2.5 认证现实与采集器假设（2026-12-15 复核）

- `GET /api/admin/audit` 注册为 `prm("GET /api/admin/audit", s.handleListAudit, rbac.AuditView)`（`routes.go:464`）。`prm` = `requireUser`（`auth.go:428`）+ `requirePerm`；`requireUser` 只读 `dsh_ee_session` cookie（`auth.go:22`），没有 cookie 时仅接受 `ee_emb_` 嵌入会话（权限受限，无法通过 `audit.view`）。
- 因此**原版 main 的审计查询不是 Bearer API**。`docs/audit-export.md` 中记录的 `--token`/`DSH_EE_TOKEN` 是对“网关/分支/后续版本接受 Bearer”的显式假设；对原版 main 会返回 401（退出码 3）。真实采集请用 `--cookie`/`DSH_EE_COOKIE`（授权 `audit.view` 会话的 `dsh_ee_session`）。
- 采集器绝不打印或落盘 cookie/token；拒绝重定向；不实现登录/令牌签发；不修改 dsh-ee。

### 2.6 `resource.type` 与 `source.component` 派生

`resource.type` 由 action 前缀/精确项派生（collector 元数据，不是源字段）：`auth.`→`user`、`user.`→`user`、`role.`→`role`、`permission.`→`permission`、`menu.`→`menu`、`ldap.`→`ldap-config`、`oidc.`→`oidc-config`、`token.`→`token`、`npm_token.`→`npm-token`、`client.`→`api-client`、`embed.`→`embed-app`、`admin.`→`admin-recovery`、`review.`→`review-target`、`access.`→`access-request`、`package.`→`package`、`upstream.`→`upstream`、`asset.`→`asset`、`dsh_release.`→`dsh-release`、`provider.`→`provider`、`model.`→`model`、`key.`→`api-key`、`settings.`→`setting`、`brand.`→`brand`、`connect.`→`connect-package`、`connection.`→`connection`、`connection.tool`→`connection-tool`、`data.`→`data`、`app_data.`→`app-data`、`app.`→`app`、`files.`→`file`、`local.call`→`local-extension`、`runtime.`→`runtime`、`device.`→`device`、`signing_key.`→`signing-key`、`change_request.`→`change-request`、`kb.`→`knowledge-base`、`field.`→`field`、`rule.`→`rule`、`feedback.`→`feedback`、`feishu_chat.`→`feishu-chat`、`dingtalk_chat.`→`dingtalk-chat`；未命中→`audit-target`。`target` 为空时不创建 resource（计数披露）。

`source.component`：`local.call`→`api/local`，其余→`api/admin`。`source.productVersion`：`--product-version`/env → 否则尽力 `GET /healthz` 取 `version` → 否则 `unknown`（披露）；`source.recordType=audit_log`、`collectedAt=recordedAt=generatedAt`、`sourceSeq` 不填。

### 2.7 `result.status` 与 `approval` 推导规则

**结果状态（按顺序判定）**：

1. `action=local.call`：`detail.ok=true`→`success`；`detail.ok=false`→`failure`；缺失/非布尔→`unknown`。
2. 动作名含独立片段 `failed` / `failure`（如 `auth.login_failed`、`dsh_release.mirror_failed`）→`failure`。
3. 动作名含独立片段 `deny` / `denied` / `reject` / `rejected`（如 `review.reject`、`embed.deny`、`access.request_reject`）→`denied`。
4. 源码中仅在成功后写审计的显式动作：`auth.login`、`auth.password_change`、`review.approve`、`access.request_approve`、`connection.request_approve` → `success`。
5. 动作名含独立片段 `unavailable` / `cancel` / `cancelled` / `canceled` → 对应枚举。
6. 其余一律 `unknown`（**禁止默认 success**）。`unknown` 数量写入 `limitations`，并声明不得当作成功。

**审批映射**：`review.approve`、`review.reject`、`access.request_approve/reject`、`connection.request_approve/reject` → `approval.required=true`、`approvalId=audit:<id>`、`policy=not-applicable`、`decision=approved|rejected`、`decidedBy=principal.id`、`decidedAt=occurredAt`（不填自由文本 reason）；其余 → `{required:false, policy:'not-applicable', decision:'not-required'}`。`approvalId` 只保证在本包内唯一（源 id 唯一），需与工单/审核记录交叉核对。

## 3. DSH approval / session 事件 → 证据事件

### 3.1 事件结构与配对

```ts
// SessionEvent 外壳（docs/subsystems/session.md）：{ type, seq, time, data }
'approval/asked':   { id: ApprovalRequestId, toolName: string, callId?: ToolCallId, reason?: string }
'approval/decided': { id: ApprovalRequestId, outcome: 'allowed-once' | 'rejected' | 'cancelled' | 'unavailable' }
```

- `approval/asked` 与 `approval/decided` 为 **log-only** 审计事件，按同一 `id` 配对；`decided` 恰好一条（决定/取消/fail-closed `unavailable`）。
- `approval/policy` 事件记录会话策略（`ask`/`never`），取最后一个；否则回落服务配置。
- 事件 `time` 为 Unix epoch ms；`seq` 会话内单调递增；JSONL 后端一行一个事件（`persistence.md`）。

### 3.2 映射表

| DSH 源 | 证据事件落点 | 规则 / 注意 |
|---|---|---|
| `type=approval/asked` | `action.category=approval`、`verb=approval.requested`；`approval.decision=pending`；`result.status=unknown` | 等待配对事件补齐决定 |
| `type=approval/decided` | `verb=approval.decided`；`approval.decision=data.outcome`；`result.status`=success/denied/cancelled/unavailable | `allowed-once`→success；`rejected`→denied；`cancelled`→cancelled；`unavailable`→unavailable |
| `seq` | `source.sourceSeq`；`source.recordId=<sessionId>#seq:<seq>`；`eventId=ev_dsh_<normalizedSessionId>_<seq>` | 示例：`ev_dsh_ses_lab_7f3a_412`；`source.recordType=approval_event` |
| `time` | `occurredAt`、`recordedAt` | epoch ms → UTC RFC 3339 |
| `data.id` | `approval.approvalId` | 同一 ID 的 asked/decided 必须成对；示例 `apr_lab_5c1d0e9a` |
| `data.toolName` | `tool.name` | 如 `bash` |
| `data.callId` | `tool.callId` | 与工具调用/结果事件关联的唯一键 |
| `data.reason` | `approval.reason`、`parameters.summary` | 审计文本，可能敏感；脱敏/摘要，原文可只留哈希 |
| `data.outcome` | `approval.decision`、`result.status` | 仅 `decided` 有 |
| 会话日志上下文 `sessionId` | `principal.sessionId` | 采集器从日志路径/导出元数据取得 |
| 会话 owner/principal | `principal.*` | DSH 事件本身不含完整用户主体；由采集器结合部署/会话信息补全（缺口，需在 limitations 披露） |
| 最后一个 `approval/policy` 或服务配置 | `approval.policy`、`tool.approvalPolicy` | 回放求有效策略；找不到填 `unknown` |
| 工具调用解析结果 | `tool.sandboxMode` | 审批事件不含沙箱模式；需从工具调用/会话上下文解析 |

### 3.3 DSH 侧已知限制（`user-approval/README.md` 原文要点，必须写入 `limitations`）

- **仅 open turn 内有效**：空闲/回合间调用会在审计前抛错；**跨回合的持久审批工作流为 deferred（未实现）** —— 不要宣称"支持跨回合审批"。
- **只有一次性授权**：`allowed-once`，无 `allow-always`、无记忆规则/撤销/授权存储；会话策略仅 `ask`/`never`。
- **请求不携带工具参数**：answerer 只见 toolName、reason、可选 callId；因此证据里的参数只能经 `callId` 关联会话中的工具调用，且不可得时 `parameters.source=not_available`。
- **无内置 answerer**：headless 或不完整组合直接 fail closed 为 `unavailable`。
- **pending 审批是进程内状态**：checkpoint 只恢复策略与回合状态，不恢复 pending answerer promise 或一次性授权；重启不重发问题。

### 3.4 工具调用与结果（补全参数/结果）

- 工具调用/结果在会话日志中；用 `callId` 关联审批对。
- 参数：只保留 allowlist 字段或 `canonicalJson(args)` 的 `sha256`；原文按取证授权单独留存（restricted）。
- 结果：`tool/result` 的 error 状态 + 审批决策共同决定 `result.status`；审批拒绝时不得标 `success`。
- 不同工具参数结构不同，采集器需按工具清单维护提取器并在 DSH 升级后回归。

### 3.5 导出与取证命令（模板）

```bash
# 单会话导出（DSH Web Host 路由；需要有效会话认证；含子代理/附件；导出的是已提交事件）
curl -fsS -H "Authorization: Bearer $DSH_SESSION_TOKEN" \
  "$DSH_BASE/api/session.export?sessionId=$SESSION_ID&includeDescendants=true" \
  -o "$OUT/dsh-session-$SESSION_ID.zip"
sha256sum "$OUT/dsh-session-$SESSION_ID.zip" | tee -a "$OUT/evidence-sha256.txt"
unzip -l "$OUT/dsh-session-$SESSION_ID.zip"

# 若从主机本地 JSONL 会话日志取证（路径由持久化后端决定；以导出元数据/diagnostic 为准）：
# 例：抽取审批事件对（只读，不改原文件）
jq -c 'select(.type=="approval/asked" or .type=="approval/decided" or .type=="approval/policy")' \
  "$DSH_SESSION_JSONL" > "$OUT/approval-events.jsonl"
sha256sum "$DSH_SESSION_JSONL" | tee -a "$OUT/evidence-sha256.txt"
```

> 说明：DSH 当前 JSONL 后端"一行一个事件"（`persistence.md`）；具体文件路径属 backend-resolved 元数据，不要硬编码猜测；优先用官方 `/api/session.export`。Web 的 `Download session log` 会生成 `dsh-session-<id>.zip`。

## 4. dsh-ee 审计采集命令（只读模板）

**首选**：用本仓 CLI（严格映射、分页、脱敏、链/签名、自校验一次完成；详见 [audit-export.md](audit-export.md)）：

```bash
# 原版 dsh-ee main：审计查询只认网页会话 cookie（audit.view）；DSH_EE_COOKIE 从受控环境/secret manager 读取
node scripts/audit-export.mjs \
  --base-url "$DSH_EE_BASE" --cookie "$DSH_EE_COOKIE" \
  --since "$SINCE" --until "$UNTIL" --page-size 200 \
  --out "$OUT" --signing-key "$AUDIT_SIGNING_KEY"
node scripts/verify-pack.mjs "$OUT/manifest.json"
```

手工 curl / SQL 模板（只读；用于核对或没有 Node 的环境）：

```bash
# 前置：DSH_EE_BASE、DSH_EE_COOKIE（具备 audit.view 的网页会话，值形如 dsh_ee_session=...；禁止写入命令历史/仓库）；
#       SINCE/UNTIL 为 UTC RFC 3339
# 注意：dsh-ee main 的 GET /api/admin/audit 不接受 Authorization: Bearer；仅当你的网关/分支支持 Bearer 时改用 Bearer 头
# 1) 首屏（倒序）
curl -fsS -H "Cookie: $DSH_EE_COOKIE" \
  "$DSH_EE_BASE/api/admin/audit?since=$SINCE&until=$UNTIL&limit=200" \
  -o "$OUT/page-001.json"
# 2) 以最后一页最小 id 作为 before 继续翻页（脚本循环；limit 最大 200）
#    下一页：...?since=$SINCE&until=$UNTIL&limit=200&before=<上一页最后一行的 id>
# 3) 合并 logs 数组为 JSONL，并记录每页 sha256 与时间
# 4) 可选只读 SQL（字段以实际版本为准；先只读账号 + 备份/只读副本）：
#    SELECT id, actor_id, actor_name, action, target, detail, ip, via, token_id, client, created_at
#    FROM audit_logs WHERE created_at >= ? AND created_at < ? ORDER BY id;
```

- 采集前记录：时间窗（UTC）、采集人、授权单号、源（`/api/admin/audit` 或只读副本）、dsh-ee 版本、limit 与页数。
- 采集后记录：每页/总文件 `sha256`、条数、首尾 id、采集起止时间；与 `/admin/audit` 页面抽样核对。
- 审计写入失败或漏记：核查服务日志中的「写审计日志失败」；在 `limitations` 披露。
- 不导出令牌、Cookie、`.env`、主密钥；示例/仓库不落客户数据；CLI 不打印/不落盘凭据，拒绝重定向。

## 5. 采集器补全字段（源记录没有）

| Schema 字段 | 由谁补 | 说明 |
|---|---|---|
| `event.integrity.*`、`integrity.chain.*`、`integrity.signature.*` | 采集器 | 按 [evidence-methodology.md](evidence-methodology.md) 生成链与签名 |
| `event.retention.*`、`retention.*` | 组织策略 | `retentionDays ≥ 180`（网安法下限），证据包建议 3 年；`legalHold` 由法务决定 |
| `event.source.*`、`recordedAt`、`generator.*`、`organization.*`、`scope.*`、`classification`、`export.*` | 采集器 | 采集清单与导出配置 |
| `controlCoverage.*` | 分析师 | `controlId` 必须存在于控制映射对应框架 |
| `limitations` | 分析师 | 强制披露来源、脱敏、链边界、时钟、审批关联限制 |

## 6. 合成示例对照（`examples/synthetic-evidence-pack.json`）

| 事件 ID | 来源 | 关键映射演示 |
|---|---|---|
| `ev_ee_audit_10231` | dsh-ee `auth.login` | `via=user`、OIDC、`approval=not-required`、`tool=null` |
| `ev_ee_audit_10277` | dsh-ee `review.approve` | 审核审批：`approval.required=true`、`decision=approved`、`approvalId=audit:10277` |
| `ev_ee_audit_10312` | dsh-ee `local.call` | `via=token`、端侧扩展摘要、弱保证、`durationMs=842` |
| `ev_dsh_ses_lab_7f3a_412` | DSH `approval/asked` | `decision=pending`、`result=unknown`、`parameters.source=not_available` |
| `ev_dsh_ses_lab_7f3a_413` | DSH `approval/decided` | 同 `approvalId` + `allowed-once` + `decidedBy/decidedAt` |
| `ev_dsh_ses_lab_7f3a_414` | DSH `tool/result`（会话事件） | 按 `callId` 关联审批；参数只留 `sha256`；`durationMs=1250` |
| `ev_ee_audit_10355` | dsh-ee `user.roles` | 身份管理、最小权限/审计员角色变更 |

> 示例中所有主体、主机、IP、ID 均为虚构；`examples/synthetic-export/` 提供 `manifest.json`、`events.jsonl`、`README.txt`、`SHA256SUMS` 的导出形态。
>
> CLI 生成的合成导出见 [examples/synthetic-audit-export/](../examples/synthetic-audit-export/)（12 个事件、真实链 + Ed25519 签名；由 `node tools/build-audit-export-example.mjs` 通过本地 mock server 生成）。其中 `auth.login` 用真实源口径 `via=web` + `detail.source=oidc`，`auth.login_failed` 演示匿名占位，`local.call`、review 审批、`via=agent`、`connection.tool`、`admin.recover` 与缺失字段/自由文本丢弃均在包内可查。

## 7. 验证

```sh
node scripts/verify-pack.mjs examples/synthetic-evidence-pack.json
node scripts/verify-pack.mjs examples/synthetic-export/manifest.json
node scripts/verify-pack.mjs examples/synthetic-audit-export/manifest.json
node --test                         # 本地 mock HTTP server + 合成记录（含 CLI 退出码/分页/脱敏/篡改检测）
node validate.mjs
```

`verify-pack.mjs` 校验：schema、事件链（seq/prevHash/hash/headHash/eventCount）、Ed25519 签名、导出文件哈希、`SHA256SUMS`、控制映射关联（可选 `--mapping`）。它**不**证明源端记录真实或完整。
