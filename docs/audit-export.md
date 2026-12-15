# 可执行审计导出 CLI（dsh-ee `GET /api/admin/audit` → 签名证据包）

> 配套：[scripts/audit-export.mjs](../scripts/audit-export.mjs)、[lib/ee-audit-map.mjs](../lib/ee-audit-map.mjs)、[schema/audit-evidence-pack.schema.json](../schema/audit-evidence-pack.schema.json)、[schema/source-field-mapping.yaml](../schema/source-field-mapping.yaml)、[field-mapping.md](field-mapping.md)、[examples/synthetic-audit-export/manifest.json](../examples/synthetic-audit-export/manifest.json)、[test/audit-export.test.mjs](../test/audit-export.test.mjs)
> **边界**：外部补偿采集器 + 证据包模板；不修改 dsh-ee；不采集客户数据到本仓；测试全部用本机 mock HTTP server + 合成记录；**不构成认证结论**。

## 1. 它做什么

`scripts/audit-export.mjs` 把 dsh-ee 控制面审计日志变成现有 schema 的 evidence pack：

```
GET /api/admin/audit（分页、只读）
  → 严格字段映射（lib/ee-audit-map.mjs；缺失字段不编造，计入 limitations）
  → 按 occurredAt 升序 + 源 id 升序排列
  → SHA-256 哈希链 + Ed25519 签名（lib/integrity.mjs）
  → 输出 manifest.json / events.jsonl / README.txt / SHA256SUMS
  → 用 lib/verify-pack-core.mjs（与 scripts/verify-pack.mjs 同一核心）自校验
```

默认只导出 dsh-ee 审计日志；DSH 主机的 `approval/*`、会话与工具事件不在本 CLI 范围内（见 [field-mapping.md](field-mapping.md) §3）。

## 2. 已核对的 dsh-ee API（main @ `8036b15`，2026-11-25）

| 项目 | 事实（源码位置） |
|---|---|
| 路由 | `GET /api/admin/audit`，注册为 `prm(... rbac.AuditView)`（`server/internal/api/routes.go:464`） |
| 认证 | `prm` = `requireUser`（`auth.go:428`）+ 权限点 `audit.view`；**原版 main 只认网页会话 cookie `dsh_ee_session`**（`auth.go:22`），不接受 `Authorization: Bearer`；唯一的 Bearer 分支是 `ee_emb_` 嵌入会话（权限受限，不能访问审计） |
| 响应 | `200 {"logs":[...]}`；无总数、无 next cursor |
| 分页 | `id DESC`；`before` 取上一页最小（最后一条）id；`limit` 上限 200，`<=0` 或 `>200` 时 `store.ListAudit` 回落到 50 |
| 过滤 | `action`（精确，或以 `.` 结尾为前缀）、`actor`（用户 id）、`via`、`q`（操作人/目标/显示名模糊，>100 字符截断）、`since`（`>=`）、`until`（`<`），时间用 RFC 3339（UTC 解析） |
| 行字段 | `id, actor_id, actor_name, action, target, detail, ip, via, token_id, client, created_at` + 查询期联表 `actor_display_name, actor_department`（`store/audit.go`） |
| 写入截断 | `actor_name` 64 / `target` 255 / `ip` 64 / `client` 128 runes |
| 错误 | 400（时间格式错等）、401（`auth.login_required`/`auth.session_expired`）、403（`auth.forbidden`）、5xx |
| 审计写失败 | fail-open：只写 Warn 日志，不阻断业务；`POST /api/local/audit` 是弱保证自报 |

### 2.1 认证假设（必须读）

- **对原版 dsh-ee main**：`--token`/`DSH_EE_TOKEN` 单独使用会得到 **HTTP 401 → 退出码 3**。请使用 `--cookie` / `DSH_EE_COOKIE`（由具备 `audit.view` 的审计阅读账号在网页登录后取得的短时 `dsh_ee_session` 会话 cookie）。
- **`--token` / `DSH_EE_TOKEN`**：按任务/既有文档要求实现（`Authorization: Bearer <token>`），适用于**前置反代/网关代校验、修改过的分支或后续接受 Bearer 的版本**；这是本 CLI 的显式假设，不是原版 main 的现状。
- 同时给出 token 与 cookie 时两者都会发送（auth mode `cookie+bearer`）。两者都未给时会发匿名请求；若返回 401 同样退出 3。
- 凭据只进入请求头：不打印、不写入 manifest/events/README/SHA256SUMS、不进入异常信息（还会对服务端错误文本中的凭据做脱敏）。**不要**把 cookie/token 写进仓库、命令历史或工单；生产用 secret manager / 受控环境变量，且给审计阅读专用账号最小权限（`audit.view`）。
- 重定向（3xx）一律拒绝，避免把 `Authorization`/`Cookie` 带到其他主机；`--base-url` 不接受内嵌 `user:pass@`；非回环明文 HTTP 会告警并在 limitations 披露。
- 本 CLI **不实现登录**（不处理用户名/密码，不签发令牌）。若需要无人值守，需组织侧提供受控会话 cookie 注入或网关；推进 dsh-ee 为审计查询增加令牌认证属于上游产品缺口，本仓只记录、不改 dsh-ee。

## 3. 用法

```sh
cd 04-build/dsh-gap-mvp-2026-12-15/enterprise

# 推荐：凭据从受控环境/secret manager 读取，不要贴进命令行历史
export DSH_EE_BASE_URL='https://example.invalid'
export DSH_EE_COOKIE='dsh_ee_session=<from an authorized audit.view web session>'
node scripts/audit-export.mjs \
  --base-url "$DSH_EE_BASE_URL" \
  --cookie "$DSH_EE_COOKIE" \
  --out ./audit-export-2026-12-15 \
  --since 2026-12-14T00:00:00Z \
  --until 2026-12-15T00:00:00Z \
  --page-size 200 \
  --org-name 'Example Org' --tenant-id 'tenant-001' --environment production \
  --signing-key ./keys/audit-signing-key.pem --key-id 'audit-key-2026'

# 网关/分支/后续版本接受 Bearer 时：
DSH_EE_TOKEN='<token>' node scripts/audit-export.mjs --base-url "$DSH_EE_BASE_URL" --out ./out --since 2026-12-14T00:00:00Z

node scripts/audit-export.mjs --help
node scripts/verify-pack.mjs ./audit-export-2026-12-15/manifest.json
(cd ./audit-export-2026-12-15 && sha256sum -c SHA256SUMS)
```

### 3.1 选项与环境变量

| 选项 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `--base-url` | `DSH_EE_BASE_URL` | 必填 | dsh-ee 基地址；不接受内嵌凭据/query/fragment；允许路径前缀 |
| `--token` | `DSH_EE_TOKEN` | — | Bearer token；生产建议用 env；不打印 |
| `--cookie` | `DSH_EE_COOKIE` | — | 网页会话 cookie；可传 `dsh_ee_session=<值>`、多条 cookie，或只传裸值（自动加 `dsh_ee_session=`）；不打印 |
| `--out` | — | 必填 | 输出目录；非空目录需 `--force`（只覆盖本工具的 4 个文件，不动其他文件） |
| `--since` / `--until` | — | — | RFC 3339 或 `YYYY-MM-DD`（UTC）；`since` 闭、`until` 开 |
| `--limit` | — | 不限 | 最多导出的**最新**匹配记录数；达到上限会停止请求并在 limitations 披露“可能不完整” |
| `--page-size` | — | 200 | 单页 `limit`，1–200；>200 直接用法错误（与源端回落 50 行为保持一致） |
| `--action` `--actor` `--via` `--q` | — | — | 透传给源 API 的过滤；`--q` ≤100 字符 |
| `--timeout-ms` | `DSH_EE_TIMEOUT_MS` | 15000 | 单请求超时；超时退出 5 |
| `--no-healthz` | — | 否 | 跳过 `GET /healthz` 版本探测；否则尽力探测，失败则 `productVersion=unknown` 并披露 |
| `--signing-key` | `DSH_EE_AUDIT_SIGNING_KEY` | — | PKCS8 PEM Ed25519 私钥路径；未给则使用临时密钥（lab 用，见 §6） |
| `--key-id` | `DSH_EE_AUDIT_KEY_ID` | 指纹/临时 id | 签名 keyId |
| `--ephemeral-key` | — | — | 强制临时密钥（忽略 env 中的 key 路径；与 `--signing-key` 冲突） |
| `--org-name` `--tenant-id` `--environment` `--contact` | `DSH_EE_ORG_NAME` 等 | 占位/`production` | 组织元数据；`environment` 取 `production` / `staging` / `lab`；未给会在 limitations 披露占位；默认 `production` 为保守口径 |
| `--classification` | `DSH_EE_CLASSIFICATION` | `confidential` | `internal` / `confidential` / `restricted` |
| `--host-label` | `DSH_EE_HOST_LABEL` | base URL host | `scope.hosts` 标签 |
| `--product-version` | `DSH_EE_PRODUCT_VERSION` | `/healthz` 或 `unknown` | 覆盖 `source.productVersion` |
| `--operator` | `DSH_EE_AUDIT_OPERATOR` | — | 操作者标签（非密钥） |
| `--retention-days` | `DSH_EE_RETENTION_DAYS` | 1095 | ≥180；`retainUntil = period.to + retentionDays` |
| `--legal-hold` | — | false | 置 `legalHold=true` |
| `--limitation` | — | — | 追加自定义 limitation（可重复；≥10 字符；合成示例用它声明 SYNTHETIC） |
| `--export-time` / `--pack-id` / `--run-id` | — | 当前时间/随机 | 仅用于可复现示例与测试；`--pack-id` 须匹配 schema pattern |
| `--force` | — | false | 允许覆盖非空输出目录中的 4 个已知文件 |

### 3.2 退出码

| 退出码 | 含义 | 说明 |
|---|---|---|
| `0` | 成功 | 已写出 4 个文件并完成 schema/链/签名/导出文件/SHA256SUMS 自校验 |
| `1` | 内部/导出/写后校验失败 | 写入后校验失败时保留文件供排查 |
| `2` | 用法/配置错误 | 缺参数、非法时间、`--page-size` 越界、`--out` 非空且无 `--force`、签名密钥不可用、`--base-url` 含内嵌凭据等 |
| `3` | 认证/授权失败 | `GET /api/admin/audit` 返回 401/403；stderr 给出 cookie/Bearer 提示，不打印凭据 |
| `4` | 空结果 | 窗口/过滤后无记录，或全部被本地时间安全过滤剔除；**不写包** |
| `5` | 网络/超时 | 超时、连接失败、DNS/TLS 等；stderr 标明 `timed out after N ms` 或错误码 |
| `6` | 上游/协议错误 | 非 401/403 的 HTTP 错误、3xx 重定向（拒绝跟随）、非 JSON、`{logs}` 形状不符、重复 id/分页不前进、源记录无法严格映射（如非法 action） |

## 4. 分页、过滤与完整性语义

- 按源 API `id DESC` 翻页：每页取返回记录的最小 id 作为下一页 `before`；返回空页或不足 `--page-size` 时停止。若 `before` 未使页前进、跨页出现重复 id、id 无法作游标，则中止（退出 6），避免生成“看似完整”的残缺包。
- `--since`/`--until` 既传给源 API，也在本地按 `created_at` 再做一次安全过滤；`--action`/`--actor`/`--via` 同时本地复核；`--q` 依赖源端语义（不本地复刻排序规则）。非法/缺失 `created_at` 直接失败。
- `--limit` 取**最新**匹配记录（因 API 倒序）：先到上限即停，不额外探测是否还有更旧记录；只要触达上限就写 `LIMIT` limitation，提示可能有更旧记录未纳入。需要“某窗口全部”时请用 `--since/--until` 收敛窗口而不要用 `--limit`。
- 事件按 `occurredAt` 升序、同时间按源 id 升序排列后入链；`scope.period.from = --since`（没有则最早事件时间），`scope.period.to = --until`（没有则 `max(exportTime, 最晚事件时间)`），`retainUntil` 在 `period.to` 之后。
- `--until` 早于 `--since`、非法时间、空结果等都有明确退出码；不会写出空包（schema 要求 `events.minItems=1`）。
- 导出期间源数据可能变化：本工具按 id 去重并检测分页不前进，但不提供数据库快照一致性；需要强一致时请在维护窗口或只读副本上采集，并在 `limitations` 说明。

## 5. 字段映射与披露

完整规则见 [field-mapping.md](field-mapping.md) 与 [source-field-mapping.yaml](../schema/source-field-mapping.yaml)；要点：

- `eventId = ev_ee_audit_<id>`；`source.recordId = String(id)`；`occurredAt = created_at` 归一化 UTC（毫秒，丢弃亚毫秒）；`recordedAt = collectedAt = generatedAt`。
- `via` 实际值含 `web`（网页默认）、`token`、`agent`、`system`、`cli`、`client_credentials`；旧别名 `user` 按 `web` 兼容。principal 的 `type/id/authMethod` 按文档化规则推导；`actor_id` 缺失用占位符并披露。
- `detail` 只复制窄 allowlist（`tool, ok, duration_ms, code, version, harness, reported, package, role, roles, enabled, status, via, source, provider, mode, op, count, size, rows`）；`note/reason/title/args/before/after/ids` 等一律丢弃，**不回显 key 或 value**，只在 summary/limitations 给出 kept/dropped 计数。`parameters.redacted=true`、`source=platform_record`，不计算/不复制原始 args 哈希。
- `local.call` 拆出 `tool.name=local:<extension>/<tool>`、extension/version/target；`result.status` 取 `detail.ok`、`durationMs` 取 `duration_ms`、`errorCode` 取 `code`；弱保证写入 limitations。
- `result.status` **不是源事实**：仅按 `local.call` 的 `ok`、明确失败/拒绝动作名、或源码中“仅成功后写审计”的显式动作（`auth.login`、`auth.password_change`、`review.approve`、`access.request_approve`、`connection.request_approve`）推导；其余一律 `unknown`，禁止默认成功。unknown 数量在 limitations 披露。
- `review.approve/reject` 与 `access/connection.request_(approve|reject)` 映射 `approval.required=true`、`approvalId=audit:<id>`、`decidedBy=主体现有 id`、`decidedAt=occurredAt`；其余 `required=false/not-required`。自由文本 note 不入包，因此 `approval.reason` 通常缺失（不编造）。
- `connection.tool` 在源码里是启用/停用连接器工具及角色范围（`connections.go:769`），不是工具调用；映射为 `configuration`、不创建 tool 对象（旧映射的 `tool_execution` 口径已修正）。
- 未在 `actionCategories` 覆盖的动作归 `other`；`target` 为空省略 `resource`；`tool_execution` 类别缺工具名时用 `local:unrecorded`/`unrecorded-tool` 占位并披露；`source.component` 按 `local.call→api/local`、其余 `api/admin`；`productVersion` 取选项或 `/healthz`，否则 `unknown`。
- `controlCoverage` 为采集器按事件类别提出的候选（`8.1.4.3 a)/b)`、`8.1.7.3 b)`、`A.8.15`、`A.8.32`、`CC7.2`、`CC8.1`，均为现有控制映射中的合法 ID），需评估组复核；不是测评结论。
- `limitations` 自动包含：非认证声明、认证模式与 Bearer 假设、签名密钥模式、scope 排除、导出时链的边界、dsh-ee 源缺口（无 outcome/request_id/源端链/保留期、fail-open、弱保证）、派生字段、via/占位/缺失字段计数、detail 脱敏计数、源端截断、联表当前值、IP 与时钟、过滤/上限、产品版本未知、组织元数据占位、数据处置与控制覆盖复核等。缺失字段不被编造。

## 6. 签名与密钥

- 默认（未给 `--signing-key`）生成**临时 Ed25519 密钥**，私钥不落盘、不写入包；公钥嵌入 `integrity.signature.publicKeyPem` 供离线验签。**仅用于示例/演练**，limitations 会明确披露。生产必须用 `--signing-key`/`DSH_EE_AUDIT_SIGNING_KEY` 指向受保护的 PKCS8 PEM 私钥（HSM/离线/双人 custody），并把公钥指纹/公钥通过独立可信渠道固定给验证方。
- 签名配方沿用 [lib/integrity.mjs](../lib/integrity.mjs)：`canonicalJson(pack without integrity.signature.value)` 的 Ed25519 签名；链配方 `SHA-256(prevHash + "\n" + canonicalJson(event without integrity.hash))`。验签仅证明“导出后未改”，不证明源记录真实/完整。
- `keyId` 默认对持久公钥取 `key-<sha256(pubPem)前16位>`，或用 `--key-id` 显式指定；不会写入私钥内容。
- 自校验调用与 [scripts/verify-pack.mjs](../scripts/verify-pack.mjs) 相同的 `verifyPack`；退出 0 前已确认 schema、链、签名、导出文件哈希/大小、`events.jsonl` 与 `manifest.events` 一致、`SHA256SUMS` 覆盖、时间/保留期边界、`controlCoverage` 与控制映射一致。

## 7. 输出布局与验证

```
<out>/
  manifest.json   签名证据包（含 events、链、签名、limitations、controlCoverage、export.files）
  events.jsonl    一行一事件，与 manifest.events 同序
  README.txt      包含验证命令、chainId/headHash/keyId、完整 limitations
  SHA256SUMS      manifest.json / events.jsonl / README.txt 的 sha256
```

`export.files` 列出 `events.jsonl`、`README.txt`；`manifest.json` 自身不在 `export.files`（避免自引用），但被 `SHA256SUMS` 覆盖并由 `verify-pack` 校验与包体一致。`packageFormat=directory`、`compression=none`（不谎称已打 tar.gz/zip）。

```sh
node scripts/verify-pack.mjs examples/synthetic-audit-export/manifest.json
node scripts/verify-pack.mjs <out>/manifest.json --receipt <out>/verify-receipt.json
(cd <out> && sha256sum -c SHA256SUMS)
```

## 8. 脱敏、数据与测试

- 本 CLI 不采集“客户数据到本仓”；真实导出包含用户名、IP、target 等审计记录，按 `classification` 处置，禁止发布到公共仓库/工单附件；示例与测试全为合成数据。
- 输出写入前不落盘；写出后若自校验失败会保留文件并退出 1 供排查。`--out` 已有非空文件时默认拒绝，`--force` 只覆盖本工具的 4 个文件。
- 测试（`node --test`，零 npm 依赖）使用 [tools/mock-ee-server.mjs](../tools/mock-ee-server.mjs) + [examples/synthetic-audit-records.json](../examples/synthetic-audit-records.json)：覆盖字段映射、allowlist 丢弃、outcome/approval、分页/limit/过滤、cookie/Bearer/401/403、超时、空结果、重定向拒绝、分页停滞、非法记录、`--force`、持久密钥、篡改检测、合成示例与 `verify-pack`。mock 默认模拟原版 main 的 cookie-only 行为。
- 重新生成示例：`node tools/build-audit-export-example.mjs`（会生成新临时密钥，改变签名与 `SHA256SUMS`；正常校验无需重跑）。当前提交的合成导出见 [examples/synthetic-audit-export/](../examples/synthetic-audit-export/)。

## 9. 未解决项与边界

1. **原版 dsh-ee main 的审计查询仍是网页会话专属**：本 CLI 以 cookie 支持真实采集；纯 Bearer 自动化仍需网关或上游改动。这是产品缺口，不是本仓可单方面解决的。
2. **未在真实（经授权、脱敏）dsh-ee 实例上跑过**：本仓验证限于 mock HTTP server + 合成记录；真实部署的版本差异（`via` 新值、新动作、字段/权限变化）需先核对并更新映射。
3. **DSH 主机侧事件未接入本 CLI**：`approval/*`、会话与工具调用仍需按 [field-mapping.md](field-mapping.md) §3 单独采集后合并（或后续扩展）；本包 `scope.systems` 仅 `dsh-ee`。
4. **actionCategories 是快照**：新动作会落 `other`，需人工复核；`result.status` 只能基于动作名/`local.call` 的 `ok` 推导，大量 event 会是 `unknown`（这是诚实结果，不得当成功）。
5. **无法证明源端真实/完整**：导出时链与签名只防导出后被改；源端无哈希链/WORM/外部锚定、审计写失败 fail-open、无 request ID、时钟依赖均在 limitations 披露。生产需固定公钥、保护私钥、锚定 headHash 到 WORM/工单/时间戳并做抽样核对。
6. **自由文本与业务内容不入包**：`note/reason/args/before/after` 等被丢弃，只留计数；若审计需要这些，请按取证授权另存 restricted 原始件并单独审批，不要放宽默认 allowlist。
