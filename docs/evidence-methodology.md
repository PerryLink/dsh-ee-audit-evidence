# 企业审计证据方法学（取证 · 完整性 · 保留 · 导出）

> 2026-12-15｜配套：[audit-evidence-pack.schema.json](../schema/audit-evidence-pack.schema.json)、[source-field-mapping.yaml](../schema/source-field-mapping.yaml)、[field-mapping.md](field-mapping.md)、[audit-export.md](audit-export.md)、[../scripts/audit-export.mjs](../scripts/audit-export.mjs)、[../examples/synthetic-evidence-pack.json](../examples/synthetic-evidence-pack.json)、[../scripts/verify-pack.mjs](../scripts/verify-pack.mjs)
> **边界**：本方法学只定义模板、证据清单与可复算方法；不采集客户数据、不做认证结论；示例全为合成数据；不修改真实 `~/.dsh` 或 DSH 源码。
> 适用控制：等保 8.1.4.3 / 8.1.4.7 / 8.1.5.2 / 8.1.5.4 / 8.1.10.12；ISO 27001:2022 A.5.28 / A.5.33 / A.8.15 / A.8.16；SOC 2 CC7.2 / CC7.3 / CC7.4。见 [../mapping/control-mapping.yaml](../mapping/control-mapping.yaml) 的 AUD-01…AUD-06、OPS-02。

## 1. 原则（先读）

1. **先授权、后采集**：明确范围、时间窗、数据分类、采集人、审批单号、保留期与销毁方式；只读采集，不修改源系统，不删日志/数据"修复问题"。
2. **源事实与派生物分离**：`audit_logs` / 会话事件是源；规范化证据事件、哈希链、签名是派生物。派生物只能证明"自导出起未改"，**不能**证明源记录真实、完整或未被提前篡改；必须在 `limitations` 写明。
3. **默认脱敏**：证据包默认 `parameters.redacted=true`；禁止把令牌、Cookie、密码、主密钥、完整业务参数、未授权个人信息写入包或仓库；原始参数只在有法律/取证授权的 restricted 副本中单独保管。
4. **可复算**：链、签名、导出文件哈希、校验命令都必须可离线复算；不依赖单一工具或专有服务。
5. **诚实披露缺口**：dsh-ee 审计写失败 fail-open、端侧 `local.call` 弱保证、DSH 审批事件无参数/仅 open turn、无 request ID、无内置导出/保留、时钟依赖——这些是已知限制，不是"已解决"。
6. **最小化与保留平衡**：按《网络安全法》（2025 修正）第二十三条（三）相关网络日志留存**不少于 6 个月**；证据包建议 3 年（可配）；legal hold 优先于删除；删除须有审批与销毁回执。

## 2. 角色与流程（RACI 摘要）

| 步骤 | 负责人 | 产出 |
|---|---|---|
| 取证授权与范围 | 安全负责人 / 法务 / 审计员 | 授权单（范围、时间窗、目的、保留期、审批人） |
| 采集 | 平台/安全运维（只读） | 原始导出（`audit_logs` JSONL、会话导出 ZIP）与 sha256、采集日志 |
| 规范化与脱敏 | 采集人 + 复核人 | `events.jsonl`、字段映射记录、脱敏规则版本 |
| 链接与签名 | 证据保管人（双人） | `manifest.json` 哈希链 + Ed25519 签名 |
| 锚定与归档 | 证据保管人 / 审计员 | `verify-receipt.json`、锚定回执（WORM/工单/时间戳）、归档位置 |
| 审查/交付 | 审计员 / 测评机构 | 证据包 + 覆盖矩阵 + 审查签核 |
| 到期处置 | 记录保管人 + 审批人 | 销毁/续期工单与回执 |

## 3. 证据来源与采集

| 来源 | 采集方式（只读） | 备注 |
|---|---|---|
| dsh-ee `audit_logs` | `GET /api/admin/audit`（`audit.view`；`limit=200`；`before` 倒序翻页；`since/until` RFC 3339）；或只读 SQL | 记录时间窗、页数、首尾 id、每页 sha256；核对「写审计日志失败」日志 |
| dsh-ee `usage_logs` / `connection_calls` / `npm_downloads` | 只读 SQL / 报表导出（按版本核对字段） | 模型调用、连接器调用、安装审计的补充证据 |
| DSH 会话导出 | `GET /api/session.export?sessionId=<id>&includeDescendants=true` 或 Web `Download session log` | ZIP 含会话、子代理与附件；记录 sha256；含已提交事件 |
| DSH 主机会话 JSONL | 按持久化后端确定路径（由导出/诊断元数据给出，不猜路径）；只读复制 | 当前 JSONL 一行一事件；先留 sha256 再分析；主机管理员可改，尽快固化 |
| 配置与基线 | `dsh-ee config export --json`；DSH `cordis.patch.yml`、权限预设、沙箱后端/内核 ABI；`/readyz`、`/metrics`、`/healthz` | 证明"配置时点"与"运行状态" |
| 制品与供应链 | dsh-ee npm 源审核/扫描记录、离线包 `SHA256SUMS`、SBOM、镜像 digest | 对应 VUL-02、OPS-03 |
| 组织证据 | 工单、审批单、培训/演练记录、备份/恢复演练报告、机房/云商报告 | `org-only` 控制项 |

### 3.1 建议的采集命令模板

> 推荐直接用 `scripts/audit-export.mjs`（严格映射 + 分页 + 脱敏 + 链/签名 + 自校验；见 [audit-export.md](audit-export.md)）。原版 dsh-ee main 的 `GET /api/admin/audit` 只认网页会话 cookie（`dsh_ee_session`）+ `audit.view`，不接受 Bearer；下面的手工模板按 cookie 给出。

```bash
# ---- 0) 准备（示例；cookie/令牌从安全处读取，禁止写入命令历史/日志/仓库）----
export OUT="./evidence-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT/raw" "$OUT/normalized"
# SINCE/UNTIL 为 UTC RFC 3339，例如 2026-12-14T00:00:00Z
: "${DSH_EE_BASE:?}"; : "${DSH_EE_COOKIE:?}"; : "${SINCE:?}"; : "${UNTIL:?}"

# ---- 1) dsh-ee 审计分页拉取（limit=200，before=上一页最后一行 id）----
# 说明：以下为模板，按环境替换 jq/curl；生产建议用 scripts/audit-export.mjs 或脚本记录每页 sha256 与条数。
# 原版 main：cookie 认证（值形如 dsh_ee_session=...）；仅当网关/分支接受 Bearer 时才改用 Authorization 头。
curl -fsS -H "Cookie: $DSH_EE_COOKIE" \
  "$DSH_EE_BASE/api/admin/audit?since=$SINCE&until=$UNTIL&limit=200" \
  -o "$OUT/raw/audit-page-001.json"
# 下一页：取 logs 最后一条的 id 作为 before，重复直到返回空/不足 200 条。

# ---- 2) 采集辅助证据（时点快照）----
curl -fsS "$DSH_EE_BASE/readyz" -o "$OUT/raw/readyz.json"
dsh-ee version > "$OUT/raw/dsh-ee-version.txt" 2>&1 || true
curl -fsS -H "Cookie: $DSH_EE_COOKIE" "$DSH_EE_BASE/api/admin/audit?limit=1" \
  | sha256sum | tee "$OUT/raw/audit-api-probe.sha256"

# ---- 3) DSH 单会话导出（逐个会话；记录 sha256）----
# curl -fsS -H "Authorization: Bearer $DSH_SESSION_TOKEN" \
#   "$DSH_BASE/api/session.export?sessionId=$SID&includeDescendants=true" -o "$OUT/raw/dsh-session-$SID.zip"

# ---- 4) 原始文件哈希清单 ----
( cd "$OUT/raw" && sha256sum * > SHA256SUMS.raw )
```

> 采集期间尽量缩短窗口、避免高并发写入；如不能停机，记录采集起止时间并在 `limitations` 说明窗口内可能变化。`GET /api/admin/audit` 按 `id` 倒序分页，跨页去重以 `id` 为准；`scripts/audit-export.mjs` 会自动拒绝重定向、检测重复 id/分页停滞，并用明确退出码区分 401/403（3）、空结果（4）、超时/网络（5）与其它 API/协议错误（6）。

## 4. 规范化与脱敏

- 按 [field-mapping.md](field-mapping.md) 与 [source-field-mapping.yaml](../schema/source-field-mapping.yaml) 生成事件：
  - dsh-ee：`eventId=ev_ee_audit_<id>`；`principal`、`action`、`resource`、`parameters`、`result`、`approval` 按映射表；
  - DSH：`eventId=ev_dsh_<session>_<seq>`；`approval/asked` → `pending`/`unknown`，`approval/decided` → 对应 outcome；按 `callId` 关联工具调用/结果。
- **脱敏默认档（`default-v1`）**：
  1. 永不进入证据包：令牌/JWT/Cookie/密码/主密钥/API Key、完整 `.env`、会话附件原文（按需单独授权保管）；
  2. `detail` 仅保留 allowlist 字段；其余以摘要/哈希呈现；
  3. 工具参数：只留 allowlist 或 `sha256(canonicalJson(args))`；原始参数另存 restricted 并单独审批；
  4. `reason` 等自由文本：截断/摘要；必要时只留哈希；
  5. IP：默认保留用于归属（实验室）；生产可按组织策略截断或带盐哈希（需在 `export.redaction.rules` 写明）；
  6. 人员标识：保留稳定 ID；展示名/部门按最小化原则；
  7. 控制覆盖与 `limitations` 由分析师填写并复核。
- **检查**：对 `events.jsonl` 做敏感信息扫描（令牌前缀 `ee_at_`/`sk-`/`ee_npm_`、`Bearer `、`BEGIN PRIVATE KEY`、密码字段等）应为 0；人工抽样复核。

## 5. 完整性：规范化 JSON、哈希链与签名

### 5.1 规范化 JSON

采用 RFC 8785 风格的 canonical JSON：对象键按 UTF-16 码元字典序排序、无多余空白、UTF-8 编码、数组保序。本仓使用的值类型（字符串/布尔/有限数字/数组/对象/null）与 RFC 8785 一致；实现见 [../lib/integrity.mjs](../lib/integrity.mjs)。

### 5.2 事件哈希链（导出时计算）

```
genesisHash = "0" * 64
prevHash_0  = genesisHash
hash_i      = SHA-256( prevHash_i + "\n" + canonicalJson(event_i without integrity.hash) )
prevHash_i+1 = hash_i
headHash    = hash_last
```

- `event.integrity = { seq, prevHash, hash }`；`integrity.chain = { chainId, hashAlgorithm:"SHA-256", canonicalization, genesisHash, headHash, eventCount, hashRecipe }`。
- 顺序 = `events` 数组顺序（建议按 `occurredAt` 升序，同时保留 `source` 以便回查）。
- 链覆盖**整个事件对象**（除 `hash` 本身），包括 `parameters`、`approval`、`retention`、`source`；因此任何字段改动都会破坏链。

### 5.3 签名

```
signedPayload = canonicalJson( pack with integrity.signature.value removed )
value         = base64( Ed25519( signedPayload ) )
```

- `integrity.signature = { alg:"Ed25519", keyId, publicKeyPem, signedAt, payload, value }`。
- **生产**：私钥在 HSM/离线介质，双人授权；公钥通过可信渠道分发并在验证端**固定（pin）**；`keyId` 支持轮换与吊销；签名台账记录 keyId/时间/制品摘要/操作与复核人。
- 示例包的密钥是临时生成的合成密钥，仅用于演示验签流程；生产不能信任包内自带公钥。

### 5.4 外部锚定（弥补"导出时链"的局限）

导出时链无法证明源端记录真实/完整；至少做一项：

1. 把 `headHash` + 签名 + `verify-receipt` 写入**独立 WORM/对象锁/工单/时间戳服务**，形成独立时间证据；
2. 将证据包哈希写入变更/事件工单并保留审批流；
3. 定期（如每日/每周）导出并链式衔接（上一包 `headHash` 写入下一包 `scope` 或锚定记录），形成跨包连续性。

> 没有独立锚定时，应明确声明"链只防导出后被改"。

### 5.5 验证

```sh
node scripts/verify-pack.mjs examples/synthetic-evidence-pack.json
node scripts/verify-pack.mjs examples/synthetic-export/manifest.json
node validate.mjs
```

验证内容：schema 结构、事件链（seq/prevHash/hash/headHash/eventCount）、Ed25519 签名、导出文件 sha256/bytes、`SHA256SUMS`、`controlCoverage` 与控制映射一致性。验证通过后生成 `verify-receipt.json`（包含 packId、headHash、keyId、验证时间、工具版本、结果）。

## 6. 保留期与处置

| 对象 | 建议保留 | 依据 / 备注 |
|---|---|---|
| 相关网络日志（`audit_logs`、网关/访问日志等） | **≥ 180 天** | 《网络安全法》（2025 修正）第二十三条（三）"不少于六个月"；组织可更长；等保 8.1.5.4 d) 要求留存符合法律法规 |
| 证据包（`audit-evidence-pack`） | 建议 **1095 天（3 年）** | schema `retention.retentionDays ≥ 180`；按审计周期/合同调整；示例为 3 年 |
| 原始取证副本（restricted，含未脱敏参数） | 按案件/授权单独设定 | 更严格访问控制与加密；到期优先销毁 |
| 备份副本 | 与主数据协调 | 删除请求/保留到期需覆盖备份；legal hold 冻结删除 |

- **到期处置**：审批 → 生成销毁/续期工单 → 执行（加密擦除/介质销毁）→ 回执/证书归档；不得在 legal hold 或未结案期间销毁。
- **与删除请求的平衡**：审计日志因法律义务优先保留；个人信息删除请求按适用法律处理并记录依据。
- **保留期字段**：`retention.retainUntil`、`events[].retention`、`legalHold` 必须填写；导出时校验 `retainUntil` 晚于期间结束。

## 7. 导出格式与 SIEM/OTel 映射

**导出包（示例目录）**：

```
audit-evidence-pack/
├── manifest.json      # 签名证据包（本 schema；含 events、链、签名、覆盖、限制）
├── events.jsonl       # 每行一个规范化事件（顺序与 manifest.events 一致）
├── README.txt         # 包说明、验证命令、链头、警告
└── SHA256SUMS         # sha256sum -c SHA256SUMS（覆盖上述文件）
```

- 打包格式：`tar.gz`/`zip`/目录；编码 UTF-8。`scripts/audit-export.mjs` 直接写目录，因此如实声明 `packageFormat=directory`、`compression=none`（不谎称已打 tar.gz/zip）；手工示例包可按组织规范打包并保持 `export.files`/`SHA256SUMS` 一致。生产按 `export` 字段与组织规范执行。
- 导出不可变：生成后只读复制；如需修订，另发新版本包（新 `packId`/`generatedAt`），不得改旧包。
- **SIEM/OTel 映射（参考）**：`eventId`→事件 ID；`occurredAt`→`time`；`principal`→actor/主体；`action.verb/category`→activity/action；`resource`→object；`result.status`→outcome；`source`→产品/版本/记录引用；`approval`→审批字段；`integrity`→完整性扩展字段。外发时按 SIEM 字段做映射配置，不改变证据包原文。
- DSH 自身有 OTel 导出接缝，但**不是**组织级审计外发；dsh-ee 无 syslog/webhook（`audit/deliver` 未实现），本方法学的导出为外部补偿。

## 8. 质量检查与抽样

- [ ] 时间窗、时区（UTC）、采集起止、源版本、采集人、授权单号齐全；
- [ ] 若用 `scripts/audit-export.mjs`：退出码为 0、`verify-pack` 为 VALID、输出目录不含 cookie/token/私钥；非零退出码（3 认证、4 空结果、5 网络/超时、6 上游/协议）已按 [audit-export.md](audit-export.md) 处理并记录；
- [ ] 分页无缺页/重复（按 id 去重；首尾 id 与条数记录）；与 `/admin/audit` 抽样核对；
- [ ] DSH 会话导出可打开、`approval/asked` 与 `decided` 成对（按 `approvalId`），与 `callId` 工具调用关联；
- [ ] 脱敏扫描 0 命中；无客户数据/真实密钥；`parameters.redacted` 与 `export.redaction` 一致；
- [ ] 链与签名校验通过；`headHash` 已锚定；
- [ ] `controlCoverage` 的 `controlId` 存在于控制映射；每个控制项标注事件或缺口；
- [ ] `limitations` 覆盖：非认证、合成/脱敏、导出时链边界、审计可能漏记、审批参数关联、无 request ID、时钟、文档漂移等；
- [ ] 保留期与 legal hold 正确；归档位置、访问控制与销毁日期已登记。

## 9. 常见反模式（不要做）

- 把证据包当作"已通过等保/ISO/SOC 2"的证明（**它只是证据模板**）。
- 用删除/清空审计或会话日志来"修复"故障或告警（违反审计保护与取证原则）。
- 直接信任聚合站的"已修复"或包内自带公钥；未核验上游 commit/GHSA 或未固定公钥。
- 在证据包/工单/仓库中写入令牌、Cookie、主密钥、完整 `.env`、客户业务数据或未授权个人信息。
- 只在本地保留链与 headHash，不做外部锚定/WORM，却宣称"防篡改"。
- 忽略 dsh-ee 审计 fail-open、端侧弱上报、DSH 审批仅 open turn/仅一次性/无参数等限制。
- 用 `danger-full-access` + `never` 作为默认权限预设来"省事"（与最小权限/审批要求相冲突）。

## 10. 来源（2026-12-14 取数）

- dsh-ee 架构 §6 审计数据模型：<https://github.com/hikariming/dsh-ee/blob/main/docs/architecture.md>
- dsh-ee 运维 §6/§7/§12：<https://github.com/hikariming/dsh-ee/blob/main/docs/operations.md>
- dsh-ee `audit.go`（store）：<https://github.com/hikariming/dsh-ee/blob/main/server/internal/store/audit.go>
- dsh-ee `audit.go`（API 与动作/查询）：<https://github.com/hikariming/dsh-ee/blob/main/server/internal/api/audit.go>
- dsh-ee `local_ext.go`（local.call 弱保证）：<https://github.com/hikariming/dsh-ee/blob/main/server/internal/api/local_ext.go>
- DSH 审批与限制：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/approval.md>、<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/packages/interaction/user-approval/README.md>
- DSH 会话与持久化：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/session.md>、<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/persistence.md>
- DSH 会话导出：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/packages/session-query/session-log-export/README.md>
- 《网络安全法》（2025 修正）：<https://flk.npc.gov.cn/detail?title=%E4%B8%AD%E5%8D%8E%E4%BA%BA%E6%B0%91%E5%85%B1%E5%92%8C%E5%9B%BD%E7%BD%91%E7%BB%9C%E5%AE%89%E5%85%A8%E6%B3%95&id=021e7d7684474107b8f3febbb1c4f8b5>
- GB/T 22239-2019：<https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=BAFB47E8874764186BDB7865E8344DAF>
- ISO/IEC 27001:2022：<https://www.iso.org/standard/27001>
- AICPA 2017 TSC（2022 PoF）：<https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022>
