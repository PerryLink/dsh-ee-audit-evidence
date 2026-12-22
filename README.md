# DSH / dsh-ee 企业审计证据 MVP：等保三级 × ISO 27001 × SOC 2 + LTS 策略

> **发布状态（2026-12-21）**：GitHub https://github.com/PerryLink/dsh-ee-audit-evidence 已发布（最新 tag v0.1.1）；npm https://www.npmjs.com/package/dsh-ee-audit-evidence 已发布（2026-12-21 bootstrap）。本文中“未发布/未 push”是 MVP 定稿时的历史表述。
>
> **2026-12-15 本地增量（未发布/未 push）**：新增可执行审计导出 CLI `scripts/audit-export.mjs`（`GET /api/admin/audit` 分页 → 严格映射 → 哈希链 + Ed25519 签名 → `manifest.json`/`events.jsonl`/`README.txt`/`SHA256SUMS` → 自校验）、本机 mock server 测试与 CLI 合成导出 `examples/synthetic-audit-export/`。


> 2026-12-15｜基线：DSH `dsh-v0.3.0-rc.2` + dsh-ee `origin/main`（2026-11-12 文档核对点 `20aafbb`）
> **一句话**：把 dsh-ee 的 `audit_logs` 与 DSH 的 `approval/*`/会话事件，做成**可映射、可校验、可保留、可交付**的审计证据包；并给出 0.3.x 的 **LTS 版本基线 / CVE 回补 / 签名离线包 / 升级演练 / 回滚** 可执行策略。
> **边界**：模板/证据清单/方法学；**不采集客户数据**（示例全为合成数据）、**不构成认证结论**、不发布/不 push、不修改 `/home/yy/deepseek-harness` 或真实 `~/.dsh`。

<!-- automd:npm-downloads -->
> npm 累计下载量：**330**（2026-12-21 至 2026-12-21，[官方 API 核验](https://api.npmjs.org/downloads/point/2026-12-21:2026-12-21/dsh-ee-audit-evidence)；npm 官方口径，含 CI/镜像/爬虫）
<!-- /automd:npm-downloads -->

## 0. 交付物一览（验收对照）

| 要求 | 交付物 | 状态 |
|---|---|---|
| 等保三级 + ISO 27001 + SOC 2 控制项映射表（YAML/CSV，≥20 条） | [mapping/control-mapping.yaml](mapping/control-mapping.yaml)、[mapping/control-mapping.csv](mapping/control-mapping.csv) | **34 条**（等保 82 / ISO 66 / SOC 2 23 个不重复控制项引用）；YAML 为唯一源，CSV 由脚本生成并校验一致 |
| 审计证据包 schema（JSON） | [schema/audit-evidence-pack.schema.json](schema/audit-evidence-pack.schema.json)、[schema/source-field-mapping.yaml](schema/source-field-mapping.yaml)、[docs/field-mapping.md](docs/field-mapping.md) | 事件 ID、主体、时间、动作、工具、参数、结果、审批、哈希链/签名、保留期、导出格式齐全；含 dsh-ee `audit_logs` 与 DSH approval 事件逐字段映射 |
| 可执行审计导出 CLI | [scripts/audit-export.mjs](scripts/audit-export.mjs)、[lib/ee-audit-map.mjs](lib/ee-audit-map.mjs)、[docs/audit-export.md](docs/audit-export.md)、[examples/synthetic-audit-export/](examples/synthetic-audit-export/) | 分页读取 `GET /api/admin/audit`、严格字段映射与 allowlist 脱敏、明确退出码（认证/超时/空结果等）、哈希链 + Ed25519 签名、写出 4 个文件并用 `verify-pack` 核心自校验；测试用本机 mock HTTP server + 合成记录 |
| 可验证示例（合成数据） | [examples/synthetic-evidence-pack.json](examples/synthetic-evidence-pack.json)、[examples/synthetic-export/](examples/synthetic-export/)、[examples/synthetic-audit-export/](examples/synthetic-audit-export/) | 7 事件模板示例 + 12 事件 CLI 导出（mock dsh-ee 合成记录）；均为真实 SHA-256 链 + Ed25519 签名、`events.jsonl`/`manifest.json`/`README.txt`/`SHA256SUMS`；离线可验证 |
| LTS 策略（可执行检查清单） | [lts/LTS-POLICY.md](lts/LTS-POLICY.md)、[lts/lts-checklist.yaml](lts/lts-checklist.yaml)、[lts/cve-backport-drill.md](lts/cve-backport-drill.md) | 版本基线/支持周期/CVE 回补/签名离线包/升级演练/回滚；**28 项**可执行清单（26 项阻断）；CVE-2026-150619 回补演练 |
| 方法学 | [docs/evidence-methodology.md](docs/evidence-methodology.md) | 取证、脱敏、哈希链/签名、锚定、保留、导出、SIEM 映射、反模式 |
| 校验与测试 | [validate.mjs](validate.mjs)、[scripts/verify-pack.mjs](scripts/verify-pack.mjs)、[test/audit-export.test.mjs](test/audit-export.test.mjs) | 检查 YAML/JSON/必填字段/CSV 同步/schema 负例/链与签名/导出文件/CLI 合成导出/package scripts/链接；`node --test` 覆盖映射、分页、认证/超时/空结果退出码、脱敏、篡改检测；`--online` 检查可达性 |

## 1. 结论：真正的缺口在哪（按优先级）

1. **dsh-ee 没有审计导出、保留期与外发**：只有 `GET /api/admin/audit` 查询（`audit.view`，`limit≤200`，倒序 `before` 翻页），无导出 API、无 syslog/webhook、无保留期；`audit/deliver` 扩展点"有人要才做"（`docs/access-control.md` §6.4；`docs/roadmap.md` 待办；`docs/operations.md` §12 自认未实现）。→ 本仓给出**可执行外部采集 CLI**（[scripts/audit-export.mjs](scripts/audit-export.mjs)）+ 证据包 schema 作为补偿，但**不改变产品缺口**。另：原版 main 的审计查询是网页会话 cookie（`dsh_ee_session`）+ `audit.view` 专属，不接受 Bearer（2026-12-15 复核 `8036b15`）；纯令牌自动化仍需网关或上游改动。
2. **审计无源端完整性保护**：`audit_logs` 是普通数据库行，无哈希链/HMAC/WORM/外部锚定；DSH 会话是端侧 JSONL（应用层追加不重写，但主机管理员可改）。→ 证据包的链与签名在**导出时**计算，只证明"导出后未改"；需独立锚定（WORM/工单/时间戳）。
3. **DSH 主机行为缺组织级审计**：dsh-ee 审计覆盖控制面动作，DSH 的工具执行/Shell/文件操作只在会话日志；`POST /api/local/audit` 的 `local.call` 是**弱保证**（本机进程可不问、不报；`local_ext.go` 注释明说）。→ 需要端点采集/EDR/终端日志补偿。
4. **DSH 审批能力比想象中弱**：`approval/asked`+`approval/decided` 是 **log-only**、仅 open turn 内有效、只有 `allowed-once`（无 allow-always/授权存储/撤销）、**请求不携带工具参数**（需按 `callId` 关联）、pending 审批是进程内状态；**跨回合审批为 deferred（未实现）**。→ 不能把"跨回合审批"写进控制宣称。
5. **审计字段缺 outcome / request ID**：`audit_logs` 无成功失败列（失败需按 action 名或 `detail.ok` 推导）、无请求 ID/追踪 ID；`actor/target/client` 写入有字符截断；审计写失败 **fail-open**（只写 Warn 日志，不阻断业务），可能漏记。
6. **没有 LTS / CVE 回补 / 安全公告**：当前 DSH 最新为 **0.3.0-rc.2 预发布**，不满足 LTS 准入；无 LTS 分支、无 CVE 回补、无签名补丁、无 EOL 公告；`dsh-cve`/`dsh-vulnerability` 仅 0.0.1 占位。**CVE-2026-150619**（`deepseek-harness ≤0.2.3-alpha.4`，`seatbeltProfileArgs` 信息泄露）已进 NVD，但 GHSA 聚合数据**未给出修复版本**，必须核实后才能宣称修复。
7. **备份/升级/回滚无内置工具**：dsh-ee 无内置备份/恢复/自动回滚/降级迁移；跨大版本回滚建议用升级前备份恢复新库，回滚后 `ee_at_` 令牌可能不可用；离线包只有 `SHA256SUMS`（无企业签名）；无 CI 升级测试。→ LTS 策略补齐签名、演练与回滚清单。
8. **法务与留存硬约束未落地**：《网络安全法》（2025 修正，2026-01-01 施行）第二十三条（三）要求相关网络日志留存**不少于六个月**；第二十四条要求漏洞补救、及时告知用户并按规定报告。dsh-ee 保留期设置未实现。
9. **文档漂移**：`dsh-ee docs/architecture.md` §6 写"没有指标（Prometheus）"，而 `docs/operations.md` §7.1 记录了可选的 `/metrics`；需以部署版本实测为准。
10. **映射结果非常诚实**：34 条中 **0 条 `supported`、19 条 `partial`、9 条 `gap`、6 条 `org-only`** —— 当前没有任何控制项能仅靠产品直接产出完整审计证据；这正是企业审计证据的真空白（与 2026-12-14 市场复核的"早期/碎片 → 真空白"结论一致）。

> 定位：**只做 dsh-ee 的增量/独立证据层，不做第二套控制面、不做第 N 个扫描器、不做离线打包器**；LTS 只加策略/回补/签名/演练层，建立在 dsh-ee 离线包之上。

## 2. 快速开始

```sh
cd 04-build/dsh-gap-mvp-2026-12-15/enterprise
node validate.mjs                 # 离线全量校验（YAML/CSV/schema/链/签名/导出/CLI 合成导出/链接）
node --test                       # 本地 mock HTTP server + 合成记录测试（零真实凭据/无外部网络）
node validate.mjs --online        # 额外检查来源 URL 可达性（bot 拦截会警告，不误报失败）
node scripts/verify-pack.mjs examples/synthetic-evidence-pack.json
node scripts/verify-pack.mjs examples/synthetic-export/manifest.json
node scripts/verify-pack.mjs examples/synthetic-audit-export/manifest.json
node scripts/audit-export.mjs --help      # 可执行审计导出 CLI
node tools/build-audit-export-example.mjs # 重新生成 CLI 合成导出（临时签名密钥；正常校验无需重跑）
node tools/build-mapping.mjs --check      # CSV 与 YAML 是否同步（不一致时去掉 --check 重新生成）
(cd examples/synthetic-export && sha256sum -c SHA256SUMS)
(cd examples/synthetic-audit-export && sha256sum -c SHA256SUMS)
```

依赖：Node 22+（本机 Node 24 实测），**零 npm 依赖**；测试用内置 `node:test` + 本机回环 mock HTTP server（[tools/mock-ee-server.mjs](tools/mock-ee-server.mjs)），不连真实 dsh-ee、不需要真实凭据；YAML 由本仓受限解析器 `lib/mini-yaml.mjs` 解析（仅支持本仓使用的安全子集，不支持锚点/块标量/流式映射，遇不支持语法报错）。

## 3. 控制项映射（34 条）

- **框架**：等保三级 GB/T 22239-2019 第三级安全通用要求 8.1；ISO/IEC 27001:2022 Annex A（A.5–A.8）；AICPA 2017 TSC（2022 修订要点，CC1–CC9 + A1/C1）。等保条款号已对照 GB/T 22239-2019 标准正文 PDF 提取文本核对（2026-12-14；涵盖 8.1.4.1/8.1.4.2/8.1.4.3/8.1.5.4/8.1.7.3/8.1.10.x 等；正式使用前请复核标准正文与最新版本）。
- **每行字段**：`id`、`title`、`dengbao[]`、`iso27001[]`、`soc2[]`、`capability`（DSH/dsh-ee 已有能力）、`evidenceSource`（证据来源）、`gap`（缺口）、`collection`（取证命令/操作）、`artifact`（产物）、`status`（`supported`/`partial`/`gap`/`org-only`）、`ownerScope`、`sources`（引用 `meta.sources` 的 30 个来源）。
- **分布**：`partial` 19、`gap` 9、`org-only` 6、`supported` 0；覆盖 IAM 6、AUD 6、APR 1、CHG 2、VUL 3、CRY 2、DAT 3、OPS 6、ORG 5 = **34**。
- **怎么用**：先按组织范围裁剪（SoA/定级对象/云扩展要求另加），逐行填责任人/证据位置/结论；`gap` 行转为整改项或补偿控制；`org-only` 行走组织证据；不要把模板当作测评/认证结论。标准正文与产品版本变化时请复核条款号与实现。
- 完整条款、命令与产物见 [mapping/control-mapping.yaml](mapping/control-mapping.yaml)；CSV 版本见 [mapping/control-mapping.csv](mapping/control-mapping.csv)。

## 4. 审计证据包（schema + 示例 + 校验）

### 4.1 Schema 字段（`audit-evidence-pack` v0.1.0）

- **包级**：`schemaVersion`、`packType`、`packId`、`generatedAt`、`generator`、`organization`、`scope`（系统/主机/时间窗/框架/排除项）、`classification`、`export`（格式/打包/编码/压缩/脱敏/文件哈希）、`retention`（策略/类别/天数≥180/到期/legalHold/依据/处置）、`integrity`（链+签名+验证命令）、`events[]`、`controlCoverage[]`、`limitations[]`。
- **事件级（每事件必填）**：`eventId`、`occurredAt`、`recordedAt`、`principal`（类型/ID/用户名/角色/认证方式/IP/令牌 ID/会话）、`action`（category+verb）、`tool`（名称/callId/插件/扩展/版本/沙箱模式/审批策略；非工具事件为 `null`）、`parameters`（默认脱敏，可含 allowlist 值/摘要/参数 sha256）、`result`（status/errorCode/durationMs）、`approval`（required/approvalId/policy/decision/decidedBy/decidedAt/reason）、`resource`、`source`（dsh-ee/dsh-host、组件、版本、记录类型、`recordId`、`sourceSeq`）、`integrity`（seq/prevHash/hash）、`retention`（class/retainUntil/legalHold）。
- **校验**：`node scripts/verify-pack.mjs <pack>` 校验 schema、事件链、Ed25519 签名、导出文件哈希/大小、`events.jsonl` 与 `manifest.events` 一致、`manifest.json` 副本、`SHA256SUMS`、时间/保留期边界、`controlCoverage` 与映射一致性；`--receipt <file>` 生成验证回执。
- **占位符**：schema 的 `$id`（`https://example.invalid/...`）与示例联系邮箱是可替换占位符；生产部署请改为组织自己的 schema URL/联系邮箱。示例签名公钥是临时合成密钥，生产验签必须固定可信公钥。

### 4.2 完整性配方（详见 [docs/evidence-methodology.md](docs/evidence-methodology.md)）

```
genesisHash = "0" * 64
prevHash_0  = genesisHash
hash_i      = SHA-256( prevHash_i + "\n" + canonicalJson(event_i without integrity.hash) )
headHash    = hash_last
signature   = base64( Ed25519( canonicalJson(pack without integrity.signature.value) ) )
```

- canonical JSON：键排序、UTF-8、无多余空白（RFC 8785 风格；实现见 `lib/integrity.mjs`）。
- 示例 `examples/synthetic-evidence-pack.json` 的 `headHash` 与签名均真实可验；`examples/synthetic-export/` 与 CLI 生成的 `examples/synthetic-audit-export/` 都是实际导出的 `manifest.json` + `events.jsonl` + `README.txt` + `SHA256SUMS`。
- **重要限制**：链与签名在导出时计算，只证明导出后未改，不证明源端记录真实/完整；生产必须固定公钥、保护私钥（HSM/离线、双人），并把 `headHash`/回执锚定到 WORM/工单/时间戳。

### 4.3 源映射（dsh-ee `audit_logs` ↔ DSH approval/session）

- dsh-ee 源字段（`store.AuditLog`）：`id, actor_id, actor_name, action, target, detail, ip, via, token_id, client, created_at`（+ 查询期 `actor_display_name`、`actor_department`）；`via` 实际值含 `web`（网页默认，旧别名 `user`）、`token`、`agent`、`system`、`cli`、`client_credentials`；API 为 `GET /api/admin/audit?before=&limit=&action=&actor=&via=&q=&since=&until=`（`prm` = 网页会话 cookie `dsh_ee_session` + `audit.view`，limit≤200；原版 main 不接受 Bearer，详见 [docs/audit-export.md](docs/audit-export.md) §2.1）。
- 映射规则（2026-12-15 复核）：`connection.tool` 在源码中是启用/停用连接器工具与角色范围，归 `configuration` 而非 `tool_execution`；`result.status` 默认 `unknown`（仅明确失败/拒绝动作、`local.call` 的 `ok` 与少数“仅成功后写审计”的显式动作推导），禁止默认 success；`detail` 仅 allowlist，`note/reason` 等自由文本完全丢弃并计数。
- DSH 源事件：`approval/asked {id, toolName, callId?, reason?}` 与 `approval/decided {id, outcome}` 按 `id` 配对；`eventId=ev_dsh_<session>_<seq>`；参数经 `callId` 关联工具调用，不可得时 `parameters.source=not_available`。
- 完整逐字段表与缺口见 [docs/field-mapping.md](docs/field-mapping.md) 与 [schema/source-field-mapping.yaml](schema/source-field-mapping.yaml)。

### 4.4 导出格式与保留

- 导出包：`manifest.json`（签名证据包）+ `events.jsonl`（一行一事件）+ `README.txt` + `SHA256SUMS`；打包 `tar.gz`/`zip`/目录；UTF-8；详见方法学第 7 节。CLI 直接写目录，如实声明 `packageFormat=directory`、`compression=none`。
- 保留：`retention.retentionDays ≥ 180`（网安法下限）；证据包示例 **1095 天（3 年）**；`legalHold` 优先；到期审批+销毁回执；相关网络日志建议 ≥6 个月并纳入备份。

### 4.5 可执行审计导出 CLI（`scripts/audit-export.mjs`）

> 完整用法、认证假设、退出码、映射与安全说明见 [docs/audit-export.md](docs/audit-export.md)；本节只列验收要点。

```sh
# 凭据从受控环境/secret manager 读取；原版 dsh-ee main 需要 audit.view 网页会话 cookie，不接受 Bearer
export DSH_EE_BASE_URL='https://example.invalid'
export DSH_EE_COOKIE='dsh_ee_session=<from an authorized audit.view web session>'
node scripts/audit-export.mjs \
  --base-url "$DSH_EE_BASE_URL" --cookie "$DSH_EE_COOKIE" \
  --out ./audit-export-2026-12-15 --since 2026-12-14T00:00:00Z --until 2026-12-15T00:00:00Z \
  --page-size 200 --signing-key ./keys/audit-signing-key.pem --key-id audit-key-2026 \
  --org-name 'Example Org' --tenant-id tenant-001 --environment production
node scripts/verify-pack.mjs ./audit-export-2026-12-15/manifest.json
```

- **选项**：`--base-url`（`DSH_EE_BASE_URL`）、`--token`（`DSH_EE_TOKEN`，Bearer token，不打印；仅网关/分支/后续版本接受）、`--cookie`（`DSH_EE_COOKIE`，原版 main 的 `dsh_ee_session`；裸值自动加前缀）、`--out`、`--since`/`--until`（RFC 3339 或 `YYYY-MM-DD`，UTC）、`--limit`（最新匹配记录上限）、`--page-size`（1–200）、`--action`/`--actor`/`--via`/`--q`；另有 `--signing-key`/`--key-id`/`--ephemeral-key`、组织/分类/保留/主机/版本/操作者/limitation/`--force`/`--help` 等，详见 [docs/audit-export.md](docs/audit-export.md) §3.1。
- **认证假设**：原版 dsh-ee main（`8036b15`，2026-11-25）把 `GET /api/admin/audit` 注册为 `prm`（`requireUser` + `audit.view`），**不接受 `Authorization: Bearer`**；`--token` 是对网关/分支/后续 Bearer 支持的显式假设，单独用会对原版 main 返回 401 → 退出码 3。真实采集请用 `--cookie`；本 CLI 不实现登录/令牌签发，不修改 dsh-ee。
- **退出码**：`0` 成功并自校验通过；`1` 内部/写后校验失败；`2` 用法/配置错误；`3` 认证/授权失败（401/403）；`4` 空结果（不写包）；`5` 网络/超时；`6` 上游/协议错误（非 401/403 HTTP、3xx 拒绝跟随、非 JSON、形状不符、重复 id/分页停滞、源记录无法严格映射）。
- **分页/限制**：`id DESC` + `before` 游标；空页或不足 `page-size` 停止；重复 id / 不前进 / 非法 id 直接中止；`--limit` 取最新匹配记录，触达即停并在 `limitations` 披露可能不完整；`--since/--until` 既透传也在本地复核。
- **完整性/输出**：`lib/ee-audit-map.mjs` 严格映射（缺失字段省略或文档化占位并计数，不编造）；`lib/integrity.mjs` 链 + Ed25519；写 `manifest.json`/`events.jsonl`/`README.txt`/`SHA256SUMS` 后调用与 `verify-pack.mjs` 相同的 `verifyPack` 自校验。默认使用临时签名密钥并在 `limitations` 披露；生产用 `--signing-key`（PKCS8 Ed25519）并固定公钥。
- **安全**：凭据只放请求头，不打印、不落盘、错误信息脱敏；拒绝重定向；`--base-url` 禁止内嵌凭据；明文 HTTP 仅允许回环测试（非回环告警并披露）；非空 `--out` 默认拒绝、`--force` 只覆盖本工具 4 个文件。
- **测试/合成示例**：`node --test` 用 [tools/mock-ee-server.mjs](tools/mock-ee-server.mjs) + [examples/synthetic-audit-records.json](examples/synthetic-audit-records.json)（合成数据、仅回环、无真实凭据）覆盖 cookie/Bearer/401/403、超时、空结果、`--limit`/`--page-size`、过滤、重定向、分页停滞、非法记录、持久密钥、篡改检测与 `verify-pack`；`examples/synthetic-audit-export/` 是 CLI 对该 mock 的真实导出（12 事件）。

## 5. LTS 策略摘要（详见 [lts/LTS-POLICY.md](lts/LTS-POLICY.md)）

- **当前状态**：0.3.0-rc.2 是预发布，**不能激活 LTS**；`0.3.x-lts` 待 0.3.x GA 并按 5 项准入条件建立。
- **支持周期（建议默认）**：GA 起 0–12 月 Full（Critical/High/Medium + 阻断缺陷）、13–24 月 Security-only（Critical/High）、EOL 前 ≥90 天公告、24 月 EOL；新 LTS GA 后 N-1 至少重叠 6 个月。
- **CVE 回补**：NVD/GHSA/上游/插件多源；SLA（Critical 24h 分诊/72h 修复；High 72h/7d；Medium 7d/下个窗口；Low 下个周期）；修复优先级 **上游升级 > 上游/企业回补 > 配置缓解 > 风险接受**；严禁轻信聚合站修复版本；补丁须最小 diff + 双人评审 + 安全/核心/升级/回滚测试 + 公告与客户通知（网安法第二十四条）。
- **签名离线包**：基于 dsh-ee 离线包（镜像 + `install.sh` + `SHA256SUMS`）增加 Ed25519 分离签名、双人复核、可信公钥固定、介质摆渡与验签导入、SBOM/镜像 digest、密钥托管与轮换；不重做离线打包器。
- **升级演练**：季度 + 每次 LTS 发布前；预检/验签/备份（DB + `DSH_EE_DATA_DIR` + `.env`）→ `install.sh` → `/healthz`、`/readyz`、登录、tarball、模型、`/admin/audit`、DSH 审批成对与沙箱/权限预设 → 报告与证据包。
- **回滚**：触发判据与授权 → 现场保全 → 同线回退（旧包 + 原 `.env`）或跨大版本用备份恢复新库；注意无自动回滚/降级迁移、`ee_at_` 令牌可能不可用、DB 不降级 → 回滚后验证与复盘。
- **检查清单**：[lts/lts-checklist.yaml](lts/lts-checklist.yaml) 共 **28 项**（基线 5、CVE 6、签名 4、升级 5、回滚 4、EOL 2、证据 2；26 项阻断），每项含 cadence/owner/命令/期望/证据/引用；ID 与 LTS-POLICY 第 10 节摘要表一致（validator 检查）。
- **CVE 演练**：见 [lts/cve-backport-drill.md](lts/cve-backport-drill.md)（CVE-2026-150619 事实、平台影响矩阵、修复路径、测试用例、公告模板、60–90 分钟桌面演练与关闭标准）。

## 6. 范围与边界（请保留）

- **不碰客户数据**：仓库内全部事件/主体/主机/IP/ID 均为合成；采集只读、需授权；CLI 不打印/不落盘凭据；测试只用本机回环 mock server + 合成记录；仓库不含真实令牌、Cookie、主密钥、`.env` 或业务数据。
- **不做认证结论**：不是等保测评、ISO 27001 认证、SOC 2 报告或法律意见；不构成对任何产品安全性的背书；测评/认证须由具备资质的机构出具。
- **不发布、不 push**：仅本地产出；未修改 `/home/yy/deepseek-harness`、`dsh-ee` 仓库或真实 `~/.dsh`；未接触真实 dsh-ee 实例或任何客户环境。
- **不重建控制面/打包器/扫描器**：只做 dsh-ee/DSH 的增量证据层与 LTS 策略层。
- **外部事实快照**：2026-12-14 取数、2026-12-15 复核 dsh-ee main `8036b15`（NVD/GHSA、dsh-ee 文档与源码、DSH rc.2 文档/源码、标准/法律页面）；使用前请复核，尤其 CVE 修复版本、dsh-ee PR 合入状态与审计查询认证方式。

## 7. 文件树

```
enterprise/
├── README.md
├── package.json                     # scripts: validate / test / verify / export:audit / build-mapping / build:audit-example
├── validate.mjs                     # 全量校验（YAML/CSV/schema/链/签名/导出/CLI 合成导出/package scripts/链接）
├── lib/
│   ├── mini-yaml.mjs                # 受限 YAML 子集解析器（零依赖）
│   ├── csv.mjs                      # RFC 4180 CSV 编解码
│   ├── json-schema-lite.mjs         # JSON Schema 2020-12 子集校验
│   ├── integrity.mjs                # canonical JSON / SHA-256 链 / Ed25519
│   ├── verify-pack-core.mjs         # 证据包校验核心
│   └── ee-audit-map.mjs             # dsh-ee audit_logs → 证据事件严格映射（outcome/approval/allowlist/占位符）
├── mapping/
│   ├── control-mapping.yaml         # 34 条控制映射（唯一源）
│   └── control-mapping.csv          # 由 YAML 生成，校验同步
├── schema/
│   ├── audit-evidence-pack.schema.json
│   └── source-field-mapping.yaml    # 源字段 → 证据事件映射（含 auth/via/outcome/connection.tool 修正）
├── examples/
│   ├── synthetic-evidence-pack.json # 7 事件、链+签名示例
│   ├── synthetic-export/            # manifest.json / events.jsonl / README.txt / SHA256SUMS
│   ├── synthetic-audit-records.json # 12 条合成 dsh-ee audit_logs（mock server + CLI 示例共用）
│   └── synthetic-audit-export/      # CLI 对该 mock 的真实导出（manifest/events/README/SHA256SUMS）
├── docs/
│   ├── field-mapping.md             # dsh-ee/DSH 字段映射详解
│   ├── evidence-methodology.md      # 取证/脱敏/链/保留/导出方法学
│   └── audit-export.md              # 可执行审计导出 CLI 用法/认证假设/退出码/映射/安全/未解决项
├── lts/
│   ├── LTS-POLICY.md                # LTS 策略（基线/周期/CVE/签名/升级/回滚）
│   ├── lts-checklist.yaml           # 28 项可执行检查清单
│   └── cve-backport-drill.md        # CVE-2026-150619 回补演练
├── scripts/
│   ├── verify-pack.mjs              # 单包离线校验 CLI
│   └── audit-export.mjs             # 可执行审计导出 CLI（分页/映射/签名/自校验/退出码）
├── test/
│   └── audit-export.test.mjs        # node --test：映射单测 + 本机 mock server CLI 集成/退出码/脱敏/篡改
└── tools/
    ├── build-mapping.mjs            # YAML → CSV（--check）
    ├── build-example.mjs            # 重新生成模板示例（临时签名密钥，不落盘）
    ├── mock-ee-server.mjs           # 本机回环 mock dsh-ee 审计 API（合成数据；测试/示例用）
    └── build-audit-export-example.mjs # 用 CLI + mock server 重新生成 CLI 合成导出
```

## 8. 验证记录（本机 Node v24.22.3 实测）

- `node validate.mjs`：**PASS**（0 errors / 1 warning；含映射 34 行、CSV 同步、schema 正例 + 10 个负例被拒、模板示例与 CLI 合成导出 `examples/synthetic-audit-export` 的链/签名/导出文件/`SHA256SUMS`/manifest 一致、source-field-mapping 覆盖、28 项清单与策略 ID 一致、package.json scripts/bin、85 个相对链接存在、39 个唯一 URL https 语法有效）。
- `node --test`（= `npm test`）：**29/29 通过**（约 4–5.5 s；映射单测 15 项 + CLI/mock 集成 14 项；覆盖字段映射、allowlist 丢弃、outcome/approval、分页/`--limit`/过滤、cookie/Bearer/401/403/超时/空结果/重定向/分页停滞/非法记录、`--force`、持久密钥、env 回退、篡改检测、合成示例与 `verify-pack`）。
- `node scripts/verify-pack.mjs examples/synthetic-evidence-pack.json`：**VALID**；`examples/synthetic-export/manifest.json`：**VALID**；`examples/synthetic-audit-export/manifest.json`：**VALID**（12 events，headHash `0dc8587c8cb5a23af92fe66dbbb87bc42764440bea5828f83c34122ddba70642`，keyId `lab-ephemeral-2026-12-14`）。
- `(cd examples/synthetic-export && sha256sum -c SHA256SUMS)` 与 `(cd examples/synthetic-audit-export && sha256sum -c SHA256SUMS)`：`manifest.json`、`events.jsonl`、`README.txt` 全部 OK。
- `node tools/build-audit-export-example.mjs`：重新生成 CLI 合成导出并自校验 **PASS**（mock server，cookie 模式，12 events，5 页 `page-size=3`）；未使用真实 dsh-ee 或真实凭据。
- `node tools/build-mapping.mjs --check`：CSV 与 YAML 同步。
- 负例/边界自测：篡改 `events.jsonl` 后 `verify-pack.mjs` 退出 1 并报 `RESULT: INVALID`；CLI 认证失败 401/403→3、空结果→4、超时→5、重定向/坏 JSON/分页停滞/非法记录→6、用法错误→2 均由测试覆盖；合成 fixture 的 cookie/token、`note`/`reason` 文本与私钥均未出现在导出或控制台输出中。
- `--online`：本次增量未重跑（网络环境不稳定）；历史快照见上一轮记录（33 个唯一 URL 中 32 可达、1 bot 保护、0 硬失败），新增文档未引入新的外部主机，仅使用既有来源 URL 与 `example.invalid` 占位。

> 提醒：`tools/build-example.mjs` 与 `tools/build-audit-export-example.mjs` 每次运行都会生成新的临时 Ed25519 密钥，因此会改变对应示例签名与 `SHA256SUMS`；仓库中已提交的示例是自洽的，正常校验无需重跑这两个脚本。

## 9. 外部事实与来源

**标准/法律/漏洞**

- GB/T 22239-2019（等保三级条款）：<https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=BAFB47E8874764186BDB7865E8344DAF>
- ISO/IEC 27001:2022：<https://www.iso.org/standard/27001>
- AICPA 2017 Trust Services Criteria（2022 PoF）：<https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022>
- 《中华人民共和国网络安全法》（2025 修正，2026-01-01 施行；第二十三条（三）、第二十四条）：<https://flk.npc.gov.cn/detail?title=%E4%B8%AD%E5%8D%8E%E4%BA%BA%E6%B0%91%E5%85%B1%E5%92%8C%E5%9B%BD%E7%BD%91%E7%BB%9C%E5%AE%89%E5%85%A8%E6%B3%95&id=021e7d7684474107b8f3febbb1c4f8b5>
- NVD CVE-2026-150619：<https://nvd.nist.gov/vuln/detail/CVE-2026-150619>
- GHSA-PCWH-62R9-5QXH：<https://github.com/advisories/GHSA-PCWH-62R9-5QXH>

**DSH v0.3.0-rc.2**

- Release：<https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.2>
- Approval：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/approval.md>；限制：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/packages/interaction/user-approval/README.md>
- Sandbox：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/sandbox.md>；Permission presets：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/permission-presets.md>
- Session / Persistence：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/session.md>、<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/persistence.md>
- Session export：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/packages/session-query/session-log-export/README.md>
- Session upload：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/packages/session/session-log-deepseek/README.md>
- Credentials：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/credentials.md>；OTel：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/otel.md>；公开部署：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/user/guide/public-deployments.md>；插件市场：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/user/guide/plugin-market.md>；Boot：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/boot.md>

**dsh-ee（`main`）**

- 2026-12-15 源码复核点：`8036b15c90f42edd6b3ca6169c7000a2dc6fa04e`（2026-11-25）。`server/internal/api/routes.go:464` 把 `GET /api/admin/audit` 注册为 `prm`（网页会话 + `audit.view`）；`auth.go:22/428` 会话 cookie 为 `dsh_ee_session`、`requireUser` 只认 cookie；`connections.go:769` 的 `connection.tool` 是启用/停用工具与角色范围；`store/audit.go` 的 `via` 默认 `web`，另有 `client_credentials`。CLI 据此同时支持 cookie（原版 main）与 Bearer（网关/分支/后续版本假设）。
- 运维手册：<https://github.com/hikariming/dsh-ee/blob/main/docs/operations.md>（§2.1 离线包、§5 升级/回滚、§6 备份、§7/§7.1 日志与可选 `/metrics`、§10 安全运维、§12 未实现清单）
- 架构：<https://github.com/hikariming/dsh-ee/blob/main/docs/architecture.md>（§5 认证授权/信任边界、§6 审计与可观测、§7 未实现；注意 §6 与 operations §7.1 的 metrics 文档漂移）
- 权限：<https://github.com/hikariming/dsh-ee/blob/main/docs/access-control.md>（互斥角色、双人批准、可关闭超管、`audit/deliver` 扩展点）
- CLI：<https://github.com/hikariming/dsh-ee/blob/main/docs/cli.md>；路线图：<https://github.com/hikariming/dsh-ee/blob/main/docs/roadmap.md>；设计稿：<https://github.com/hikariming/dsh-ee/blob/main/docs/design.md>
- 源码：<https://github.com/hikariming/dsh-ee/blob/main/server/internal/store/audit.go>、<https://github.com/hikariming/dsh-ee/blob/main/server/internal/api/audit.go>、<https://github.com/hikariming/dsh-ee/blob/main/server/internal/api/local_ext.go>、<https://github.com/hikariming/dsh-ee/blob/main/server/internal/api/routes.go>

**前期研究（工作区记录，未随本仓库发布）**：OVERLAP.md、06-market-enterprise-security.md、03-enterprise.md（2026-12-14）——C7/C8 真空白判定、C22 dsh-ee 角色、15 项企业能力矩阵。

## 10. 局限与下一步

- **待核实**：CVE-2026-150619 修复版本与平台影响；dsh-ee access-control 的"可关闭超管/双人批准"是否已合入基线（文档标 PR/批次）；不同版本 `audit_logs` 字段、`via` 新值、新动作与 `/metrics` 行为；DSH 0.3.x 正式版后的 LTS 基线。
- **已确认的审计认证缺口**：原版 dsh-ee main 的 `GET /api/admin/audit` 只认网页会话 cookie + `audit.view`（`prm`），不接受 Bearer；`scripts/audit-export.mjs` 用 `--cookie`/`DSH_EE_COOKIE` 支持真实采集，`--token`/`DSH_EE_TOKEN` 仅适用于网关/分支/后续版本（显式假设）。无人值守纯令牌自动化需上游改动或前置网关；本仓不改 dsh-ee。
- **仍未真跑真实实例**：本仓验证限于本机 mock HTTP server + 12 条合成记录与已提交合成导出；没有接触真实 dsh-ee 或客户数据。真实部署前请先按 [docs/audit-export.md](docs/audit-export.md) §9 核对版本差异并做一次受控导出 + 抽样核对。
- **DSH 主机侧事件未接入本 CLI**：本 CLI 只导出 dsh-ee 审计；`approval/*`、会话与工具调用仍需单独采集合并（见 [docs/field-mapping.md](docs/field-mapping.md) §3）。
- **自由文本不入包**：`note/reason/args/before/after` 等默认丢弃（仅计数）；若审计/调查需要，应按取证授权另存 restricted 原始件并单独审批，不要放宽默认 allowlist。
- **下一步（建议）**：① 在经授权、脱敏的 dsh-ee 测试实例上用 `--cookie` + 持久签名密钥跑一次真实导出并 `verify-pack`；② 把 `audit/deliver`/保留期/审计查询令牌认证推进到 dsh-ee 共维护路线图；③ 建立生产签名密钥托管、固定公钥与 headHash 外部锚定（WORM/工单/时间戳）；④ 用等保测评机构预沟通裁剪映射与证据格式。
- **不做**：认证背书、客户数据采集、第二套控制面/扫描器/打包器、无证据的"已合规"宣称。
