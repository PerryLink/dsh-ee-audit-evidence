# DSH / dsh-ee LTS 策略（模板 v0.1）

> 2026-12-15｜基线：DSH `dsh-v0.3.0-rc.2`（2026-12-14 发布）、dsh-ee `origin/main`（2026-11-12 文档核对点 `20aafbb`）
> 配套：[lts-checklist.yaml](lts-checklist.yaml)（机器可读检查清单）· [cve-backport-drill.md](cve-backport-drill.md)（CVE-2026-150619 回补演练）· [../mapping/control-mapping.yaml](../mapping/control-mapping.yaml)（VUL-01 / OPS-03 / CHG-01）
> **边界**：这是企业自建 LTS 通道的策略模板与执行清单，不是上游官方 LTS 承诺，也不构成认证/法律意见。不重做 dsh-ee 已提供的离线打包器；LTS 只加"版本基线、回补、签名、演练、回滚、公告"这一层。

## 0. 结论（先看）

1. **当前没有可激活的 LTS 线**：DSH 最新为 **v0.3.0-rc.2（预发布）**，按本策略不满足 LTS 准入（仅 GA 稳定版可进 LTS）。`lts-checklist.yaml` 的 `currentSnapshot` 明确标注 `0.3.x-lts` 待 0.3.x GA 后建立。
2. **dsh-ee 已具备 LTS 通道需要的底座**：离线安装包（镜像 + `install.sh` + `SHA256SUMS`）、`/healthz` 与 `/readyz`、`/metrics`（可选）、手工升级与回滚流程、外部备份流程、企业 npm 源与 DSH 本体分发。缺的是：LTS 版本线、CVE 跟踪/回补、签名与公告、升级/回滚 CI 与演练（dsh-ee `docs/roadmap.md`「企业级运行能力」自列待办；`docs/operations.md` §12 明确无自动升级/回滚/备份）。
3. **公开漏洞事实**：NVD 已有 **CVE-2026-150619**（`deepseek-ai/deepseek-harness` ≤ `0.2.3-alpha.4`，`packages/sandbox/sandbox-local/src/profiles.ts` 的 `seatbeltProfileArgs` 信息泄露，CWE-200）；GHSA-PCWH-62R9-5QXH 列出了补丁/公告，但第三方聚合数据**未给出修复版本号**。因此本策略禁止"看到新版本就宣称已修复"，必须按 CVE-02/CVE-03 核实。详见演练文件。
4. **法律下限**：《网络安全法》（2025 修正，2026-01-01 施行）第二十三条（三）要求留存相关网络日志**不少于六个月**；第二十四条要求网络产品/服务提供者发现安全缺陷、漏洞等风险时**立即采取补救措施、按规定及时告知用户并向主管部门报告**，并在规定或约定期限内持续提供安全维护。审计日志留存与漏洞响应因此是 LTS 的双硬约束。
5. **执行方式**：把 [lts-checklist.yaml](lts-checklist.yaml) 当流水线卡点；下文的检查清单摘要表与本文件、YAML 三处 ID 必须一致（`validate.mjs` 会检查）。`blocking: true` 的项未通过不得发布。

---

## 1. 范围、角色与前置假设

### 1.1 范围

| 组件 | 是否纳入 LTS | 说明 |
|---|---|---|
| DSH 核心（`@deepseek-ai/dsh-*`、CLI、桌面端） | 是 | 以 dsh-ee 企业推荐版本 + 内部镜像锁定；LTS 线只跟随 GA 稳定版 |
| dsh-ee（控制面：SSO/RBAC/审计/企业源/模型网关/离线包） | 是 | 记录 `dsh-ee version` 与源码 commit；数据库迁移兼容性纳入升级测试 |
| 企业 npm 源内的插件/技能/连接器 | 是（白名单） | 由 dsh-ee 审核/扫描/冻结版本；LTS 期只允许安全修复或明确批准的升级 |
| 员工端 DSH profile 配置 | 是（配置基线） | `cordis.patch.yml`、权限预设、审批策略、沙箱模式纳入基线快照与漂移检查 |
| 底层 OS、数据库（TiDB/OceanBase）、反向代理、NTP、网络 ACL | 否（依赖） | 由基础设施/云商 SLA 与运维流程覆盖；LTS 只定义依赖版本要求与验证点 |

### 1.2 角色（RACI 摘要）

| 角色 | 职责 |
|---|---|
| Product Owner | 支持窗口、EOL 公告、资源与优先级、对外承诺 |
| Release Manager | 基线锁定、离线包、签名、双人复核、升级/回滚演练报告、EOL 归档 |
| Maintainer | 补丁/回补开发与评审、与上游沟通、兼容性矩阵 |
| Security Officer | CVE 情报/分诊、影响面映射、公告内容、泄露与披露协调、证据包审查 |
| QA | 安全回归、升级测试、回滚测试、沙箱/审批验证 |
| Ops / SRE | 预检与备份、执行升级/回滚、验签导入、/readyz 与监控、介质与密钥保管 |
| Incident Commander | 回滚/应急决策、时间线、复盘与整改跟踪 |
| 审计员（独立） | 审查证据包与工单、签核；不得同时是变更执行人 |

> 与等保三级「三员分立」（系统管理员/审计管理员/安全管理员，见 GB/T 22239-2019 8.1.7.1、8.1.5.1–8.1.5.3）对齐时，上表角色需映射到组织实际三员并确保互斥；产品侧 dsh-ee 已有 `audit.view` 权限点可配只读审计员。

### 1.3 前置假设

- 使用 dsh-ee 的离线安装包或内部镜像作为唯一下发通道；员工端不直连公网 npm 源（由企业源/DNS/防火墙限制）。
- 签名私钥处于离线/HSM 保管，双人控制；验签公钥通过可信渠道分发，不信任包内自带的公钥。
- 已有资产清单（主机、DSH 版本、插件、沙箱后端、OS）与备份恢复能力；没有则先补（见映射表 CHG-02、DAT-01）。
- 所有演练在隔离/预发环境进行，使用合成或经批准脱敏数据；不将客户数据写入仓库或示例。

---

## 2. 版本基线与命名

### 2.1 LTS 准入条件（全部满足才可建立 LTS 线）

1. 上游版本为 **GA 稳定版**（非 `alpha`/`beta`/`rc`/`dev`），且 release notes 与 tag 可查；
2. 与 dsh-ee 目标版本完成兼容性验证（登录/审计/企业源/DSH 分发/模型网关/离线包）；
3. 基线安全评审通过：无未处置的 Critical/High 已知漏洞，或已有批准的风险接受与补偿控制；
4. 支持窗口、责任人、公告渠道、回滚资产与备份已就绪；
5. dsh-ee 数据库迁移与回滚路径已验证（迁移非纯新增，升级前必须备份；跨大版本回滚按 ops §5.5 用备份恢复新库）。

> 当前 DSH `v0.3.0-rc.2` 仅作为**预览基线**用于演练与兼容性测试，不进入 LTS。`dsh-cve`/`dsh-vulnerability` 的 0.0.1 占位包不能当作 CVE 数据源。

### 2.2 命名与版本方案

- LTS 线：`<major>.<minor>.x-lts`（示例：`0.3.x-lts`）。
- 补丁版本：在上游补丁版本后加 `-lts.N`（示例：`0.3.0-lts.1`）；企业回补补丁递增 `N`，并在 release notes 标注上游 commit 与企业 diff。
- 内部构建号：仅用于溯源，不替代语义版本（如 `0.3.0-lts.1+build.20261215`）。
- 制品命名（沿用 dsh-ee 离线包）：`dsh-ee-<version>-linux-<amd64|arm64>.tar.gz`；DSH 核心/桌面端沿用上游制品，附 `SHA256SUMS` 与 `.sig`。
- **禁止**把 rc 重新标记为 LTS；禁止用 `latest` 标签覆盖 LTS 制品。

### 2.3 基线清单（`lts-baseline.md` 模板）

| 项 | 记录内容 |
|---|---|
| DSH 版本 | tag、commit SHA、发布日期、release notes URL、是否 GA |
| dsh-ee 版本 | `dsh-ee version` 输出、镜像 digest、源码 commit、离线包 sha256 |
| Node/运行环境 | Node 版本、OS 版本、容器运行时、数据库版本（TiDB/OceanBase） |
| 插件集合 | 企业 npm 源白名单与版本、锁文件/sha256、SBOM 位置 |
| 配置基线 | 权限预设、审批默认策略（建议 `ask` 而非 `never`）、沙箱默认、CSP、DSH 会话上传开关 |
| 安全评审 | NVD/GHSA 查询结果、已知漏洞清单、风险接受（如有） |
| 支持窗口 | full 截止、security-only 截止、EOL 日、公告渠道 |
| 回滚资产 | N-1 包/摘要/签名位置、DB 备份、`DSH_EE_DATA_DIR`、`.env`（主密钥单独加密保管） |
| 签字 | Release Manager / Security Officer / Product Owner 与日期 |

---

## 3. 支持周期（Support Lifecycle）

以下为**建议默认值**，组织可按合同与风险调整；必须在 LTS 建立时书面公布。

| 阶段 | 时长（自 GA 起） | 支持内容 | 客户可见承诺 |
|---|---|---|---|
| **Full maintenance** | 0–12 个月 | Critical/High/Medium 安全修复 + 阻断级缺陷 + 关键兼容性修复；必要时回补 | 安全公告 + 修复版本；升级/回滚支持 |
| **Security-only** | 13–24 个月 | 仅 Critical/High 安全修复与已有 LTS 线的回归修复；不新增功能、不合并非安全破坏性变更 | 安全公告 + 修复版本；迁移指引 |
| **EOL 通知期** | 至少 EOL 前 90 天 | 公告最终补丁、迁移路径、数据导出；不承诺新修复 | EOL 公告、最终补丁、迁移文档 |
| **EOL** | 24 个月后 | 停止安全维护；归档基线/SBOM/公告/演练证据 | 只读归档与迁移支持（按合同） |

- **N-1 重叠**：新 LTS 线 GA 后，上一条 LTS 线至少再维持 **6 个月**（或按合同），避免升级断层；重叠期内新线问题回补到两条线。
- **预览版（rc/alpha/beta）**：不提供 SLA；发现问题走普通 issue/PR，不承诺修复窗口；可用于演练与兼容性测试。
- **时钟/时区**：支持窗口日期以 UTC 记录、公告同时给出本地时区；示例：`2027-06-14T00:00:00Z`。
- **到期提醒**：T-180/T-90/T-30 三轮提醒；企业 npm 源与门禁应阻止 EOL 版本继续新装（或显式豁免并留痕）。

---

## 4. CVE 响应与回补（Vulnerability Management & Backport）

### 4.1 情报来源与节奏

- **来源**：NVD（CVE API/页面）、GitHub Advisories（GHSA）、DSH / dsh-ee 上游 release 与提交、插件作者公告、企业 npm 源扫描结果、客户/外部报告（安全邮箱与私报入口）。
- **节奏**：每周例行巡检 + 重大公告即时响应；对 `deepseek-harness`、`dsh-ee` 与白名单插件做关键词/包名监控。
- **记录**：`cve-register.csv`（ID、来源 URL、取数时间、受影响组件/版本、严重度、状态、负责人、修复版本、公告链接、截止日）。

### 4.2 分诊与 SLA（建议默认）

| 严重度 | 分诊时限 | 修复/缓解时限 | 说明 |
|---|---|---|---|
| Critical（可远程无交互利用/大规模影响） | 24 小时内确认 | 72 小时内修复或上线缓解 | 立即评估隔离/禁用受影响功能 |
| High | 72 小时内确认 | 7 天内修复或缓解 | 加密/权限/沙箱类问题优先 |
| Medium | 7 天内确认 | 下个计划补丁窗（≤30 天） | 可合并发布 |
| Low | 下个周期 | 按计划 | 记录并跟踪 |

- **禁止**：因聚合站显示"已修复"就直接关闭；必须按 CVE-02/CVE-03 核对上游 commit/公告/release notes，并给出受影响/不受影响的可复核依据。
- **平台差异**：CVE-2026-150619 涉及 macOS Seatbelt 的 `seatbeltProfileArgs`；Linux 部署使用 bwrap/Landlock，**不能据此自动判定无害**——需要确认 macOS 桌端是否在企业范围内、以及同一代码路径是否被其他平台调用。详见 [cve-backport-drill.md](cve-backport-drill.md)。
- **法务联动**：《网络安全法》第二十四条要求发现缺陷/漏洞时立即补救、按规定及时告知用户并向主管部门报告；涉及个人信息/重要数据的，同步评估《个人信息保护法》《数据安全法》义务。是否上报、如何告知由法务/合规确认。

### 4.3 修复优先级

1. **上游升级到已确认的修复版本**（首选；升级到下一个 GA/LTS 补丁，并跑完整升级/回滚测试）；
2. **上游回补或企业补丁**（上游仍维护但无法升级、或已 EOL 但企业需继续运行）：最小 diff、双人评审、记录与上游差异、不改变 DB 迁移/外部契约、不新增依赖；补丁必须可复现（附 commit/PR/测试）；
3. **配置缓解/补偿控制**（无法立即打补丁）：如禁用受影响功能、收紧 sandbox/审批（`ask`）、网络隔离、限制 macOS 端使用、增加监控；必须写明残余风险、到期日与批准人；
4. **风险接受**（最后手段）：书面批准、有期限、有补偿控制，并纳入管理评审。

### 4.4 回补准入与测试门（CVE-05）

- 变更范围：只含该 CVE 修复与必要的最小适配；禁止夹带功能/重构。
- 测试：
  - 针对 CVE 的安全用例（例如沙箱 profile 参数、逃逸路径、审批拒绝路径）；
  - 核心回归（登录/审计/企业源/模型网关/DSH 分发/离线导入）；
  - **升级测试**：上一 LTS 版本 → 当前补丁版；**回滚测试**：补丁版 → 上一版本或备份恢复；
  - 插件/工具兼容性与审批事件成对回归（`approval/asked` + `approval/decided`）。
- 产物：测试报告、补丁 diff、SBOM 变化、升级/回滚日志、评审签字。

### 4.5 公告与闭环（CVE-06）

公告模板字段：CVE/公告 ID、严重度、受影响组件与版本、修复版本、缓解措施、验证方法（如何确认版本/行为）、时间线、致谢（如适用）、联系方式。发布渠道：企业安全公告页/邮件/工单/客户门户；同步更新 `cve-register.csv` 与内部 npm 源/镜像，阻止受影响版本继续分发。

---

## 5. 签名离线包（Signed Offline Bundles）

dsh-ee 现有离线包已包含镜像、`install.sh`、静态二进制、systemd 单元与 `SHA256SUMS`（`operations.md` §2.1）。LTS 在此基础上增加**企业签名与双人复核**：

1. **构建与物料清单（SIGN-01）**：按 dsh-ee 发布/离线包流程构建；记录镜像 digest、文件清单、SBOM、构建环境、构建人；构建机与签名环境隔离；检查无明文密钥、无调试后门、无公网回源脚本。
2. **哈希与签名（SIGN-02）**：
   - 生成 `SHA256SUMS`（覆盖全部制品与 `install.sh`）；
   - 用离线 Ed25519 私钥生成分离签名 `SHA256SUMS.sig`（或企业批准的 sigstore/cosign 方案）；公钥通过可信渠道预置到目标环境；
   - **双人复核**：第二名人员独立重算哈希、验签并签字；签名台账记录 keyId、时间、制品摘要、操作人与复核人；
   - 私钥离线/HSM 保管，访问需双人授权；制定轮换与吊销流程。
3. **介质与摆渡（SIGN-03）**：离线介质加密与编号登记、交接单、隔离区校验（`sha256sum -c SHA256SUMS` + 验签 + SBOM 清点）后再导入；禁止用公网下载替代离线包。
4. **导入与密钥管理（SIGN-04）**：目标环境用固定可信公钥验签后 `install.sh` 或导入内部源；核对企业推荐版本与插件锁；`/readyz` 通过；密钥轮换/吊销记录归档。

**验签示例（示意，需替换公钥与文件名）**：

```sh
sha256sum -c SHA256SUMS
# Ed25519 分离签名（openssl 示例；也可用 minisign/cosign，以企业批准方案为准）
openssl pkeyutl -verify -pubin -inkey pinned-release-pub.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
```

> 注意：dsh-ee 上游发布包提供 `SHA256SUMS`，企业签名是**附加层**；不要把它描述为上游官方签名。验签必须使用**外部固定**的公钥，不能只信任包内自带公钥。

---

## 6. 升级演练（Upgrade Drill）

**频率**：每季度至少 1 次 + 每次 LTS 补丁/大版本升级前必做；新 LTS 线建立前必须完成一次端到端演练。

**环境**：隔离/预发环境，尽量贴近生产拓扑（反向代理、数据库、企业源、模型端点）；使用合成数据或经批准脱敏数据。**不碰客户数据、不修改真实 ~/.dsh**。

**步骤（对应 UPG-01…UPG-05）**：

1. **计划与窗口（UPG-01）**：范围（N-1 → 目标）、参与人、窗口、成功标准、回滚判据与决策人、通知。
2. **预检与备份（UPG-02）**：记录 `dsh-ee version`、DSH 版本、`/readyz`、审计导出起点；`sha256sum -c SHA256SUMS` 并验签；备份数据库 + `DSH_EE_DATA_DIR` + `.env`（含主密钥）；验证备份可恢复。
3. **执行升级（UPG-03）**：按 `operations.md` §5 用离线包 `./install.sh`（或二进制替换 + `systemctl restart`）；记录开始/结束、迁移输出；迁移失败即启动失败，不可手改 `schema_migrations`。
4. **升级后验证（UPG-04）**：
   - `/healthz`、`/readyz`（DB/迁移/数据目录/主密钥）；
   - 管理员登录、`/api/admin/audit` 可查、审计连续性；
   - 企业 npm 源 tarball 下载、`/v1/models` 模型调用；
   - DSH 从企业源安装插件、工具审批 `asked/decided` 成对、沙箱与权限预设、CSP；
   - 审计导出（升级前后时间窗对比）。
5. **报告与归档（UPG-05）**：耗时与 RTO/RPO、问题与改进项、证据包（哈希链+签名）、更新升级手册；评审签字。

---

## 7. 回滚（Rollback）

### 7.1 触发判据（RB-01）

满足任一即启动回滚评估：`/readyz` 持续失败（DB/迁移/数据目录/主密钥）；管理员无法登录或权限异常；审计/模型网关/企业源不可用；数据损坏或迁移异常；严重功能回归；安全控制（审批/沙箱/CSP）失效。由 Incident Commander 在预案时限内决定并通知。

### 7.2 回滚前保全（RB-02）

先保全现场：导出日志与审计、记录 `/healthz`/`/readyz`、对当前 DB 做快照/备份、保存故障证据与操作时间线。**不要**用删数据/清日志"修复"。

### 7.3 执行回滚（RB-03）

- **同一 LTS 线回退**：保留同一份 `.env`（`DSH_EE_SECRET_KEY`、DSN 不变），用 N-1 离线包 `./install.sh` 或换回旧二进制并重启。
- **dsh-ee 已知限制（必须提前告知）**：
  - 无自动回滚/降级迁移；DB 不做降级；
  - 跨大版本回滚建议用升级前备份恢复到新库，而不是回滚二进制（`operations.md` §5.5）；
  - 回滚后 `ee_at_` 统一令牌可能不可用，需临时改回旧 `ee_npm_`/`sk-ee_` 令牌或前滚回新版本；
  - 仓库不保留上一版本安装包，需自行归档。
- 执行后记录输出与版本证明。

### 7.4 验证与复盘（RB-04）

验证 `/healthz`、`/readyz`、登录、tarball、模型调用、`/admin/audit`、DSH 会话/审批；开展复盘（根因、影响、改进项），更新策略/手册/演练计划，归档证据。

---

## 8. 公告、EOL 与沟通

- **安全公告**：按第 4 节发；含受影响/修复版本、缓解、验证方法、时间线；紧急漏洞可先发简版再补全。
- **EOL（EOL-01/02）**：至少提前 90 天公告；提供迁移路径与最终补丁；归档基线、SBOM、公告、签名与演练证据；EOL 后只读公告页。
- **升级通知**：新 LTS 补丁发布时通知运维窗口、回滚资产与已知问题；重大变更提前公告。
- **渠道与留痕**：所有对外通知留档（邮件/门户/工单），满足《网络安全法》第二十四条"及时告知"与等保 8.1.10.12/8.1.10.13 的可追溯要求。

---

## 9. 证据与审计

| LTS 活动 | 证据产物 | 对应控制映射 |
|---|---|---|
| 基线建立 | `lts-baseline.md`、SBOM、签名/验签记录、风险接受 | VUL-01、CHG-01、CHG-02、ORG-01 |
| CVE 响应 | `cve-register.csv`、分诊/影响/补丁/测试/公告/通知记录 | VUL-01、VUL-02、OPS-02、ORG-04 |
| 离线包与签名 | `SHA256SUMS`、`SHA256SUMS.sig`、`signing-log.csv`、`bundle-manifest.json` | VUL-02、CRY-02、OPS-05 |
| 升级/回滚演练 | 计划、预检/备份、执行日志、验证结果、报告、证据包 | OPS-03、DAT-01、CHG-01、APR-01 |
| 审计留存 | 证据包（哈希链+Ed25519）、`verify-receipt.json`、锚定回执 | AUD-03、AUD-04、AUD-05 |
| 审查签核 | 审计员审查报告、签核、整改跟踪 | AUD-06、ORG-05 |

- 证据包 schema 与方法学：[../schema/audit-evidence-pack.schema.json](../schema/audit-evidence-pack.schema.json)、[../docs/evidence-methodology.md](../docs/evidence-methodology.md)、[../examples/synthetic-evidence-pack.json](../examples/synthetic-evidence-pack.json)。
- 相关网络日志留存不少于 **6 个月**（《网络安全法》第二十三条（三））；证据包建议 3 年（可在 schema `retention.retentionDays` 配置）；legal hold 期间不得销毁。
- 演练与审计证据应纳入控制映射的 `controlCoverage`，便于等保/ISO/SOC 2 审查抽样。

---

## 10. 可执行检查清单摘要（与 `lts-checklist.yaml` 一一对应）

> 完整命令、期望、证据与引用见 [lts-checklist.yaml](lts-checklist.yaml)；`blocking` 标注见 YAML。ID 必须与本表一致（`validate.mjs` 校验）。

| ID | 阶段 | 检查项（摘要） | 阻断 |
|---|---|---|---|
| LTS-01 | baseline | LTS 准入：仅 GA 稳定版 | 是 |
| LTS-02 | baseline | 基线锁定：DSH 核心 + dsh-ee + 插件集 + Node | 是 |
| LTS-03 | baseline | 基线安全评审：已知 CVE/公告与配置基线 | 是 |
| LTS-04 | baseline | 支持窗口、责任人与公告渠道 | 是 |
| LTS-05 | baseline | 回滚资产与备份保留 | 是 |
| CVE-01 | cve | CVE 情报采集（NVD/GHSA/上游/插件） | 否 |
| CVE-02 | cve | CVE 分诊与 SLA 分级（不轻信聚合站修复版本） | 是 |
| CVE-03 | cve | 影响面映射到资产、OS 与沙箱后端 | 是 |
| CVE-04 | cve | 修复路径选择与回补准入 | 是 |
| CVE-05 | cve | 补丁测试与回归（含升级/回滚测试） | 是 |
| CVE-06 | cve | 签名发布、客户通知与闭环 | 是 |
| SIGN-01 | signing | 离线包构建与物料清单（SBOM/镜像 digest） | 是 |
| SIGN-02 | signing | SHA256SUMS + Ed25519 签名与双人复核 | 是 |
| SIGN-03 | signing | 离线介质、摆渡与导入前检查 | 是 |
| SIGN-04 | signing | 目标环境验签导入与签名密钥管理 | 是 |
| UPG-01 | upgrade | 演练计划、窗口与回滚判据 | 是 |
| UPG-02 | upgrade | 升级前预检与备份 | 是 |
| UPG-03 | upgrade | 执行升级（离线包/二进制） | 是 |
| UPG-04 | upgrade | 升级后功能与安全检查 | 是 |
| UPG-05 | upgrade | 演练报告与审计一致性归档 | 是 |
| RB-01 | rollback | 回滚触发判定与授权 | 是 |
| RB-02 | rollback | 回滚前证据保全 | 是 |
| RB-03 | rollback | 执行回滚（旧包 + 原 .env；跨大版本用备份恢复） | 是 |
| RB-04 | rollback | 回滚后验证、复盘与策略修订 | 是 |
| EOL-01 | eol | EOL 公告、迁移路径与最终补丁 | 是 |
| EOL-02 | eol | EOL 归档与证据保留 | 否 |
| EV-01 | evidence | 证据包采集与完整性固化 | 是 |
| EV-02 | evidence | 控制映射关联、审查签核与审计日志保留 | 是 |

---

## 11. 来源（2026-12-14 取数）

- DSH v0.3.0-rc.2 release：<https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.3.0-rc.2>
- DSH 沙箱（Seatbelt/bwrap/Landlock、文件效果边界）：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/sandbox.md>
- DSH 审批（approval/asked、approval/decided、ask/never）：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/docs/subsystems/approval.md>
- DSH 审批已知限制（仅 open turn、仅 allowed-once、请求不带参数、跨回合 deferred）：<https://github.com/deepseek-ai/deepseek-harness/blob/dsh-v0.3.0-rc.2/packages/interaction/user-approval/README.md>
- dsh-ee 运维手册（§2.1 离线包、§5 升级/回滚、§6 备份、§7/§7.1 日志与 metrics、§12 未实现清单）：<https://github.com/hikariming/dsh-ee/blob/main/docs/operations.md>
- dsh-ee 架构（§6 审计与可观测、§7 未实现/文档漂移）：<https://github.com/hikariming/dsh-ee/blob/main/docs/architecture.md>
- dsh-ee 路线图（审计导出/保留期/升级回滚 CI 待办）：<https://github.com/hikariming/dsh-ee/blob/main/docs/roadmap.md>
- dsh-ee 设计稿（ed25519 签名种子包、安装代码不在沙箱内）：<https://github.com/hikariming/dsh-ee/blob/main/docs/design.md>
- NVD CVE-2026-150619：<https://nvd.nist.gov/vuln/detail/CVE-2026-150619>
- GHSA-PCWH-62R9-5QXH：<https://github.com/advisories/GHSA-PCWH-62R9-5QXH>
- 《中华人民共和国网络安全法》（2025 修正）：<https://flk.npc.gov.cn/detail?title=%E4%B8%AD%E5%8D%8E%E4%BA%BA%E6%B0%91%E5%85%B1%E5%92%8C%E5%9B%BD%E7%BD%91%E7%BB%9C%E5%AE%89%E5%85%A8%E6%B3%95&id=021e7d7684474107b8f3febbb1c4f8b5>
- GB/T 22239-2019：<https://openstd.samr.gov.cn/bzgk/std/newGbInfo?hcno=BAFB47E8874764186BDB7865E8344DAF>
- ISO/IEC 27001:2022：<https://www.iso.org/standard/27001>
- AICPA 2017 Trust Services Criteria（2022 PoF）：<https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022>

## 12. 待验证与已知边界（不要跳过）

1. **CVE-2026-150619 的修复版本**：GHSA 聚合数据未给出；必须在上游确认后再宣称修复（演练文件给出核实清单）。
2. **dsh-ee 无内置备份/回滚/降级迁移**：LTS 演练不能假设自动回滚可用；跨大版本回滚走备份恢复。
3. **dsh-ee 回滚后令牌兼容性**：`ee_at_` 令牌可能不可用；需在演练中验证并准备替代令牌流程。
4. **dsh-ee 审计导出/保留/外发**：产品未实现，本策略用外部采集 + 证据包补偿；不能把证据包当作产品内置审计外发。
5. **DSH 审批限制**：仅 open turn、仅一次性、无参数、无集中审计；跨回合审批为 deferred（未实现），不能宣称"已支持跨回合审批"。
6. **文档漂移**：`dsh-ee docs/architecture.md` §6 称"没有指标"，而 `operations.md` §7.1 记录可选 `/metrics`；以实际部署版本与验证结果为准。
7. **默认值需组织确认**：支持窗口（12+12 月）、SLA、保留 3 年、EOL 90 天均为建议值，须结合合同、行业监管与风险偏好定稿。
8. **不构成认证/法律意见**：等保测评、ISO 27001 认证、SOC 2 报告须由具备资质的机构出具。
