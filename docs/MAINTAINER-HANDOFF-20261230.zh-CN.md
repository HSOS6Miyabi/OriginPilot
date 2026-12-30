# Task 7 · OriginPilot 维护交接（2026-12-30）

## 当前状态

实际远端默认分支 `main` 与本次新独立文档工作树均锚定 `cae4c65c4a676793ee6c26785f1529b6173bff47`（fix(alerts): retain all-down incident until confirmed recovery）。Cargo version 0.5.2；历史部署确认 v0.5.2-build.211（对应提交 cae4c65，双架构镜像及发布资产已有记录），本次未重新访问生产、重启容器、发邮件或发起云操作。原 WVM 工作 `dot-op-resume-6fad-20261229-r1` 浏览器证据保留，不修改。旧 README/部署/开发手册部分仍显示 SQLite 示例，并不能作为当前运行时规范。

## 架构与代码入口

| 路径 | 模块 |
| --- | --- |
| `src/main.rs`、`src/accounts.rs` | Rust/Axum 管理/API、账户、会话 |
| `src/engine.rs`、`src/model.rs` | 健康检查、调度、恢复确认、站点/来源组 |
| `src/providers.rs`、`src/providers/` | CDN、DNS 供应商适配、发现和回读；独立站点配置 |
| `src/db.rs`、`src/history.rs`、`src/schema.sql`、`src/migrations/` | SQLx + PostgreSQL/TimescaleDB、历史/统计、迁移 |
| `src/notifications.rs` | SMTP 队列、通知与持久状态；失败/恢复事件防重 |
| `src/read_api.rs`、`web/openapi.json` | 只读 API / MCP 接口与契约 |
| `web/app.js`、`web/index.html`、`web/style.css`、`web/theme.js` | 管理前端、报告、独立滑块、主题 |
| `ops/postgres/`、`packaging/openwrt/` | 数据库导入/升级、OpenWrt LuCI 入口 |

控制器不经过用户流量；停机时 CDN 保持此前配置。自动、模拟、仅监视按站点决定；变更前后核对供应商实际配置，区分提交确认和公网生效。

## 当前运行与构建

**TimescaleDB-only 为现行运行时要求**：`src/db.rs` 明确拒绝非 postgres/postgresql URL、缺失 TimescaleDB 扩展、非 public schema 或非 hypertable 的 op_checks，不允许用普通 PG/SQLite 作为运行回退。历史 [deployment](deployment.md)、[development](development.md) SQLite 示例已过时；`ops/postgres/timescale-only-upgrade.md` 为旧 build.52 候选迁移说明，方法可参考但不要照抄旧版本号。先读 [数据库运维](../ops/postgres/README.md)、[升级和 hypertable 核查](../ops/postgres/timescale-only-upgrade.md) 与当前迁移代码。数据库备份、迁移与版本切换在隔离库先测，不能对生产库试错。
Rust stable + Cargo；本地隔离 `cargo build --release`、`cargo test --release`、`node --check web/app.js`。使用项目 [开发测试文档](development.md) 与 [CI](../.github/workflows/ci.yml) 当前环境的 Timescale fixtures；旧 SQLite 测试或普通 PG 样例不能替代当前真实数据库验收。浏览器真实回归见 `tests/frontend.py`、`tests/live_frontend.py`、`tests/history_window_frontend.py`、`tests/theme_frontend.py`（按当前测试参数，在隔离数据和模拟源站使用）。生产部署用发布镜像和既有持久数据，不把“docker build 成功”称为线上生效。读入启用、暂停或邮件通知前后以状态证据区分是否实际运行。

## 用户要求及曾踩坑（追溯日期）

- 12/19 前：对 CDN 容灾全面核查功能、性能、健康策略与供应商接入；IPv4 回 IPv6 或相反异构必须兼容。用户认为所有非 2xx/3xx 都有问题，诊断应保留真实 HTTP/网络错误，并依配置/确认窗口判断切换，而不是误把失败响应当健康。
- 12/19：跟随系统的深色模式和独立手动切换，浏览器保留偏好；移动端、大屏均实测。
- 12/20：时序数据迁移至 TimescaleDB，放弃普通 PG；用户曾指出表为空、存储重复字符串太多，类型、状态错误编码用数字/结构化，如 IP 用 inet，常见 HTTP 502 应可按数值编码解读；二进制 blob，普通非物化视图给可读性。静态业务索引审计与隔离压测一起做，不靠用户电脑压测生产。
- 12/21：用户发现数据库迁移缺失、旧版本/旧代码疑虑，原有功能被关闭应恢复。部署前确认实际镜像源码对应、迁移成功、数据及功能仍在；不要用旧 README/旧容器证明当前功能。
- 12/22：API Key 后提供 MCP/OpenAPI 报告状态等能力，现有 [read API + MCP](read-api.md) 为入口；权限、用户站点作用域和完整能力范围独立验收，不能单纯因路由存在认为所有管理能力完成。
- 12/23：最近 N 小时必须为美观滑块，**范围与展示/采样粒度独立**，不得调整范围就降低分辨率。历史 e7ff8a0 候选有真实 Chromium 正负向、键盘及390px、Node 11/11 scoped 记录。重做必须检查互不拖动、数据点预算与真实主线，但这不是本次新验收。
- 12/23：**容器重建不得导致源站故障误报发邮件**。当前 cae4c65 的 `src/engine.rs::update_all_down_incident` 保留已开启 incident 至确认恢复，避免备用源尚未确认而重复通知；对应测试 `active_fallback_restart_does_not_reopen_all_down_before_recovery`。应同时区分初次采样未成熟、暂停、真实全部源站故障及明确恢复。只在合成 SMTP/隔离源站回归，不发真实用户邮件。
- 源站组迁移和过滤：站点列表有相同的 valid-sites 判定，迁移到别组后旧选项清除，避免保存不属于组的站点；历史已出现该坑。站点组 UI 应实际浏览器验证而非截图美观即完成。

## 验收与下一步

1. 当前已部署 v0.5.2-build.211 是历史确认。下一次真实变更才复验 /healthz、/api/status 及数据迁移、滚动替换的镜像 digest；不因本 README 变更重启线上。
2. P1 定期按 [监控](monitoring.md)、[源站组](origin-groups.md)、[通知](notifications.md)、[供应商](providers.md)、[运行维护](operations.md) 验证独立源/组健康、所有条件组合、暂停和恢复、跨地址族、失败重试和真实切换 vs 仅模拟。
3. P1 旧文档中 SQLite/普通 PG、旧版本和运维示例待按当前代码逐项修订；保留离线迁移路径，不重开数据库兼容。请先验证本地环境，不做未经明确授权的实际 DNS/CDN/邮件/云资源操作。
4. MCP/OpenAPI、显示粒度和用户场景应以实际端点、真实数据、浏览器行为和权限分别记录，不能把 mock 覆盖说成真实供应商验收。

## 维护规范

本页、相关专项文档以及根 AGENTS.md 索引须随改动持续更新。每个 PR 同步来源提交、真实测试范围、发布/部署状态、已知交互坑和待验事项；保留旧证据的版本与平台边界。不要无谓重复执行已有通过测试，只补本次变化和仍缺少的验证。

## 版本标签核对补充

远端标签 `v0.5.2-build.211` 已于本次只读核实直指 cae4c65；不是本次新生产检查。
