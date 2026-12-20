# 开发、测试及发布

[返回项目首页](../README.md) · [部署指南](deployment.md)

## 1. 项目结构

| 路径 | 内容 |
| --- | --- |
| src/main.rs | Axum HTTP 服务、初始化、会话认证、管理接口 |
| src/model.rs | 配置类型、合法性校验、健康状态及调度决策 |
| src/engine.rs | HTTP 健康检查、并发调度、云端读取及切换确认 |
| src/providers.rs | 腾讯云及阿里云平台适配器 |
| src/providers/eo_groups.rs | EdgeOne 原生组权重与整组切换 |
| src/providers/discovery.rs | 云资源只读发现及分页 |
| src/notifications.rs | SMTP、通知设置、持久化邮件队列及事件汇总 |
| src/providers/extended.rs | Cloudflare、CloudFront、华为云 CDN、bunny.net |
| src/db.rs | SQLite/TimescaleDB 访问、加密存储、数据库迁移 |
| src/schema.sql | 初始数据表结构 |
| src/migrations/ | 后续数据库结构迁移 |
| web/ | 嵌入二进制文件的 HTML、CSS 和 JavaScript |
| src/tests.rs | Rust 测试 |
| tests/ | 数据库、服务及 Chromium 集成测试 |
| .github/workflows/ci.yml | CI 构建、测试及发布流程 |

Rust 后端采用 Tokio 异步任务调度、Axum、reqwest 和 SQLx。SQLite 与 TimescaleDB 使用相同的数据模型及参数化 SQL。加密凭据使用 AES-256-GCM，管理员密码使用 Argon2 哈希，HTTP 会话令牌的 32 字节摘要持久化在引导 SQLite 数据库中，原令牌只在浏览器端会话 Cookie 中传输。

## 2. 本地开发

安装 Rust stable、Python 3 和 Node.js（后两者用于测试），在仓库根目录运行：

```sh
cargo build --release
cargo test --release
node --check web/app.js
python3 tests/sqlite_schema.py
python3 tests/integration.py target/release/originpilot
python3 tests/environment.py target/release/originpilot
python3 tests/notifications.py target/release/originpilot
```

默认服务地址为 http://127.0.0.1:8080。开发时使用独立数据目录，避免测试配置影响生产环境。

TimescaleDB 测试使用 TEST_POSTGRES_URL 指定专用测试数据库；该库必须已启用扩展。环境配置及 SMTP 测试通过 psql 显式创建合成数据库并启用扩展，因此仅限具有相应权限的隔离测试账号；不要连接生产数据库。SQLite 测试使用临时数据或内存数据库。

### 浏览器测试与截图

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r tests/requirements-ui.txt
python -m playwright install chromium
mkdir -p ui-screens
SCREENSHOT_DIR=ui-screens SCREENSHOT_PATH=ui-screens/report-desktop.png \
  python tests/frontend.py
TEST_ENV_DB=postgresql python tests/frontend.py
```

缺少浏览器系统依赖时按 Playwright 文档安装；Linux 上可使用 python -m playwright install --with-deps chromium。也可用 CHROMIUM_PATH 指定已安装的 Chromium。中文字体建议安装 Noto Sans CJK。

`tests/frontend.py` 通过模拟 API 响应验证多网站、多供应商、资源发现、监控状态和历史数据，检查前端交互、表单及响应式布局。`tests/live_frontend.py` 启动实际 Rust 可执行文件，使用临时 SQLite 数据库、本地 HTTP 源站及 SMTP 测试服务器，验证真实浏览器请求、权限检查、表单保存、组级健康检查、故障切换与恢复、报告以及测试邮件。运行方式：

```bash
cargo build --release
SCREENSHOT_DIR=ui-screens python tests/live_frontend.py target/release/originpilot
```

生成的截图使用测试数据，不包含实际云账号密钥。

## 3. 管理接口

管理界面通过同源 HTTP API 访问后端。除公开的安装、状态和登录相关接口外，管理接口要求已登录的管理员会话。修改请求需设置 X-OriginPilot-Request: 1 请求头，配合 SameSite 会话 Cookie。应用不提供独立的服务账号 API Token；不建议对外直接开放管理 API。

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | /healthz | 服务存活检查 |
| GET | /api/status | 安装与登录状态、版本 |
| POST | /api/setup | 首次初始化 |
| POST | /api/login | 建立管理员会话 |
| POST | /api/logout | 结束会话 |
| GET | /api/overview | 实例配置、运行状态、统计、事件 |
| POST | /api/sites | 新建实例 |
| PUT | /api/sites/{id} | 更新实例 |
| DELETE | /api/sites/{id} | 删除实例及历史 |
| POST | /api/sites/{id}/verify | 读取云端实际源站 |
| PUT | /api/sites/{id}/enable | 启用或暂停 |
| POST | /api/sites/{id}/probe | 独立检查源站 |
| GET | /api/sites/{id}/report?hours=24 | 读取聚合历史及事件 |
| PUT | /api/retention | 设置历史保留天数 |
| POST | /api/discover | 使用当前表单凭据或已有实例凭据读取云资源 |
| GET | /api/notifications | 读取通知设置及队列状态（不返回密码） |
| PUT | /api/notifications | 保存 SMTP 设置与事件筛选 |
| POST | /api/notifications/test | 使用已保存的配置发送测试邮件 |

请求与响应结构以 src/model.rs、src/main.rs 及 web/app.js 为准。读取站点配置时不会返回存储的云凭据。此管理 API 随项目版本演进，未承诺跨版本不变。

## 4. 调度与并发

每秒扫描已配置站点，根据上次检查时间启动到期任务。每个站点同一时刻只有一个调度任务；配置更新和调度共享站点互斥锁。监控任务最多同时处理 16 个实例，源站 HTTP 检查最多同时执行 64 个，云 API 请求最多同时执行 4 个。

正常检查产生 Sample，Health 保存连续计数和最近结果。decide 函数根据当前活动源站及候选健康状态生成切换决策；云平台读取及修改由对应适配器负责。待确认请求在调用修改接口之前写入数据库。重启后恢复未确认请求并重新采样。

## 5. 增加云平台

新增适配器应包含：

1. Provider 枚举及唯一云资源标识，明确域名、资源 ID、凭据格式和支持的源站类型。
2. 读取接口：核验云资源归属、实际活动源站及与候选列表的兼容性。
3. 修改接口：只修改所管理的源站，保留其他业务配置；平台存在配置版本控制时使用该机制。
4. 异常处理：查询失败、API 超时、配置冲突、多源站或不支持的回源类型均有清晰反馈。
5. WebUI 平台字段、配置说明、凭据校验及模拟模式。
6. 适配器响应解析、签名、载荷生成、非兼容配置拒绝测试，以及多供应商服务集成测试。
7. 在 [供应商接入指南](providers.md) 补充资源标识、授权要求和支持范围。

自动化测试不应调用生产账户的修改 API。新增平台在正式启用前应使用测试云资源完成真实接口演练。

## 6. GitHub Actions

main 分支更新或手动触发时，分别在 Linux amd64 和 arm64 构建环境执行 Rust release 测试、生成可执行文件、执行数据库及服务集成测试。单独的 Chromium 任务执行两种初始化方式与界面测试，下载已构建的 AMD64 可执行文件完成真实前后端联调，并上传截图。

全部构建和测试任务成功后，publish 任务下载两个架构的可执行文件，生成压缩包和 SHA256SUMS；Docker 发布阶段使用 Dockerfile.release 复用这些可执行文件，无须再次编译 Rust。

发布到 Docker Hub 的镜像为 kenvix/originpilot，包含 latest、v版本-build.构建号、sha-提交 SHA 三类标签。GitHub Release 使用相同版本构建号，包含两个架构的压缩包及校验文件。

仓库需设置 DOCKER_USERNAME 和 DOCKER_PASSWORD，登录账号必须能够推送目标镜像。GitHub Release 使用工作流提供的 GitHub Token 及 contents: write 权限。Pull Request 只运行构建及测试。可从 Actions 对应运行记录下载 webui-screenshots，检查配置界面和桌面、移动端截图。

发布日志可确认实际 Docker 推送与 GitHub Release 创建是否完成。测试通过表示程序在当前测试环境符合预期；真实云端权限、产品套餐和配置传播需要在目标部署环境验证。
