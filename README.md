# OriginPilot

支持腾讯云 EdgeOne、腾讯云 CDN、阿里云 ESA、阿里云 CDN、Cloudflare、AWS CloudFront、华为云 CDN 和 bunny.net 的 CDN 回源管理，以及 Cloudflare DNS、腾讯云 DNSPod、阿里云云解析 DNS、AWS Route 53 的公网 DNS 记录管理。按源站或源站组优先级实施主备调度，持续检查所有源站，并在高优先级源站恢复后自动回切。

## 界面预览

OriginPilot 提供站点分组、实时源站状态、可用性时间轴、响应时间趋势、故障条件配置及自适应移动端界面。以下为 Chromium 浏览器中实际渲染的示例界面。

登录页和管理界面均可通过「外观」选择跟随系统、浅色或深色。默认跟随设备的系统设置，手动选择保存在当前浏览器中，不会更改账户或服务器配置。

| 源站运行总览 | 监控报告 |
| --- | --- |
| [![源站运行总览](docs/screenshots/overview-desktop.png)](docs/screenshots/overview-desktop.png) | [![监控报告](docs/screenshots/report-desktop.png)](docs/screenshots/report-desktop.png) |

<details>
<summary>源站配置与系统设置</summary>

| 云平台与站点配置 | 原生源站组及切换条件 |
| --- | --- |
| [![站点配置](docs/screenshots/editor-esa.png)](docs/screenshots/editor-esa.png) | [![源站组及切换条件](docs/screenshots/live-group-editor.png)](docs/screenshots/live-group-editor.png) |

| 历史数据保留设置 | SMTP 邮件通知 |
| --- | --- |
| [![数据保留设置](docs/screenshots/settings-retention.png)](docs/screenshots/settings-retention.png) | [![SMTP 邮件通知](docs/screenshots/smtp-settings.png)](docs/screenshots/smtp-settings.png) |

</details>

<details>
<summary>移动端界面</summary>

| 源站运行总览 | 监控报告 | 切换条件编辑 |
| --- | --- | --- |
| [![移动端总览](docs/screenshots/overview-mobile.png)](docs/screenshots/overview-mobile.png) | [![移动端监控报告](docs/screenshots/report-mobile.png)](docs/screenshots/report-mobile.png) | [![移动端切换条件](docs/screenshots/editor-conditions-390.png)](docs/screenshots/editor-conditions-390.png) |

</details>

[查看全部 27 张界面截图](docs/screenshots/README.md)，包括初始化、登录、八种云平台配置、云资源发现、源站组监控、独立检查及邮件通知。

## 完整使用文档

| 文档 | 内容 |
| --- | --- |
| [安装与部署](docs/deployment.md) | Docker、Compose、裸机安装、数据库环境变量、HTTPS、备份、升级 |
| [云平台与 DNS 接入指南](docs/providers.md) | 各平台资源标识、API、访问权限、支持的源站类型、配置限制 |
| [健康检查与自动切换](docs/monitoring.md) | 独立源站检查、全部 AND 条件、维护响应头、优先级回切及统计 |
| [运维与故障排查](docs/operations.md) | 正式启用步骤、模拟故障演练、事件、常见故障处理 |
| [开发、测试及发布](docs/development.md) | 代码结构、管理 API、扩展供应商、自动化测试、CI 和镜像发布 |

### 源站组、资源发现和邮件通知

- 八种加速服务及四种普通 DNS 供应商均支持本地源站组，独立检查每个成员、按最低健康数判断组状态，并按组与成员优先级选择单个实际回源地址。
- EdgeOne 另支持同一原生源站组的成员权重切换和多个原生源站组之间的切换。
- 本地组与原生整组切换均支持拖动调整组优先级、设置相同优先级及同级随机选择。
- 适用的 CDN 供应商支持为每个候选源站配置回源端口；留空时沿用云端配置，详见[供应商特有参数](docs/providers.md#12-供应商特有的回源端口和-dns-记录类型)。
- 各供应商均提供云资源列表读取和选择界面；EdgeOne 可额外读取源站组及成员。
- 普通 DNS 供应商沿用同一站点编辑器、监控与回切策略，显式选择并管理已存在的单值 A、AAAA 或 CNAME 记录，校验候选地址类型，保留记录类型和 TTL。DNS 更新确认与终端用户解析缓存的失效时间相互独立。
- SMTP 邮件通知支持事件类型筛选、多个收件人、跨站点合并、加密凭据和持久化重试。

详见 [源站组与资源发现](docs/origin-groups.md) 和 [SMTP 邮件通知](docs/notifications.md)。

## 部署

使用 Rust stable 工具链构建，或者使用 Docker 构建镜像：

```bash
cargo build --release
./target/release/originpilot
```

```bash
docker pull kenvix/originpilot:latest
docker volume create originpilot-data
docker run -d --name originpilot --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v originpilot-data:/data \
  --mount type=bind,src=/secure/originpilot-database-url,dst=/run/originpilot/database-url,readonly \
  -e ORIGINPILOT_DATABASE_URL_FILE=/run/originpilot/database-url \
  kenvix/originpilot:latest
docker exec originpilot cat /data/setup-token
```

打开 `http://127.0.0.1:8080`，用持久化数据目录 `setup-token` 文件中的一次性令牌设置管理员密码。容器启动前先创建专用 PostgreSQL 数据库并安装 TimescaleDB。连接信息只由管理员在运行配置中给出，不在网页或启动日志中显示。站点、云平台凭据、检查策略、源站优先级和历史保留时间仍通过网页管理。

初始化管理员用户名为 `admin`。在页面顶部的「用户管理」中可查看账户状态及所属站点数量、创建用户、禁用或启用账户、重置密码、删除用户，以及开启或关闭公开注册（默认关闭）。禁用账户会暂停该账户的监控任务并注销现有会话，重新启用后重新进行健康检查；站点及历史数据保留。永久删除账户会移除当前监控数据库中该账户的站点、凭据和历史记录，保留注销用户名以避免重复分配历史数据。各账户独立管理自己的站点、凭据、监控记录和切换事件；系统设置与邮件通知由管理员管理，邮件通知仅包含管理员的站点。普通用户最多创建 16 个站点，每个站点最多 16 个检查源站，检查间隔至少 30 秒。所有用户均可修改自己的密码。

通过 HTTPS 反向代理提供远程管理服务；此时可设置 `ORIGINPILOT_SECURE_COOKIE=1`。`ORIGINPILOT_LISTEN` 和 `ORIGINPILOT_DATA` 分别控制监听地址和持久化数据目录，默认值为 `0.0.0.0:8080` 和 `./data`。运行镜像使用 `/data`，进程以 UID/GID 10001 运行。若使用宿主机目录挂载，请提前授予相应读写权限。

请部署单个管理实例；同一套站点配置应由唯一控制器管理。即使监控数据存放在 PostgreSQL 中，也须持久化本地数据目录，保存用于加密凭据的主密钥。备份时同时保存数据库和该目录，并限制其访问权限。管理员可配置内部源站检查；普通用户仅可检查公网 HTTP/HTTPS 服务。

### 环境变量部署

| 环境变量 | 说明 |
| --- | --- |
| `ORIGINPILOT_DATABASE_URL_FILE` | 推荐。包含 TimescaleDB URL 的受保护文件，必须能由应用 UID 读取；运行时只读挂载。 |
| `ORIGINPILOT_DATABASE_URL` | 可替代 URL 文件，必须是预建 TimescaleDB 数据库的 PostgreSQL URL；不可和 URL 文件同时配置。 |
| `ORIGINPILOT_ADMIN_PASSWORD` | 可选。首次安装时与数据库环境变量同时使用，自动创建管理员，密码至少 12 字节。已有安装不会因该变量而修改密码。 |
| `ORIGINPILOT_DATA` | 加密密钥和本地实例锁目录，必须持久化。 |
| `ORIGINPILOT_LISTEN` | HTTP 监听地址。 |
| `ORIGINPILOT_SECURE_COOKIE` | HTTPS 反向代理下设置为 1。 |

```bash
docker run -d --name originpilot --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v originpilot-data:/data \
  --mount type=bind,src=/secure/originpilot-database-url,dst=/run/originpilot/database-url,readonly \
  -e ORIGINPILOT_DATABASE_URL_FILE=/run/originpilot/database-url \
  kenvix/originpilot:latest
```

PostgreSQL 示例：`postgresql://user:password@host:5432/originpilot`。管理员须先创建目标数据库并安装 TimescaleDB 扩展。程序不会自动创建网络数据库，也不支持没有该扩展的普通 PostgreSQL；应用账号仅需所需结构迁移和读写权限。SQLite 只用于 [一次性离线迁移](ops/postgres/timescale-only-upgrade.md)，不支持作为运行时数据库。数据库连接失败时服务终止启动，不会改用另一数据库。

不指定管理员密码环境变量时，首次启动准备好 TimescaleDB 后由管理员用一次性令牌完成网页初始化。已有实例必须先完成离线迁移，不会被新实例重新初始化；保留原有 `master.key`。

## 云平台

| 平台 | 查询 | 修改 | 支持的源站 |
| --- | --- | --- | --- |
| EdgeOne | `DescribeAccelerationDomains` | `ModifyAccelerationDomain` | `IP_DOMAIN` 类型的 IPv4、IPv6 或普通域名 |
| ESA | `GetRecord` | `UpdateRecord` | 已开启代理加速的普通单地址记录（`A/AAAA` 使用 IPv4，`CNAME` 使用域名） |
| 腾讯云 CDN | `DescribeDomainsConfig` | `UpdateDomainConfig` | 普通单 IPv4 或域名源站，保留回源协议、Host 和端口 |
| 阿里云 CDN | `DescribeCdnDomainDetail` | `ModifyCdnDomain` | 普通单 IP 或域名源站，保留端口、优先级及权重 |
| Cloudflare | List DNS Records | PATCH DNS Record | 同一域名的一条已代理 A、AAAA 或 CNAME 记录，不改变记录类型 |
| AWS CloudFront | `GetDistributionConfig` | `UpdateDistribution` | 含本站自定义域名的单普通自定义域名源站，ETag 并发保护 |
| 华为云 CDN | `ShowDomainFullConfig` | `UpdateDomainFullConfig` | 单 IPv4 或域名源站，保留优先级、端口、权重及 Host |
| bunny.net | Get Pull Zone | Update Pull Zone | 普通 HTTP/HTTPS 源站，保留 URL 协议、端口及路径 |

EdgeOne 使用 ZoneId 与加速域名；ESA 使用 RecordId、加速域名及对应的 API 区域；两家经典 CDN 直接使用加速域名。腾讯云 CDN 若已配置原生备用源站、分路径或分地区源站，程序拒绝覆盖；阿里云 CDN 已有多源站时同样拒绝覆盖。请为各云平台配置专用 CAM/RAM 凭据，仅授予查询与修改目标资源所需权限。EdgeOne 原生源站组可按[源站组指南](docs/origin-groups.md)配置组内权重切换或整组切换。EdgeOne 的负载均衡和对象存储，以及 ESA 的对象存储、源地址池、多地址记录、负载均衡和 VPC 隧道路由，请使用相应云产品的管理接口。

### 新增平台配置

| 平台 | 资源标识 | 凭据及权限 |
| --- | --- | --- |
| Cloudflare | Zone ID、加速域名 | 目标 Zone 的 DNS Write API Token |
| AWS CloudFront | Distribution ID、已绑定的自定义加速域名 | 专用 IAM Access Key，具有 `cloudfront:GetDistributionConfig`、`cloudfront:UpdateDistribution` 权限 |
| 华为云 CDN | 加速域名、可选企业项目 ID | AK/SK，具有查询和修改该域名配置的权限 |
| bunny.net | Pull Zone ID、绑定的加速域名 | 具有目标 Pull Zone 读取及更新权限的 API Key |

Cloudflare 仅修改普通代理记录的源站内容，代理保持启用；域名必须只有一条 A、AAAA 或 CNAME 记录，不能同时管理 Cloudflare Load Balancing、Tunnel 或改写源站的 Origin Rules。CloudFront 仅管理国际站普通自定义源站，不支持 S3、VPC 源站、Origin Access Control、原生源站组及临时 STS 凭据；保留分配配置原文，仅替换源站域名，并使用 ETag 提交。华为云高级回源和多源站配置不受支持。bunny.net 使用 Storage Zone、Load Balancer 或改写源站的边缘规则时拒绝自动修改。各平台的配置确认表示云端控制配置已更新，边缘节点部署完成仍以公网监视为准。

云平台参考文档：

- [EdgeOne：DescribeAccelerationDomains](https://cloud.tencent.com/document/api/1552/86336)
- [EdgeOne：ModifyAccelerationDomain](https://cloud.tencent.com/document/api/1552/86335)
- [ESA：GetRecord](https://help.aliyun.com/zh/edge-security-acceleration/esa/api-esa-2024-09-10-getrecord)
- [ESA：UpdateRecord](https://help.aliyun.com/zh/edge-security-acceleration/esa/api-esa-2024-09-10-updaterecord)
- [腾讯云 CDN：DescribeDomainsConfig](https://cloud.tencent.com/document/api/228/41117)
- [腾讯云 CDN：UpdateDomainConfig](https://cloud.tencent.com/document/api/228/41116)
- [阿里云 CDN：DescribeCdnDomainDetail](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-describecdndomaindetail)
- [阿里云 CDN：ModifyCdnDomain](https://help.aliyun.com/zh/cdn/developer-reference/api-cdn-2018-05-10-modifycdndomain)
- [Cloudflare：List DNS Records](https://developers.cloudflare.com/api/dns/records/methods/list/) · [Update DNS Record](https://developers.cloudflare.com/api/dns/records/methods/edit/)
- [AWS CloudFront：GetDistributionConfig](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_GetDistributionConfig.html) · [UpdateDistribution](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateDistribution.html)
- [华为云 CDN：ShowDomainFullConfig](https://support.huaweicloud.com/api-cdn/ShowDomainFullConfig.html) · [UpdateDomainFullConfig](https://support.huaweicloud.com/api-cdn/UpdateDomainFullConfig.html)
- [bunny.net：Get Pull Zone](https://bunny.net/docs/api-reference/core/pull-zone/get-pull-zone) · [Update Pull Zone](https://bunny.net/docs/api-reference/core/pull-zone/update-pull-zone)

## 多网站与多供应商

每个加速实例独立保存云平台、域名、凭据、源站优先级、切换策略、监控记录及待确认的切换请求。同一网站可在多个供应商下同时启用独立实例，网站分组名称用于集中展示；留空时按加速域名分组。

在总览中选择“添加同站点加速实例”，可复制源站列表和健康检查策略，再配置新的供应商及凭据。新实例默认使用模拟模式。各实例的配置修改互不影响，实际切换及确认独立执行。多供应商使用同一域名时，可填写各自的 CDN 专用 CNAME 或 IP，公网检查会直连该接入地址，并保留公网 URL 的 Host、TLS SNI 和证书验证；留空则使用正常 DNS 解析。监视服务只修改所选加速实例的回源配置；Cloudflare 通过修改已代理 DNS 记录调整源站，其他 CDN 之间的公网 DNS 流量分配由外部 DNS 服务管理。

## 监视与调度

直接源站模式支持 2–16 个源站，列表顺序即为优先级。源站组模式支持 2–16 个组、每组 1–16 个成员，每个实例最多检查 64 个组成员。源站检查提供两种连接方式：

- **自动直连源站（默认）**：检查 URL 可使用同一个网站域名，实际连接每个源站自己的 IP 或源站域名；域名每轮重新解析。必要时填写指定连接 IP，覆盖实际连接地址。URL 中的域名仍用于 TLS SNI、证书验证与默认 HTTP Host；也可设置独立的 HTTP Host。
- **独立健康检查地址**：直接访问专用检查 URL，使用其自身的 DNS 解析。该 URL 不得使用本站加速域名，也不得同时指定连接 IP。

检查端口由 URL 决定。使用 IP 形式的 URL 时，IP 必须与实际连接 IP 一致。源站服务需要能从监视程序所在网络访问，并配置适用的证书；源站域名或独立检查地址应直接指向源站，不应经过加速服务。公网 URL 使用独立的正常 DNS 解析监视，建议使用不缓存的业务健康检查地址。

提供三种运行模式：仅监视、模拟切换、自动切换。默认新站点为模拟切换模式。

- 当前源站连续满足故障条件后，选择优先级最高且已经确认健康的其他源站。
- 更高优先级源站持续通过检查并达到恢复确认时间后，自动回切；回切等待时间可配置，紧急故障切换不受该等待时间限制。
- 没有已确认健康的其他源站时保持现有配置，并记录事件。
- 自动模式下先读取云端源站、保存待确认的切换记录，然后修改源站，随后再次读取云端配置确认。遇到请求超时或其他异常时先查询当前配置，避免重复修改。
- 云端配置确认与公网恢复分别记录。边缘节点的实际配置生效时间由云平台决定。
- 服务启动时重新检查所有源站并查询云端，保留待确认的切换请求及最近切换时间。当前使用备用源站时，主源站达到健康确认条件即可回切。
- 站点总览可直接暂停或启用监视；暂停后仍会确认此前已提交的切换请求。报告页的“立即检查源站”仅发起独立检查，不改变调度状态和历史统计。

## 自定义故障条件

公网和源站的 HTTP 健康检查都只将最终响应的 2xx、3xx 视为正常，不跟随重定向，状态码范围不可自定义。旧配置中的正常状态码字段仍可读取，但不再参与判断。源站仍可单独要求响应包含指定文本，不匹配也是探测失败。每个源站可配置 1–16 项切换条件；只有探测失败、所有切换条件均满足且达到连续故障次数时，才触发故障转移。

例如，后端升级时返回 `503` 并附带 `X-Maintenance: true`，可以设置：

1. `HTTP 状态码范围或网络失败`，范围 500–599。
2. `响应头值不等于或无响应`，名称 `X-Maintenance`，值 `true`。

收到带上述响应头的 503 时，检查仍计入不可用时间，但连续切换故障次数清零；没有维护标记的 503 或无响应的网络故障才计入连续故障次数。只有正常健康检查通过的备用源站可以接管流量。

还可选择 HTTP 状态码、网络错误、响应头存在/不存在、响应头值相等/不相等、响应文本包含/不包含、延迟阈值等条件。响应文本检查最多读取 64 KiB；对于“不包含”条件，只有确认完整响应读取结束且未找到文本时才满足条件。未取得 HTTP 响应时，普通响应头与状态码条件不成立；需要涵盖网络故障时使用明确包含无响应的条件。

## Web 监控报告

- 站点总览、主备源站状态、当前生效源站及连续健康和故障次数。
- 各切换条件的最新匹配结果。
- 最近 1 小时至 90 天的可用性时间轴、响应时间趋势、可用率和检查次数。
- 可用、不可用且切换条件未满足、不可用且切换条件满足、无检查数据四种状态。
- 切换历史、云 API 错误、云端确认与请求 ID。
- 网站分组、供应商筛选、域名或源站搜索，以及当前报表时间范围的 CSV 导出。
- 桌面自适应布局和移动端分块报告。

Web 资源嵌入 Rust 可执行文件，生产环境不需要 Node.js、外部静态资源服务或 JavaScript 图表库。监视任务采用 Tokio 异步调度，复用 HTTP 连接，限制同时执行的检查和云 API 请求数量。历史数据采用数据库索引、时间区间聚合和定期清理。

## 测试与发布

```bash
cargo test --release
cargo build --release
node --check web/app.js
python3 tests/integration.py target/release/originpilot
```

设置 `OP_TS_TEST_CONTROL_URL`（Rust 测试/验证）及 `TEST_POSTGRES_URL`（Python HTTP 套件）为专用可丢弃 TimescaleDB 实例；需要能建立临时测试数据库与扩展，不能使用生产连接。`tests/frontend.py` 使用 Python Playwright 和 Chromium 执行界面测试，`CHROMIUM_PATH` 可指定浏览器路径。

GitHub Actions 在 `main` 分支提交和手动触发时构建 Linux amd64、arm64，运行测试，并上传各架构的可执行文件。独立 Chromium 任务验证八种加速服务的表单和资源发现交互，并复用构建任务生成的可执行文件，启动真实后端验证初始化、登录、源站组配置、故障切换与恢复、历史报告及 SMTP 测试邮件；同时上传桌面和移动端 WebUI 截图供检查。全部测试通过后才执行发布。发布任务下载并复用这些构建产物，生成带 SHA-256 校验文件的 GitHub Release 和 Docker Hub 多架构镜像。Pull Request 只执行构建与测试。镜像发布需要仓库 Secret `DOCKER_USERNAME` 和 `DOCKER_PASSWORD`，镜像名称为 `kenvix/originpilot`，包含 `latest`、版本及构建号、提交 SHA 三类标签。

## DDNS 与功能开关

在站点编辑器中选择“动态 DNS”，配置 Cloudflare DNS、DNSPod、阿里云 DNS 或 Route 53 A/AAAA 记录。IPv4 和 IPv6 各使用一个独立管理实例。DDNS 仅供管理员使用，地址变化时更新现有值；只有明确缺失才新建。权限、升级及确认超时处置见 [普通 DNS 与 DDNS 运维说明](docs/dns-rollout.md)。

对于 Cloudflare DNS、DNSPod 和阿里云 DNS，可以按实例开启 `allow_overwrite`，使同名同类型的多条 A/AAAA 记录中，仅指定记录 ID 对应的普通记录被更新，其他记录保持不变。默认关闭。Route 53 的多值记录集、代理记录及特殊路由配置仍不支持覆写。

地址来源：

- 本地网卡：指定实际网卡名称。容器默认只能读取容器网络命名空间中的地址。
- 内置网站：ipify（IPv4: api.ipify.org，IPv6: api6.ipify.org）、icanhazip（ipv4.icanhazip.com、ipv6.icanhazip.com），以及 ipify JSON（相同地址加 `?format=json`，内置 `ip` 字段提取规则）。
- 自定义网站：支持公网 HTTP/HTTPS 标准端口；响应为纯 IP 时无需正则。JSON 响应可使用正则 `"ip"\s*:\s*"(?P<ip>[^"]+)"` 提取地址。

正则优先使用名为 `ip` 的捕获组，其次是第一个捕获组，否则使用整个匹配。无地址、地址类型不匹配或出现多个不同的有效地址时，不更新 DNS。默认仅允许公网 IP，可按实例允许私有地址。网站请求不跟随重定向，响应最大为 64 KiB。手动获取 IP 不修改 DNS；自动更新使用云端读取、写入、确认和重试机制。

通过环境变量 `ORIGINPILOT_DISABLE_FEATURES` 和管理员系统设置中的功能开关共同控制功能。环境变量使用英文逗号分隔，修改环境变量后重启；后台设置保存在安装数据库中，修改后即时生效。实际启用功能为两处允许功能的交集，任一处禁用即停用。默认全部启用，原有实例配置不被删除。关闭运行模式或源站组功能后暂停相应任务；已经发出的云端写入仍可完成只读确认。管理员可通过 `GET /api/features` 查询两处配置与生效状态，通过 `PUT /api/features` 提交 `{ "disabled": ["ddns"] }` 保存后台禁用列表。管理员登录和功能设置不受功能开关限制。

| 功能名称 | 作用 |
| --- | --- |
| monitor | 仅监视运行模式 |
| simulation | 模拟切换 |
| automatic | 自动源站与 DNS 切换 |
| ddns | 动态 DNS |
| public_monitor | 公网监视 |
| origin_groups | 源站组 |
| manual_checks | 手动检查与获取地址 |
| cloud_verify | 手动查询云端 |
| discovery | 云端资源发现 |
| reports | 历史报告与 CSV 导出 |
| notifications | SMTP 通知 |
| accounts | 多用户管理及普通用户登录 |
| registration | 公开注册 |

例如只运行 DDNS：

```sh
export ORIGINPILOT_DISABLE_FEATURES=monitor,simulation,automatic,public_monitor,origin_groups,accounts,registration,notifications
```

系统设置显示环境变量限制、后台设置与实际生效状态。已有通知配置可在邮件设置中选择 DDNS 更新确认与异常事件。禁用报告不影响运行状态及调度所需的数据记录。

## 路由器发行包

CI 构建 x86-64、AArch64、ARMv7 hard-float 静态 musl 可执行文件，并在 Linux 或 QEMU 中运行服务测试。合并后，发行流程生成对应的 `originpilot-router-*.tar.gz` 压缩包和 SHA256 校验值。OpenWrt 安装方法参见 [路由器部署说明](packaging/openwrt/README.md)。
