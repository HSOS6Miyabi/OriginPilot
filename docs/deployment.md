# 安装、部署与数据库

[返回项目首页](../README.md) · [供应商接入](providers.md) · [操作指南](monitoring.md)

## 1. 部署前准备

OriginPilot 是独立运行的 Rust 服务，浏览器界面与后端一起发布。Linux amd64 和 arm64 均有 Docker 镜像及二进制发布包。生产环境不需要 Node.js 或 Rust 编译器。

建议将控制器部署在能够访问全部源站及各云厂商 HTTPS API 的独立服务器上。控制器自身不代理用户流量。即使控制器停止运行，CDN 仍使用最后一次成功配置的源站，但停止自动监视与切换。

部署前确认：

- 控制器能够访问每个源站健康检查地址及其端口，并解析源站域名。
- 每个源站能够独立提供完整业务；应用数据同步、数据库主备、会话一致性和写入权限由业务系统负责。
- 各云厂商的目标加速实例已创建，当前源站属于计划管理的源站列表。
- 数据目录可写，且能够持久化。
- 默认关闭公开注册；需要开放注册时，由管理员启用并控制服务访问范围。每套目标云资源只使用一个控制器。

## 2. Docker 快速启动

```sh
docker pull kenvix/originpilot:latest
docker volume create originpilot-data
docker run -d --name originpilot --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v originpilot-data:/data \
  kenvix/originpilot:latest
docker logs originpilot
```

在浏览器打开 http://127.0.0.1:8080。远程服务器可以通过受信任的管理网络或 SSH 端口转发访问：

```sh
ssh -L 8080:127.0.0.1:8080 user@server.example.com
```

初次安装时，从启动日志取得一次性初始化令牌，输入管理员密码（12–256 字节），选择数据库，然后登录。SQLite 的默认监控数据库为数据目录内的 monitor.sqlite；TimescaleDB 通过初始化向导填写 PostgreSQL 连接地址。已经完成初始化的服务直接显示登录界面。

### Docker Compose（SQLite）

```yaml
services:
  originpilot:
    image: kenvix/originpilot:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      ORIGINPILOT_DATABASE_URL: sqlite:///data/monitor.sqlite?mode=rwc
    volumes:
      - originpilot-data:/data
volumes:
  originpilot-data:
```

保存为 compose.yaml，运行 docker compose up -d 和 docker compose logs originpilot。数据库在启动时自动准备；业务配置仍通过 WebUI 设置。

### Docker Compose（TimescaleDB / PostgreSQL 18）

以下新安装示例由 TimescaleDB 镜像初始化数据库并启用扩展；OriginPilot 启动后负责建表及结构迁移。请勿将 PostgreSQL 17 或更早版本的数据卷直接挂到 PostgreSQL 18；已有实例先核对主版本及 TimescaleDB 兼容性，按切换文档安排迁移。设置环境变量 POSTGRES_PASSWORD 和 ORIGINPILOT_DATABASE_URL 后再执行 docker compose up -d。连接地址中的用户名、密码必须正确进行 URL 百分号编码。

```yaml
services:
  postgres:
    image: timescale/timescaledb:2.29.1-pg18@sha256:373eb0fee9c0f8e0b4b0d4e74c7d0dd463dce05de6b49982701c4b540e94cba0
    restart: unless-stopped
    environment:
      POSTGRES_DB: originpilot
      TIMESCALEDB_TELEMETRY: 'off'
      POSTGRES_USER: originpilot
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}
    volumes:
      - pgdata:/var/lib/postgresql
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U originpilot -d originpilot"]
      interval: 5s
      timeout: 5s
      retries: 15
  originpilot:
    image: kenvix/originpilot:latest
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      ORIGINPILOT_DATABASE_URL: ${ORIGINPILOT_DATABASE_URL:?set ORIGINPILOT_DATABASE_URL}
    volumes:
      - originpilot-data:/data
volumes:
  pgdata:
  originpilot-data:
```

连接地址格式：postgresql://originpilot:URL_ENCODED_PASSWORD@postgres:5432/originpilot 。生产环境也可连接已安装 TimescaleDB 的外部 PostgreSQL 服务；请使用独立数据库账号及受保护的连接。

### 登录与重新部署

“在此设备记住我”默认不勾选，仅建议在可信个人设备上开启。普通登录的 Cookie 由浏览器会话管理，服务器最多保留 24 小时；勾选后，Cookie 和服务端会话的上限同为 30 天。期限从登录时开始，浏览或轮询不会延长。退出只注销当前会话；改密、重置密码或停用账户会让该账户的现有会话失效。

更换镜像或重启时继续挂载**同一个** OriginPilot 数据目录并使用同一个浏览器访问地址。会话由数据目录内的 `installation.sqlite` 持久保存，只保存令牌摘要；使用 PostgreSQL 作为监控数据库时也不要删掉 OriginPilot 的 `/data` 卷。保持原访问地址和 HTTPS 设置，仅迁移 PostgreSQL 或改访问域名不会保留浏览器 Cookie。首次从仅把会话放在内存的旧版升级，已有会话无法迁移，需要重新登录一次。

## 3. 环境变量

| 变量 | 默认值（裸机 / Docker） | 含义 |
| --- | --- | --- |
| ORIGINPILOT_DATA | ./data / /data | 本地安装信息、密钥及 SQLite 文件目录 |
| ORIGINPILOT_LISTEN | 0.0.0.0:8080 | HTTP 监听地址 |
| ORIGINPILOT_DATABASE_URL | 未设置 | 可选数据库连接地址，优先于保存的安装配置 |
| ORIGINPILOT_ADMIN_PASSWORD | 未设置 | 与数据库 URL 同时设置时，可在首次安装自动创建管理员 |
| ORIGINPILOT_SECURE_COOKIE | 未设置 | HTTPS 反向代理下设置为 1，使会话 Cookie 带 Secure 属性 |

数据库 URL 示例：

- SQLite：sqlite:///data/monitor.sqlite?mode=rwc
- PostgreSQL：postgresql://originpilot:URL_ENCODED_PASSWORD@db.example.net:5432/originpilot

SQLite 文件所在目录应预先存在并可写。管理员须先创建目标数据库并安装 TimescaleDB 扩展。OriginPilot 不会自动创建网络数据库；应用账号应具备建表、创建索引、更新结构和读写监控数据所需权限。

每次连接数据库时检查结构版本，依次在事务中执行尚未执行的迁移。数据库版本高于程序支持的版本时拒绝启动。数据库连接或迁移失败时，服务不会自动切换至另一个数据库。

仅首次安装时读取管理员密码环境变量；已有管理员密码不会被该变量覆盖。未设置密码变量时，仍需使用初始化令牌。环境变量中包含敏感信息时，应限制容器管理权限，不将实际密码写入公开仓库、命令日志或截图。

数据库 URL 的环境变量覆盖仅在该变量存在时生效。更改 URL 不会复制旧数据，也不会自动切换加密密钥。不要以更改 URL 的方式代替数据库迁移。

## 4. 裸机运行

从 [GitHub Releases](https://github.com/HSOS6Miyabi/EdgeOneSwitch/releases) 下载同一版本的 SHA256SUMS 及对应架构压缩包。在保存这些文件的目录中验证：

```sh
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf originpilot-linux-amd64.tar.gz
mkdir -p data
ORIGINPILOT_DATA=./data ORIGINPILOT_LISTEN=127.0.0.1:8080 ./originpilot
```

arm64 系统使用 originpilot-linux-arm64.tar.gz。发布包面向 Linux，运行环境应具备兼容的 glibc 和可信 CA 证书。也可安装 Rust stable 工具链，在项目根目录执行 cargo build --release，再运行 target/release/originpilot。

推荐通过 systemd 等服务管理工具运行裸机程序，使用独立非特权用户及绝对数据目录。Docker 镜像中的用户 UID/GID 为 10001；绑定宿主机目录时需要赋予该用户读写权限。

## 5. HTTPS 与网络访问

应用监听 HTTP，由外部反向代理终止 HTTPS。例如 Nginx 的 HTTPS server 配置中可使用：

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

同时设置 ORIGINPILOT_SECURE_COOKIE=1，并通过 HTTPS 访问。不要将未加密的管理端口直接开放到互联网。在相同数据目录和访问地址下，未过期的会话可跨重启保留；仅在首次从旧版切换时需重新登录一次。管理员用户名为 admin，原有安装的管理员密码保持有效。管理员可在「用户管理」中创建用户、查看站点数量、开启或关闭公开注册、禁用或启用账户、重置用户密码和永久删除用户。内置管理员账户不可禁用或删除，可通过账户设置修改自己的密码。禁用账户后等待正在执行的操作完成，随后暂停监控并注销已有会话；重新启用后保留站点配置和历史记录，重新进行健康检查。密码重置会使该用户的登录会话失效。删除账户前须确认，删除操作移除当前监控数据库内所属站点、凭据、检查记录及事件，保留注销用户名以防止历史数据被重新分配；已经提交至云平台的配置变更不会撤销。用户只能访问和修改自己的站点、凭据、报告及事件。普通用户的健康检查仅允许公网 HTTP/HTTPS 标准端口。系统设置及管理员站点的邮件通知仅由管理员管理。关闭注册不影响已有用户登录。

## 6. 备份、恢复与升级

本地数据目录至少包含 installation.sqlite、master.key 和 instance.lock，其中 installation.sqlite 保存安装信息、账户状态、注销用户名及注册设置。使用 SQLite 时还包含监控数据库。master.key 用于解密保存的数据库连接地址及云凭据；丢失它会导致已有密钥无法解密。

备份步骤：

1. 暂停新增切换，确认待确认请求已处理，然后停止 OriginPilot。
2. 复制整个数据目录（包括可能存在的 SQLite WAL、SHM 文件）。将备份保存在受访问控制的位置。
3. 使用 PostgreSQL 时，另外通过 pg_dump 或已有数据库备份系统保存监控数据库。
4. 恢复时同时恢复匹配的数据库和本地数据目录，确认目录权限、数据库连接参数和密钥一致，然后启动服务。

Docker 升级示例（Compose）：

```sh
docker compose pull originpilot
docker compose up -d originpilot
docker compose logs originpilot
```

固定版本部署可将镜像标签从 latest 改为 Releases 中对应的版本构建标签。升级前备份；升级后的数据库结构可能不兼容旧程序，回退时使用升级前的匹配备份。升级或恢复后，在 WebUI 检查当前云端源站、各源站最新检查结果及待确认事件。

## 7. 服务健康接口

GET /healthz 返回 ok 表示 HTTP 服务能够响应。GET /api/status 公开安装状态、登录状态、版本以及是否由环境变量指定数据库类型。这些接口不代表所有网站健康，也不验证全部云 API 的连通性。

站点是否正常运行应以管理界面中的最近检查时间、源站状态、公网可用率及云端错误为准。更多排查方法见 [运维指南](operations.md)。

## 8. 邮件通知部署

如果启用 SMTP 通知，控制器还需要连接配置的 SMTP 服务器及端口。推荐 TLS 或强制 STARTTLS；无加密模式只适用于无认证的可信内部邮件中继。SMTP 设置、密码及待发送事件保存在业务数据库中，备份和恢复时需要同时保存 master.key。详见 [SMTP 邮件通知](notifications.md)。
