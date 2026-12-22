# OpenWrt 部署

发行包包含静态链接的 Linux musl 程序，适用于 x86-64、AArch64 和 ARMv7 hard-float（需要相应 CPU 与内核支持）。MIPS 暂不提供发行包。请选择与设备实际架构相符的压缩包，确认设备有足够的持久存储与内存。

首次安装时，在解压目录中以管理员身份复制文件；不要用本节覆盖正在使用的二进制或 init 脚本，已有安装按下面的升级流程操作：

```sh
cp originpilot /usr/sbin/originpilot
cp openwrt/originpilot.init /etc/init.d/originpilot
chmod 0755 /usr/sbin/originpilot /etc/init.d/originpilot
[ -e /etc/config/originpilot ] || cp openwrt/originpilot.config /etc/config/originpilot
```

确认 TimescaleDB 连接配置就绪后，仅在你要启用服务并设置开机启动时执行以下命令。已有配置原先停用时，不要为升级执行这些命令。

```sh
uci set originpilot.main.enabled=1
uci commit originpilot
/etc/init.d/originpilot enable
/etc/init.d/originpilot start
```

默认仅监听 127.0.0.1:8080，可通过 SSH 本地端口转发访问管理界面。若需局域网访问，请将 listen 配置为路由器的 LAN 地址并配置防火墙，避免向 WAN 直接开放管理端口。首次启动后，按页面提示使用数据目录中的 setup-token 完成初始化。必须先配置 `database_url_file` 为受保护的连接文件（默认 `/etc/originpilot/database-url`），文件内容为已安装 TimescaleDB 扩展的数据库 URL。缺失时不会启动；密钥仍保存在 `/etc/originpilot`。已有 SQLite 安装先做[离线导入](../../ops/postgres/timescale-only-upgrade.md)，不会自动迁移。修改 UCI 配置后执行 /etc/init.d/originpilot restart。

默认启用 DDNS、手动地址获取、云端查询、资源发现和历史报告，关闭其他运行模式、多用户和邮件通知。可编辑 disable_features，以英文逗号分隔需禁用的功能。网卡模式使用运行程序所在网络命名空间的网卡名称（如 pppoe-wan），不使用 UCI 逻辑接口名称。IPv4、IPv6 分别配置 A、AAAA 记录。

升级时先停止服务、备份数据目录、替换二进制文件，仅在升级前服务确实运行时再启动；保留原有 UCI 启用值和开机启动设置。不重跑首次启用命令，也不因安装、升级或卸载 LuCI 扩展而改变服务状态。低存储设备可将数据目录配置到持久挂载的外部存储。


## 可选：LuCI 服务页

在 LuCI 菜单 **服务 → OriginPilot** 看由 procd 报告的状态、启动、停止和重启。只显示进程状态，不等同于检测应用 HTTP 接口是否健康；DNS、设置和报告仍走现有 OriginPilot 网页界面。LuCI 动作不会修改监听地址、功能开关、UCI 启用或开机启动配置。按上面的首次安装步骤设定 `originpilot.main.enabled=1`，否则页面会提示配置已禁用；停用配置之后，仍可停止已运行的实例。

### 使用路由器发行压缩包

保留当前 OpenWrt 的 LuCI 和 rpcd；按固件正在使用的包管理器，只执行下面对应一组依赖安装命令。

```sh
# OpenWrt 24.10（opkg）
opkg update
opkg install luci-base rpcd-mod-ucode ucode-mod-fs ucode-mod-uci ucode-mod-ubus
```

```sh
# 使用 APK 的 OpenWrt（例如 25.12）
apk update
apk add luci-base rpcd-mod-ucode ucode-mod-fs ucode-mod-uci ucode-mod-ubus
```

在解压后的路由器包目录中运行：

```sh
sh openwrt/luci-app-originpilot/install-files.sh /
/etc/init.d/rpcd reload
```

重新登录 LuCI 使新菜单和会话授权生效。请勿在本机系统根目录执行上述路由器安装命令。

### 使用 OpenWrt SDK 打包

从 OpenWrt 官方下载**与目标固件同版本**的 SDK。在 SDK 根目录接入该软件包源码，更新并安装 LuCI feed，构建架构无关的 `luci-app-originpilot` 包：

```sh
cp -R /path/to/OriginPilot/packaging/openwrt/luci-app-originpilot package/
./scripts/feeds update -a
./scripts/feeds install luci-base
make menuconfig   # LuCI → Applications → luci-app-originpilot，选择 M 后保存
make package/luci-app-originpilot/compile V=s
find bin/packages -name 'luci-app-originpilot*.ipk' -o -name 'luci-app-originpilot*.apk'
```

24.10 使用 `opkg install /path/to/luci-app-originpilot_…_all.ipk`。APK 固件使用从可信签名软件源取得的包；手动构建包可先由设备信任的密钥签名再安装。LuCI 包不含 Rust 二进制、配置文件、启动服务，也不会开放额外端口；二进制仍选择已支持的 x86-64、AArch64 或 ARMv7 hard-float 对应发行包。

委派角色只需授予 `luci-app-originpilot` ACL 组：只读权限可以查状态，写权限仅允许固定的启停/重启。RPC 不接受服务名称、路径或命令参数，不向浏览器返回 procd 的命令行和环境。**不要**为此页额外授予通用 `file.exec`、`rc.init` 或 `service.*` 权限。

实现参考：[OpenWrt procd](https://git.openwrt.org/project/procd/tree/README.md)、[OpenWrt rpcd 参数校验](https://git.openwrt.org/project/rpcd/tree/ucode.c)、[LuCI 官方应用示例](https://github.com/openwrt/luci/tree/master/applications/luci-app-example)。
