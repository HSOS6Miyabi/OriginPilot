# 维护入口

- 先读[维护交接](docs/MAINTAINER-HANDOFF-20261230.zh-CN.md)：当前主线/部署、关键用户要求、架构、遗留坑与待验项。
- [开发](docs/development.md) · [部署](docs/deployment.md) · [监控](docs/monitoring.md) · [通知](docs/notifications.md) · [数据库](ops/postgres/README.md) · [只读 API / MCP](docs/read-api.md)；旧 SQLite 示例不代表当前 TimescaleDB-only 运行时。
- 范围和粒度滑块独立；容器重建不应发误报警邮件。更改后在隔离环境真实功能回归，不自动触发生产操作。
- 每次功能、契约、测试、发布/部署或待办变化须同步持续更新此索引和相关交接/专项文档，保留证据范围与未验事项。
