# OP 公网运行态持久写入配对基准（合成、独立，不是产品代码）
基线正式 .140 commit 599aedec139afbf702f0f24a7fb2af600bf193f8。其 Db::commit steady 路径是一事务先写检查、后UPDATE runtime；不得改 Timescale 检查先插顺序（块首建锁）、现索引/触发器、event/outbox 原子性与 LISTEN。这个工具测同一已确定 SQL 形状中 Runtime JSON 大小差异，不替代实际 app/SQLx/native/SMTP 门。

## fixture 必须由实际两个版本原生合成测试生成
不可手工猜两侧结构，更不可导出生产 runtime/config。统一 JSON `scope: "synthetic_op_runtime_pair_v1"`，old_commit 固定上述SHA，new_commit准确候选SHA，source_sql_unchanged_verified 由独立源码审查确认。old_initial/new_initial 以及每step的old_runtime/new_runtime为相应 Rust Runtime 的 serde_json::to_string 原字节（字符串），无脱敏替换、真实域、真实账号或真实凭据。warmup、measure两个数组内同一共享samples列表，每样本origin_id 为 @public 或 synthetic_*，ts严格递增每轮同ts，ok/eligible bool，latency/status_code int，detail 以synthetic开头。窗口先用一个UTC day固定时间，预热建chunk；每轮<=100 samples。选择普通steady，两个版本业务sample相同且两者都没有新事件，若触发阈值造成真实event数量不同应单列正常功能和总成本，不能冒充等值性能A/B。

## 运行与验收
仅隔离真实Linux/PostgreSQL+Timescale（已验官方固定镜像）含pg_stat_statements、python3，private Unix socket, --network=none，无真实PG参数或主机。--source传正式基线精确源码归档，只读；--fixture传上述真实合成生成物。默认四独立synthetic site/线程，ABBA+BAAB八轮，每轮新数据库、相同预热/相同chunk/相同样本、各线程持续psql连接（不按每次命令启动进程），commit完成回执测p50/p95/p99，PGSTAT检查每周期1条INSERT检查+1条UPDATE runtime与实际calls/exec/WAL，privacy-free aggregate。最终数据行必须相同，event/outbox=0。对照总bytes/TOAST/heap/index/检查hypertable大小，以及private cluster LSN差额（包含后台噪声）；不把单条微基准外推生产。没有真实原生时只报告静态。
实际应用验收仍必须调用真实 Db::commit，而非仅重复SQL，覆盖跨日chunk创建、高并发正常/故障事件、对应event与outbox原子，以及SMTP完整业务门、PGSTAT 4 lanes低/高量、runtime实际JSON大小和WAL；测试真实事件变化时区分业务正确性与性能，并保持启动重置、安全隔离、schedule缓存、GC和原队列权限。不能因输出改善忽略CPU/内存/PG尾延迟退化。
