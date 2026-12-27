# 文档索引

本文档目录为 `docs/`。`doc` 是可选 Doxygen 构建目标，输出在构建目录的 `docs/html/`，不是另一个源码目录。

## 先读当前契约

| 文档 | 内容与用途 |
| --- | --- |
| [项目 README](../README.md) | 能力、拓扑、构建与示例 |
| [API 契约](ufifo-api.md) | 参数、返回值、角色、记录 hook、错误及使用边界 |
| [源码导读](ufifo-architecture.md) | 布局、调用链、发布点、生命周期、锁及证据映射 |
| [futex 等待协议](ufifo-v2-futex-wait-refactor.md) | 当前 arm/recheck/notify 模型与 W1–W12；末尾保留原重构计划 |
| [单 SHM 与生命周期](ufifo-v2-single-shm-lifetime.md) | 已落地的生命周期 ADR；历史背景与验证结果有明确标记 |
| [功能测试](../test/README.md) | 日常回归、压力、协议替身、工具自检和示例 |
| [性能测试](../test/benchmark/README.md) | 当前库的跨进程广播、线程微基准和固定版本对照 |
| [测试设计记录](adr/0004-test-design.md) | 用例归属、参数矩阵、兼容性与验证边界 |
| [容量刷新与写者通知](adr/0008-capacity-refresh.md) | 读位置绑定、SOLE 读者注销和 SHARED 最慢位置推进 |
| [阻塞与非阻塞收发](adr/0009-data-operation.md) | 九个收发入口的共用流程、等待条件和错误优先级 |

建议顺序：README → API → 源码导读 → futex 协议 → 生命周期 → 对应测试。
当前说明来自 `inc/`、`src/`、CMake、示例和测试；文档无法把源码未提供的保证变成 API 能力。

## 稳定性验证

| 阶段 | 验证内容 |
| --- | --- |
| [P0 公开接口](stability/p0.md) | 角色、回调长度、返回值及失败后的游标 |
| [P1 广播与等待](stability/p1.md) | 读者登记、写者背压、部分释放与重新登记 |
| [P2 生命周期](stability/p2.md) | 进程退出、死槽回收和同名对象换代 |
| [P3 跨进程长稳](stability/p3.md) | 短回归、损坏与停滞注入、1 小时和 24 小时验收方法 |
| [P4 回归与发布](stability/p4.md) | 原生架构矩阵、Sanitizer、安装和发布前置检查 |
| [P5 持续广播与动态读者](stability/p5.md) | 写入期间复用读者槽，检查登记起点、未读数据和满环退出后的写入恢复 |
| [P6 读者异常死亡与槽位回收](stability/p6.md) | 分开验证写者重试和新读者登记能回收死槽，核对存活读者积压与补位后的背压 |
| [P7 长稳资源趋势](stability/p7.md) | 独立采集驻留内存、文件描述符、线程和对象数量，并核对退出残留 |
| [P8 多配置跨进程长稳](stability/p8.md) | 单消费、八读者、双写者和小环大消息，串行回归动态接入及死亡回收 |
| [P9 ARM64 原生验收](stability/p9.md) | 核对主机、构建和加载库，运行全量回归和七项定时验证，保存复核记录 |
| [P10 进程退出和共享对象换代](stability/p10.md) | 登记或注销中断、继承引用、数据锁恢复通知与连续同名换代 |
| [P11 发布前本机兼容性检查](stability/p11.md) | 安装包、调试包、公开头与导出，布局 ABI 4 和 25 双向接入拒绝与数据校验 |

## 广播性能与设计记录

各记录中的工作区、版本和测量结果以当次实验为准。文中提到的本地构建目录、原始数据和临时驱动需另行保存。

- [SPMC 广播性能与后续 epoll 决策](adr/0001-spmc-shared-performance.md)记录最初的比较目标、ABI 边界与计划。
- [数据操作简化](adr/0002-simplify-data-path.md)与[读者进度](adr/0003-shared-reader-progress.md)记录读写流程、接收槽对齐和共享布局 ABI 25 的选择。
- [两读者大消息和旧 master 对照](adr/0005-two-reader-broadcast.md)记录容量刷新、死亡回收的触发条件和各组广播测量结果。
- [八读者、64 槽、1 KiB 的广播尾延迟](adr/0006-sparse-reader-latency.md)区分读者积压与暂停，比较逐条读、调整环容量和按就绪量读取。
- [保留 64 KiB 环的逐条广播](adr/0007-backlog.md)比较读游标、预取、栅栏、绑核和接收缓冲区，并验证满环背压。
- [追平扫描](adr/0010-catch-up-scan.md)、[游标缓存行](adr/0011-cursor-cache-lines.md)和[空读重试](adr/0012-reader-retries.md)记录保留现有方案的理由。
- [领域词表](../CONTEXT.md)解释广播完成速率、消费者槽与纯生产者。

## 已落地决策与历史验证快照

| 文档 | 当前状态 | 如何使用 |
| --- | --- | --- |
| [role 决策](ufifo-v2-role.md) | 已落地 | 解释 producer 为何不占读者槽；测试数量是提交时快照 |
| [原子表示决策](ufifo-v2-atomic-representation.md) | 已落地 | GCC builtin/目标能力边界；不要把旧 `_Atomic` 方案当作现状 |
| [futex 重构落地记录](ufifo-v2-futex-refactor-implementation.md) | 历史记录 | 模块搬移、协议替身和 TSan 配置的阶段验证；不作为当前性能验收 |
| [文档核对记录](ufifo-documentation-audit.md) | 2026-10-03 快照 | 当时的源码基线、修正、验证命令与未验证范围 |

历史用例数随提交、参数组合和测试归并变化，不能累加成覆盖率。
旧 `/tmp/` 路径只是当次运行位置，不是随仓库交付的可复现证据。
历史 SharedSPSC 曾计三次 API/条，当前为两次；比较性能需同步源码、基准和计数口径。

## 提案与实验档案

| 文档 | 状态 | 与当前实现的关系 |
| --- | --- | --- |
| [Blocking 与 Epoll 设计](ufifo-v2-blocking-epoll-design.md) | 历史提案；adapter 未实现 | core 的 futex 已落地；raw io_uring、watch、drain、取消 API 仍是方案 |
| [Blocking 与 Epoll 验证计划](ufifo-v2-blocking-epoll-validation.md) | 计划与历史实验 | adapter 矩阵、3% 性能目标不是已经通过的验收结果 |

当前公开头只有 `ufifo.h`；不存在 `ufifo_epoll.h` 或 `ufifo_epoll_*` 实现。
Linux 6.7+ 和 io_uring UAPI 要求属于 adapter 提案，当前 core 未设立这个最低内核门槛。
这也不表示当前 core 已通过某个更低内核版本的兼容验收。

## API HTML

安装 Doxygen 后重新配置，再执行：

```sh
cmake -S . -B build
cmake --build build --target doc
```

入口为 `build/docs/html/index.html`，输入为 `inc/ufifo.h`，配置在 [Doxyfile.in](Doxyfile.in)。
CMake 会检测 Graphviz 的 `dot`。缺少它时仍可生成 API HTML，省略依赖图。
该目标生成公开接口参考，深入语义和限制见上述当前契约。

## 维护规则

修改 API、共享字段、权限、发布点、等待或构建选项时，同时核对关联文档和调用方测试。
新 ADR 写明背景、问题、目标、非目标、约束、至少两个方案及兼容假设。
实验报告标明提交、环境、计数、命令和原始证据；编译、功能、sanitizer、目标原生运行、远端 CI 分开记录。
提案顶部写明未落地范围；不能只用旧日期暗示它已经过期，也不能将历史测试成功表述为当前通过。
