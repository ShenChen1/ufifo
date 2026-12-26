# 文档源码核对记录

核对日期：2026-10-03。源码基线：`870ce61`，包括开始核对时 README 和两份 futex 文档的未提交编辑。

## Problem 1-Pager

- Context：core 已完成单 SHM、futex 分层、role 和原子表示调整；文档仍混有早期架构、提案与实验记录。
- Problem：缺少文档入口；部分使用说明与实现冲突；旧测试数量和性能口径容易被当成当前验证。
- Goal：以当前源码、调用链和测试为依据，建立 README、API 契约、源码导读和文档索引。
- Non-Goals：不更改运行算法、API 签名、共享布局或现有测试；不重新验收历史性能或未实现的 adapter。
- Constraints：保留已有有效编辑和原文件名；所有修改后文档不超过 500 行；历史证据明确标记。

## 方案、假设与影响

- 全部迁移到新的子目录：分类直观，但文件移动会破坏已有相对链接，并扩大审查范围。
- 保留文件名、增加索引和状态：改动较小，能清楚区分现行契约和历史资料；需在旧文档入口同步标记。

采用第二项。假设用户所指 `doc` 是仓库现有的 `docs/`；`doc` 同时是 Doxygen 构建目标，生成物在构建目录。
影响说明：更新 Markdown 与公开头文件的 Doxygen 注释；增加 API/架构说明与索引；修正历史状态、链接和冲突表述。
不自动提交；已有修改作为输入继续整理。

README 范围校正：以整理开始前的英文文件（含用户已有未提交编辑）为基线，保留原章节及示例链接，仅原地核对事实与补充文档入口；删除本轮新增的完整 C 示例。整篇重写便于重新组织内容，但扩大了事实更新的范围；选择原地修订，使每处差异能对应源码结论。原比较表无统一基准的性能评级已删除，ZeroMQ IPC 传输按官方文档修正为 UNIX domain sockets。

## 核对范围

完整阅读 `inc/` 与 `src/` 的全部文件，以及公开 API 的测试、调用示例；
核对 CMake、全部构建模块、pkg-config、CI/release/benchmark workflow 和现有 Markdown。
以全局引用搜索复核发布点、权限、reset、生命周期、deadline 和文档链接。

| 原说明或容易产生的理解 | 源码结论与修正 | 主要依据 |
| --- | --- | --- |
| 纯 C11 原子对象 | 普通标量 + GCC `__atomic`，生产 create/attach 无运行时 lock-free 检查 | `inc/utils.h`、`src/ufifo_init.c`、layout 测试 |
| 传入容量必须为 2 的幂 | 正数向上取整，最小 2；溢出拒绝 | `__ufifo_calculate_layout`、`inc/log2.h` |
| SHARED 每个后来读者能读全部历史 | 注册时 `out = in`，从注册位置开始 | `__ufifo_register_slot` |
| SOLE 业务消息 exactly-once | 共享消费游标；字节流没有消息边界，崩溃恢复会丢弃数据 | `kfifo_out`、`__ufifo_recover_data_lock` |
| 全部热路径没有 syscall/锁 | 等待会 futex；有锁路径可能阻塞；SHARED 空间不足时扫描、OFD 探测和 ctrl lock | wait、sync、capacity |
| consumer 严格只读 | put 被拒绝，但 reset 和管理 API 不受 role 限制 | state、init、internal |
| timeout 严格限制整个函数耗时 | deadline 复用于 data lock/futex/relock；ctrl lock、扫描、hook、复制不受统一截止控制 | opts、wait、sync |
| 不兼容版本全部被拒绝 | 检查 layout ABI、主版本和结构边界；不逐项比较次版本/补丁/Git，也不证明跨架构 ABI | init、GitVersion |
| `ufifo_open` 也总会设置 errno | 返回负 errno；若直接返回参数/布局错误，errno 可能保持旧值 | `ufifo_open` |
| 无对端就像 pipe 返回 EOF | 无 EOF/peer-death 通知；死亡后的维护由后续操作触发 | wait、recovery 测试 |
| epoll/io_uring 已落地且 core 需 Linux 6.7+ | 当前没有 adapter 头文件/实现；6.7+ 是历史提案目标 | 全部公开头、LIB_SOURCES |
| SharedSPSC 每条三次 API | 当前 producer + consumer 为一次 put、一次 get，共两次 | benchmark scenarios/main |
| benchmark 输出 Latency 是消息延迟 | `elapsed / total_ops`，为平均操作成本；带宽累计 put/get 字节 | `MakeResult` |

## 验证标准

- 检查所有 Markdown 本地文件链接、文档行数与 `git diff --check`。
- README 只保留现有示例链接与简短命令，不插入完整程序；本轮曾加入的示例验证保留为历史记录。
- 当前 Release 构建及 CTest；Doxygen `doc` 目标和 HTML 产物。
- 此轮结果单独记录；历史测试数、临时日志路径和 benchmark 不转换为当前通过结论。
- 未重跑的 sanitizer、目标架构原生运行、最低内核和远端 CI 均不声明通过。

## 本轮验证结果

- 本地 x86_64、Release：配置与构建成功；复用 `/opt/ufifo/build/_deps/googletest-src`，没有下载依赖。
- `ctest --test-dir build --output-on-failure --timeout 60`：611 项，562 通过、49 按契约跳过、0 失败；约 8.95 秒。
- 整理过程中曾加入的 C 示例按 `gnu11 / -Wall -Wextra -Werror / 静态库` 命令编译运行，读写与空队列 `-EAGAIN` 检查通过；该示例已按用户偏好从最终 README 移除。
- `cmake --build build --target doc` 成功，生成 `build/docs/html/index.html`。
- 13 份 Markdown 的本地链接与行数检查通过；文档均不超过 500 行；`git diff --check` 通过。
- `inc/ufifo.h` 仅修改注释，去除注释后与 HEAD 相同；`src/` 未改动，没有 API 签名或运行算法变更。
- 本轮未运行 sanitizer、性能 benchmark、QEMU、其他架构原生测试、最低内核或远端 CI。

临时 configure/build/CTest/Doxygen 日志为 `/tmp/ufifo-doc-{configure,build,ctest,doxygen}.log`；
它们是本次本地证据，不是随仓库交付的长期证据。当前工作区保留修改，未提交。
