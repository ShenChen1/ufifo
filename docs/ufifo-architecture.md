# 当前源码导读

配套文档包括 [API 契约](ufifo-api.md)、[futex 协议](ufifo-v2-futex-wait-refactor.md)和[登记与等待验证](stability/p1.md)。
本文按“数据事实 → 发布与通知 → 生命周期 → 故障恢复”组织当前实现。

## 1. 布局与所有权

```text
POSIX SHM name → 一个 inode / 每个 handle 一个 fd / 一个连续 mmap
  control header
    layout_abi / version / mapping_size / data_offset / data_size
    in / cached_min_out / ctrl_mutex / data_mutex
    rx_wait（64 字节）/ tx_wait（64 字节）
  users[max_users + 1]（每槽 64 字节）
  ring data（2 的幂）
```

`ufifo_ctrl_t` 在映射起点，`shm_mem = base + data_offset`，索引是累计逻辑位置，
实际地址为 `position & mask`；环的全部 data_size 都可使用，不需要预留一个空槽。
每个 active consumer/duplex 有一个登记槽；SOLE 的读位置使用额外 `users[max_users].out`，
SHARED 用自己的 `users[user_id].out`。producer 的 out 在 SOLE 指向全局读位置，在 SHARED 指向 cached minimum。
布局 ABI 25 让每个接收槽按 64 字节对齐。升级时需让旧参与者全部退出并重建对象，详见[读者进度决策](adr/0003-shared-reader-progress.md)。

role、hook、owner_pid、registered 和 kfifo 指针属于进程本地 handle。
源码：[layout](../inc/ufifo_layout.h)、[handle](../inc/ufifo_internal.h)、[layout 计算与配置](../src/ufifo_init.c)。

## 2. 发布数据和释放空间

| 状态 | 发布方 | 观察方与内存序 |
| --- | --- | --- |
| in | put 复制完成后 release store | RX 快速判断用 acquire，等待循环、容量扫描与登记时的起点复查用 SC |
| SOLE out | get/skip/seek 完成后 release store | TX fast acquire；after-arm SC |
| SHARED user out | 对应读者 release store | 最慢位置扫描 acquire |
| cached_min_out | 扫描后 acq_rel CAS；reset release store | TX fast acquire；after-arm SC |
| active | 注册/注销/回收 release store | 最慢位置扫描用 SC，控制表操作受 ctrl_mutex 保护 |

SHARED 登记时先设置临时 `out`，再以 release 发布 `active`。执行 SC 栅栏后，以 SC 重读 `in`，用 release 将最终起点写入 `out`。
容量扫描先执行 SC 栅栏，再按顺序用 SC 读取 `in` 和各槽的 `active`，对活跃槽用 acquire 读取 `out`。这样即使扫描错过新槽，也不会释放超过该读者最终起点的数据。

`in/out` 用无符号累计值支持索引回绕；最小位置以到 in 的距离判断，不按裸数值大小比较。
cached minimum 只单调推进，reset 是显式重置例外。没有 active SHARED reader 时，扫描最小位置取当前 in。
SHARED 的 TX 查询函数只读缓存。缓存不足时先按所有活槽刷新容量。NONE 写者若已有足够空间容纳本次完整请求，直接返回可写长度。否则仍尝试回收死槽，成功回收后再刷新。THREAD 和 PROCESS 维持原来的存活查询时机。
延后查询可能让死亡读者在 `ufifo_dump` 中保留更久。刷新后仍缺空间的写入、满槽登记和控制锁恢复仍会检查存活。登记 TX 后再扫描一次活槽，随后用 SC 复查缓存。
登记后的扫描不做存活查询。若扫描推进了最慢位置，即便仍不足以写入，也要放弃原等待代次，重新判断。

源码：[kfifo](../inc/kfifo.h)、[谓词](../inc/ufifo_predicate.h)、[容量维护](../src/ufifo_capacity.c)、[原子封装](../inc/utils.h)。

## 3. 公开操作调用链

`put`、`get`、`peek` 的非阻塞、阻塞和限时入口通过 [__ufifo_transfer](../src/ufifo_opts.c) 共用校验、截止时间、取锁与解锁流程。
非阻塞读直接判断可读长度，只有阻塞和限时读进入 RX 等待循环。SHARED 非阻塞写在缓存空间不足时仍要刷新容量，若空间仍不足，在登记 TX 前返回 `-EAGAIN`。
只有仍持有数据锁的操作才会在结束时解锁。操作已失败时保留原错误，成功后解锁失败则报告解锁错误。见[设计与对照](adr/0009-data-operation.md)。

```text
put* → validate handle → role → size ≤ capacity → deadline → data lock
     → 空间 fast / refresh → 必要时 arm + SC recheck + futex 循环
     → memcpy 或 recput → release in → notify RX → 解锁

get* → validate handle → role → deadline → data lock
     → RX fast（非阻塞）或 SC 等待循环 → 检查 record 输出容量
     → memcpy 或 recget → release out → notify_after_consume → 解锁

peek* → 同 get，但不发布 out、不通知 TX
skip/oldest/newest → data lock → 计算消费位置 → release out → notify_after_consume
reset → data lock → SHARED 取控制锁 → 重置游标与缓存 → SHARED 释放控制锁 → notify TX → 解锁
```

SOLE 消费直接检查 TX 通知。SHARED 只有最慢位置有效推进时通知。
SHARED/NONE 的纯消费者每次发布自己的 out，有积压且 TX 未登记时暂缓扫描，追上 in 时主动汇总。
双向或带数据锁的读者在旧位置等于缓存时主动汇总。所有 SHARED 读者在 TX 已登记时都检查实际最慢位置。
记录长度来自本地 hook，字节流 readiness 只是 0/1；库并不通用解析或校验记录内容。
源码：[opts](../src/ufifo_opts.c)、[state](../src/ufifo_state.c)、[消费通知](../inc/ufifo_internal.h)。

## 4. 等待字不是数据事实

```text
偶数 E（idle） ── SC fetch_or(1) ──→ 奇数 E+1（armed）
奇数 E+1      ── acq_rel CAS(+1) ──→ 偶数 E+2 + FUTEX_WAKE(INT_MAX)
```

多个 waiter 可共享同一奇数 expected。publisher 未见 armed 时不改字，也不执行 wake syscall；
SC fence 和 wait-word SC load 仍执行。超时、不再睡眠或进程退出可以留下 armed，后续 notify 推进它。
32 位字按无符号回绕，不保证排除跨完整 epoch 周期的 ABA。

```text
waiter:    predicate → arm(SC RMW) → recheck(SC) → unlock → futex(expected) → relock → retry
publisher: release publish → SC fence → SC load wait word → CAS → shared wake-all
```

wait 使用 `FUTEX_WAIT_BITSET`，blocking 的 deadline 为 NULL，timed 为 CLOCK_MONOTONIC 绝对值；
未设置 FUTEX_PRIVATE 或 FUTEX_CLOCK_REALTIME。内核 EAGAIN 被归一化为外层重查。
其他错误在 relock 后返回；relock 错误优先，`data_lock_held` 避免未持锁继续操作或二次解锁。
详细顺序与 W1–W12 见 [futex 协议](ufifo-v2-futex-wait-refactor.md)。

## 5. 所有 publisher 的核对表

| 路径 | 事实变化 | 通知条件 |
| --- | --- | --- |
| put | in release 发布 | RX |
| get/skip/oldest/newest | out release 发布 | SOLE TX；SHARED cached minimum 前移才 TX |
| reset | 数据位置全部重置 | TX；不创建可读数据 |
| shared 注册 | 新 slot 的 out/active | cached minimum 前移才 TX |
| unregister/close | active=false | SHARED 最慢位置前移才通知 TX。SOLE 保留未读数据，跳过广播扫描和 TX 通知 |
| SHARED 写空间慢路径 reap | 死槽 inactive | cached minimum 前移才 TX |
| ctrl owner death | 修复 active 与 num_users | shared cached minimum 前移才 TX |
| PROCESS data owner death | 清空不确定数据并恢复 mutex | RX 与 TX，waiter 仍须重查 |

源码通知点分布在 opts/state/init/sync；新增状态发布时要同时审查数据字段与方向，不能只搜索 put/get。
锁内重新检查死槽 active/OFD liveness，避免回收已由新读者复用的槽。

## 6. 生命周期与锁顺序

```text
ALLOC new → O_CREAT|O_EXCL → exclusive lifetime → layout/mutex/init → shared lifetime
ATTACH    → open → try shared lifetime → inode identity check → map/validate → register
CLOSE     → ctrl lock → unregister → unmap/close/free（不 unlink）
DESTROY   → try exclusive lifetime → inode identity check → unlink → unregister/deinit/free
FORCE     → open old → try exclusive lifetime → inode identity check → unlink → create new
```

lifetime 锁占 fd 的 byte 0；用户槽 OFD 锁占 byte `1 + user_id`。
ATTACH 再次按名字打开并比较 st_dev/st_ino；锁定后复核可避免 attach 到已被替换的匿名旧 inode。
小于固定头的对象在 fd 阶段是 `-EAGAIN`；布局校验失败是 `-EPROTO`。
force 不验证旧对象格式，但只在拿到排他 lifetime 锁后替换。
名字被外部改指别的 inode 时，destroy 返回 `-ESTALE` 并恢复 shared lease，不删除新代。

带数据锁的操作先取 data_mutex，SHARED 维护可能再取 ctrl_mutex。
SHARED 的 reset 和 PROCESS 数据锁恢复都在 ctrl_mutex 保护下重置位置，与登记、注销互斥。
控制恢复、注册和注销不反向获取 data_mutex。关闭与数据操作并发的保护由调用方负责。
ctrl mutex 总是 process-shared robust，THREAD data mutex process-shared non-robust，PROCESS data mutex robust，NONE 跳过数据锁。
deadline 未覆盖 ctrl_mutex，不应把 SHARED 慢路径视为有完整时间界限的无锁过程。

fd 的 OFD 引用若因 fork 继承仍存活，锁不会因原进程退出自动消失；
owner PID 缓存通过 pthread_atfork 更新，只阻止继承 handle API 使用，不负责自动释放资源。
源码：[init](../src/ufifo_init.c)、[lifetime](../src/ufifo_lifetime.c)、[sync](../src/ufifo_sync.c)、[process](../src/ufifo_process.c)。

## 7. 测试与结论的对应关系

| 证据入口 | 能证明的层次与限制 |
| --- | --- |
| [contract](../test/contract/) | 返回值、role、布局、目标编译器原子能力；不证明所有架构二进制互操作 |
| [predicate](../test/wait/ufifo_predicate_test.cpp) | sole/shared 空满、记录长度、索引回绕、查询不刷新缓存 |
| [wait word](../test/wait/ufifo_wait_word_test.cpp) | 奇偶 epoch、shared futex、EAGAIN、timeout、EINTR、回绕 |
| [wait integration](../test/wait/ufifo_wait_integration_test.cpp) | 真 futex/线程等待、deadline 初次锁与 relock、共享通知策略 |
| [wait policy](../test/wait/ufifo_wait_policy_test.cpp) | 各消费操作、reset、两种模式最后一名读者关闭的区别、无容量通知后不能完成写入 |
| [protocol](../test/wait/ufifo_wait_protocol_test.cpp) | --wrap 脚本控制 arm/unlock/wait/relock；expected/deadline/error/锁状态；不验证真实内核入队 |
| [单句柄](../test/data/ufifo_single_handle_test.cpp) | 各记录格式、模式和锁组合的容量、顺序排空与回绕 |
| [topology](../test/concurrency/ufifo_topology_test.cpp) | 按支持的拓扑和锁组合生成并发完整性、边界与压力用例 |
| [lifecycle](../test/lifecycle/) | OFD 生命周期、fork guard、dead slot、owner death、代际竞态 |

ASan/UBSan 与 TSan 分别提供内存安全与竞争线索；TSan 对 fence 和跨进程同步的建模有局限。
动态压力、QEMU、反汇编与交叉构建均不替代弱内存证明或目标机器原生执行。
benchmark 的计时排除 open/close，不能代替整个 FIFO 生命周期成本；性能与功能通过分别报告。

## 8. 当前实现的显式边界

没有后台 peer-death watcher、EOF、eventfd、broker 或 adapter watch reference。
没有通用 hook 内容校验、跨架构 ABI 协商或生产运行时 lock-free 拒绝机制。
reset 在 NONE 下须排除并发复制和位置更新；ctrl 表恢复不提供消息持久化。
这些边界应由独立设计与回归覆盖扩展，不能通过整理文档宣称已经具备。
