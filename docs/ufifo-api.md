# 当前 API 契约

以 [ufifo.h](../inc/ufifo.h) 与当前实现为依据。公开函数和回归用例的对应关系见 [P0 接口清单](stability/p0.md)。
本页描述实际行为及调用方前置条件；未来 API 见单独标记的提案。

## 1. 三个相互独立的配置维度

| 维度 | 配置 | 含义 |
| --- | --- | --- |
| 数据分发 | SOLE / SHARED | 共用消费位置 / 每个读者独立位置 |
| 数据互斥 | NONE / THREAD / PROCESS | 无数据锁 / 非 robust mutex / robust mutex |
| 本地句柄能力 | DUPLEX / PRODUCER / CONSUMER | 可读写 / 禁止消费 / 禁止写入 |

角色不保存在共享内存中；不同进程可以选择不同 role。
共享对象的容量、锁与分发模式由创建者决定，ATTACH 沿用共享配置。
零初始化的 role 是 DUPLEX；它同样占消费者槽，SHARED 中必须消费，否则可能成为最慢读者。

## 2. 打开、关闭和销毁

`ufifo_open(name, init, &handle)` 返回 0 或负 errno。参数有效并进入初始化后，失败时输出句柄保持 NULL；
若 `name/init/handle` 任一为 NULL，入口直接返回 `-EINVAL`，不保证先清空输出。

| 参数或配置 | 实际规则 |
| --- | --- |
| name | 非空字符串，最多 64 字节；库不自行标准化名字，使用如 `/my_fifo` 的 POSIX SHM 名字 |
| ALLOC，force=0 | 尝试创建，已存在时转为 attach；不调整已有对象大小、锁或模式 |
| ALLOC，force 非零 | 先验证新布局，溢出时保留旧对象。有效布局遇到活跃 lifetime lease 返回 `-EBUSY`。旧对象删除后若因资源不足创建失败，无法回滚 |
| ATTACH | 名字不存在 `-ENOENT`；初始化/换代窗口可能 `-EAGAIN`，重试由调用方安排 |
| alloc.size | 正数，向上取整为 2 的幂，最小实际容量 2；溢出 `-EOVERFLOW` |
| alloc.max_users | 至少 1，不得为 SIZE_MAX；限制登记的 consumer/duplex 句柄数，而非进程数或线程数 |
| hook | 每个句柄本地配置；attach 时须再次提供与数据格式一致的 hook，不从共享对象自动取得 |
| reserved | 调用方应零初始化；当前实现没有逐项检查保留字段或 hook 组合 |

consumer/duplex 在 SOLE 和 SHARED 都登记槽；producer 不登记槽，但仍持有 lifetime lease。
SHARED 注册时令读者 `out = in`，后来读者不能回放注册前的数据。
无 SHARED 读者时，空间不足路径可将 cached minimum 推进到 `in`；写入不是等待未来读者的持久消息存储。

`ufifo_close()` 只释放当前句柄，共享名字与对象继续存在。
`ufifo_destroy()` 尝试获取排他 lifetime 锁，复核对象身份后解除名称绑定并释放句柄。
另有活跃句柄时返回 `-EBUSY`，原句柄继续有效。若同名对象已换代，返回 `-ESTALE` 并保留新对象。
两者都不要求由 ALLOC 句柄调用；CONSUMER 也可以销毁没有其他 lease 的对象。
成功释放后不能再次使用指针；close/destroy 与该句柄的其他调用须由应用协调。

来源：[init](../src/ufifo_init.c)、[lifetime](../src/ufifo_lifetime.c)、[lifetime 测试](../test/lifecycle/ufifo_lifetime_test.cpp)。

## 3. role 权限

| 操作 | DUPLEX | PRODUCER | CONSUMER |
| --- | --- | --- | --- |
| put / put_block / put_timeout | 允许 | 允许 | `-EPERM` |
| get/peek 及其 block/timeout；skip/peek_len；oldest/newest | 允许 | `-EPERM` | 允许 |
| size/len/reset/dump/get_version_info/close/destroy | 允许 | 允许 | 允许 |

禁止操作在进入等待前返回；reset 是全 FIFO 管理操作，当前没有 role 权限限制。
role 不是内存保护或安全访问控制：所有映射仍是可读写映射，具备相应 SHM 访问权限的进程须互相信任。

来源：[权限检查](../inc/ufifo_internal.h)、[操作](../src/ufifo_opts.c)、[state](../src/ufifo_state.c)、[role 测试](../test/contract/ufifo_role_test.cpp)。

## 4. 数据与状态接口

| 接口 | 成功值 | 关键边界 |
| --- | --- | --- |
| size | 实际环容量（字节） | 包括 record 的 header 与 payload 空间 |
| len | `in - handle.out`（字节） | SOLE 为全局未读；SHARED 读者为自己的未读；SHARED producer 为 cached minimum 对应的保留量，可能保守滞后 |
| peek_len | 下一条记录完整长度 | 字节流非空为 1、空为 0，不返回全部可读字节数 |
| skip | 实际跳过字节数 | 字节流跳 1 字节；record 跳下一条；空时返回 0 |
| put* | 实际写入字节数 | 按请求总长度等待空间；长度超过容量为 `-EMSGSIZE`；非阻塞空间不足 `-EAGAIN` |
| get* | 实际读取字节数 | 字节流最多取 size 字节，可短读；record 通常为下一条完整记录，缓冲区不足 `-ENOBUFS` |
| peek* | 实际复制字节数 | 与 get 相同但不推进 out，不通知写者 |
| reset | 0 | 清空逻辑位置；SHARED 所有 active 读者一起归零；只通知 TX |
| oldest/newest | 0 | 从当前未读位置扫描至写位置快照，定位最早/最后匹配记录；目标本身未被消费 |

SHARED/NONE 的纯消费者在仍有积压且没有写者等待时，可以只发布自己的读位置。
仍有其他读者时，注销只通知写者复查空间。控制锁恢复也会通知写者复查。这些情况下，生产者的 `ufifo_len()` 可能高估保留量，最多显示整环。可直接调用 put 判断容量，空间不足时库会检查实际读位置。

标签不存在时返回 `-ESPIPE`，并推进 out 到扫描终点；正常合法记录下会丢弃快照范围内未读内容。
查找需要调用方提供有效 `recsize/rectag`；没有 rectag 时内部 tag 为 0，库不会自动报告“缺少 hook”。
seek 含消费副作用，不是随机回放，也不能恢复已经释放的记录。

零长度不等于 EOF：不带 recput 的零长度 put 可返回 0；空队列 get/peek 即使 size=0 也先走 readiness 检查。
byte-stream 非空、size=0 时可返回 0；有 hook 时由 hook 契约决定。
调用方须提供有效且足够大的缓冲区。库不检查序列化内容，对 `recput` 和 `recget` 返回长度的检查见第 5 节。
reset 清空的是索引，没有安全擦除数据字节。

来源：[opts](../src/ufifo_opts.c)、[state](../src/ufifo_state.c)、[kfifo](../inc/kfifo.h)、[errno 测试](../test/contract/ufifo_errno_test.cpp)、[tag 测试](../test/data/ufifo_tag_test.cpp)。

### 定长字节流积压时如何配置和读取

如果需要逐条收发，可以通过数据环大小限制积压。例如在[八读者全速广播](adr/0006-sparse-reader-latency.md)中，创建新对象时保留 `init.alloc.max_users = 64`，设置 `init.alloc.size = 32 * 1024`。这样仍有 64 个消费者槽，可保留 32 条 1 KiB 消息。写者会更早遇到背压。仅当业务能接受更小的突发容量时采用，接入已有对象不会调整容量。

如果要保留 64 KiB 环，写者仍可逐条发送 1 KiB，读者每次用 4 KiB 缓冲区调用一次 `ufifo_get`。有一条就处理一条，无需等待四条到齐，也无需先查 `ufifo_len`。定速负载可能没有收益。记录 hook 仍按单条记录处理。

以下 C 示例需要 `ufifo.h`、`errno.h` 和 `string.h`。每个读者从消息边界开始，独占一份零初始化的 `struct message_buffer`，跨调用保留。处理函数应同步用完数据，若要保留需自行复制。

```c
enum { MESSAGE_BYTES = 1024, READ_LIMIT = 4 };
struct message_buffer {
    unsigned char data[READ_LIMIT * MESSAGE_BYTES];
    size_t used;
};

static int read_available(ufifo_t *reader, struct message_buffer *buf,
                          void (*on_message)(const unsigned char *))
{
    if (!buf || !on_message || buf->used >= MESSAGE_BYTES)
        return -EINVAL;
    ssize_t n = ufifo_get(reader, buf->data + buf->used, sizeof(buf->data) - buf->used);
    if (n < 0)
        return (int)n;

    size_t bytes = buf->used + (size_t)n;
    size_t count = bytes / MESSAGE_BYTES;
    for (size_t i = 0; i < count; ++i)
        on_message(buf->data + i * MESSAGE_BYTES);
    buf->used = bytes % MESSAGE_BYTES;
    if (count && buf->used)
        memmove(buf->data, buf->data + count * MESSAGE_BYTES, buf->used);
    return (int)count;
}
```

返回值是本次处理的完整消息数。只收到片段时返回 0，空读返回 `-EAGAIN`，两种情况下都保留已有片段。其他负值按错误处理。应用切换数据流或重置 FIFO 后需同时丢弃本地残留。一次读取会释放已取走的所有字节，要求处理完一条才能释放其空间的应用应继续逐条读取。

## 5. 记录 hook 的前置条件

每个 hook 获得 `p1`（记录起点）、`n1`（从起点到环尾的空间）和 `p2`（环头）。
`n1` 不是当前记录长度；回绕记录由两段组成，长度由格式与 hook 自行确定。
SHM 中的记录头可能未对齐，读取头应通过分段 memcpy 到本地对齐对象，不能直接强制转换并解引用。

- `recsize` 返回下一条完整序列化长度，包括 header；合法非空记录必须返回正值且在已发布数据范围内。
  当前库信任这个结果；返回 0 会被当作没有可读记录，错误的大长度可能破坏消费或扫描。
- `rectag` 返回当前记录 tag；公开查找参数为 uint32_t，格式应约定同样的标签范围。
- `recput` 必须只写入已获准的空间，并返回本次 put 的 size；不一致为 `-EIO` 且不推进 in。
  此错误不能撤销 hook 已写过的内存。
- `recget` 用于 get 和 peek，必须安全写入用户输出并返回正确的记录长度；返回 0、超过 size 或已发布字节数、与已配置的 recsize 不一致均返回 `-EIO`，不推进读位置。库无法撤销回调已写入的内容。
- 回调在数据操作同步区中执行；不要在回调中重入同一 FIFO，也不要阻塞等待同一把数据锁。

各进程必须约定编码、字节序和字段尺寸；跨进程格式不能依赖裸指针有效性。
[record-tag-cb 示例](../example/record-tag-cb.c) 在同一进程演示 hook，并不提供安全的跨进程指针序列化方案。

## 6. 等待、超时与 errno

| 变体 | 数据/空间不满足时 |
| --- | --- |
| 非阻塞 | `-EAGAIN`；不等待 readiness，但有锁模式仍会获取 mutex |
| _block | arm → SC recheck → 解锁 → shared futex → 重加锁 → 循环 |
| _timeout | 用 CLOCK_MONOTONIC 绝对 deadline 约束初次 data lock、futex 与每次 relock |

负毫秒数按 0 处理；0 表示截止点已到，不是无限等待。条件已满足时仍可能成功。
deadline 只生成一次，多轮唤醒不重置；futex 的 EAGAIN 和正常/虚假返回都重查谓词，EINTR 直接返回错误。
重加锁失败时，加锁错误优先于此前 futex 错误。

这不是整个调用耗时的硬上限：SHARED 维护的 ctrl_mutex、扫描/OFD 探测、回调、数据复制和调度耗时不由该 deadline 完整约束。
超长 timeout 的时间值溢出也没有全面入口校验。不要把 deadline 复用描述成硬实时保证。
对端死亡或所有读者关闭没有 pipe 式 EOF；无限等待可能需要后续发布/恢复活动才能返回。

长度接口返回 `ssize_t`，必须先检查 `< 0`，再转换为无符号长度。
handle 操作的失败路径设置 errno；`ufifo_open` 有直接返回错误的路径，统一调用方式应读取 `-ret`。
成功时不要用 errno 判断结果，成功调用不保证清零旧 errno。

来源：[等待策略](../src/ufifo_wait.c)、[primitive](../src/ufifo_wait_word.c)、[锁](../src/ufifo_sync.c)、[超时集成测试](../test/wait/ufifo_wait_integration_test.cpp)。

## 7. 并发、fork、崩溃与兼容

NONE 要求单生产执行者。NONE + SOLE 只有单消费执行者。NONE + SHARED 各消费者使用独立句柄且同一读位置不能并发更新。
NONE 下调用 `ufifo_reset()` 时，应用须排除并发数据复制和游标更新。
THREAD 和 PROCESS 都采用 process-shared 数据 mutex，区别是前者 non-robust、后者 robust；
控制 mutex 始终 process-shared robust，包括 NONE。
PROCESS owner death 由下一次 data locker 检测，恢复清空数据并报告一次 `-EOWNERDEAD`；
ctrl owner death 则重建用户计数、回收死槽并尝试恢复控制锁。

句柄属于打开它的进程；POSIX fork 子进程使用继承句柄返回 `-ECHILD`，应重新 attach。
raw fork/clone 绕过 pthread_atfork 不在该识别契约内。继承的 fd/mapping 仍占内核资源，
拒绝 handle API 不等于自动释放 child 的 OFD 引用；这会影响死亡判定，直到引用真正关闭。
进程全局日志 handler 的配置没有互斥，应用应在并发使用前设置并保持其上下文有效。

共享 attach 检查 layout ABI 25、版本 major 和布局边界。当前项目版本 2.0.0、动态库 SOVERSION 2。
SOLE 和 SHARED 均需在所有旧参与者退出后重建 FIFO。旧布局与新布局双向 attach 返回 `-EPROTO`，没有在线迁移。
minor/patch/Git 字符串用于诊断，不逐项要求相同；layout 数字相同仍不证明不同架构/libc 的 size_t、对齐和 pthread_mutex_t 兼容。
`ufifo_init_t.role` 改变公开初始化结构，老二进制不能靠默认 DUPLEX 获得兼容，须用匹配头文件重新编译。
当前不做生产运行时 lock-free 检查，目标须支持 bool/size_t/uint32_t 的自然对齐 lock-free 原子。
交叉编译不等于目标原生运行验证，历史记录不等于远端 CI 已通过。
