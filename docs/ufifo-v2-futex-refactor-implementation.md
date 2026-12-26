# futex 结构重构落地记录

状态：历史落地与验证记录；日期：2026-10-02；结构分层已落地（`4d02e19`）。
当前模块与调用链见[源码导读](ufifo-architecture.md)，协议见[futex 设计](ufifo-v2-futex-wait-refactor.md)。
以下“当前工作区”“本轮”“未提交”均指当时实施上下文，不指本次文档审计。
历史测试数量和 `/tmp/` 日志未经本轮复验；性能抽样也不作为当前版本验收。
SharedSPSC 表格来自角色切换前的口径，当前两次 API/条不能直接与其比较。

## Problem 1-Pager

- Context：当前工作区包含未提交的 role、GCC 原子表示和 TX arm 后 SC 复查。
- Problem：谓词、cached-min 维护、futex syscall 和消费后的通知判断混杂在操作文件中。
- Goal：集中原子读取和等待协议，让 RX/TX 控制流、发布点与锁交接可以分别审查。
- Non-Goals：不变更 API、布局、role 权限、reset 语义或通知算法；不开展新的性能优化。
- Constraints：保留 W1–W12、原有内存序、绝对 deadline、errno 和 data-lock ownership。

## 选项与决定

- 只改名：改动最小，但职责仍然混杂；后续维护容易再次漏掉关键顺序。
- 保持协议并分层：可集中审查和测试；风险是搬移时遗漏调用或改变热路径代码生成。
- 更换算法：可能降低通知成本；需要重新证明跨原子顺序并验证故障恢复，留待独立决策。

采用第二项。纯谓词采用内部 inline header，以保留非阻塞操作中的内联机会。
RX 返回下一条记录长度；字节模式返回 0/1 可读标记，避免 bool 接口丢失既有 record 语义。
RX 等待循环的首次检查仍用 SC，after-arm 也用 SC；本轮不弱化任何已有读取。

## 模块与调用边界

| 文件 | 职责 |
| --- | --- |
| `inc/ufifo_predicate.h` | RX/TX fast、after-arm 谓词，以及按固定快照查看记录长度 |
| `inc/ufifo_wait_word.h` / `src/ufifo_wait_word.c` | arm、epoch、futex wait、notify；不接触 FIFO 数据 |
| `src/ufifo_capacity.c` | shared 消费者最小位置扫描和 cached-min 的单调更新 |
| `src/ufifo_wait.c` | RX/TX 显式等待循环、shared 刷新/回收、解锁等待和重加锁 |
| `src/ufifo_opts.c` / `src/ufifo_state.c` | 数据操作、release 发布、调用通知入口 |
| `inc/ufifo_internal.h` | 消费后的共同通知判断，以及其他 publisher 的显式 RX/TX 通知入口 |

影响说明：旧 unused-length 和 peek-data-length 内部符号由阶段明确的谓词替代；
get/skip/seek 共享消费后的通知判断；外部行为和其他 publisher 的通知位置保持原样。
读写操作还共用持锁状态检查后的退出步骤，并将写空间准备、数据发布和记录缓冲区检查分成短函数。

## Publisher 审计

| 发布路径 | 改变的事实 | 通知与覆盖 |
| --- | --- | --- |
| put | release `in` | RX；blocked-reader 和 record 测试 |
| get/skip/oldest/newest | release `out` | sole 直接 TX；shared cached-min 前移才 TX；新增六种 mode/lock 组合测试 |
| producer reset | release 重置位置 | TX；新增 blocked-writer 测试 |
| unregister/close | release inactive、cached-min 前移 | TX；新增 shared reader-close 测试 |
| register/attach | active 集合、cached-min 前移 | TX；保留现有 handle/lifetime 测试 |
| dead-reader reap | inactive、cached-min 前移 | TX；保留 reap/regression 测试 |
| ctrl owner-death | 修复用户表、cached-min 前移 | TX；保留 recovery 测试 |
| data owner-death | 重置位置 | RX/TX；保留 fault/owner-death 测试 |

## 假设与兼容边界

- 当前开发工作区作为基线，先前用户改动全部保留；此次不自动提交。
- 生产者支持 reset；consumer reset 当前也被允许，本轮保持既有权限，权限收紧需独立变更。
- wait-word 奇偶状态、CAS 重试、wake-all 和超时后留下 armed 状态均保持。
- epoch 是有限的 32 位计数器，按无符号运算回绕；不声称可以排除跨完整回绕周期的 ABA。
- peer death 本身不保证立即 wake；shared 维护和 lifetime 机制的边界不扩大。
- LOCK_NONE 下 reset 仍需与正在进行的数据复制和消费者位置更新外部协调；新增测试在写者等待空间时 reset，不扩大成任意并发 reset 保证。

## 历史验证记录

重构前：Release 构建通过；重点测试 27/27；全量 CTest 465 项无失败。
重构后：

- 新增 57 个注册用例：谓词 10、epoch/futex 5、publisher 矩阵 42。
- Release 和 ASan/UBSan 全量均为 522 项、473 通过、49 按契约跳过、0 失败。
- epoch、等待集成和 publisher 用例每轮 53 项（50 通过、3 跳过），重复 100 轮无失败。
- AArch64 的 wait-word、wait policy、opts 源码交叉编译通过；notify 反汇编仍含 `dmb ish` 后接 `ldar`。
- 动态库公开导出符号与重构前相同；涉及的源码文件均不超过 500 行、函数不超过 80 行，显式分支复杂度不超过 10。
- ASan 构建的测试发现和运行都使用 `ASAN_OPTIONS=detect_leaks=0`，避免受 ptrace 下 LeakSanitizer 限制影响；UBSan 使用 `halt_on_error=1`。

本轮没有运行 TSan、QEMU 或真实弱内存硬件压力，也没有验证远端 CI。
性能采用同机、相同 affinity、五次中位数比较，测试、构建与 benchmark 分开运行。

### 性能抽样

命令为 `ufifo_bench 1 --repetitions=5 --json`。重构前动态库使用保存的工作区快照，
通过 `LD_LIBRARY_PATH` 加载；重构后使用当前 Release 动态库。两轮串行执行。
单位：百万 API 操作/秒；Spread 为 `(maximum - minimum) / median`。

| 场景 | 重构前 | 重构后 | 中位数变化 | 前 / 后 Spread |
| --- | --- | --- | --- | --- |
| PingPong/nolock/4B | 92.98 | 114.56 | +23.2% | 8.8% / 8.2% |
| PingPong/nolock/256B | 95.80 | 111.91 | +16.8% | 8.1% / 22.7% |
| Burst/nolock/4B | 101.80 | 116.54 | +14.5% | 12.6% / 4.8% |
| Burst/nolock/256B | 92.92 | 99.12 | +6.7% | 10.4% / 2.6% |
| MPSC/4P/64B | 4.46 | 3.77 | -15.5% | 23.3% / 64.4% |
| SharedSPSC/256B | 22.98 | 20.73 | -9.8% | 7.8% / 17.4% |

本轮所有 PingPong/Burst 场景未观察到吞吐回退；多线程场景有正有负且波动明显，
不能据此判断稳定的性能增益或回退。原始结果在 `/tmp/ufifo-futex-bench-before.json`
和 `/tmp/ufifo-futex-bench-after.json`，属于此次运行的临时证据。

## 第二步：等待策略的确定性边界测试

### Problem 1-Pager

- Context：谓词、wait-word primitive 和等待策略已分层，锁交接已集中在一个短函数中。
- Problem：真实线程测试依赖调度，不能逐次断言 arm 后发布、虚假返回及重拿锁失败时的控制流。
- Goal：用真实等待策略和谓词，精确控制边界事件，验证 expected epoch、deadline、错误优先级和退出时锁状态。
- Non-Goals：不替代真实 futex/robust mutex 集成测试，不修改生产协议，不声称提供弱内存证明。
- Constraints：替身只存在于独立测试可执行文件，不给库增加运行时 hook；每轮脚本有界，保留既有未提交改动。

方案比较：继续拆生产函数能缩短代码，但目前锁交接已足够集中，收益不足且增加搬移风险；
独立测试通过链接器 `--wrap` 控制 arm/futex/lock 边界，控制流可精确断言，代价是依赖支持该选项的 Linux ELF 链接器。
选择后者。arm 仍调用真实 SC primitive；谓词及 shared cached-min 刷新使用真实实现。

影响说明：新增 `ufifo_wait_protocol_test`，与原测试进程隔离；不改变库的符号、API、内存序或热路径。
测试替身只模拟边界结果，不验证真实 mutex 恢复或内核入队；这些继续由原集成测试覆盖。

### 锁交接的退出契约

| 分支 | `data_lock_held` | 退出动作 |
| --- | --- | --- |
| arm 后条件已满足 | true | 不解锁、不等待，继续数据操作 |
| futex 返回错误，重拿锁成功 | true | 返回 futex 错误，由操作层解锁 |
| 重拿锁失败 | false | 加锁错误优先，不继续数据操作、不二次解锁 |
| 交出锁失败 | false | 立即返回解锁错误，不等待、不再尝试解锁 |

最后一行是清理权限的保守标记，不代表解锁失败时物理 mutex 已释放。
当前正常调用应满足持锁前置条件；这里的注入测试用于冻结错误退出行为。

### 覆盖与验证

- 14 种脚本 × RX/sole TX/shared TX × blocking/timed，共 84 项；同时检查完整事件顺序和返回值。
- 覆盖初始满足/不满足、arm 后发布、解锁后发布、虚假返回、无谓词通知、EINTR、timeout、
  重拿锁超时/owner-death、解锁失败，以及公开 get/put 的退出清理。
- 每次 futex/relock 均检查同一 deadline 地址及数值；expected 必须来自本轮 arm，不取通知后的新值。
- Release 新测试重复 100 轮无失败；Release 与 ASan/UBSan 全量均为 606 项：557 通过、49 跳过、0 失败。
- 临时副本删除 RX/TX after-arm 复查时，6 项发布脚本失败；删除持锁状态更新时，12 项公开操作清理脚本失败。
  这些故意破坏的副本只在 `/tmp/ufifo-futex-protocol-mutants.5fxWyu`，未改变工作区生产源码。

可单独运行 `build/bin/ufifo_wait_protocol_test`，或用 CTest 的 `-R UfifoWaitProtocolTest` 筛选。
日志在 `/tmp/ufifo-futex-protocol-{ctest,asan,repeat}.log`，均为本次临时证据。
本步只增加测试、构建登记和本文记录，没有生产算法变更，因此未重跑性能 benchmark。
替身测试不能发现 SC 被弱化为 acquire 的所有后果；不替代弱内存证明、真实硬件压力或远端 CI。

## 第三步：保留 TSan 警告而不中断构建

### Problem 1-Pager

- Context：用户要求保留 `-Wtsan` 为警告，继续使用 TSan 检查普通数据竞争。
- Problem：GCC 的 fence 支持警告被现有 `-Werror` 升为错误，阻断 TSan 构建。
- Goal：仅在 GCC 的 TSan C/C++ 编译中加入 `-Wno-error=tsan`，警告继续可见。
- Non-Goals：不屏蔽诊断、不全局放宽 `-Werror`、不更换原子表示或等待协议。
- Constraints：C/C++ 编译器分别判断；Clang 和非 TSan 构建不接收该例外；保留未提交改动。

方案比较：全局关闭 `-Werror` 最简单，但会放过其他问题；按 sanitizer、语言和编译器限定例外，
配置稍长但边界准确。选择后者，继续保留 TSan 对 fence 建模的限制说明。

影响说明：只调整 `Sanitizers.cmake` 的编译选项，链接选项和现有 CI 矩阵不变。
新增独立 CMake 配置回归，检查 TSan 例外以及其他 sanitizer 的原有编译/链接选项。

验证：配置回归在修改前因 TSan 缺少例外失败，修改后七种配置均通过；
GCC TSan 全量构建通过，日志仍显示 `[-Wtsan]`，C/C++ 编译命令保留 `-Werror`。
另用故意未使用的函数确认 `-Wunused-function` 仍作为错误；
Clang C/GCC C++ 混合配置确认例外仅传给 GCC，Clang 静态库构建通过，普通 Release 编译没有新增参数。
Release 与 TSan 全量 CTest 均为 607 项：558 通过、49 跳过、0 失败；TSan 未见 race 报告。
TSan 结果仍不能证明 fence 握手或跨进程协议正确，远端 CI 未验证。
构建及测试日志保存在 `/tmp/ufifo-tsan-warning.xIOMX2`；当前不自动提交。
