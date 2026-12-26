# 性能测试

先选问题，再选指标。下列基准都在 CTest 功能回归之外单独运行。

| 问题 | 入口 | 主要指标 |
| --- | --- | --- |
| 当前库能让所有进程读完多少消息 | [current.py](spmc/current.py) | 广播条/秒、CPU ns/条、最晚读者 p99 |
| 一次 API 调用或线程间传递开销多大 | [ufifo_bench](ufifo_bench_main.cpp) | ops/s、ns/op 和轮间波动 |
| 与旧 master 的共同配置是否逐项达到 95% | [固定版本对照](spmc/README.md) | 同轮吞吐比值、位置对照、逐项结果 |

## 当前库的跨进程广播

从仓库根目录构建。单独测性能可以关闭测试依赖，使用独立的 Release 目录。需要 Linux、Python 3.10+、taskset、ldd、sysfs、procfs 和 /dev/shm。运行时让主机空闲，避免与其他负载重叠。

```sh
cmake -S . -B build/perf -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build/perf --target ufifo_spmc -j4
python3 -B test/benchmark/spmc/current.py build/perf
```

默认一名生产者、两名读者、两个消费者槽、64 B 消息，独占物理核的需求为三个工作进程加一个采集器。默认计时 3 轮，每轮 262144 条。采集器在独立 Python 进程中接管本次子进程的清理，驱动通过公开 API 访问该构建的动态库。

全量需要 10 个可用物理核。18 组包括 2、4、8 名读者，64 B、1 KiB、4 KiB 消息，槽数等于读者数或固定为 64。使用 64 KiB 环、SHARED/NONE、逐条非阻塞收发，遇到 EAGAIN 让出 CPU 后重试。

```sh
python3 -B test/benchmark/spmc/current.py build/perf --full --output build/perf/broadcast.json
```

- 每组先用 8195 条消息核对每个读者的完整载荷。所有预检通过后再按正反顺序交替计时。每次运行先传输 4096 条预热消息，计时循环只校验序号和末字节。单次驱动运行上限 25 秒。预检、进程状态、清理或计时失败时整批失败。
- `--rounds` 范围为 1 至 20，`--messages` 范围为 1 至 16000000。短样本可检查流程。完整运行成功才写出指定的全新 JSON 文件，保留预检、逐轮进程记录、绑核、库和驱动摘要。再次采集请换新路径。
- 广播完成速率用消息数除以从统一起点到最晚读者完成的时间。CPU ns/条为所有工作进程循环 CPU 时间之和除以消息数，排除进程启动和清理。每 127 条采样一次，从首次尝试写入算到同一条消息的最后一名读者收到为止。每轮计算 p99，再取各轮中位数。
- 吞吐极差除以中位数用于观察波动。最低 CPU 占比取所有计时轮所有工作进程中最小的循环 CPU 时间与该进程墙钟耗时之比。显著偏低时应检查调度和其他负载，保留异常数据。没有旧版本分母，无法凭此判定发版达标或定速尾延迟。

驱动的跨进程自检需要 4 个可用物理核。此命令覆盖正常传输、损坏载荷和停滞超时，另检查子进程及共享内存回收。

```sh
UFIFO_SPMC_BUILD="$PWD/build/perf" python3 -B test/benchmark/spmc/test_current.py ProcessTest
```

## 线程微基准

```sh
cmake --build build/perf --target ufifo_bench -j4
./build/perf/bin/ufifo_bench 1 --repetitions=5
```

PingPong 和 Burst 在单线程中测调用成本。SPSC、MPSC 和 SharedSPSC 包含线程调度。每轮交替场景顺序，重复次数取奇数，默认绑核，`--no-pin` 用于不能设置 affinity 的环境。当前 SharedSPSC 每条记一次 put 和一次 get，旧版额外计生产者自读，两种调用速率不能直接比较。

`Latency` 表示总耗时除以调用数，`Bandwidth` 累计读写字节。`--json` 保持[现有工作流](../../.github/workflows/benchmark.yml)格式，工作流仅用 PingPong 和 Burst 做 30% 告警。历史诊断脚本可能依赖固定 CPU 编号、旧布局或补丁，复核时请沿用各自的输入清单。
