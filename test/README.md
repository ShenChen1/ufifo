# 测试入口

在仓库根目录执行。改库后先跑日常回归，改动涉及并发时再跑压力组。测吞吐请使用[独立基准](benchmark/README.md)。

```sh
cmake -S . -B build/tests -DCMAKE_BUILD_TYPE=Release
cmake --build build/tests -j4
ctest --test-dir build/tests -L quick --output-on-failure --no-tests=error
```

## 选择要验证的行为

| 目的 | CTest 过滤参数 | 内容 |
| --- | --- | --- |
| 日常回归 | `-L quick` | 常规功能、真实等待、故障恢复、协议替身，以及小规模拓扑和边界 |
| 并发压力 | `-L stress` | 大规模并发顺序和完整性、无锁唤醒与等待竞态 |
| 全部库行为 | `-L functional` | 上面两组的并集 |
| API 和布局 | `-L contract` | 参数、errno、角色、原子与布局兼容 |
| 数据语义 | `-L data` | 单句柄、字节流、记录、标签、短拷贝、共享游标、回绕 |
| 等待 | `-L wait` | 谓词、等待字、容量发布、真实 futex 集成、等待协议替身 |
| 并发拓扑 | `-L concurrency` | SPSC、SPMC、MPSC、MPMC 和丢唤醒压力 |
| 生命周期 | `-L lifecycle` | 登记、代际、fork、死亡回收、互斥锁恢复与锁替身，含 [P10 持锁退出和继承引用](../docs/stability/p10.md) |
| 只看链接替身 | `-L protocol` | 隔离的等待协议、读者登记、创建换代和数据锁测试，检查交错、超时和错误路径 |
| 跨进程短测 | `-L process` | [P3 广播、损坏检测与停滞回收](../docs/stability/p3.md)，[P5 持续写入与动态接入](../docs/stability/p5.md)，[P6 读者异常死亡与槽位回收](../docs/stability/p6.md)，[P8 多配置矩阵](../docs/stability/p8.md) |
| 测试工具自检 | `-L tools` | 同步工具、CMake、微基准统计、广播脚本和 [P7 资源监测](../docs/stability/p7.md)的离线自测 |
| 示例 | `-L example` | 六个可执行示例，两项同名共享内存示例用资源锁串行执行 |

标签可组合。下列命令依次列出等待协议替身，运行真实实现的等待用例，运行所有功能、工具和示例。

```sh
ctest --test-dir build/tests -N -L wait -L protocol
ctest --test-dir build/tests -L wait -LE protocol --output-on-failure --no-tests=error
ctest --test-dir build/tests --output-on-failure --no-tests=error
```

`--no-tests=error` 防止拼错标签得到空结果。旧 CTest 若不支持该选项，先以 `-N` 核对清单再运行。
只构建 `ufifo_test` 会同时构建隔离的替身程序和跨进程测试程序，足够运行 `-L functional`。直接执行 `bin/ufifo_test` 只运行主程序里的用例。全量回归需先构建全部默认目标。

## 用例归属

- 测试放在对应职责目录。公共适配器、有效参数、截止时间和进程回收工具见 [support](support/)。单句柄回绕测试沿用历史名 `SingletonTest.LargeDataThroughput`，它只检查内容。
- 新建 GoogleTest 文件需加入 [GTest.cmake](../cmake/GTest.cmake)。在[标签表](cmake/labels.cmake)登记新夹具，复用已有跨领域夹具时按方法登记。未分类的普通套件会在 CTest 发现时报告错误。各套 `--wrap` 程序只在各自进程替换边界函数。
- 只参数化预期语义相同的配置。在生成时排除不支持的组合，保留负向契约检查。线程先回收再做致命断言，进程用有截止时间的握手。主测试每项兜底 45 秒，等待、创建和数据锁替身 5 秒，登记替身 10 秒，跨进程短测 30 秒。覆盖率运行除示例外的注册项。
- Python 3.10+ 可用的本机构建自动注册广播离线自测。跨进程实测需要足够的 CPU，另见[基准验证命令](benchmark/README.md)。测试组织的取舍和旧过滤名称迁移见[设计记录](../docs/adr/0004-test-design.md)。

## 构建环境

离线配置可加 `-DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=/path/to/googletest`。ASan/UBSan、TSan 和覆盖率各用独立构建目录。示例使用 ASan 与 UBSan。

```sh
cmake -S . -B build/asan -DSANITIZER=asan,ubsan
cmake --build build/asan -j4
ctest --test-dir build/asan --output-on-failure
```

若 ptrace 环境无法使用 LeakSanitizer，构建自动发现和执行测试时都需设置 `ASAN_OPTIONS=detect_leaks=0`，并记录未做泄漏检测。
GCC TSan 对原子栅栏建模有限，也无法证明跨进程同步正确。交叉构建、模拟执行和目标机原生运行应分别报告。

ARM64 目标机使用 [P9 原生验收入口](../docs/stability/p9.md)。`UfifoArm64Test.Runner` 是脚本的离线自测，不能充当原生运行结果。

在含历史提交 `cc7c6c0` 的本地检出中执行 `bash test/release/check.sh`，单独检查安装包、调试包、静态与动态链接和新旧布局混用。依赖与升级步骤见 [P11 发布前检查](../docs/stability/p11.md)。
