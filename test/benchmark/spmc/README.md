# 跨进程 SPMC 广播的旧 master 对照

只测当前库请先看[日常广播基准](../README.md)。以下流程用于固定版本对照，需要旧提交和 broker。

此工具独立于默认 ufifo_bench 和 CTest。在 Linux 上对本地 e9e489b 和当前 dev 工作区执行普通字节流 SHARED/NONE 广播。参见[读者进度调整后的对照](../../../docs/adr/0005-two-reader-broadcast.md)。

## 运行

从仓库根目录执行。需要本地存在旧提交、Bash、Git、GCC、Python 3.10+、taskset、lscpu、可用的 /proc 和 /dev/shm，以及至少 10 个可用物理核。运行期间保持主机空闲，不要同时跑其他基准。构建目录和输出均应使用新路径。

```bash
src="$PWD/test/benchmark/spmc"
mkdir -p "$PWD/build"
work=$(mktemp -d "$PWD/build/spmc.XXXXXXXX")
bin="$work/bin"
out="$work/results"
mkdir "$out"
bash "$src/build.sh" "$bin"
SPMC_BIN="$bin" python3 -B -m unittest discover -s "$src" -v
cp "$bin"/{inputs.sha256,*.commit,compiler.txt} "$out/"
python3 -B "$bin/matrix.py" prepare "$out"
python3 -B "$bin/matrix.py" freeze "$out" --seconds 1
python3 -B "$bin/matrix.py" collect "$out"
python3 -B "$src/report.py" "$out" "$out"
```

prepare 先跑完整性检查，再按标签试跑。查看试跑噪声后再冻结。freeze 取最快试跑的速率乘以目标秒数，在各标签间使用相同的逻辑消息数。collect 检查输入摘要并串行执行预定轮序。report 可离线执行，拒绝缺轮、重复、乱序和不同工作量。脚本拒绝覆盖同名输出，失败批次保留在原目录。

单测按环境变量选择真实进程测试。`SPMC_BIN` 指向本次构建的两版驱动。另有三项只测[日常广播入口](../README.md)的进程测试，同时设置 `UFIFO_SPMC_BUILD` 指向已构建 ufifo_spmc 的 CMake 目录即可一并执行。两个变量都省略时只跑离线单测。

## 输入和边界

- 构建脚本从固定 Git 对象提取 master，从工作区复制 dev 的 inc 和 src，包括未提交内容。两套源码各自构建共享库和驱动，master 额外构建 broker。编译直接使用 GCC 的 GNU99/11、O3、共享库 LTO，版本字符串使用分支与提交摘要。此处不依赖 CMake、GoogleTest、已安装库或历史 build 目录。
- 通过 Python 入口运行。它只管理本次新建的随机 SHM 名和专属进程树，作为 Linux subreaper 接管旧版双 fork 的 broker。请勿将 run.setup() 放在管理其他子进程的服务内。外层限时 25 秒，工作进程另设 30 秒看门狗。stall、corrupt 为故障测试专用。
- 每个样本内生产者和各读者同源编译、独立打开。按读者编号顺序登记，再由 ufifo_dump 验证槽数、PID、锁和数据模式，检查读者空读及现代角色反向权限。所有进程先传输 4096 条完整校验的预热消息，再统一放行。各读者收完后检查空读，全组结束才关闭，生产者回收读者后销毁。
- workers[0] 为生产者，后续依次对应读者。elapsed_ns 从共同起点计起，loop_cpu_ns 为该进程循环 CPU，calls 为成功的外部 put 或 get，retries 为 EAGAIN 次数。旧版生产者另有每条一次自读，计入 success_api 和 CPU。payload_MiB_s 只计一次广播载荷。p50_ns 和 p99_ns 在读者项表示该读者延迟，在样本顶层表示同序号各读者最大延迟的分位数。CSV 给出各轮指标的中位数，逐轮读者数据见 JSONL。
- 可以使用本次生成的 `$out` 目录离线复算。运行 `python3 -B "$src/report.py" "$out" "$(mktemp -d)"`，将两个 CSV 与原报告逐项比较。
