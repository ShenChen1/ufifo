# 最小游标缓存：独立补丁提交材料

2026-10-31。保留实现及证据，准备提交归档；没有将优化应用到 dev。
本目录可独立审查，不依赖旧实验目录中的文件。

## 本次保留什么

保留 ABI20 最小游标缓存原版，适用于已登记、无 hook、身份可编码的 SOLE/NONE 句柄。
PRODUCER 不占消费槽、不启用写缓存；显式 PRODUCER/CONSUMER 场景只有消费者使用读缓存。
SHARED、有锁、hook 等路径不启用缓存，但仍可能受等待字宽度、生成代码等变化影响。

PID cache 已在历史提交161bf73中，非阻塞 acquire fast path 已在870ce61中；不重复提交。
不纳入 adaptive、OFD producer lease、owner-key、packed 游标、扫描提前返回或已否决的操作局部资格版本。
后两项广播算法备选尚未实现、没有性能证据，不列入本提交。

问题页、选项比较及本轮范围解释见 [PROBLEM.md](PROBLEM.md)。

## 实现边界

缓存 own/peer，容量不足或数据不足时 acquire 刷新 peer；每次成功仍 release 发布真实游标并执行原 SC 通知 fence。
原两个 RX/TX 等待字扩为64位，高32位标识 owner，低32位保留 epoch/ARMED。
用户态只用完整64位原子，futex 内核比较数值低32位，地址按端序选择。
普通/timeout/hook 修改、skip/seek/reset 均参与 owner 失效；实际等待后复制前再次失效。
SC arm、真实 post-arm 复查、CAS、wake-all、deadline、角色、错误和恢复合同保持。

共享布局 ABI4→20，旧对象必须退出后重建，不能混用；要求64位原子 always-lock-free。
NONE 的同方向外部串行、reset 排除数据操作及 close 协调要求保持。
owner、失效和等待字适配属于一套完整协议，不将其中任何一半单独启用。

## 文件与复现基线

|文件|用途|
|---|---|
|base-01.patch 至 base-03.patch|固定 HEAD 到受测基线的9文件差异，仅作复现依赖|
|cursor-cache-01.patch 至 cursor-cache-03.patch|原优化及测试，28文件、955增/43删|
|source-manifest.json|HEAD、67个基线输入及72个候选输入的 SHA256|
|performance.md / performance.json|全部40项性能结果及逐轮配对统计|
|validation.json|历史验证与本次回放、构建、测试分开记录|
|SHA256SUMS|本目录文件摘要，不包含自身|
|COMMIT_MESSAGE.txt|本次归档提交的英文消息草稿|

基线 HEAD 为870ce61ef67ccd1435d6ba5b962b4ea447546447。
原受测基线含当时未提交的构建、测试、文档和 SHARED 冷路径改动。
base补丁共9文件、828增/30删，不代表这些改动已经获准作为运行时代码合入；
本次提交只把它保存为补丁文本，与优化正文分开。它也不是一个新的优化候选。
省略它不能重现受测源码；本轮已验证干净 HEAD 直接检查优化补丁会失败。

为保持每文件不超过500行，两层补丁各按完整文件diff边界拆为三份；它们不构成六个可独立启用的优化。
按编号连接三份cursor-cache补丁，逐字节还原原优化，SHA256：
7e584919fd69da48d58b1b85c33b69436a406ccbe96eb98ff52416d677371c1f。

在新的独立工作树回放，路径不得占用现有工作目录：

```sh
bundle="$PWD/docs/optimizations/retained-cursor-cache"
(cd "$bundle" && sha256sum -c SHA256SUMS)
git worktree add --detach /tmp/ufifo-cache-review 870ce61ef67ccd1435d6ba5b962b4ea447546447
git -C /tmp/ufifo-cache-review apply --check "$bundle"/base-*.patch
git -C /tmp/ufifo-cache-review apply "$bundle"/base-*.patch
git -C /tmp/ufifo-cache-review apply --check "$bundle"/cursor-cache-*.patch
git -C /tmp/ufifo-cache-review apply "$bundle"/cursor-cache-*.patch
cmake -S /tmp/ufifo-cache-review -B /tmp/ufifo-cache-review/build -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/ufifo-cache-review/build -j 4
ctest --test-dir /tmp/ufifo-cache-review/build --output-on-failure -j 1
```

CMake 默认取得 GoogleTest；离线时提供 FETCHCONTENT_SOURCE_DIR_GOOGLETEST 指向v1.14.0源码。
本次使用隔离 Git 仓库回放，按 source-manifest.json 逐文件核对；新 Release 结果见 validation.json。
未重新运行性能矩阵或 sanitizer；历史结果属于10月28日的精确候选，不改写日期。

## 功能证据及其限制

10月28日本机 x86_64：control Release 为696通过、70跳过；
候选 Release、ASan/UBSan、TSan 各776通过、72跳过，均0失败。
候选保留全部766项基线注册，新增82项；70项原跳过保持，另2项SHARED owner替身不适用。
测试涵盖owner切换、reset ABA、slot复用、producer/hook、管理API、阻塞回退、等待中安装owner与epoch回绕。

ASan 设置detect_leaks=0，无LSan结论；TSan 保留 fence unsupported 警告。
TSan 无报告不是完整 fence/futex 建模、跨进程同步或所有 lost wakeup 交错的证明。
CTest主要验证静态库；历史性能实际加载Release动态库。没有本轮原生ARM、大端或远端CI证据。

## 性能裁决

全部正负结果见 [performance.md](performance.md)，原值、逐轮比值及输入摘要见 [performance.json](performance.json)。
SOLE/NONE 同句柄双线程非阻塞 SPSC 4B/1024B 相对control为+368.43%/+90.76%，六轮均正；
显式独立角色的SOLE/NONE 4B对两个control位置为+90.87%/+76.38%，同样六轮均正。
这支持保留源码，不能外推为SHARED或整个库的收益。

负项必须随补丁一起审查：纯API Burst 4B相对master仍低32.27%；
PROCESS非阻塞1024B相对master低53.82%；THREAD阻塞1024B相对control低7.72%；
SHARED 1024槽/1读者4B对两个control位置低2.93%/2.95%，两组六轮全负。
SHARED紧凑配置也有负项，不能只发布单读者约3%的回退。

现有性能主要为同进程线程，即使使用PROCESS锁也不是真正跨进程吞吐。
广播API总速率包含读者扇出，不是广播完成消息速率；不同拓扑与批次不合成全库分数。
旧master比较仅覆盖共同DUPLEX口径；本目录没有完成现代角色下的master广播公平对照。

因此本次归档保留专项优化，不默认替换dev，也不作为跨进程SPMC/SHARED性能主线的交付。
后续采用需独立处理ABI迁移及上述负项；当前“全库接近master”的目标仍未完成。
